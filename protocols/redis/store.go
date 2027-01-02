package redis

import (
	"errors"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Redis data type names returned by TYPE.
const (
	TypeNone   = "none"
	TypeString = "string"
	TypeHash   = "hash"
	TypeList   = "list"
	TypeSet    = "set"
	TypeZSet   = "zset"
)

// ErrWrongType matches the canonical Redis WRONGTYPE error reply.
var ErrWrongType = errors.New("WRONGTYPE Operation against a key holding the wrong kind of value")

// ErrNotInteger matches the canonical Redis integer parsing error reply.
var ErrNotInteger = errors.New("ERR value is not an integer or out of range")

// ErrNotFloat matches the canonical Redis float parsing error reply.
var ErrNotFloat = errors.New("ERR value is not a valid float")

// ErrNoSuchKey matches Redis RENAME missing-key error reply.
var ErrNoSuchKey = errors.New("ERR no such key")

// ZMember is a JSON-safe sorted-set member-score entry.
type ZMember struct {
	Member string  `json:"member"`
	Score  float64 `json:"score"`
}

// KeySummary is a JSON-safe summary row for the server/client key browser.
type KeySummary struct {
	DB      int    `json:"db"`
	Key     string `json:"key"`
	Type    string `json:"type"`
	TTLSec  int64  `json:"ttlSec"` // -1 persistent
	Size    int    `json:"size"`   // byte len for string, item count for containers
	Preview string `json:"preview"`
}

// KeyDetail is a JSON-safe full value editor model for a single Redis key.
type KeyDetail struct {
	DB       int               `json:"db"`
	Key      string            `json:"key"`
	Type     string            `json:"type"`
	TTLSec   int64             `json:"ttlSec"` // -1 persistent
	String   string            `json:"string,omitempty"`
	Hash     map[string]string `json:"hash,omitempty"`
	List     []string          `json:"list,omitempty"`
	Set      []string          `json:"set,omitempty"`
	ZSet     []ZMember         `json:"zset,omitempty"`
	ByteSize int               `json:"byteSize,omitempty"`
}

// SetOptions captures Redis SET modifiers.
type SetOptions struct {
	NX      bool
	XX      bool
	KeepTTL bool
	Get     bool
	HasTTL  bool
	ExpireAt time.Time
}

// ZAddOptions captures Redis ZADD modifiers.
type ZAddOptions struct {
	NX bool
	XX bool
	GT bool
	LT bool
	CH bool
}

type entry struct {
	kind     string
	str      string
	hash     map[string]string
	list     []string
	set      map[string]struct{}
	zset     map[string]float64
	expireAt time.Time // zero means no expiry
}

func (e *entry) expired(now time.Time) bool {
	return !e.expireAt.IsZero() && !now.Before(e.expireAt)
}

func (e *entry) ttlSeconds(now time.Time) int64 {
	if e.expireAt.IsZero() {
		return -1
	}
	d := e.expireAt.Sub(now)
	if d <= 0 {
		return -2
	}
	return int64(math.Round(d.Seconds()))
}

func (e *entry) pttlMillis(now time.Time) int64 {
	if e.expireAt.IsZero() {
		return -1
	}
	d := e.expireAt.Sub(now)
	if d <= 0 {
		return -2
	}
	ms := d.Milliseconds()
	if ms < 1 {
		ms = 1
	}
	return ms
}

// Store is a thread-safe multi-database in-memory Redis key-value store with
// lazy and active TTL expiration across DB 0..15.
type Store struct {
	mu      sync.RWMutex
	numDBs  int
	dbs     []map[string]*entry
	expired atomic.Uint64
}

// NewStore constructs an empty Store with numDBs logical databases (clamped 1..16).
func NewStore(numDBs int) *Store {
	if numDBs < 1 {
		numDBs = 16
	} else if numDBs > 16 {
		numDBs = 16
	}
	dbs := make([]map[string]*entry, numDBs)
	for i := range dbs {
		dbs[i] = make(map[string]*entry)
	}
	return &Store{numDBs: numDBs, dbs: dbs}
}

// ExpiredTotal returns cumulative keys evicted by lazy or active expiration.
func (st *Store) ExpiredTotal() uint64 { return st.expired.Load() }

// NumDBs returns the number of configured logical databases.
func (st *Store) NumDBs() int { return st.numDBs }

// SeedDemo populates DB 0 with realistic keys covering string, hash, list, set, zset, and TTL.
func (st *Store) SeedDemo() {
	now := time.Now()
	st.mu.Lock()
	defer st.mu.Unlock()
	db := st.dbs[0]
	db["app:name"] = &entry{kind: TypeString, str: "ProtoSim"}
	db["counter:requests"] = &entry{kind: TypeString, str: "42"}
	db["session:token:1001"] = &entry{
		kind:     TypeString,
		str:      "active-demo-session-9f3a",
		expireAt: now.Add(3600 * time.Second),
	}
	db["user:1001"] = &entry{
		kind: TypeHash,
		hash: map[string]string{
			"name":  "Alice",
			"role":  "engineer",
			"city":  "Shanghai",
			"email": "alice@example.com",
		},
	}
	db["device:plc-01"] = &entry{
		kind: TypeHash,
		hash: map[string]string{
			"status": "online",
			"temp":   "36.5",
			"fw":     "v2.4.1",
		},
	}
	db["queue:jobs"] = &entry{
		kind: TypeList,
		list: []string{"job:parse", "job:validate", "job:export"},
	}
	db["tags:protocols"] = &entry{
		kind: TypeSet,
		set: map[string]struct{}{
			"tcp":    {},
			"resp2":  {},
			"resp3":  {},
			"pubsub": {},
		},
	}
	db["leaderboard:scores"] = &entry{
		kind: TypeZSet,
		zset: map[string]float64{
			"alice": 95.5,
			"bob":   82.0,
			"carol": 88.25,
		},
	}
}

func (st *Store) getLiveLocked(dbIdx int, key string, now time.Time) *entry {
	if dbIdx < 0 || dbIdx >= st.numDBs {
		return nil
	}
	e, ok := st.dbs[dbIdx][key]
	if !ok {
		return nil
	}
	if e.expired(now) {
		delete(st.dbs[dbIdx], key)
		st.expired.Add(1)
		return nil
	}
	return e
}

// ExpireSweep actively purges expired keys across all databases.
func (st *Store) ExpireSweep(now time.Time) int {
	st.mu.Lock()
	defer st.mu.Unlock()
	removed := 0
	for _, db := range st.dbs {
		for k, e := range db {
			if e.expired(now) {
				delete(db, k)
				removed++
			}
		}
	}
	if removed > 0 {
		st.expired.Add(uint64(removed))
	}
	return removed
}

// DBSize returns live key count in dbIdx.
func (st *Store) DBSize(dbIdx int) int {
	st.mu.Lock()
	defer st.mu.Unlock()
	if dbIdx < 0 || dbIdx >= st.numDBs {
		return 0
	}
	now := time.Now()
	db := st.dbs[dbIdx]
	for k, e := range db {
		if e.expired(now) {
			delete(db, k)
			st.expired.Add(1)
		}
	}
	return len(db)
}

// DBCounts returns live key counts for all logical databases.
func (st *Store) DBCounts() map[int]int {
	st.mu.Lock()
	defer st.mu.Unlock()
	now := time.Now()
	out := make(map[int]int)
	for i, db := range st.dbs {
		for k, e := range db {
			if e.expired(now) {
				delete(db, k)
				st.expired.Add(1)
			}
		}
		if len(db) > 0 {
			out[i] = len(db)
		}
	}
	return out
}

// FlushDB removes all keys in dbIdx.
func (st *Store) FlushDB(dbIdx int) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if dbIdx >= 0 && dbIdx < st.numDBs {
		st.dbs[dbIdx] = make(map[string]*entry)
	}
}

// FlushAll removes all keys across all databases.
func (st *Store) FlushAll() {
	st.mu.Lock()
	defer st.mu.Unlock()
	for i := range st.dbs {
		st.dbs[i] = make(map[string]*entry)
	}
}

// --- String Commands ---

func (st *Store) Get(dbIdx int, key string) (string, bool, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := st.getLiveLocked(dbIdx, key, time.Now())
	if e == nil {
		return "", false, nil
	}
	if e.kind != TypeString {
		return "", false, ErrWrongType
	}
	return e.str, true, nil
}

// Set stores a string value honoring NX/XX/KEEPTTL/GET/EX/PX/EXAT/PXAT.
// Returns (stored, prevVal, hadPrev, err).
func (st *Store) Set(dbIdx int, key, val string, opts SetOptions) (bool, string, bool, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	now := time.Now()
	existing := st.getLiveLocked(dbIdx, key, now)
	var prev string
	hadPrev := false
	if existing != nil {
		if opts.Get {
			if existing.kind != TypeString {
				return false, "", false, ErrWrongType
			}
			prev = existing.str
			hadPrev = true
		}
		if opts.NX {
			return false, prev, hadPrev, nil
		}
	} else if opts.XX {
		return false, "", false, nil
	}

	var expireAt time.Time
	if opts.KeepTTL && existing != nil {
		expireAt = existing.expireAt
	} else if opts.HasTTL {
		if !opts.ExpireAt.After(now) {
			delete(st.dbs[dbIdx], key)
			return true, prev, hadPrev, nil
		}
		expireAt = opts.ExpireAt
	}
	st.dbs[dbIdx][key] = &entry{kind: TypeString, str: val, expireAt: expireAt}
	return true, prev, hadPrev, nil
}

func (st *Store) MGet(dbIdx int, keys []string) []Value {
	st.mu.Lock()
	defer st.mu.Unlock()
	now := time.Now()
	out := make([]Value, len(keys))
	for i, k := range keys {
		e := st.getLiveLocked(dbIdx, k, now)
		if e == nil || e.kind != TypeString {
			out[i] = Value{Kind: KindBulkString, Null: true}
			continue
		}
		out[i] = BulkStr(e.str)
	}
	return out
}

func (st *Store) MSet(dbIdx int, kvs []string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	for i := 0; i+1 < len(kvs); i += 2 {
		st.dbs[dbIdx][kvs[i]] = &entry{kind: TypeString, str: kvs[i+1]}
	}
}

func (st *Store) IncrBy(dbIdx int, key string, delta int64) (int64, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := st.getLiveLocked(dbIdx, key, time.Now())
	var cur int64
	var exp time.Time
	if e != nil {
		if e.kind != TypeString {
			return 0, ErrWrongType
		}
		v, err := strconv.ParseInt(e.str, 10, 64)
		if err != nil {
			return 0, ErrNotInteger
		}
		cur = v
		exp = e.expireAt
	}
	if (delta > 0 && cur > math.MaxInt64-delta) || (delta < 0 && cur < math.MinInt64-delta) {
		return 0, errors.New("ERR increment or decrement would overflow")
	}
	next := cur + delta
	st.dbs[dbIdx][key] = &entry{kind: TypeString, str: strconv.FormatInt(next, 10), expireAt: exp}
	return next, nil
}

func (st *Store) Append(dbIdx int, key, suffix string) (int, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := st.getLiveLocked(dbIdx, key, time.Now())
	if e == nil {
		st.dbs[dbIdx][key] = &entry{kind: TypeString, str: suffix}
		return len(suffix), nil
	}
	if e.kind != TypeString {
		return 0, ErrWrongType
	}
	e.str += suffix
	return len(e.str), nil
}

func (st *Store) StrLen(dbIdx int, key string) (int, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := st.getLiveLocked(dbIdx, key, time.Now())
	if e == nil {
		return 0, nil
	}
	if e.kind != TypeString {
		return 0, ErrWrongType
	}
	return len(e.str), nil
}

// --- Key / TTL Commands ---

func (st *Store) Del(dbIdx int, keys []string) int64 {
	st.mu.Lock()
	defer st.mu.Unlock()
	now := time.Now()
	var n int64
	for _, k := range keys {
		if st.getLiveLocked(dbIdx, k, now) != nil {
			delete(st.dbs[dbIdx], k)
			n++
		}
	}
	return n
}

func (st *Store) Exists(dbIdx int, keys []string) int64 {
	st.mu.Lock()
	defer st.mu.Unlock()
	now := time.Now()
	var n int64
	for _, k := range keys {
		if st.getLiveLocked(dbIdx, k, now) != nil {
			n++
		}
	}
	return n
}

func (st *Store) SetExpireDuration(dbIdx int, key string, d time.Duration) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	now := time.Now()
	e := st.getLiveLocked(dbIdx, key, now)
	if e == nil {
		return false
	}
	if d <= 0 {
		delete(st.dbs[dbIdx], key)
		return true
	}
	e.expireAt = now.Add(d)
	return true
}

func (st *Store) TTL(dbIdx int, key string) int64 {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := st.getLiveLocked(dbIdx, key, time.Now())
	if e == nil {
		return -2
	}
	return e.ttlSeconds(time.Now())
}

func (st *Store) PTTL(dbIdx int, key string) int64 {
	st.mu.Lock()
	defer st.mu.Unlock()
	now := time.Now()
	e := st.getLiveLocked(dbIdx, key, now)
	if e == nil {
		return -2
	}
	return e.pttlMillis(now)
}

func (st *Store) Persist(dbIdx int, key string) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := st.getLiveLocked(dbIdx, key, time.Now())
	if e == nil || e.expireAt.IsZero() {
		return false
	}
	e.expireAt = time.Time{}
	return true
}

func (st *Store) Type(dbIdx int, key string) string {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := st.getLiveLocked(dbIdx, key, time.Now())
	if e == nil {
		return TypeNone
	}
	return e.kind
}

func (st *Store) Keys(dbIdx int, pattern string) []string {
	st.mu.Lock()
	defer st.mu.Unlock()
	if dbIdx < 0 || dbIdx >= st.numDBs {
		return []string{}
	}
	now := time.Now()
	db := st.dbs[dbIdx]
	out := make([]string, 0)
	for k, e := range db {
		if e.expired(now) {
			delete(db, k)
			st.expired.Add(1)
			continue
		}
		if pattern == "" || pattern == "*" || GlobMatch(pattern, k) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func (st *Store) Scan(dbIdx int, cursor int, pattern string, count int, typeFilter string) (int, []string) {
	if count <= 0 {
		count = 10
	}
	if count > 10000 {
		count = 10000
	}
	typeFilter = strings.ToLower(strings.TrimSpace(typeFilter))
	st.mu.Lock()
	defer st.mu.Unlock()
	if dbIdx < 0 || dbIdx >= st.numDBs {
		return 0, []string{}
	}
	now := time.Now()
	db := st.dbs[dbIdx]
	all := make([]string, 0, len(db))
	for k, e := range db {
		if e.expired(now) {
			delete(db, k)
			st.expired.Add(1)
			continue
		}
		if typeFilter != "" && e.kind != typeFilter {
			continue
		}
		if pattern == "" || pattern == "*" || GlobMatch(pattern, k) {
			all = append(all, k)
		}
	}
	sort.Strings(all)
	if cursor < 0 || cursor >= len(all) {
		return 0, []string{}
	}
	end := cursor + count
	next := end
	if end >= len(all) {
		end = len(all)
		next = 0
	}
	return next, all[cursor:end]
}

func (st *Store) Rename(dbIdx int, oldKey, newKey string) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := st.getLiveLocked(dbIdx, oldKey, time.Now())
	if e == nil {
		return ErrNoSuchKey
	}
	if oldKey == newKey {
		return nil
	}
	st.dbs[dbIdx][newKey] = e
	delete(st.dbs[dbIdx], oldKey)
	return nil
}

// --- Hash Commands ---

func (st *Store) HGet(dbIdx int, key, field string) (string, bool, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := st.getLiveLocked(dbIdx, key, time.Now())
	if e == nil {
		return "", false, nil
	}
	if e.kind != TypeHash {
		return "", false, ErrWrongType
	}
	v, ok := e.hash[field]
	return v, ok, nil
}

func (st *Store) HSet(dbIdx int, key string, fvs []string) (int64, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := st.getLiveLocked(dbIdx, key, time.Now())
	if e == nil {
		e = &entry{kind: TypeHash, hash: make(map[string]string)}
		st.dbs[dbIdx][key] = e
	} else if e.kind != TypeHash {
		return 0, ErrWrongType
	}
	var added int64
	for i := 0; i+1 < len(fvs); i += 2 {
		if _, exists := e.hash[fvs[i]]; !exists {
			added++
		}
		e.hash[fvs[i]] = fvs[i+1]
	}
	return added, nil
}

func (st *Store) HMGet(dbIdx int, key string, fields []string) ([]Value, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := st.getLiveLocked(dbIdx, key, time.Now())
	if e != nil && e.kind != TypeHash {
		return nil, ErrWrongType
	}
	out := make([]Value, len(fields))
	for i, f := range fields {
		if e == nil {
			out[i] = Value{Kind: KindBulkString, Null: true}
			continue
		}
		v, ok := e.hash[f]
		if !ok {
			out[i] = Value{Kind: KindBulkString, Null: true}
			continue
		}
		out[i] = BulkStr(v)
	}
	return out, nil
}

func (st *Store) HGetAll(dbIdx int, key string) ([]Pair, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := st.getLiveLocked(dbIdx, key, time.Now())
	if e == nil {
		return nil, nil
	}
	if e.kind != TypeHash {
		return nil, ErrWrongType
	}
	keys := make([]string, 0, len(e.hash))
	for k := range e.hash {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]Pair, len(keys))
	for i, k := range keys {
		out[i] = Pair{Key: BulkStr(k), Val: BulkStr(e.hash[k])}
	}
	return out, nil
}

func (st *Store) HDel(dbIdx int, key string, fields []string) (int64, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := st.getLiveLocked(dbIdx, key, time.Now())
	if e == nil {
		return 0, nil
	}
	if e.kind != TypeHash {
		return 0, ErrWrongType
	}
	var removed int64
	for _, f := range fields {
		if _, ok := e.hash[f]; ok {
			delete(e.hash, f)
			removed++
		}
	}
	if len(e.hash) == 0 {
		delete(st.dbs[dbIdx], key)
	}
	return removed, nil
}

func (st *Store) HExists(dbIdx int, key, field string) (bool, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := st.getLiveLocked(dbIdx, key, time.Now())
	if e == nil {
		return false, nil
	}
	if e.kind != TypeHash {
		return false, ErrWrongType
	}
	_, ok := e.hash[field]
	return ok, nil
}

func (st *Store) HLen(dbIdx int, key string) (int, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := st.getLiveLocked(dbIdx, key, time.Now())
	if e == nil {
		return 0, nil
	}
	if e.kind != TypeHash {
		return 0, ErrWrongType
	}
	return len(e.hash), nil
}

func (st *Store) HKeys(dbIdx int, key string) ([]string, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := st.getLiveLocked(dbIdx, key, time.Now())
	if e == nil {
		return []string{}, nil
	}
	if e.kind != TypeHash {
		return nil, ErrWrongType
	}
	out := make([]string, 0, len(e.hash))
	for k := range e.hash {
		out = append(out, k)
	}
	sort.Strings(out)
	return out, nil
}

func (st *Store) HVals(dbIdx int, key string) ([]string, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := st.getLiveLocked(dbIdx, key, time.Now())
	if e == nil {
		return []string{}, nil
	}
	if e.kind != TypeHash {
		return nil, ErrWrongType
	}
	keys := make([]string, 0, len(e.hash))
	for k := range e.hash {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, len(keys))
	for i, k := range keys {
		out[i] = e.hash[k]
	}
	return out, nil
}

// --- List Commands ---

func (st *Store) LPush(dbIdx int, key string, vals []string) (int, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := st.getLiveLocked(dbIdx, key, time.Now())
	if e == nil {
		e = &entry{kind: TypeList}
		st.dbs[dbIdx][key] = e
	} else if e.kind != TypeList {
		return 0, ErrWrongType
	}
	// Per Redis spec, LPUSH key a b c pushes a, then b, then c => [c, b, a, ...old]
	next := make([]string, 0, len(vals)+len(e.list))
	for i := len(vals) - 1; i >= 0; i-- {
		next = append(next, vals[i])
	}
	next = append(next, e.list...)
	e.list = next
	return len(e.list), nil
}

func (st *Store) RPush(dbIdx int, key string, vals []string) (int, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := st.getLiveLocked(dbIdx, key, time.Now())
	if e == nil {
		e = &entry{kind: TypeList}
		st.dbs[dbIdx][key] = e
	} else if e.kind != TypeList {
		return 0, ErrWrongType
	}
	e.list = append(e.list, vals...)
	return len(e.list), nil
}

func (st *Store) LPop(dbIdx int, key string, count int) ([]string, bool, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := st.getLiveLocked(dbIdx, key, time.Now())
	if e == nil {
		return nil, false, nil
	}
	if e.kind != TypeList {
		return nil, false, ErrWrongType
	}
	if count <= 0 || len(e.list) == 0 {
		return nil, false, nil
	}
	if count > len(e.list) {
		count = len(e.list)
	}
	popped := append([]string(nil), e.list[:count]...)
	e.list = e.list[count:]
	if len(e.list) == 0 {
		delete(st.dbs[dbIdx], key)
	}
	return popped, true, nil
}

func (st *Store) RPop(dbIdx int, key string, count int) ([]string, bool, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := st.getLiveLocked(dbIdx, key, time.Now())
	if e == nil {
		return nil, false, nil
	}
	if e.kind != TypeList {
		return nil, false, ErrWrongType
	}
	if count <= 0 || len(e.list) == 0 {
		return nil, false, nil
	}
	if count > len(e.list) {
		count = len(e.list)
	}
	popped := make([]string, count)
	for i := 0; i < count; i++ {
		popped[i] = e.list[len(e.list)-1-i]
	}
	e.list = e.list[:len(e.list)-count]
	if len(e.list) == 0 {
		delete(st.dbs[dbIdx], key)
	}
	return popped, true, nil
}

func (st *Store) LRange(dbIdx int, key string, start, stop int) ([]string, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := st.getLiveLocked(dbIdx, key, time.Now())
	if e == nil {
		return []string{}, nil
	}
	if e.kind != TypeList {
		return nil, ErrWrongType
	}
	n := len(e.list)
	if start < 0 {
		start = n + start
	}
	if stop < 0 {
		stop = n + stop
	}
	if start < 0 {
		start = 0
	}
	if stop >= n {
		stop = n - 1
	}
	if start > stop || start >= n {
		return []string{}, nil
	}
	out := make([]string, stop-start+1)
	copy(out, e.list[start:stop+1])
	return out, nil
}

func (st *Store) LLen(dbIdx int, key string) (int, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := st.getLiveLocked(dbIdx, key, time.Now())
	if e == nil {
		return 0, nil
	}
	if e.kind != TypeList {
		return 0, ErrWrongType
	}
	return len(e.list), nil
}

// --- Set Commands ---

func (st *Store) SAdd(dbIdx int, key string, members []string) (int64, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := st.getLiveLocked(dbIdx, key, time.Now())
	if e == nil {
		e = &entry{kind: TypeSet, set: make(map[string]struct{})}
		st.dbs[dbIdx][key] = e
	} else if e.kind != TypeSet {
		return 0, ErrWrongType
	}
	var added int64
	for _, m := range members {
		if _, ok := e.set[m]; !ok {
			e.set[m] = struct{}{}
			added++
		}
	}
	return added, nil
}

func (st *Store) SRem(dbIdx int, key string, members []string) (int64, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := st.getLiveLocked(dbIdx, key, time.Now())
	if e == nil {
		return 0, nil
	}
	if e.kind != TypeSet {
		return 0, ErrWrongType
	}
	var removed int64
	for _, m := range members {
		if _, ok := e.set[m]; ok {
			delete(e.set, m)
			removed++
		}
	}
	if len(e.set) == 0 {
		delete(st.dbs[dbIdx], key)
	}
	return removed, nil
}

func (st *Store) SMembers(dbIdx int, key string) ([]string, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := st.getLiveLocked(dbIdx, key, time.Now())
	if e == nil {
		return []string{}, nil
	}
	if e.kind != TypeSet {
		return nil, ErrWrongType
	}
	out := make([]string, 0, len(e.set))
	for m := range e.set {
		out = append(out, m)
	}
	sort.Strings(out)
	return out, nil
}

func (st *Store) SIsMember(dbIdx int, key, member string) (bool, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := st.getLiveLocked(dbIdx, key, time.Now())
	if e == nil {
		return false, nil
	}
	if e.kind != TypeSet {
		return false, ErrWrongType
	}
	_, ok := e.set[member]
	return ok, nil
}

func (st *Store) SCard(dbIdx int, key string) (int, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := st.getLiveLocked(dbIdx, key, time.Now())
	if e == nil {
		return 0, nil
	}
	if e.kind != TypeSet {
		return 0, ErrWrongType
	}
	return len(e.set), nil
}

// --- ZSet Commands ---

func sortedZMembers(m map[string]float64) []ZMember {
	out := make([]ZMember, 0, len(m))
	for member, score := range m {
		out = append(out, ZMember{Member: member, Score: score})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score < out[j].Score
		}
		return out[i].Member < out[j].Member
	})
	return out
}

func (st *Store) ZAdd(dbIdx int, key string, items []ZMember, opts ZAddOptions) (int64, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := st.getLiveLocked(dbIdx, key, time.Now())
	if e == nil {
		if opts.XX {
			return 0, nil
		}
		e = &entry{kind: TypeZSet, zset: make(map[string]float64)}
		st.dbs[dbIdx][key] = e
	} else if e.kind != TypeZSet {
		return 0, ErrWrongType
	}
	var added, changed int64
	for _, it := range items {
		old, exists := e.zset[it.Member]
		if exists {
			if opts.NX {
				continue
			}
			if opts.GT && it.Score <= old {
				continue
			}
			if opts.LT && it.Score >= old {
				continue
			}
			if it.Score != old {
				e.zset[it.Member] = it.Score
				changed++
			}
		} else {
			if opts.XX {
				continue
			}
			e.zset[it.Member] = it.Score
			added++
			changed++
		}
	}
	if opts.CH {
		return changed, nil
	}
	return added, nil
}

func (st *Store) ZRem(dbIdx int, key string, members []string) (int64, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := st.getLiveLocked(dbIdx, key, time.Now())
	if e == nil {
		return 0, nil
	}
	if e.kind != TypeZSet {
		return 0, ErrWrongType
	}
	var removed int64
	for _, m := range members {
		if _, ok := e.zset[m]; ok {
			delete(e.zset, m)
			removed++
		}
	}
	if len(e.zset) == 0 {
		delete(st.dbs[dbIdx], key)
	}
	return removed, nil
}

func (st *Store) ZRange(dbIdx int, key string, start, stop int, rev bool) ([]ZMember, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := st.getLiveLocked(dbIdx, key, time.Now())
	if e == nil {
		return []ZMember{}, nil
	}
	if e.kind != TypeZSet {
		return nil, ErrWrongType
	}
	all := sortedZMembers(e.zset)
	if rev {
		for i, j := 0, len(all)-1; i < j; i, j = i+1, j-1 {
			all[i], all[j] = all[j], all[i]
		}
	}
	n := len(all)
	if start < 0 {
		start = n + start
	}
	if stop < 0 {
		stop = n + stop
	}
	if start < 0 {
		start = 0
	}
	if stop >= n {
		stop = n - 1
	}
	if start > stop || start >= n {
		return []ZMember{}, nil
	}
	out := make([]ZMember, stop-start+1)
	copy(out, all[start:stop+1])
	return out, nil
}

func (st *Store) ZScore(dbIdx int, key, member string) (float64, bool, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := st.getLiveLocked(dbIdx, key, time.Now())
	if e == nil {
		return 0, false, nil
	}
	if e.kind != TypeZSet {
		return 0, false, ErrWrongType
	}
	score, ok := e.zset[member]
	return score, ok, nil
}

func (st *Store) ZCard(dbIdx int, key string) (int, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := st.getLiveLocked(dbIdx, key, time.Now())
	if e == nil {
		return 0, nil
	}
	if e.kind != TypeZSet {
		return 0, ErrWrongType
	}
	return len(e.zset), nil
}

// --- Server UI Key Browser Helpers ---

// ListKeySummaries lists live keys matching pattern in dbIdx (sorted, capped at limit).
func (st *Store) ListKeySummaries(dbIdx int, pattern string, limit int) []KeySummary {
	if limit <= 0 {
		limit = 200
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if dbIdx < 0 || dbIdx >= st.numDBs {
		return []KeySummary{}
	}
	now := time.Now()
	db := st.dbs[dbIdx]
	names := make([]string, 0, len(db))
	for k, e := range db {
		if e.expired(now) {
			delete(db, k)
			st.expired.Add(1)
			continue
		}
		if pattern == "" || pattern == "*" || GlobMatch(pattern, k) {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	if len(names) > limit {
		names = names[:limit]
	}
	out := make([]KeySummary, 0, len(names))
	for _, k := range names {
		e := db[k]
		row := KeySummary{
			DB:     dbIdx,
			Key:    k,
			Type:   e.kind,
			TTLSec: e.ttlSeconds(now),
		}
		switch e.kind {
		case TypeString:
			row.Size = len(e.str)
			row.Preview = truncateStr(sanitizeLine(e.str), 90)
		case TypeHash:
			row.Size = len(e.hash)
			row.Preview = previewHash(e.hash)
		case TypeList:
			row.Size = len(e.list)
			row.Preview = previewSlice(e.list, "[", "]")
		case TypeSet:
			row.Size = len(e.set)
			members := make([]string, 0, len(e.set))
			for m := range e.set {
				members = append(members, m)
			}
			sort.Strings(members)
			row.Preview = previewSlice(members, "{", "}")
		case TypeZSet:
			row.Size = len(e.zset)
			zm := sortedZMembers(e.zset)
			parts := make([]string, 0, minInt(len(zm), 4))
			for i := 0; i < len(zm) && i < 4; i++ {
				parts = append(parts, zm[i].Member+":"+formatRESPFloat(zm[i].Score))
			}
			row.Preview = "{" + strings.Join(parts, ", ") + "}"
		}
		out = append(out, row)
	}
	return out
}

func previewHash(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, minInt(len(keys), 4))
	for i := 0; i < len(keys) && i < 4; i++ {
		parts = append(parts, keys[i]+"="+truncateStr(sanitizeLine(m[keys[i]]), 24))
	}
	if len(keys) > 4 {
		parts = append(parts, "...")
	}
	return "{" + strings.Join(parts, ", ") + "}"
}

func previewSlice(items []string, open, close string) string {
	parts := make([]string, 0, minInt(len(items), 4))
	for i := 0; i < len(items) && i < 4; i++ {
		parts = append(parts, truncateStr(sanitizeLine(items[i]), 24))
	}
	if len(items) > 4 {
		parts = append(parts, "...")
	}
	return open + strings.Join(parts, ", ") + close
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// GetKeyDetail returns a full editable KeyDetail snapshot for dbIdx/key.
func (st *Store) GetKeyDetail(dbIdx int, key string) (KeyDetail, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	now := time.Now()
	e := st.getLiveLocked(dbIdx, key, now)
	if e == nil {
		return KeyDetail{}, false
	}
	det := KeyDetail{
		DB:     dbIdx,
		Key:    key,
		Type:   e.kind,
		TTLSec: e.ttlSeconds(now),
	}
	switch e.kind {
	case TypeString:
		det.String = e.str
		det.ByteSize = len(e.str)
	case TypeHash:
		det.Hash = make(map[string]string, len(e.hash))
		for k, v := range e.hash {
			det.Hash[k] = v
		}
	case TypeList:
		det.List = append([]string(nil), e.list...)
	case TypeSet:
		det.Set = make([]string, 0, len(e.set))
		for m := range e.set {
			det.Set = append(det.Set, m)
		}
		sort.Strings(det.Set)
	case TypeZSet:
		det.ZSet = sortedZMembers(e.zset)
	}
	return det, true
}

// UpsertKey replaces a key directly from the server UI key editor.
func (st *Store) UpsertKey(det KeyDetail) error {
	if det.DB < 0 || det.DB >= st.numDBs {
		return errors.New("ERR DB index is out of range")
	}
	if det.Key == "" {
		return errors.New("ERR key cannot be empty")
	}
	var exp time.Time
	if det.TTLSec > 0 {
		exp = time.Now().Add(time.Duration(det.TTLSec) * time.Second)
	}
	e := &entry{kind: strings.ToLower(strings.TrimSpace(det.Type)), expireAt: exp}
	switch e.kind {
	case TypeString:
		e.str = det.String
	case TypeHash:
		e.hash = make(map[string]string, len(det.Hash))
		for k, v := range det.Hash {
			e.hash[k] = v
		}
	case TypeList:
		e.list = append([]string(nil), det.List...)
	case TypeSet:
		e.set = make(map[string]struct{}, len(det.Set))
		for _, m := range det.Set {
			e.set[m] = struct{}{}
		}
	case TypeZSet:
		e.zset = make(map[string]float64, len(det.ZSet))
		for _, zm := range det.ZSet {
			e.zset[zm.Member] = zm.Score
		}
	default:
		return errors.New("ERR unsupported key type")
	}
	st.mu.Lock()
	st.dbs[det.DB][det.Key] = e
	st.mu.Unlock()
	return nil
}

// GlobMatch implements Redis-style glob matching (*, ?, [...], [^...], \escape).
func GlobMatch(pattern, s string) bool {
	return globMatchRunes([]rune(pattern), []rune(s))
}

func globMatchRunes(p, s []rune) bool {
	for len(p) > 0 {
		switch p[0] {
		case '*':
			for len(p) > 1 && p[1] == '*' {
				p = p[1:]
			}
			if len(p) == 1 {
				return true
			}
			for i := 0; i <= len(s); i++ {
				if globMatchRunes(p[1:], s[i:]) {
					return true
				}
			}
			return false
		case '?':
			if len(s) == 0 {
				return false
			}
			p, s = p[1:], s[1:]
		case '\\':
			if len(p) >= 2 {
				p = p[1:]
			}
			if len(s) == 0 || p[0] != s[0] {
				return false
			}
			p, s = p[1:], s[1:]
		case '[':
			if len(s) == 0 {
				return false
			}
			p = p[1:]
			neg := false
			if len(p) > 0 && (p[0] == '^' || p[0] == '!') {
				neg = true
				p = p[1:]
			}
			matched := false
			for len(p) > 0 {
				if p[0] == ']' {
					p = p[1:]
					break
				}
				if p[0] == '\\' && len(p) >= 2 {
					p = p[1:]
				}
				start := p[0]
				p = p[1:]
				if len(p) >= 2 && p[0] == '-' && p[1] != ']' {
					p = p[1:]
					if p[0] == '\\' && len(p) >= 2 {
						p = p[1:]
					}
					end := p[0]
					p = p[1:]
					if s[0] >= start && s[0] <= end {
						matched = true
					}
				} else if s[0] == start {
					matched = true
				}
			}
			if neg {
				matched = !matched
			}
			if !matched {
				return false
			}
			s = s[1:]
		default:
			if len(s) == 0 || p[0] != s[0] {
				return false
			}
			p, s = p[1:], s[1:]
		}
	}
	return len(s) == 0
}
