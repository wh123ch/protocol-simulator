package memcached

import (
	"fmt"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type cacheEntry struct {
	key       string
	value     []byte
	flags     uint32
	cas       uint64
	expiresAt int64 // UnixNano, 0 = never
	createdAt time.Time
	updatedAt time.Time
}

// StoreStats summarizes Memcached KV store counters.
type StoreStats struct {
	CurrItems    int    `json:"currItems"`
	TotalItems   uint64 `json:"totalItems"`
	ItemBytes    uint64 `json:"itemBytes"`
	CmdGet       uint64 `json:"cmdGet"`
	CmdSet       uint64 `json:"cmdSet"`
	CmdDelete    uint64 `json:"cmdDelete"`
	CmdTouch     uint64 `json:"cmdTouch"`
	CmdFlush     uint64 `json:"cmdFlush"`
	GetHits      uint64 `json:"getHits"`
	GetMisses    uint64 `json:"getMisses"`
	GetExpired   uint64 `json:"getExpired"`
	GetFlushed   uint64 `json:"getFlushed"`
	DeleteHits   uint64 `json:"deleteHits"`
	DeleteMisses uint64 `json:"deleteMisses"`
	IncrHits     uint64 `json:"incrHits"`
	IncrMisses   uint64 `json:"incrMisses"`
	DecrHits     uint64 `json:"decrHits"`
	DecrMisses   uint64 `json:"decrMisses"`
	CASHits      uint64 `json:"casHits"`
	CASMisses    uint64 `json:"casMisses"`
	CASBadval    uint64 `json:"casBadval"`
	TouchHits    uint64 `json:"touchHits"`
	TouchMisses  uint64 `json:"touchMisses"`
	StoreTooBig  uint64 `json:"storeTooLarge"`
	Evictions    uint64 `json:"evictions"`
	Reclaimed    uint64 `json:"reclaimed"`
}

// StoreResult carries a retrieved item copy plus its current CAS & flags.
type StoreResult struct {
	Key   string
	Value []byte
	Flags uint32
	CAS   uint64
}

// Store is a thread-safe in-memory Memcached key-value engine.
type Store struct {
	mu            sync.RWMutex
	items         map[string]*cacheEntry
	nextCAS       uint64
	maxValueBytes int
	maxItems      int
	startedAt     time.Time

	flushActive   bool
	flushDeadline time.Time
	flushCutoff   time.Time

	totalItems   atomic.Uint64
	cmdGet       atomic.Uint64
	cmdSet       atomic.Uint64
	cmdDelete    atomic.Uint64
	cmdTouch     atomic.Uint64
	cmdFlush     atomic.Uint64
	getHits      atomic.Uint64
	getMisses    atomic.Uint64
	getExpired   atomic.Uint64
	getFlushed   atomic.Uint64
	deleteHits   atomic.Uint64
	deleteMisses atomic.Uint64
	incrHits     atomic.Uint64
	incrMisses   atomic.Uint64
	decrHits     atomic.Uint64
	decrMisses   atomic.Uint64
	casHits      atomic.Uint64
	casMisses    atomic.Uint64
	casBadval    atomic.Uint64
	touchHits    atomic.Uint64
	touchMisses  atomic.Uint64
	storeTooBig  atomic.Uint64
	evictions    atomic.Uint64
	reclaimed    atomic.Uint64
}

// NewStore creates a new KV store with optional bounds.
func NewStore(maxValueBytes, maxItems int) *Store {
	if maxValueBytes <= 0 {
		maxValueBytes = DefaultMaxValueBytes
	}
	if maxItems <= 0 {
		maxItems = DefaultMaxItems
	}
	return &Store{
		items:         make(map[string]*cacheEntry),
		nextCAS:       1,
		maxValueBytes: maxValueBytes,
		maxItems:      maxItems,
		startedAt:     time.Now(),
	}
}

// SetLimits updates capacity bounds at runtime.
func (s *Store) SetLimits(maxValueBytes, maxItems int) {
	if maxValueBytes <= 0 {
		maxValueBytes = DefaultMaxValueBytes
	}
	if maxItems <= 0 {
		maxItems = DefaultMaxItems
	}
	s.mu.Lock()
	s.maxValueBytes = maxValueBytes
	s.maxItems = maxItems
	s.mu.Unlock()
}

// ResetCounters zeros operational statistics counters.
func (s *Store) ResetCounters() {
	s.totalItems.Store(0)
	s.cmdGet.Store(0)
	s.cmdSet.Store(0)
	s.cmdDelete.Store(0)
	s.cmdTouch.Store(0)
	s.cmdFlush.Store(0)
	s.getHits.Store(0)
	s.getMisses.Store(0)
	s.getExpired.Store(0)
	s.getFlushed.Store(0)
	s.deleteHits.Store(0)
	s.deleteMisses.Store(0)
	s.incrHits.Store(0)
	s.incrMisses.Store(0)
	s.decrHits.Store(0)
	s.decrMisses.Store(0)
	s.casHits.Store(0)
	s.casMisses.Store(0)
	s.casBadval.Store(0)
	s.touchHits.Store(0)
	s.touchMisses.Store(0)
	s.storeTooBig.Store(0)
	s.evictions.Store(0)
	s.reclaimed.Store(0)
}

// SeedDemo populates representative sample entries for interactive exploration.
func (s *Store) SeedDemo() {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	demos := []struct {
		key   string
		val   string
		flags uint32
		ttl   int64
	}{
		{"app:name", "ProtoSim-Memcached", 0, 0},
		{"config:feature_flag", `{"darkMode":true,"maxRetries":3,"rateLimit":120}`, 1, 0},
		{"counter:visits", "42", 0, 0},
		{"session:1001", "user=alice;role=admin", 2, 3600},
		{"cache:user:alice", `{"id":1001,"name":"Alice","active":true}`, 1, 1800},
		{"temp:otp", "839204", 0, 300},
	}
	for _, d := range demos {
		if _, exists := s.items[d.key]; exists {
			continue
		}
		expNano, _ := ComputeExpiry(d.ttl, now)
		cas := s.nextCAS
		s.nextCAS++
		s.items[d.key] = &cacheEntry{
			key:       d.key,
			value:     []byte(d.val),
			flags:     d.flags,
			cas:       cas,
			expiresAt: expNano,
			createdAt: now,
			updatedAt: now,
		}
		s.totalItems.Add(1)
	}
}

func (s *Store) isFlushedLocked(e *cacheEntry, now time.Time) bool {
	if !s.flushActive {
		return false
	}
	if now.Before(s.flushDeadline) {
		return false
	}
	return !e.updatedAt.After(s.flushCutoff)
}

func (s *Store) isExpiredLocked(e *cacheEntry, now time.Time) (expired bool, flushed bool) {
	if s.isFlushedLocked(e, now) {
		return true, true
	}
	if e.expiresAt > 0 && now.UnixNano() >= e.expiresAt {
		return true, false
	}
	return false, false
}

func (s *Store) getActiveLocked(key string, now time.Time) (e *cacheEntry, expired bool, flushed bool) {
	e, ok := s.items[key]
	if !ok {
		return nil, false, false
	}
	if exp, fl := s.isExpiredLocked(e, now); exp {
		delete(s.items, key)
		s.reclaimed.Add(1)
		return nil, true, fl
	}
	return e, false, false
}

func (s *Store) evictIfNeededLocked(now time.Time) {
	if len(s.items) < s.maxItems {
		return
	}
	// First reclaim any expired/flushed entries.
	for k, e := range s.items {
		if exp, _ := s.isExpiredLocked(e, now); exp {
			delete(s.items, k)
			s.reclaimed.Add(1)
		}
	}
	if len(s.items) < s.maxItems {
		return
	}
	// Evict oldest updated entry.
	var oldestKey string
	var oldestTime time.Time
	for k, e := range s.items {
		if oldestKey == "" || e.updatedAt.Before(oldestTime) {
			oldestKey = k
			oldestTime = e.updatedAt
		}
	}
	if oldestKey != "" {
		delete(s.items, oldestKey)
		s.evictions.Add(1)
	}
}

func (s *Store) allocCASLocked() uint64 {
	cas := s.nextCAS
	s.nextCAS++
	return cas
}

// Get fetches one key. Updates get_hits/get_misses/get_expired/get_flushed.
func (s *Store) Get(key string) (StoreResult, bool) {
	s.cmdGet.Add(1)
	now := time.Now()
	s.mu.Lock()
	e, expired, flushed := s.getActiveLocked(key, now)
	if e == nil {
		s.mu.Unlock()
		s.getMisses.Add(1)
		if expired {
			if flushed {
				s.getFlushed.Add(1)
			} else {
				s.getExpired.Add(1)
			}
		}
		return StoreResult{}, false
	}
	res := StoreResult{
		Key:   e.key,
		Value: append([]byte(nil), e.value...),
		Flags: e.flags,
		CAS:   e.cas,
	}
	s.mu.Unlock()
	s.getHits.Add(1)
	return res, true
}

// GetAndTouch fetches a key and updates its expiration time.
func (s *Store) GetAndTouch(key string, exptime int64) (StoreResult, bool) {
	s.cmdGet.Add(1)
	s.cmdTouch.Add(1)
	now := time.Now()
	s.mu.Lock()
	e, expired, flushed := s.getActiveLocked(key, now)
	if e == nil {
		s.mu.Unlock()
		s.getMisses.Add(1)
		s.touchMisses.Add(1)
		if expired {
			if flushed {
				s.getFlushed.Add(1)
			} else {
				s.getExpired.Add(1)
			}
		}
		return StoreResult{}, false
	}
	expNano, immed := ComputeExpiry(exptime, now)
	res := StoreResult{
		Key:   e.key,
		Value: append([]byte(nil), e.value...),
		Flags: e.flags,
		CAS:   e.cas,
	}
	if immed {
		delete(s.items, key)
	} else {
		e.expiresAt = expNano
		e.updatedAt = now
		res.CAS = e.cas
	}
	s.mu.Unlock()
	s.getHits.Add(1)
	s.touchHits.Add(1)
	return res, true
}

// Set stores key unconditionally. If casCheck != 0, enforces CAS match (Binary Set semantics).
func (s *Store) Set(key string, val []byte, flags uint32, exptime int64, casCheck uint64) (uint64, uint16) {
	s.cmdSet.Add(1)
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(val) > s.maxValueBytes {
		s.storeTooBig.Add(1)
		return 0, StatusE2Big
	}
	existing, _, _ := s.getActiveLocked(key, now)
	if casCheck != 0 {
		if existing == nil {
			s.casMisses.Add(1)
			return 0, StatusKeyEnoent
		}
		if existing.cas != casCheck {
			s.casBadval.Add(1)
			return 0, StatusKeyEexists
		}
		s.casHits.Add(1)
	}
	expNano, immed := ComputeExpiry(exptime, now)
	cas := s.allocCASLocked()
	if immed {
		delete(s.items, key)
		s.totalItems.Add(1)
		return cas, StatusSuccess
	}
	if existing == nil {
		s.evictIfNeededLocked(now)
	}
	cp := append([]byte(nil), val...)
	s.items[key] = &cacheEntry{
		key:       key,
		value:     cp,
		flags:     flags,
		cas:       cas,
		expiresAt: expNano,
		createdAt: now,
		updatedAt: now,
	}
	s.totalItems.Add(1)
	return cas, StatusSuccess
}

// Add stores key only if it does not currently exist (or is expired).
func (s *Store) Add(key string, val []byte, flags uint32, exptime int64) (uint64, uint16) {
	s.cmdSet.Add(1)
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(val) > s.maxValueBytes {
		s.storeTooBig.Add(1)
		return 0, StatusE2Big
	}
	if existing, _, _ := s.getActiveLocked(key, now); existing != nil {
		return 0, StatusKeyEexists
	}
	expNano, immed := ComputeExpiry(exptime, now)
	cas := s.allocCASLocked()
	if immed {
		s.totalItems.Add(1)
		return cas, StatusSuccess
	}
	s.evictIfNeededLocked(now)
	s.items[key] = &cacheEntry{
		key:       key,
		value:     append([]byte(nil), val...),
		flags:     flags,
		cas:       cas,
		expiresAt: expNano,
		createdAt: now,
		updatedAt: now,
	}
	s.totalItems.Add(1)
	return cas, StatusSuccess
}

// Replace stores key only if it already exists. Optional casCheck enforces CAS match.
func (s *Store) Replace(key string, val []byte, flags uint32, exptime int64, casCheck uint64) (uint64, uint16) {
	s.cmdSet.Add(1)
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(val) > s.maxValueBytes {
		s.storeTooBig.Add(1)
		return 0, StatusE2Big
	}
	existing, _, _ := s.getActiveLocked(key, now)
	if existing == nil {
		return 0, StatusNotStored
	}
	if casCheck != 0 && existing.cas != casCheck {
		s.casBadval.Add(1)
		return 0, StatusKeyEexists
	}
	if casCheck != 0 {
		s.casHits.Add(1)
	}
	expNano, immed := ComputeExpiry(exptime, now)
	cas := s.allocCASLocked()
	if immed {
		delete(s.items, key)
		s.totalItems.Add(1)
		return cas, StatusSuccess
	}
	existing.value = append([]byte(nil), val...)
	existing.flags = flags
	existing.expiresAt = expNano
	existing.cas = cas
	existing.updatedAt = now
	s.totalItems.Add(1)
	return cas, StatusSuccess
}

// Append adds data after existing value without modifying flags or expiration.
func (s *Store) Append(key string, extra []byte, casCheck uint64) (uint64, uint16) {
	s.cmdSet.Add(1)
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	existing, _, _ := s.getActiveLocked(key, now)
	if existing == nil {
		return 0, StatusNotStored
	}
	if casCheck != 0 && existing.cas != casCheck {
		s.casBadval.Add(1)
		return 0, StatusKeyEexists
	}
	if len(existing.value)+len(extra) > s.maxValueBytes {
		s.storeTooBig.Add(1)
		return 0, StatusE2Big
	}
	nv := make([]byte, len(existing.value)+len(extra))
	copy(nv, existing.value)
	copy(nv[len(existing.value):], extra)
	existing.value = nv
	existing.cas = s.allocCASLocked()
	existing.updatedAt = now
	s.totalItems.Add(1)
	return existing.cas, StatusSuccess
}

// Prepend adds data before existing value without modifying flags or expiration.
func (s *Store) Prepend(key string, prefix []byte, casCheck uint64) (uint64, uint16) {
	s.cmdSet.Add(1)
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	existing, _, _ := s.getActiveLocked(key, now)
	if existing == nil {
		return 0, StatusNotStored
	}
	if casCheck != 0 && existing.cas != casCheck {
		s.casBadval.Add(1)
		return 0, StatusKeyEexists
	}
	if len(prefix)+len(existing.value) > s.maxValueBytes {
		s.storeTooBig.Add(1)
		return 0, StatusE2Big
	}
	nv := make([]byte, len(prefix)+len(existing.value))
	copy(nv, prefix)
	copy(nv[len(prefix):], existing.value)
	existing.value = nv
	existing.cas = s.allocCASLocked()
	existing.updatedAt = now
	s.totalItems.Add(1)
	return existing.cas, StatusSuccess
}

// CAS performs ASCII check-and-set. Returns StatusSuccess / StatusKeyEnoent / StatusKeyEexists / StatusE2Big.
func (s *Store) CAS(key string, val []byte, flags uint32, exptime int64, casToken uint64) (uint64, uint16) {
	s.cmdSet.Add(1)
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(val) > s.maxValueBytes {
		s.storeTooBig.Add(1)
		return 0, StatusE2Big
	}
	existing, _, _ := s.getActiveLocked(key, now)
	if existing == nil {
		s.casMisses.Add(1)
		return 0, StatusKeyEnoent
	}
	if existing.cas != casToken {
		s.casBadval.Add(1)
		return 0, StatusKeyEexists
	}
	s.casHits.Add(1)
	expNano, immed := ComputeExpiry(exptime, now)
	cas := s.allocCASLocked()
	if immed {
		delete(s.items, key)
		s.totalItems.Add(1)
		return cas, StatusSuccess
	}
	existing.value = append([]byte(nil), val...)
	existing.flags = flags
	existing.expiresAt = expNano
	existing.cas = cas
	existing.updatedAt = now
	s.totalItems.Add(1)
	return cas, StatusSuccess
}

// Delete removes key. Optional casCheck enforces CAS match for binary protocol.
func (s *Store) Delete(key string, casCheck uint64) uint16 {
	s.cmdDelete.Add(1)
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	existing, _, _ := s.getActiveLocked(key, now)
	if existing == nil {
		s.deleteMisses.Add(1)
		return StatusKeyEnoent
	}
	if casCheck != 0 && existing.cas != casCheck {
		s.casBadval.Add(1)
		return StatusKeyEexists
	}
	delete(s.items, key)
	s.deleteHits.Add(1)
	return StatusSuccess
}

// IncrDecr performs 64-bit unsigned decimal increment or decrement.
// If allowCreate is true (Binary protocol with exp != 0xFFFFFFFF), missing keys are initialized to initial.
func (s *Store) IncrDecr(key string, delta uint64, isIncr bool, allowCreate bool, initial uint64, exp uint32, casCheck uint64) (newVal uint64, cas uint64, status uint16) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	existing, _, _ := s.getActiveLocked(key, now)
	if existing == nil {
		if isIncr {
			s.incrMisses.Add(1)
		} else {
			s.decrMisses.Add(1)
		}
		if !allowCreate {
			return 0, 0, StatusKeyEnoent
		}
		expNano, immed := ComputeExpiryUint32(exp, now)
		cas = s.allocCASLocked()
		if !immed {
			s.evictIfNeededLocked(now)
			s.items[key] = &cacheEntry{
				key:       key,
				value:     []byte(strconv.FormatUint(initial, 10)),
				flags:     0,
				cas:       cas,
				expiresAt: expNano,
				createdAt: now,
				updatedAt: now,
			}
			s.totalItems.Add(1)
		}
		return initial, cas, StatusSuccess
	}
	if casCheck != 0 && existing.cas != casCheck {
		s.casBadval.Add(1)
		return 0, 0, StatusKeyEexists
	}
	raw := strings.TrimRight(string(existing.value), " ")
	cur, err := ParseUint64Strict(raw)
	if err != nil {
		return 0, 0, StatusDeltaBadVal
	}
	if isIncr {
		newVal = cur + delta // wraps mod 2^64 per spec
		s.incrHits.Add(1)
	} else {
		if delta >= cur {
			newVal = 0 // floors at 0 per spec
		} else {
			newVal = cur - delta
		}
		s.decrHits.Add(1)
	}
	existing.value = []byte(strconv.FormatUint(newVal, 10))
	existing.cas = s.allocCASLocked()
	existing.updatedAt = now
	return newVal, existing.cas, StatusSuccess
}

// Touch updates the expiration time of an existing key.
func (s *Store) Touch(key string, exptime int64) (uint64, uint16) {
	s.cmdTouch.Add(1)
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	existing, _, _ := s.getActiveLocked(key, now)
	if existing == nil {
		s.touchMisses.Add(1)
		return 0, StatusKeyEnoent
	}
	expNano, immed := ComputeExpiry(exptime, now)
	if immed {
		delete(s.items, key)
	} else {
		existing.expiresAt = expNano
		existing.updatedAt = now
	}
	s.touchHits.Add(1)
	return existing.cas, StatusSuccess
}

// FlushAll invalidates all current entries immediately (delay<=0) or after delay (per exptime rules).
func (s *Store) FlushAll(delay int64) {
	s.cmdFlush.Add(1)
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if delay <= 0 {
		s.items = make(map[string]*cacheEntry)
		s.flushActive = false
		return
	}
	expNano, immed := ComputeExpiry(delay, now)
	if immed || expNano == 0 {
		s.items = make(map[string]*cacheEntry)
		s.flushActive = false
		return
	}
	s.flushActive = true
	s.flushDeadline = time.Unix(0, expNano)
	s.flushCutoff = now
}

// ListEntries returns a sorted JSON-safe snapshot of all live items (optionally filtered by prefix/substring).
func (s *Store) ListEntries(filter string) []EntryView {
	now := time.Now()
	f := strings.ToLower(strings.TrimSpace(filter))
	s.mu.Lock()
	out := make([]EntryView, 0, len(s.items))
	for k, e := range s.items {
		if exp, _ := s.isExpiredLocked(e, now); exp {
			delete(s.items, k)
			s.reclaimed.Add(1)
			continue
		}
		if f != "" && !strings.Contains(strings.ToLower(k), f) {
			continue
		}
		valStr, isBin := FormatValuePreview(e.value)
		ttl := int64(-1)
		expStr := "-"
		if e.expiresAt > 0 {
			rem := int64(time.Until(time.Unix(0, e.expiresAt)).Seconds())
			if rem < 0 {
				rem = 0
			}
			ttl = rem
			expStr = time.Unix(0, e.expiresAt).Format("2006-01-02 15:04:05")
		}
		out = append(out, EntryView{
			Key:          e.key,
			Value:        valStr,
			ValueHex:     FormatRawHex(e.value, 128),
			IsBinary:     isBin,
			Size:         len(e.value),
			Flags:        e.flags,
			CAS:          e.cas,
			TTLRemaining: ttl,
			ExpiresAt:    expStr,
			UpdatedAt:    e.updatedAt.Format("15:04:05"),
		})
	}
	s.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// Stats computes StoreStats snapshot.
func (s *Store) Stats() StoreStats {
	now := time.Now()
	s.mu.Lock()
	var totalBytes uint64
	for k, e := range s.items {
		if exp, _ := s.isExpiredLocked(e, now); exp {
			delete(s.items, k)
			s.reclaimed.Add(1)
			continue
		}
		totalBytes += uint64(len(e.value))
	}
	curr := len(s.items)
	s.mu.Unlock()
	return StoreStats{
		CurrItems:    curr,
		TotalItems:   s.totalItems.Load(),
		ItemBytes:    totalBytes,
		CmdGet:       s.cmdGet.Load(),
		CmdSet:       s.cmdSet.Load(),
		CmdDelete:    s.cmdDelete.Load(),
		CmdTouch:     s.cmdTouch.Load(),
		CmdFlush:     s.cmdFlush.Load(),
		GetHits:      s.getHits.Load(),
		GetMisses:    s.getMisses.Load(),
		GetExpired:   s.getExpired.Load(),
		GetFlushed:   s.getFlushed.Load(),
		DeleteHits:   s.deleteHits.Load(),
		DeleteMisses: s.deleteMisses.Load(),
		IncrHits:     s.incrHits.Load(),
		IncrMisses:   s.incrMisses.Load(),
		DecrHits:     s.decrHits.Load(),
		DecrMisses:   s.decrMisses.Load(),
		CASHits:      s.casHits.Load(),
		CASMisses:    s.casMisses.Load(),
		CASBadval:    s.casBadval.Load(),
		TouchHits:    s.touchHits.Load(),
		TouchMisses:  s.touchMisses.Load(),
		StoreTooBig:  s.storeTooBig.Load(),
		Evictions:    s.evictions.Load(),
		Reclaimed:    s.reclaimed.Load(),
	}
}

// StatPairs returns protocol-compliant STAT key/value pairs for ASCII `stats` and Binary `Stat`.
func (s *Store) StatPairs(section string, cfg ServerConfig, activeConns int, totalConns, rejectedConns, rxBytes, txBytes uint64) []StatPair {
	st := s.Stats()
	now := time.Now()
	uptime := uint64(now.Sub(s.startedAt).Seconds())
	sec := strings.ToLower(strings.TrimSpace(section))
	switch sec {
	case "settings":
		tcpPort, udpPort := 0, 0
		if cfg.Transport == TransportTCP || cfg.Transport == TransportBoth {
			tcpPort = cfg.Port
		}
		if cfg.Transport == TransportUDP || cfg.Transport == TransportBoth {
			udpPort = cfg.Port
		}
		return []StatPair{
			{"maxbytes", strconv.Itoa(cfg.MaxValueBytes * cfg.MaxItems)},
			{"maxconns", strconv.Itoa(cfg.Governance.MaxConnections)},
			{"tcpport", strconv.Itoa(tcpPort)},
			{"udpport", strconv.Itoa(udpPort)},
			{"inter", cfg.Host},
			{"item_size_max", strconv.Itoa(cfg.MaxValueBytes)},
			{"cas_enabled", "yes"},
			{"idle_time", strconv.Itoa(cfg.IdleTimeoutSec)},
			{"auth_enabled_sasl", "no"},
			{"num_threads", "1"},
		}
	case "items":
		return []StatPair{
			{"items:1:number", strconv.Itoa(st.CurrItems)},
			{"items:1:evicted", strconv.FormatUint(st.Evictions, 10)},
			{"items:1:reclaimed", strconv.FormatUint(st.Reclaimed, 10)},
			{"items:1:mem_requested", strconv.FormatUint(st.ItemBytes, 10)},
		}
	case "slabs":
		return []StatPair{
			{"1:chunk_size", "1024"},
			{"1:used_chunks", strconv.Itoa(st.CurrItems)},
			{"1:get_hits", strconv.FormatUint(st.GetHits, 10)},
			{"1:cmd_set", strconv.FormatUint(st.CmdSet, 10)},
			{"1:delete_hits", strconv.FormatUint(st.DeleteHits, 10)},
			{"active_slabs", "1"},
			{"total_malloced", strconv.FormatUint(st.ItemBytes, 10)},
		}
	case "sizes":
		return []StatPair{
			{"sizes_status", "disabled"},
		}
	default:
		ptrSize := 32
		if runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64" {
			ptrSize = 64
		}
		return []StatPair{
			{"pid", strconv.Itoa(os.Getpid())},
			{"uptime", strconv.FormatUint(uptime, 10)},
			{"time", strconv.FormatInt(now.Unix(), 10)},
			{"version", cfg.VersionString},
			{"pointer_size", strconv.Itoa(ptrSize)},
			{"curr_items", strconv.Itoa(st.CurrItems)},
			{"total_items", strconv.FormatUint(st.TotalItems, 10)},
			{"bytes", strconv.FormatUint(st.ItemBytes, 10)},
			{"max_connections", strconv.Itoa(cfg.Governance.MaxConnections)},
			{"curr_connections", strconv.Itoa(activeConns)},
			{"total_connections", strconv.FormatUint(totalConns, 10)},
			{"rejected_connections", strconv.FormatUint(rejectedConns, 10)},
			{"cmd_get", strconv.FormatUint(st.CmdGet, 10)},
			{"cmd_set", strconv.FormatUint(st.CmdSet, 10)},
			{"cmd_flush", strconv.FormatUint(st.CmdFlush, 10)},
			{"cmd_touch", strconv.FormatUint(st.CmdTouch, 10)},
			{"get_hits", strconv.FormatUint(st.GetHits, 10)},
			{"get_misses", strconv.FormatUint(st.GetMisses, 10)},
			{"get_expired", strconv.FormatUint(st.GetExpired, 10)},
			{"get_flushed", strconv.FormatUint(st.GetFlushed, 10)},
			{"delete_hits", strconv.FormatUint(st.DeleteHits, 10)},
			{"delete_misses", strconv.FormatUint(st.DeleteMisses, 10)},
			{"incr_hits", strconv.FormatUint(st.IncrHits, 10)},
			{"incr_misses", strconv.FormatUint(st.IncrMisses, 10)},
			{"decr_hits", strconv.FormatUint(st.DecrHits, 10)},
			{"decr_misses", strconv.FormatUint(st.DecrMisses, 10)},
			{"cas_hits", strconv.FormatUint(st.CASHits, 10)},
			{"cas_misses", strconv.FormatUint(st.CASMisses, 10)},
			{"cas_badval", strconv.FormatUint(st.CASBadval, 10)},
			{"touch_hits", strconv.FormatUint(st.TouchHits, 10)},
			{"touch_misses", strconv.FormatUint(st.TouchMisses, 10)},
			{"store_too_large", strconv.FormatUint(st.StoreTooBig, 10)},
			{"evictions", strconv.FormatUint(st.Evictions, 10)},
			{"reclaimed", strconv.FormatUint(st.Reclaimed, 10)},
			{"bytes_read", strconv.FormatUint(rxBytes, 10)},
			{"bytes_written", strconv.FormatUint(txBytes, 10)},
			{"limit_maxbytes", fmt.Sprintf("%d", cfg.MaxValueBytes*cfg.MaxItems)},
			{"accepting_conns", "1"},
			{"threads", "1"},
		}
	}
}
