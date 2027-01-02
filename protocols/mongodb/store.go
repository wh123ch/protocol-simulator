package mongodb

import (
	"bytes"
	"fmt"
	"math"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

// CollectionSummary is a JSON-safe summary exposed to the server UI.
type CollectionSummary struct {
	Database string `json:"database"`
	Name     string `json:"name"`
	DocCount int    `json:"docCount"`
}

// CollectionPreview holds JSON-safe documents for UI browsing (zero raw []byte).
type CollectionPreview struct {
	Database string           `json:"database"`
	Name     string           `json:"name"`
	Total    int              `json:"total"`
	Docs     []map[string]any `json:"docs"`
	DocsJSON []string         `json:"docsJson"`
}

type activeCursor struct {
	id        int64
	db        string
	coll      string
	remaining []Doc
	batchSize int
	createdAt time.Time
}

type memStore struct {
	mu           sync.RWMutex
	dbs          map[string]map[string][]Doc
	cursors      map[int64]*activeCursor
	nextCursorID atomic.Int64
}

func newMemStore() *memStore {
	s := &memStore{
		dbs:     make(map[string]map[string][]Doc),
		cursors: make(map[int64]*activeCursor),
	}
	s.nextCursorID.Store(100)
	s.seedLocked()
	return s
}

func (s *memStore) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dbs = make(map[string]map[string][]Doc)
	s.cursors = make(map[int64]*activeCursor)
	s.seedLocked()
}

func (s *memStore) ClearCursors() {
	s.mu.Lock()
	s.cursors = make(map[int64]*activeCursor)
	s.mu.Unlock()
}

func (s *memStore) seedLocked() {
	now := time.Now().UTC().Truncate(time.Second)
	demo := make(map[string][]Doc)

	demo["devices"] = []Doc{
		{
			{Key: "_id", Value: mustOID("670000000000000000000001")},
			{Key: "code", Value: "DEV-001"},
			{Key: "name", Value: "Substation Gateway A"},
			{Key: "protocol", Value: "IEC104"},
			{Key: "status", Value: "online"},
			{Key: "port", Value: int32(2404)},
			{Key: "temp", Value: float64(36.5)},
			{Key: "enabled", Value: true},
			{Key: "tags", Value: []any{"edge", "power"}},
			{Key: "meta", Value: Doc{{Key: "zone", Value: "A"}, {Key: "rack", Value: int32(1)}}},
			{Key: "updatedAt", Value: DateTime(now.UnixMilli())},
		},
		{
			{Key: "_id", Value: mustOID("670000000000000000000002")},
			{Key: "code", Value: "DEV-002"},
			{Key: "name", Value: "Modbus Field PLC"},
			{Key: "protocol", Value: "Modbus-TCP"},
			{Key: "status", Value: "online"},
			{Key: "port", Value: int32(502)},
			{Key: "temp", Value: float64(42.1)},
			{Key: "enabled", Value: true},
			{Key: "tags", Value: []any{"plc", "line1"}},
			{Key: "meta", Value: Doc{{Key: "zone", Value: "B"}, {Key: "rack", Value: int32(2)}}},
			{Key: "updatedAt", Value: DateTime(now.Add(-60 * time.Second).UnixMilli())},
		},
		{
			{Key: "_id", Value: mustOID("670000000000000000000003")},
			{Key: "code", Value: "DEV-003"},
			{Key: "name", Value: "Smart Meter Hub"},
			{Key: "protocol", Value: "DLT645"},
			{Key: "status", Value: "offline"},
			{Key: "port", Value: int32(9600)},
			{Key: "temp", Value: float64(29.0)},
			{Key: "enabled", Value: false},
			{Key: "tags", Value: []any{"meter", "serial"}},
			{Key: "meta", Value: Doc{{Key: "zone", Value: "A"}, {Key: "rack", Value: int32(3)}}},
			{Key: "updatedAt", Value: DateTime(now.Add(-300 * time.Second).UnixMilli())},
		},
		{
			{Key: "_id", Value: mustOID("670000000000000000000004")},
			{Key: "code", Value: "DEV-004"},
			{Key: "name", Value: "Charging Pile Controller"},
			{Key: "protocol", Value: "OCPP"},
			{Key: "status", Value: "online"},
			{Key: "port", Value: int32(8080)},
			{Key: "temp", Value: float64(45.8)},
			{Key: "enabled", Value: true},
			{Key: "tags", Value: []any{"ev", "edge"}},
			{Key: "meta", Value: Doc{{Key: "zone", Value: "C"}, {Key: "rack", Value: int32(4)}}},
			{Key: "updatedAt", Value: DateTime(now.Add(-120 * time.Second).UnixMilli())},
		},
	}

	demo["measurements"] = []Doc{
		{
			{Key: "_id", Value: mustOID("670000000000000000000101")},
			{Key: "deviceCode", Value: "DEV-001"},
			{Key: "metric", Value: "voltage_v"},
			{Key: "value", Value: float64(220.4)},
			{Key: "unit", Value: "V"},
			{Key: "quality", Value: int32(0)},
			{Key: "seq", Value: int64(1)},
			{Key: "ts", Value: DateTime(now.Add(-30 * time.Second).UnixMilli())},
		},
		{
			{Key: "_id", Value: mustOID("670000000000000000000102")},
			{Key: "deviceCode", Value: "DEV-001"},
			{Key: "metric", Value: "current_a"},
			{Key: "value", Value: float64(12.8)},
			{Key: "unit", Value: "A"},
			{Key: "quality", Value: int32(0)},
			{Key: "seq", Value: int64(2)},
			{Key: "ts", Value: DateTime(now.Add(-20 * time.Second).UnixMilli())},
		},
		{
			{Key: "_id", Value: mustOID("670000000000000000000103")},
			{Key: "deviceCode", Value: "DEV-002"},
			{Key: "metric", Value: "temp_c"},
			{Key: "value", Value: float64(42.1)},
			{Key: "unit", Value: "C"},
			{Key: "quality", Value: int32(0)},
			{Key: "seq", Value: int64(3)},
			{Key: "ts", Value: DateTime(now.Add(-15 * time.Second).UnixMilli())},
		},
		{
			{Key: "_id", Value: mustOID("670000000000000000000104")},
			{Key: "deviceCode", Value: "DEV-003"},
			{Key: "metric", Value: "energy_kwh"},
			{Key: "value", Value: float64(1042.6)},
			{Key: "unit", Value: "kWh"},
			{Key: "quality", Value: int32(1)},
			{Key: "seq", Value: int64(4)},
			{Key: "ts", Value: DateTime(now.Add(-10 * time.Second).UnixMilli())},
		},
		{
			{Key: "_id", Value: mustOID("670000000000000000000105")},
			{Key: "deviceCode", Value: "DEV-004"},
			{Key: "metric", Value: "power_kw"},
			{Key: "value", Value: float64(60.2)},
			{Key: "unit", Value: "kW"},
			{Key: "quality", Value: int32(0)},
			{Key: "seq", Value: int64(5)},
			{Key: "ts", Value: DateTime(now.UnixMilli())},
		},
	}

	demo["users"] = []Doc{
		{
			{Key: "_id", Value: mustOID("670000000000000000000201")},
			{Key: "username", Value: "admin"},
			{Key: "role", Value: "dbAdmin"},
			{Key: "enabled", Value: true},
			{Key: "createdAt", Value: DateTime(now.Add(-24 * time.Hour).UnixMilli())},
		},
		{
			{Key: "_id", Value: mustOID("670000000000000000000202")},
			{Key: "username", Value: "operator"},
			{Key: "role", Value: "readWrite"},
			{Key: "enabled", Value: true},
			{Key: "createdAt", Value: DateTime(now.Add(-12 * time.Hour).UnixMilli())},
		},
		{
			{Key: "_id", Value: mustOID("670000000000000000000203")},
			{Key: "username", Value: "viewer"},
			{Key: "role", Value: "read"},
			{Key: "enabled", Value: false},
			{Key: "createdAt", Value: DateTime(now.Add(-6 * time.Hour).UnixMilli())},
		},
	}

	s.dbs["demo"] = demo
}

func mustOID(h string) ObjectID {
	id, err := ParseObjectID(h)
	if err != nil {
		return NewObjectID()
	}
	return id
}

func (s *memStore) ListCollectionSummaries() []CollectionSummary {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]CollectionSummary, 0)
	dbNames := make([]string, 0, len(s.dbs))
	for db := range s.dbs {
		dbNames = append(dbNames, db)
	}
	sort.Strings(dbNames)
	for _, db := range dbNames {
		colls := s.dbs[db]
		cNames := make([]string, 0, len(colls))
		for c := range colls {
			cNames = append(cNames, c)
		}
		sort.Strings(cNames)
		for _, c := range cNames {
			out = append(out, CollectionSummary{
				Database: db,
				Name:     c,
				DocCount: len(colls[c]),
			})
		}
	}
	return out
}

func (s *memStore) ActiveCursorCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.cursors)
}

func (s *memStore) GetCollectionPreview(db, coll string, limit int) (CollectionPreview, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	colls, ok := s.dbs[db]
	if !ok {
		return CollectionPreview{}, false
	}
	docs, ok := colls[coll]
	if !ok {
		return CollectionPreview{}, false
	}
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	n := len(docs)
	if n > limit {
		n = limit
	}
	out := CollectionPreview{
		Database: db,
		Name:     coll,
		Total:    len(docs),
		Docs:     make([]map[string]any, n),
		DocsJSON: make([]string, n),
	}
	for i := 0; i < n; i++ {
		out.Docs[i] = DocToJSONMap(docs[i], true)
		out.DocsJSON[i] = DocToJSONString(docs[i], false)
	}
	return out, true
}

func (s *memStore) ListDatabases() Doc {
	s.mu.RLock()
	defer s.mu.RUnlock()
	names := make([]string, 0, len(s.dbs))
	for db := range s.dbs {
		names = append(names, db)
	}
	sort.Strings(names)
	arr := make([]any, 0, len(names))
	var total int64
	for _, db := range names {
		var sz int64
		for _, docs := range s.dbs[db] {
			for _, d := range docs {
				if enc, err := EncodeDoc(d); err == nil {
					sz += int64(len(enc))
				}
			}
		}
		if sz == 0 && len(s.dbs[db]) > 0 {
			sz = 4096
		}
		total += sz
		arr = append(arr, Doc{
			{Key: "name", Value: db},
			{Key: "sizeOnDisk", Value: sz},
			{Key: "empty", Value: sz == 0},
		})
	}
	return Doc{
		{Key: "databases", Value: arr},
		{Key: "totalSize", Value: total},
		{Key: "ok", Value: float64(1)},
	}
}

func (s *memStore) ListCollections(db string) Doc {
	s.mu.RLock()
	defer s.mu.RUnlock()
	batch := make([]any, 0)
	if colls, ok := s.dbs[db]; ok {
		names := make([]string, 0, len(colls))
		for c := range colls {
			names = append(names, c)
		}
		sort.Strings(names)
		for _, c := range names {
			batch = append(batch, Doc{
				{Key: "name", Value: c},
				{Key: "type", Value: "collection"},
				{Key: "options", Value: Doc{}},
				{Key: "info", Value: Doc{{Key: "readOnly", Value: false}}},
			})
		}
	}
	return Doc{
		{Key: "cursor", Value: Doc{
			{Key: "id", Value: int64(0)},
			{Key: "ns", Value: db + ".$cmd.listCollections"},
			{Key: "firstBatch", Value: batch},
		}},
		{Key: "ok", Value: float64(1)},
	}
}

func (s *memStore) CreateCollection(db, coll string) Doc {
	if db == "" || coll == "" {
		return ErrorDoc(ErrCodeBadValue, "BadValue", core.Tr("数据库名与集合名不能为空", "Database and collection name cannot be empty"))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	colls, ok := s.dbs[db]
	if !ok {
		colls = make(map[string][]Doc)
		s.dbs[db] = colls
	}
	if _, exists := colls[coll]; exists {
		return ErrorDoc(ErrCodeNamespaceExists, "NamespaceExists", fmt.Sprintf(core.Tr("集合 %s.%s 已存在", "Collection %s.%s already exists"), db, coll))
	}
	colls[coll] = []Doc{}
	return Doc{{Key: "ok", Value: float64(1)}}
}

func (s *memStore) DropCollection(db, coll string) Doc {
	s.mu.Lock()
	defer s.mu.Unlock()
	colls, ok := s.dbs[db]
	if !ok {
		return Doc{{Key: "ok", Value: float64(1)}, {Key: "nIndexesWas", Value: int32(0)}}
	}
	if _, exists := colls[coll]; !exists {
		return Doc{{Key: "ok", Value: float64(1)}, {Key: "nIndexesWas", Value: int32(0)}}
	}
	delete(colls, coll)
	if len(colls) == 0 && db != "demo" {
		delete(s.dbs, db)
	}
	for id, cur := range s.cursors {
		if cur.db == db && cur.coll == coll {
			delete(s.cursors, id)
		}
	}
	return Doc{
		{Key: "ns", Value: db + "." + coll},
		{Key: "nIndexesWas", Value: int32(1)},
		{Key: "ok", Value: float64(1)},
	}
}

func (s *memStore) DropDatabase(db string) Doc {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.dbs, db)
	for id, cur := range s.cursors {
		if cur.db == db {
			delete(s.cursors, id)
		}
	}
	return Doc{{Key: "dropped", Value: db}, {Key: "ok", Value: float64(1)}}
}

func (s *memStore) Insert(db, coll string, docs []Doc, ordered bool) Doc {
	if db == "" || coll == "" {
		return ErrorDoc(ErrCodeBadValue, "BadValue", core.Tr("数据库名与集合名不能为空", "Database and collection name cannot be empty"))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	colls, ok := s.dbs[db]
	if !ok {
		colls = make(map[string][]Doc)
		s.dbs[db] = colls
	}
	existing := colls[coll]
	var inserted int32
	var writeErrors []any

	for i, raw := range docs {
		d := raw.Clone()
		idVal, hasID := d.Get("_id")
		if !hasID {
			idVal = NewObjectID()
			// Prepend _id so documents display nicely
			d = append(Doc{{Key: "_id", Value: idVal}}, d...)
		}
		dup := false
		for _, ex := range existing {
			if exID, ok := ex.Get("_id"); ok && valuesEqual(exID, idVal) {
				dup = true
				break
			}
		}
		if dup {
			writeErrors = append(writeErrors, Doc{
				{Key: "index", Value: int32(i)},
				{Key: "code", Value: ErrCodeDuplicateKey},
				{Key: "errmsg", Value: fmt.Sprintf("E11000 duplicate key error collection: %s.%s index: _id_ dup key: %v", db, coll, ValueToJSONSafe(idVal, false))},
			})
			if ordered {
				break
			}
			continue
		}
		existing = append(existing, d)
		inserted++
	}
	colls[coll] = existing
	resp := Doc{{Key: "n", Value: inserted}}
	if len(writeErrors) > 0 {
		resp = append(resp, Elem{Key: "writeErrors", Value: writeErrors})
	}
	resp = append(resp, Elem{Key: "ok", Value: float64(1)})
	return resp
}

func (s *memStore) Find(db, coll string, filter, projection, sortSpec Doc, skip, limit, batchSize int64, defaultBatch int, singleBatch bool) Doc {
	s.mu.Lock()
	defer s.mu.Unlock()
	var docs []Doc
	if colls, ok := s.dbs[db]; ok {
		docs = colls[coll]
	}

	matched := make([]Doc, 0, len(docs))
	for _, d := range docs {
		if matchDoc(d, filter) {
			matched = append(matched, d.Clone())
		}
	}

	if len(sortSpec) > 0 {
		sortDocs(matched, sortSpec)
	}

	if skip > 0 {
		if int(skip) >= len(matched) {
			matched = nil
		} else {
			matched = matched[skip:]
		}
	}
	if limit > 0 && int(limit) < len(matched) {
		matched = matched[:limit]
	}

	projected := make([]Doc, len(matched))
	for i, d := range matched {
		if len(projection) > 0 {
			projected[i] = applyProjection(d, projection)
		} else {
			projected[i] = d
		}
	}

	bs := defaultBatch
	if batchSize > 0 {
		bs = int(batchSize)
	}
	if bs <= 0 {
		bs = 101
	}

	var firstDocs []Doc
	var cursorID int64
	if len(projected) > bs {
		firstDocs = projected[:bs]
		if !singleBatch {
			cursorID = s.nextCursorID.Add(1)
			s.cursors[cursorID] = &activeCursor{
				id:        cursorID,
				db:        db,
				coll:      coll,
				remaining: projected[bs:],
				batchSize: bs,
				createdAt: time.Now(),
			}
		}
	} else {
		firstDocs = projected
	}

	firstBatch := make([]any, len(firstDocs))
	for i, d := range firstDocs {
		firstBatch[i] = d
	}

	return Doc{
		{Key: "cursor", Value: Doc{
			{Key: "firstBatch", Value: firstBatch},
			{Key: "id", Value: cursorID},
			{Key: "ns", Value: db + "." + coll},
		}},
		{Key: "ok", Value: float64(1)},
	}
}

func (s *memStore) GetMore(cursorID int64, db, coll string, batchSize int64) Doc {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.cursors[cursorID]
	if !ok {
		return ErrorDoc(ErrCodeCursorNotFound, "CursorNotFound", fmt.Sprintf(core.Tr("游标 %d 不存在或已失效", "Cursor %d not found"), cursorID))
	}
	bs := cur.batchSize
	if batchSize > 0 {
		bs = int(batchSize)
	}
	if bs <= 0 {
		bs = 101
	}
	var out []Doc
	nextID := cursorID
	if len(cur.remaining) <= bs {
		out = cur.remaining
		delete(s.cursors, cursorID)
		nextID = 0
	} else {
		out = cur.remaining[:bs]
		cur.remaining = cur.remaining[bs:]
	}
	arr := make([]any, len(out))
	for i, d := range out {
		arr[i] = d
	}
	ns := cur.db + "." + cur.coll
	if coll != "" && db != "" {
		ns = db + "." + coll
	}
	return Doc{
		{Key: "cursor", Value: Doc{
			{Key: "nextBatch", Value: arr},
			{Key: "id", Value: nextID},
			{Key: "ns", Value: ns},
		}},
		{Key: "ok", Value: float64(1)},
	}
}

func (s *memStore) KillCursors(ids []int64) Doc {
	s.mu.Lock()
	defer s.mu.Unlock()
	killed := make([]any, 0)
	notFound := make([]any, 0)
	for _, id := range ids {
		if _, ok := s.cursors[id]; ok {
			delete(s.cursors, id)
			killed = append(killed, id)
		} else {
			notFound = append(notFound, id)
		}
	}
	return Doc{
		{Key: "cursorsKilled", Value: killed},
		{Key: "cursorsNotFound", Value: notFound},
		{Key: "cursorsAlive", Value: []any{}},
		{Key: "cursorsUnknown", Value: []any{}},
		{Key: "ok", Value: float64(1)},
	}
}

func (s *memStore) Update(db, coll string, updates []Doc, ordered bool) Doc {
	s.mu.Lock()
	defer s.mu.Unlock()
	colls, ok := s.dbs[db]
	if !ok {
		colls = make(map[string][]Doc)
		s.dbs[db] = colls
	}
	docs := colls[coll]
	var totalMatched, totalModified int32
	var upserted []any

	for i, upd := range updates {
		q, _ := upd.GetDoc("q")
		u, hasU := upd.GetDoc("u")
		if !hasU {
			continue
		}
		multi, _ := upd.GetBool("multi")
		upsert, _ := upd.GetBool("upsert")
		isOpUpdate := hasUpdateOperator(u)

		matchedAny := false
		for idx := range docs {
			if !matchDoc(docs[idx], q) {
				continue
			}
			matchedAny = true
			totalMatched++
			before := docs[idx].Clone()
			if isOpUpdate {
				applyUpdateOps(&docs[idx], u)
			} else {
				origID, hasOrigID := docs[idx].Get("_id")
				rep := u.Clone()
				if hasOrigID {
					if repID, hasRepID := rep.Get("_id"); !hasRepID {
						rep = append(Doc{{Key: "_id", Value: origID}}, rep...)
					} else if !valuesEqual(origID, repID) {
						rep.Set("_id", origID)
					}
				}
				docs[idx] = rep
			}
			if !docsEqual(before, docs[idx]) {
				totalModified++
			}
			if !multi {
				break
			}
		}

		if !matchedAny && upsert {
			var newDoc Doc
			if isOpUpdate {
				for _, e := range q {
					if !strings.HasPrefix(e.Key, "$") {
						if _, isSubDoc := e.Value.(Doc); !isSubDoc {
							newDoc.Set(e.Key, cloneBSONValue(e.Value))
						}
					}
				}
				applyUpdateOps(&newDoc, u)
			} else {
				newDoc = u.Clone()
			}
			idVal, hasID := newDoc.Get("_id")
			if !hasID {
				idVal = NewObjectID()
				newDoc = append(Doc{{Key: "_id", Value: idVal}}, newDoc...)
			}
			docs = append(docs, newDoc)
			totalMatched++
			upserted = append(upserted, Doc{
				{Key: "index", Value: int32(i)},
				{Key: "_id", Value: idVal},
			})
		}
	}
	colls[coll] = docs
	resp := Doc{
		{Key: "n", Value: totalMatched},
		{Key: "nModified", Value: totalModified},
	}
	if len(upserted) > 0 {
		resp = append(resp, Elem{Key: "upserted", Value: upserted})
	}
	resp = append(resp, Elem{Key: "ok", Value: float64(1)})
	return resp
}

func (s *memStore) Delete(db, coll string, deletes []Doc) Doc {
	s.mu.Lock()
	defer s.mu.Unlock()
	colls, ok := s.dbs[db]
	if !ok {
		return Doc{{Key: "n", Value: int32(0)}, {Key: "ok", Value: float64(1)}}
	}
	docs := colls[coll]
	var removed int32
	for _, del := range deletes {
		q, _ := del.GetDoc("q")
		lim, hasLim := del.GetInt64("limit")
		if !hasLim {
			lim = 0 // default delete all matching if omitted
		}
		kept := make([]Doc, 0, len(docs))
		delThis := int64(0)
		for _, d := range docs {
			if (lim == 0 || delThis < lim) && matchDoc(d, q) {
				removed++
				delThis++
				continue
			}
			kept = append(kept, d)
		}
		docs = kept
	}
	colls[coll] = docs
	return Doc{{Key: "n", Value: removed}, {Key: "ok", Value: float64(1)}}
}

func (s *memStore) Count(db, coll string, query Doc) Doc {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var n int32
	if colls, ok := s.dbs[db]; ok {
		for _, d := range colls[coll] {
			if matchDoc(d, query) {
				n++
			}
		}
	}
	return Doc{{Key: "n", Value: n}, {Key: "ok", Value: float64(1)}}
}

func hasUpdateOperator(u Doc) bool {
	for _, e := range u {
		if strings.HasPrefix(e.Key, "$") {
			return true
		}
	}
	return false
}

func applyUpdateOps(doc *Doc, u Doc) {
	for _, op := range u {
		sub, ok := op.Value.(Doc)
		if !ok {
			continue
		}
		switch op.Key {
		case "$set":
			for _, f := range sub {
				setDotField(doc, f.Key, cloneBSONValue(f.Value))
			}
		case "$unset":
			for _, f := range sub {
				unsetDotField(doc, f.Key)
			}
		case "$inc":
			for _, f := range sub {
				cur, exists := getDotField(*doc, f.Key)
				if !exists {
					setDotField(doc, f.Key, cloneBSONValue(f.Value))
					continue
				}
				setDotField(doc, f.Key, addNumeric(cur, f.Value))
			}
		case "$push":
			for _, f := range sub {
				cur, exists := getDotField(*doc, f.Key)
				if !exists {
					setDotField(doc, f.Key, []any{cloneBSONValue(f.Value)})
					continue
				}
				if arr, isArr := cur.([]any); isArr {
					arr = append(arr, cloneBSONValue(f.Value))
					setDotField(doc, f.Key, arr)
				}
			}
		}
	}
}

func addNumeric(cur, delta any) any {
	switch c := cur.(type) {
	case int32:
		if d, ok := delta.(int32); ok {
			return c + d
		}
		if d, ok := delta.(int64); ok {
			return int64(c) + d
		}
		if d, ok := toFloat64(delta); ok {
			return float64(c) + d
		}
	case int64:
		if d, ok := toInt64(delta); ok {
			if _, isFloat := delta.(float64); !isFloat {
				return c + d
			}
		}
		if d, ok := toFloat64(delta); ok {
			return float64(c) + d
		}
	case float64:
		if d, ok := toFloat64(delta); ok {
			return c + d
		}
	}
	return delta
}

func getDotField(doc Doc, path string) (any, bool) {
	parts := strings.Split(path, ".")
	var cur any = doc
	for _, p := range parts {
		d, ok := cur.(Doc)
		if !ok {
			return nil, false
		}
		next, exists := d.Get(p)
		if !exists {
			return nil, false
		}
		cur = next
	}
	return cur, true
}

func setDotField(doc *Doc, path string, val any) {
	parts := strings.Split(path, ".")
	if len(parts) == 1 {
		doc.Set(parts[0], val)
		return
	}
	head := parts[0]
	rest := strings.Join(parts[1:], ".")
	sub, ok := doc.GetDoc(head)
	if !ok {
		sub = Doc{}
	}
	setDotField(&sub, rest, val)
	doc.Set(head, sub)
}

func unsetDotField(doc *Doc, path string) {
	parts := strings.Split(path, ".")
	if len(parts) == 1 {
		doc.Delete(parts[0])
		return
	}
	head := parts[0]
	rest := strings.Join(parts[1:], ".")
	sub, ok := doc.GetDoc(head)
	if !ok {
		return
	}
	unsetDotField(&sub, rest)
	doc.Set(head, sub)
}

func matchDoc(doc Doc, filter Doc) bool {
	if len(filter) == 0 {
		return true
	}
	for _, f := range filter {
		switch f.Key {
		case "$and":
			arr, ok := f.Value.([]any)
			if !ok {
				return false
			}
			for _, item := range arr {
				sub, ok := item.(Doc)
				if !ok || !matchDoc(doc, sub) {
					return false
				}
			}
		case "$or":
			arr, ok := f.Value.([]any)
			if !ok {
				return false
			}
			hit := false
			for _, item := range arr {
				sub, ok := item.(Doc)
				if ok && matchDoc(doc, sub) {
					hit = true
					break
				}
			}
			if !hit {
				return false
			}
		default:
			val, exists := getDotField(doc, f.Key)
			if cond, isDoc := f.Value.(Doc); isDoc && hasQueryOperator(cond) {
				if !matchCondition(val, exists, cond) {
					return false
				}
			} else {
				if !exists {
					if f.Value == nil {
						continue
					}
					return false
				}
				if arr, isArr := val.([]any); isArr {
					if _, wantArr := f.Value.([]any); !wantArr {
						found := false
						for _, elem := range arr {
							if valuesEqual(elem, f.Value) {
								found = true
								break
							}
						}
						if !found {
							return false
						}
						continue
					}
				}
				if !valuesEqual(val, f.Value) {
					return false
				}
			}
		}
	}
	return true
}

func hasQueryOperator(d Doc) bool {
	for _, e := range d {
		if strings.HasPrefix(e.Key, "$") {
			return true
		}
	}
	return false
}

func matchCondition(val any, exists bool, cond Doc) bool {
	for _, op := range cond {
		switch op.Key {
		case "$eq":
			if !exists || !valuesEqual(val, op.Value) {
				return false
			}
		case "$ne":
			if exists && valuesEqual(val, op.Value) {
				return false
			}
		case "$gt":
			if !exists || compareValues(val, op.Value) <= 0 {
				return false
			}
		case "$gte":
			if !exists || compareValues(val, op.Value) < 0 {
				return false
			}
		case "$lt":
			if !exists || compareValues(val, op.Value) >= 0 {
				return false
			}
		case "$lte":
			if !exists || compareValues(val, op.Value) > 0 {
				return false
			}
		case "$in":
			arr, ok := op.Value.([]any)
			if !ok {
				return false
			}
			hit := false
			if exists {
				for _, item := range arr {
					if valuesEqual(val, item) {
						hit = true
						break
					}
				}
			}
			if !hit {
				return false
			}
		case "$nin":
			arr, ok := op.Value.([]any)
			if !ok {
				return false
			}
			if exists {
				for _, item := range arr {
					if valuesEqual(val, item) {
						return false
					}
				}
			}
		case "$exists":
			want, _ := op.Value.(bool)
			if exists != want {
				return false
			}
		case "$not":
			if sub, ok := op.Value.(Doc); ok && matchCondition(val, exists, sub) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func valuesEqual(a, b any) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	if fa, okA := toFloat64(a); okA {
		if fb, okB := toFloat64(b); okB {
			return fa == fb
		}
		return false
	}
	switch x := a.(type) {
	case string:
		y, ok := b.(string)
		return ok && x == y
	case bool:
		y, ok := b.(bool)
		return ok && x == y
	case ObjectID:
		y, ok := b.(ObjectID)
		return ok && x == y
	case DateTime:
		y, ok := b.(DateTime)
		return ok && x == y
	case Binary:
		y, ok := b.(Binary)
		return ok && x.Subtype == y.Subtype && bytes.Equal(x.Data, y.Data)
	case Doc:
		y, ok := b.(Doc)
		return ok && docsEqual(x, y)
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for i := range x {
			if !valuesEqual(x[i], y[i]) {
				return false
			}
		}
		return true
	default:
		return reflect.DeepEqual(a, b)
	}
}

func docsEqual(a, b Doc) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Key != b[i].Key || !valuesEqual(a[i].Value, b[i].Value) {
			return false
		}
	}
	return true
}

func compareValues(a, b any) int {
	if a == nil && b == nil {
		return 0
	}
	if a == nil {
		return -1
	}
	if b == nil {
		return 1
	}
	if fa, okA := toFloat64(a); okA {
		if fb, okB := toFloat64(b); okB {
			switch {
			case math.IsNaN(fa) && math.IsNaN(fb):
				return 0
			case fa < fb:
				return -1
			case fa > fb:
				return 1
			default:
				return 0
			}
		}
	}
	switch x := a.(type) {
	case string:
		if y, ok := b.(string); ok {
			return strings.Compare(x, y)
		}
	case ObjectID:
		if y, ok := b.(ObjectID); ok {
			return bytes.Compare(x[:], y[:])
		}
	case DateTime:
		if y, ok := b.(DateTime); ok {
			switch {
			case x < y:
				return -1
			case x > y:
				return 1
			default:
				return 0
			}
		}
	case bool:
		if y, ok := b.(bool); ok {
			switch {
			case x == y:
				return 0
			case !x && y:
				return -1
			default:
				return 1
			}
		}
	}
	return strings.Compare(fmt.Sprintf("%v", a), fmt.Sprintf("%v", b))
}

func sortDocs(docs []Doc, sortSpec Doc) {
	sort.SliceStable(docs, func(i, j int) bool {
		for _, spec := range sortSpec {
			dir, _ := toInt64(spec.Value)
			if dir == 0 {
				continue
			}
			va, _ := getDotField(docs[i], spec.Key)
			vb, _ := getDotField(docs[j], spec.Key)
			c := compareValues(va, vb)
			if c != 0 {
				if dir < 0 {
					return c > 0
				}
				return c < 0
			}
		}
		return false
	})
}

func applyProjection(doc, proj Doc) Doc {
	includeMode := false
	excludeID := false
	fields := make(map[string]bool)
	for _, e := range proj {
		v, _ := toInt64(e.Value)
		if b, ok := e.Value.(bool); ok {
			if b {
				v = 1
			} else {
				v = 0
			}
		}
		if e.Key == "_id" && v == 0 {
			excludeID = true
			continue
		}
		if v != 0 {
			includeMode = true
			fields[e.Key] = true
		} else {
			fields[e.Key] = false
		}
	}

	out := make(Doc, 0, len(doc))
	if includeMode {
		for _, e := range doc {
			if e.Key == "_id" {
				if !excludeID {
					out = append(out, Elem{Key: e.Key, Value: cloneBSONValue(e.Value)})
				}
				continue
			}
			if fields[e.Key] {
				out = append(out, Elem{Key: e.Key, Value: cloneBSONValue(e.Value)})
			}
		}
	} else {
		for _, e := range doc {
			if e.Key == "_id" && excludeID {
				continue
			}
			if inc, has := fields[e.Key]; has && !inc {
				continue
			}
			out = append(out, Elem{Key: e.Key, Value: cloneBSONValue(e.Value)})
		}
	}
	return out
}
