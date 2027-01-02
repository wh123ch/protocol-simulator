package mysql

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SQLResult holds either a resultset, affected-row OK info, transaction state change, or MySQL ERR.
type SQLResult struct {
	Columns      []ColumnDef `json:"-"`
	ColumnNames  []string    `json:"columns"`
	ColumnTypes  []string    `json:"columnTypes"`
	RawRows      [][]any     `json:"-"`
	Rows         [][]string  `json:"rows"`
	AffectedRows uint64      `json:"affectedRows"`
	LastInsertID uint64      `json:"lastInsertId"`
	Info         string      `json:"info,omitempty"`

	DBChanged string `json:"dbChanged,omitempty"`
	TxAction  string `json:"txAction,omitempty"` // "begin" | "commit" | "rollback"
	SetAC     *bool  `json:"-"`

	ErrCode  uint16 `json:"errCode,omitempty"`
	SQLState string `json:"sqlState,omitempty"`
	ErrMsg   string `json:"errMsg,omitempty"`
}

// TableInfo summarizes an in-memory table for UI display.
type TableInfo struct {
	Database string   `json:"database"`
	Name     string   `json:"name"`
	Columns  []string `json:"columns"`
	Types    []string `json:"types"`
	RowCount int      `json:"rowCount"`
}

// TableData returns full rows and column metadata for UI table preview.
type TableData struct {
	Database string     `json:"database"`
	Name     string     `json:"name"`
	Columns  []string   `json:"columns"`
	Types    []string   `json:"types"`
	Rows     [][]string `json:"rows"`
}

type sqlTable struct {
	Name    string
	Columns []ColumnDef
	Types   []string
	Rows    [][]any
	NextID  uint64
}

func (t *sqlTable) clone() *sqlTable {
	cp := &sqlTable{
		Name:    t.Name,
		Columns: append([]ColumnDef(nil), t.Columns...),
		Types:   append([]string(nil), t.Types...),
		NextID:  t.NextID,
		Rows:    make([][]any, len(t.Rows)),
	}
	for i, r := range t.Rows {
		cp.Rows[i] = append([]any(nil), r...)
	}
	return cp
}

type dbSnapshot map[string]map[string]*sqlTable

// SessionCtx provides per-connection state to the SQL engine.
type SessionCtx struct {
	Database   string
	User       string
	Remote     string
	ConnID     uint32
	Autocommit bool
	InTrans    bool
}

type sqlEngine struct {
	mu      sync.RWMutex
	version string
	dbs     dbSnapshot // lowercase db -> lowercase table -> *sqlTable
}

func newSQLEngine(version string) *sqlEngine {
	if strings.TrimSpace(version) == "" {
		version = "8.0.36-ProtoSim"
	}
	e := &sqlEngine{version: version}
	e.Reset()
	return e
}

func (e *sqlEngine) SetVersion(v string) {
	if strings.TrimSpace(v) == "" {
		return
	}
	e.mu.Lock()
	e.version = v
	e.mu.Unlock()
}

func colInt(db, tbl, name string, pk bool) ColumnDef {
	fl := uint16(0)
	if pk {
		fl = FlagNotNULL | FlagPriKey | FlagAutoIncrement
	}
	return ColumnDef{Catalog: "def", Schema: db, Table: tbl, OrgTable: tbl, Name: name, OrgName: name, Charset: 63, Length: 11, Type: FieldTypeLong, Flags: fl, Friendly: "INT"}
}

func colBigInt(db, tbl, name string) ColumnDef {
	return ColumnDef{Catalog: "def", Schema: db, Table: tbl, OrgTable: tbl, Name: name, OrgName: name, Charset: 63, Length: 20, Type: FieldTypeLongLong, Friendly: "BIGINT"}
}

func colDouble(db, tbl, name string) ColumnDef {
	return ColumnDef{Catalog: "def", Schema: db, Table: tbl, OrgTable: tbl, Name: name, OrgName: name, Charset: 63, Length: 22, Type: FieldTypeDouble, Decimals: 31, Friendly: "DOUBLE"}
}

func colVarChar(db, tbl, name string, maxLen uint32) ColumnDef {
	return ColumnDef{Catalog: "def", Schema: db, Table: tbl, OrgTable: tbl, Name: name, OrgName: name, Charset: DefaultCharsetID, Length: maxLen * 4, Type: FieldTypeVarString, Friendly: "VARCHAR"}
}

func colDateTime(db, tbl, name string) ColumnDef {
	return ColumnDef{Catalog: "def", Schema: db, Table: tbl, OrgTable: tbl, Name: name, OrgName: name, Charset: 63, Length: 19, Type: FieldTypeDateTime, Friendly: "DATETIME"}
}

// Reset restores pre-seeded demo DB with devices, measurements, and users tables.
func (e *sqlEngine) Reset() {
	e.mu.Lock()
	defer e.mu.Unlock()
	base := time.Date(2026, 2, 10, 8, 0, 0, 0, time.UTC)
	e.dbs = dbSnapshot{
		"demo": {
			"devices": {
				Name: "devices",
				Columns: []ColumnDef{
					colInt("demo", "devices", "id", true),
					colVarChar("demo", "devices", "code", 64),
					colVarChar("demo", "devices", "name", 128),
					colVarChar("demo", "devices", "location", 128),
					colVarChar("demo", "devices", "status", 32),
					colDateTime("demo", "devices", "created_at"),
				},
				Types:  []string{"INT", "VARCHAR", "VARCHAR", "VARCHAR", "VARCHAR", "DATETIME"},
				NextID: 5,
				Rows: [][]any{
					{int64(1), "PLC-01", "主控柜 PLC", "一楼车间", "ONLINE", base},
					{int64(2), "RTU-02", "变电站采集终端", "配电室", "ONLINE", base.Add(15 * time.Minute)},
					{int64(3), "GW-03", "边缘网关", "机房A", "WARN", base.Add(30 * time.Minute)},
					{int64(4), "MTR-04", "智能电表", "二楼照明", "OFFLINE", base.Add(45 * time.Minute)},
				},
			},
			"measurements": {
				Name: "measurements",
				Columns: []ColumnDef{
					colInt("demo", "measurements", "id", true),
					colInt("demo", "measurements", "device_id", false),
					colVarChar("demo", "measurements", "metric", 64),
					colDouble("demo", "measurements", "val"),
					colVarChar("demo", "measurements", "unit", 32),
					colDateTime("demo", "measurements", "sampled_at"),
				},
				Types:  []string{"INT", "INT", "VARCHAR", "DOUBLE", "VARCHAR", "DATETIME"},
				NextID: 5,
				Rows: [][]any{
					{int64(1), int64(1), "temperature", 42.6, "C", base},
					{int64(2), int64(1), "pressure", 1.85, "MPa", base.Add(time.Minute)},
					{int64(3), int64(2), "voltage", 220.4, "V", base.Add(2 * time.Minute)},
					{int64(4), int64(3), "cpu_load", 67.2, "%", base.Add(3 * time.Minute)},
				},
			},
			"users": {
				Name: "users",
				Columns: []ColumnDef{
					colInt("demo", "users", "id", true),
					colVarChar("demo", "users", "username", 64),
					colVarChar("demo", "users", "full_name", 64),
					colVarChar("demo", "users", "role", 32),
					colVarChar("demo", "users", "email", 128),
				},
				Types:  []string{"INT", "VARCHAR", "VARCHAR", "VARCHAR", "VARCHAR"},
				NextID: 4,
				Rows: [][]any{
					{int64(1), "alice", "Alice Chen", "operator", "alice@example.local"},
					{int64(2), "bob", "Bob Lin", "engineer", "bob@example.local"},
					{int64(3), "zhangwei", "张伟", "admin", "zhangwei@example.local"},
				},
			},
		},
	}
}

func (e *sqlEngine) Snapshot() dbSnapshot {
	e.mu.RLock()
	defer e.mu.RUnlock()
	cp := make(dbSnapshot, len(e.dbs))
	for db, tbls := range e.dbs {
		tmap := make(map[string]*sqlTable, len(tbls))
		for k, t := range tbls {
			tmap[k] = t.clone()
		}
		cp[db] = tmap
	}
	return cp
}

func (e *sqlEngine) Restore(snap dbSnapshot) {
	if snap == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	cp := make(dbSnapshot, len(snap))
	for db, tbls := range snap {
		tmap := make(map[string]*sqlTable, len(tbls))
		for k, t := range tbls {
			tmap[k] = t.clone()
		}
		cp[db] = tmap
	}
	e.dbs = cp
}

func (e *sqlEngine) HasDatabase(name string) bool {
	n := strings.ToLower(stripBackticks(name))
	if n == "information_schema" {
		return true
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	_, ok := e.dbs[n]
	return ok
}

func (e *sqlEngine) ListTables() []TableInfo {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var dbNames []string
	for db := range e.dbs {
		dbNames = append(dbNames, db)
	}
	sort.Strings(dbNames)
	var out []TableInfo
	for _, db := range dbNames {
		tbls := e.dbs[db]
		var tNames []string
		for tn := range tbls {
			tNames = append(tNames, tn)
		}
		sort.Strings(tNames)
		for _, tn := range tNames {
			t := tbls[tn]
			cols := make([]string, len(t.Columns))
			for i, c := range t.Columns {
				cols[i] = c.Name
			}
			out = append(out, TableInfo{
				Database: db,
				Name:     t.Name,
				Columns:  cols,
				Types:    append([]string(nil), t.Types...),
				RowCount: len(t.Rows),
			})
		}
	}
	return out
}

func (e *sqlEngine) GetTableData(db, table string) (TableData, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	tbls := e.dbs[strings.ToLower(stripBackticks(db))]
	if tbls == nil {
		return TableData{}, false
	}
	t := tbls[strings.ToLower(stripBackticks(table))]
	if t == nil {
		return TableData{}, false
	}
	cols := make([]string, len(t.Columns))
	for i, c := range t.Columns {
		cols[i] = c.Name
	}
	rows := make([][]string, len(t.Rows))
	for i, r := range t.Rows {
		sr := make([]string, len(t.Columns))
		for j := range t.Columns {
			if j < len(r) {
				sr[j] = formatMySQLValue(r[j])
			} else {
				sr[j] = "NULL"
			}
		}
		rows[i] = sr
	}
	return TableData{
		Database: strings.ToLower(db),
		Name:     t.Name,
		Columns:  cols,
		Types:    append([]string(nil), t.Types...),
		Rows:     rows,
	}, true
}

// InferSelectColumns best-effort infers column definitions for COM_STMT_PREPARE metadata.
func (e *sqlEngine) InferSelectColumns(ctx SessionCtx, sqlText string) []ColumnDef {
	q := strings.TrimSpace(strings.TrimSuffix(stripSQLComments(sqlText), ";"))
	if !strings.HasPrefix(strings.ToUpper(q), "SELECT ") {
		return nil
	}
	m := reSelectFrom.FindStringSubmatch(q)
	if m == nil {
		return nil
	}
	db, name := normalizeMySQLTableRef(m[2], ctx.Database)
	e.mu.RLock()
	defer e.mu.RUnlock()
	tbl := e.lookupLocked(db, name)
	if tbl == nil {
		return nil
	}
	sel := strings.TrimSpace(m[1])
	normSel := strings.ReplaceAll(strings.ToUpper(sel), " ", "")
	if strings.HasPrefix(normSel, "COUNT(*)") {
		return []ColumnDef{colBigInt(db, name, "COUNT(*)")}
	}
	if sel == "*" {
		return append([]ColumnDef(nil), tbl.Columns...)
	}
	var cols []ColumnDef
	for _, item := range splitTopLevelCommas(sel) {
		coreExpr, alias := splitAlias(item)
		idx := findColIndex(tbl.Columns, stripBackticks(coreExpr))
		if idx < 0 {
			continue
		}
		cm := tbl.Columns[idx]
		if alias != "" {
			cm.Name = alias
		}
		cols = append(cols, cm)
	}
	return cols
}

func stripBackticks(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "`")
	s = strings.TrimSuffix(s, "`")
	return strings.TrimSpace(s)
}

func normalizeMySQLTableRef(raw, curDB string) (db, name string) {
	parts := strings.Split(raw, ".")
	if len(parts) >= 2 {
		return strings.ToLower(stripBackticks(parts[0])), strings.ToLower(stripBackticks(parts[1]))
	}
	return strings.ToLower(stripBackticks(curDB)), strings.ToLower(stripBackticks(raw))
}

func stripSQLComments(sqlText string) string {
	lines := strings.Split(sqlText, "\n")
	for i, line := range lines {
		inSingle := false
		inDouble := false
		for j := 0; j < len(line); j++ {
			ch := line[j]
			if ch == '\\' && (inSingle || inDouble) {
				j++
				continue
			}
			if ch == '\'' && !inDouble {
				inSingle = !inSingle
			} else if ch == '"' && !inSingle {
				inDouble = !inDouble
			} else if !inSingle && !inDouble {
				if ch == '#' || (ch == '-' && j+1 < len(line) && line[j+1] == '-') {
					lines[i] = line[:j]
					break
				}
			}
		}
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}

var (
	reUseDB      = regexp.MustCompile(`(?is)^USE\s+([` + "`" + `A-Za-z0-9_]+)$`)
	reShowTbls   = regexp.MustCompile(`(?is)^SHOW\s+TABLES(?:\s+FROM\s+([` + "`" + `A-Za-z0-9_]+))?$`)
	reShowVars   = regexp.MustCompile(`(?is)^SHOW\s+VARIABLES(?:\s+LIKE\s+'([^']*)')?$`)
	reDescribe   = regexp.MustCompile(`(?is)^(?:DESCRIBE|DESC)\s+([` + "`" + `\.A-Za-z0-9_]+)$`)
	reCreateTbl  = regexp.MustCompile(`(?is)^CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([` + "`" + `\.A-Za-z0-9_]+)\s*\((.+)\)$`)
	reDropTbl    = regexp.MustCompile(`(?is)^DROP\s+TABLE\s+(IF\s+EXISTS\s+)?([` + "`" + `\.A-Za-z0-9_]+)$`)
	reSelectFrom = regexp.MustCompile(`(?is)^SELECT\s+(.+?)\s+FROM\s+([` + "`" + `\.A-Za-z0-9_]+)(?:\s+WHERE\s+(.+?))?(?:\s+ORDER\s+BY\s+(.+?))?(?:\s+LIMIT\s+([0-9,\s]+))?$`)
	reInsert     = regexp.MustCompile(`(?is)^INSERT\s+INTO\s+([` + "`" + `\.A-Za-z0-9_]+)(?:\s*\(([^)]+)\))?\s*VALUES\s*(.+)$`)
	reUpdate     = regexp.MustCompile(`(?is)^UPDATE\s+([` + "`" + `\.A-Za-z0-9_]+)\s+SET\s+(.+?)(?:\s+WHERE\s+(.+))?$`)
	reDelete     = regexp.MustCompile(`(?is)^DELETE\s+FROM\s+([` + "`" + `\.A-Za-z0-9_]+)(?:\s+WHERE\s+(.+))?$`)
	reSetAC      = regexp.MustCompile(`(?is)^SET\s+(?:SESSION\s+|@@)?AUTOCOMMIT\s*=\s*([01]|ON|OFF|TRUE|FALSE)$`)
)

func (e *sqlEngine) Execute(ctx SessionCtx, sqlText string) SQLResult {
	q := strings.TrimSpace(strings.TrimSuffix(stripSQLComments(sqlText), ";"))
	if q == "" {
		return SQLResult{ErrCode: ErrParseError, SQLState: "42000", ErrMsg: "Query was empty"}
	}
	up := strings.ToUpper(q)

	// Transaction control statements
	if up == "BEGIN" || up == "BEGIN WORK" || up == "START TRANSACTION" {
		return SQLResult{TxAction: "begin"}
	}
	if up == "COMMIT" || up == "COMMIT WORK" {
		return SQLResult{TxAction: "commit"}
	}
	if up == "ROLLBACK" || up == "ROLLBACK WORK" {
		return SQLResult{TxAction: "rollback"}
	}

	// SET statements
	if m := reSetAC.FindStringSubmatch(q); m != nil {
		v := strings.ToUpper(m[1])
		b := v == "1" || v == "ON" || v == "TRUE"
		return SQLResult{SetAC: &b}
	}
	if strings.HasPrefix(up, "SET ") {
		return SQLResult{}
	}

	// USE db
	if m := reUseDB.FindStringSubmatch(q); m != nil {
		target := strings.ToLower(stripBackticks(m[1]))
		if !e.HasDatabase(target) {
			return SQLResult{ErrCode: ErrBadDB, SQLState: "42000", ErrMsg: fmt.Sprintf("Unknown database '%s'", target)}
		}
		return SQLResult{DBChanged: target, Info: "Database changed"}
	}

	// SHOW DATABASES
	if up == "SHOW DATABASES" || up == "SHOW SCHEMAS" {
		e.mu.RLock()
		names := make([]string, 0, len(e.dbs)+1)
		for k := range e.dbs {
			names = append(names, k)
		}
		e.mu.RUnlock()
		names = append(names, "information_schema")
		sort.Strings(names)
		rows := make([][]any, len(names))
		for i, n := range names {
			rows[i] = []any{n}
		}
		return makeSelectResult([]ColumnDef{colVarChar("information_schema", "SCHEMATA", "Database", 64)}, []string{"VARCHAR"}, rows)
	}

	// SHOW TABLES [FROM db]
	if m := reShowTbls.FindStringSubmatch(q); m != nil {
		db := strings.ToLower(ctx.Database)
		if m[1] != "" {
			db = strings.ToLower(stripBackticks(m[1]))
		}
		if db == "" {
			return SQLResult{ErrCode: ErrNoDBSelected, SQLState: "3D000", ErrMsg: "No database selected"}
		}
		e.mu.RLock()
		tbls, ok := e.dbs[db]
		var names []string
		for k := range tbls {
			names = append(names, tbls[k].Name)
		}
		e.mu.RUnlock()
		if !ok {
			return SQLResult{ErrCode: ErrBadDB, SQLState: "42000", ErrMsg: fmt.Sprintf("Unknown database '%s'", db)}
		}
		sort.Strings(names)
		rows := make([][]any, len(names))
		for i, n := range names {
			rows[i] = []any{n}
		}
		col := colVarChar(db, "TABLES", "Tables_in_"+db, 64)
		return makeSelectResult([]ColumnDef{col}, []string{"VARCHAR"}, rows)
	}

	// SHOW VARIABLES
	if m := reShowVars.FindStringSubmatch(q); m != nil {
		like := strings.ToLower(strings.ReplaceAll(m[1], "%", ""))
		e.mu.RLock()
		ver := e.version
		e.mu.RUnlock()
		vars := [][2]string{
			{"version", ver},
			{"version_comment", "ProtoSim MySQL v10 Plaintext Simulator"},
			{"character_set_server", "utf8mb4"},
			{"collation_server", "utf8mb4_general_ci"},
			{"max_allowed_packet", strconv.Itoa(MaxPacketPayload)},
			{"autocommit", boolStr(ctx.Autocommit)},
			{"tx_isolation", "REPEATABLE-READ"},
		}
		var rows [][]any
		for _, kv := range vars {
			if like == "" || strings.Contains(strings.ToLower(kv[0]), like) {
				rows = append(rows, []any{kv[0], kv[1]})
			}
		}
		cols := []ColumnDef{
			colVarChar("performance_schema", "global_variables", "Variable_name", 64),
			colVarChar("performance_schema", "global_variables", "Value", 128),
		}
		return makeSelectResult(cols, []string{"VARCHAR", "VARCHAR"}, rows)
	}

	// DESCRIBE tbl
	if m := reDescribe.FindStringSubmatch(q); m != nil {
		db, name := normalizeMySQLTableRef(m[1], ctx.Database)
		e.mu.RLock()
		tbl := e.lookupLocked(db, name)
		e.mu.RUnlock()
		if tbl == nil {
			return SQLResult{ErrCode: ErrNoSuchTable, SQLState: "42S02", ErrMsg: fmt.Sprintf("Table '%s.%s' doesn't exist", db, name)}
		}
		rows := make([][]any, len(tbl.Columns))
		for i, c := range tbl.Columns {
			nullStr := "YES"
			keyStr := ""
			extra := ""
			if c.Flags&FlagNotNULL != 0 {
				nullStr = "NO"
			}
			if c.Flags&FlagPriKey != 0 {
				keyStr = "PRI"
			}
			if c.Flags&FlagAutoIncrement != 0 {
				extra = "auto_increment"
			}
			rows[i] = []any{c.Name, tbl.Types[i], nullStr, keyStr, nil, extra}
		}
		cols := []ColumnDef{
			colVarChar(db, name, "Field", 64),
			colVarChar(db, name, "Type", 64),
			colVarChar(db, name, "Null", 8),
			colVarChar(db, name, "Key", 8),
			colVarChar(db, name, "Default", 64),
			colVarChar(db, name, "Extra", 32),
		}
		return makeSelectResult(cols, []string{"VARCHAR", "VARCHAR", "VARCHAR", "VARCHAR", "VARCHAR", "VARCHAR"}, rows)
	}

	if m := reCreateTbl.FindStringSubmatch(q); m != nil {
		return e.execCreateTable(ctx.Database, m[1], m[2], strings.Contains(up, "IF NOT EXISTS"))
	}
	if m := reDropTbl.FindStringSubmatch(q); m != nil {
		return e.execDropTable(ctx.Database, m[2], strings.TrimSpace(m[1]) != "")
	}
	if m := reInsert.FindStringSubmatch(q); m != nil {
		return e.execInsert(ctx.Database, m[1], m[2], m[3])
	}
	if m := reUpdate.FindStringSubmatch(q); m != nil {
		return e.execUpdate(ctx.Database, m[1], m[2], m[3])
	}
	if m := reDelete.FindStringSubmatch(q); m != nil {
		return e.execDelete(ctx.Database, m[1], m[2])
	}
	if m := reSelectFrom.FindStringSubmatch(q); m != nil {
		return e.execSelectFrom(ctx.Database, m[1], m[2], m[3], m[4], m[5])
	}
	if strings.HasPrefix(up, "SELECT ") {
		return e.execSelectNoFrom(ctx, strings.TrimSpace(q[6:]))
	}
	return SQLResult{ErrCode: ErrParseError, SQLState: "42000", ErrMsg: fmt.Sprintf("You have an error in your SQL syntax near '%s'", firstWord(q))}
}

func boolStr(b bool) string {
	if b {
		return "ON"
	}
	return "OFF"
}

func firstWord(s string) string {
	f := strings.Fields(s)
	if len(f) == 0 {
		return s
	}
	return f[0]
}

func (e *sqlEngine) execCreateTable(curDB, rawRef, colsExpr string, ifNotExists bool) SQLResult {
	db, name := normalizeMySQLTableRef(rawRef, curDB)
	if db == "" {
		return SQLResult{ErrCode: ErrNoDBSelected, SQLState: "3D000", ErrMsg: "No database selected"}
	}
	parts := splitTopLevelCommas(colsExpr)
	var cols []ColumnDef
	var types []string
	for _, p := range parts {
		if p == "" {
			continue
		}
		fields := strings.Fields(p)
		if len(fields) == 0 {
			continue
		}
		upFirst := strings.ToUpper(fields[0])
		if upFirst == "PRIMARY" || upFirst == "KEY" || upFirst == "UNIQUE" || upFirst == "INDEX" || upFirst == "CONSTRAINT" {
			continue
		}
		colName := stripBackticks(fields[0])
		typeDecl := "VARCHAR(255)"
		if len(fields) >= 2 {
			typeDecl = strings.Join(fields[1:], " ")
		}
		upDecl := strings.ToUpper(typeDecl)
		cm, friendly := mapMySQLType(db, name, colName, upDecl)
		if strings.Contains(upDecl, "PRIMARY KEY") {
			cm.Flags |= FlagPriKey | FlagNotNULL
		}
		if strings.Contains(upDecl, "NOT NULL") {
			cm.Flags |= FlagNotNULL
		}
		if strings.Contains(upDecl, "AUTO_INCREMENT") {
			cm.Flags |= FlagAutoIncrement
		}
		cols = append(cols, cm)
		types = append(types, friendly)
	}
	if len(cols) == 0 {
		return SQLResult{ErrCode: ErrParseError, SQLState: "42000", ErrMsg: "A table must have at least 1 column"}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	tbls, ok := e.dbs[db]
	if !ok {
		return SQLResult{ErrCode: ErrBadDB, SQLState: "42000", ErrMsg: fmt.Sprintf("Unknown database '%s'", db)}
	}
	if _, exists := tbls[name]; exists {
		if ifNotExists {
			return SQLResult{}
		}
		return SQLResult{ErrCode: ErrTableExists, SQLState: "42S01", ErrMsg: fmt.Sprintf("Table '%s' already exists", name)}
	}
	tbls[name] = &sqlTable{Name: name, Columns: cols, Types: types, NextID: 1}
	return SQLResult{}
}

func mapMySQLType(db, tbl, col, upDecl string) (ColumnDef, string) {
	switch {
	case strings.HasPrefix(upDecl, "BIGINT"):
		return colBigInt(db, tbl, col), "BIGINT"
	case strings.HasPrefix(upDecl, "INT"), strings.HasPrefix(upDecl, "INTEGER"):
		return colInt(db, tbl, col, false), "INT"
	case strings.HasPrefix(upDecl, "SMALLINT"):
		return ColumnDef{Catalog: "def", Schema: db, Table: tbl, OrgTable: tbl, Name: col, OrgName: col, Charset: 63, Length: 6, Type: FieldTypeShort, Friendly: "SMALLINT"}, "SMALLINT"
	case strings.HasPrefix(upDecl, "TINYINT"):
		return ColumnDef{Catalog: "def", Schema: db, Table: tbl, OrgTable: tbl, Name: col, OrgName: col, Charset: 63, Length: 4, Type: FieldTypeTiny, Friendly: "TINYINT"}, "TINYINT"
	case strings.HasPrefix(upDecl, "DOUBLE"), strings.HasPrefix(upDecl, "FLOAT"), strings.HasPrefix(upDecl, "DECIMAL"), strings.HasPrefix(upDecl, "NUMERIC"):
		return colDouble(db, tbl, col), "DOUBLE"
	case strings.HasPrefix(upDecl, "DATETIME"), strings.HasPrefix(upDecl, "TIMESTAMP"), strings.HasPrefix(upDecl, "DATE"):
		return colDateTime(db, tbl, col), "DATETIME"
	default:
		return colVarChar(db, tbl, col, 255), "VARCHAR"
	}
}

func (e *sqlEngine) execDropTable(curDB, rawRef string, ifExists bool) SQLResult {
	db, name := normalizeMySQLTableRef(rawRef, curDB)
	e.mu.Lock()
	defer e.mu.Unlock()
	tbls := e.dbs[db]
	if tbls == nil {
		if ifExists {
			return SQLResult{}
		}
		return SQLResult{ErrCode: ErrNoSuchTable, SQLState: "42S02", ErrMsg: fmt.Sprintf("Unknown table '%s.%s'", db, name)}
	}
	if _, ok := tbls[name]; !ok {
		if ifExists {
			return SQLResult{}
		}
		return SQLResult{ErrCode: ErrNoSuchTable, SQLState: "42S02", ErrMsg: fmt.Sprintf("Unknown table '%s.%s'", db, name)}
	}
	delete(tbls, name)
	return SQLResult{}
}

func (e *sqlEngine) execInsert(curDB, rawRef, colList, valsExpr string) SQLResult {
	db, name := normalizeMySQLTableRef(rawRef, curDB)
	if db == "" {
		return SQLResult{ErrCode: ErrNoDBSelected, SQLState: "3D000", ErrMsg: "No database selected"}
	}
	tuples := splitValueTuples(valsExpr)
	if len(tuples) == 0 {
		return SQLResult{ErrCode: ErrParseError, SQLState: "42000", ErrMsg: "Invalid VALUES clause"}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	tbl := e.lookupLocked(db, name)
	if tbl == nil {
		return SQLResult{ErrCode: ErrNoSuchTable, SQLState: "42S02", ErrMsg: fmt.Sprintf("Table '%s.%s' doesn't exist", db, name)}
	}
	var colIdxs []int
	if strings.TrimSpace(colList) != "" {
		for _, cn := range splitTopLevelCommas(colList) {
			idx := findColIndex(tbl.Columns, stripBackticks(cn))
			if idx < 0 {
				return SQLResult{ErrCode: ErrBadField, SQLState: "42S22", ErrMsg: fmt.Sprintf("Unknown column '%s' in 'field list'", stripBackticks(cn))}
			}
			colIdxs = append(colIdxs, idx)
		}
	}
	var affected uint64
	var lastID uint64
	autoIdx := -1
	for i, c := range tbl.Columns {
		if c.Flags&FlagAutoIncrement != 0 {
			autoIdx = i
			break
		}
	}
	for _, tup := range tuples {
		row := make([]any, len(tbl.Columns))
		if len(colIdxs) > 0 {
			for i, idx := range colIdxs {
				if i < len(tup) {
					row[idx] = parseMySQLLiteral(tup[i], tbl.Columns[idx])
				}
			}
		} else {
			for i := range tbl.Columns {
				if i < len(tup) {
					row[i] = parseMySQLLiteral(tup[i], tbl.Columns[i])
				}
			}
		}
		if autoIdx >= 0 {
			if row[autoIdx] == nil || asInt64(row[autoIdx]) == 0 {
				if tbl.NextID == 0 {
					tbl.NextID = 1
				}
				row[autoIdx] = int64(tbl.NextID)
				lastID = tbl.NextID
				tbl.NextID++
			} else {
				idVal := uint64(asInt64(row[autoIdx]))
				lastID = idVal
				if idVal >= tbl.NextID {
					tbl.NextID = idVal + 1
				}
			}
		}
		tbl.Rows = append(tbl.Rows, row)
		affected++
	}
	return SQLResult{
		AffectedRows: affected,
		LastInsertID: lastID,
		Info:         fmt.Sprintf("Records: %d  Duplicates: 0  Warnings: 0", affected),
	}
}

func (e *sqlEngine) execUpdate(curDB, rawRef, setExpr, whereExpr string) SQLResult {
	db, name := normalizeMySQLTableRef(rawRef, curDB)
	e.mu.Lock()
	defer e.mu.Unlock()
	tbl := e.lookupLocked(db, name)
	if tbl == nil {
		return SQLResult{ErrCode: ErrNoSuchTable, SQLState: "42S02", ErrMsg: fmt.Sprintf("Table '%s.%s' doesn't exist", db, name)}
	}
	type assign struct {
		idx int
		val any
	}
	var assigns []assign
	for _, part := range splitTopLevelCommas(setExpr) {
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			continue
		}
		cn := stripBackticks(kv[0])
		idx := findColIndex(tbl.Columns, cn)
		if idx < 0 {
			return SQLResult{ErrCode: ErrBadField, SQLState: "42S22", ErrMsg: fmt.Sprintf("Unknown column '%s' in 'field list'", cn)}
		}
		assigns = append(assigns, assign{idx: idx, val: parseMySQLLiteral(kv[1], tbl.Columns[idx])})
	}
	var affected uint64
	for _, r := range tbl.Rows {
		if whereExpr != "" && !evalWhere(tbl.Columns, r, whereExpr) {
			continue
		}
		for _, a := range assigns {
			r[a.idx] = a.val
		}
		affected++
	}
	return SQLResult{
		AffectedRows: affected,
		Info:         fmt.Sprintf("Rows matched: %d  Changed: %d  Warnings: 0", affected, affected),
	}
}

func (e *sqlEngine) execDelete(curDB, rawRef, whereExpr string) SQLResult {
	db, name := normalizeMySQLTableRef(rawRef, curDB)
	e.mu.Lock()
	defer e.mu.Unlock()
	tbl := e.lookupLocked(db, name)
	if tbl == nil {
		return SQLResult{ErrCode: ErrNoSuchTable, SQLState: "42S02", ErrMsg: fmt.Sprintf("Table '%s.%s' doesn't exist", db, name)}
	}
	kept := make([][]any, 0, len(tbl.Rows))
	var affected uint64
	for _, r := range tbl.Rows {
		if whereExpr == "" || evalWhere(tbl.Columns, r, whereExpr) {
			affected++
			continue
		}
		kept = append(kept, r)
	}
	tbl.Rows = kept
	return SQLResult{AffectedRows: affected}
}

func (e *sqlEngine) execSelectFrom(curDB, selExpr, rawRef, whereExpr, orderExpr, limitExpr string) SQLResult {
	db, name := normalizeMySQLTableRef(rawRef, curDB)
	if db == "" {
		return SQLResult{ErrCode: ErrNoDBSelected, SQLState: "3D000", ErrMsg: "No database selected"}
	}
	e.mu.RLock()
	defer e.mu.RUnlock()

	if db == "information_schema" {
		if name == "tables" {
			var rows [][]any
			for dname, tbls := range e.dbs {
				for _, t := range tbls {
					rows = append(rows, []any{dname, t.Name, "BASE TABLE", int64(len(t.Rows))})
				}
			}
			cols := []ColumnDef{
				colVarChar(db, "TABLES", "TABLE_SCHEMA", 64),
				colVarChar(db, "TABLES", "TABLE_NAME", 64),
				colVarChar(db, "TABLES", "TABLE_TYPE", 32),
				colBigInt(db, "TABLES", "TABLE_ROWS"),
			}
			return applyLimit(makeSelectResult(cols, []string{"VARCHAR", "VARCHAR", "VARCHAR", "BIGINT"}, rows), limitExpr)
		}
		if name == "schemata" {
			var rows [][]any
			for dname := range e.dbs {
				rows = append(rows, []any{dname})
			}
			return applyLimit(makeSelectResult([]ColumnDef{colVarChar(db, "SCHEMATA", "SCHEMA_NAME", 64)}, []string{"VARCHAR"}, rows), limitExpr)
		}
	}

	tbl := e.lookupLocked(db, name)
	if tbl == nil {
		return SQLResult{ErrCode: ErrNoSuchTable, SQLState: "42S02", ErrMsg: fmt.Sprintf("Table '%s.%s' doesn't exist", db, name)}
	}
	var matched [][]any
	for _, r := range tbl.Rows {
		if whereExpr != "" && !evalWhere(tbl.Columns, r, whereExpr) {
			continue
		}
		matched = append(matched, append([]any(nil), r...))
	}

	if orderExpr != "" {
		fields := strings.Fields(orderExpr)
		if len(fields) > 0 {
			col := stripBackticks(strings.TrimSuffix(fields[0], ","))
			idx := findColIndex(tbl.Columns, col)
			desc := len(fields) >= 2 && strings.EqualFold(fields[1], "DESC")
			if idx >= 0 {
				sort.Slice(matched, func(i, j int) bool {
					cmp := compareAny(matched[i][idx], matched[j][idx])
					if desc {
						return cmp > 0
					}
					return cmp < 0
				})
			}
		}
	}

	normSel := strings.ReplaceAll(strings.ToUpper(strings.TrimSpace(selExpr)), " ", "")
	if strings.HasPrefix(normSel, "COUNT(*)") {
		_, alias := splitAlias(selExpr)
		if alias == "" {
			alias = "COUNT(*)"
		}
		return makeSelectResult([]ColumnDef{colBigInt(db, name, alias)}, []string{"BIGINT"}, [][]any{{int64(len(matched))}})
	}

	if strings.TrimSpace(selExpr) == "*" {
		return applyLimit(makeSelectResult(tbl.Columns, tbl.Types, matched), limitExpr)
	}

	var projCols []ColumnDef
	var projTypes []string
	var projIdxs []int
	for _, item := range splitTopLevelCommas(selExpr) {
		coreExpr, alias := splitAlias(item)
		idx := findColIndex(tbl.Columns, stripBackticks(coreExpr))
		if idx < 0 {
			return SQLResult{ErrCode: ErrBadField, SQLState: "42S22", ErrMsg: fmt.Sprintf("Unknown column '%s' in 'field list'", stripBackticks(coreExpr))}
		}
		cm := tbl.Columns[idx]
		if alias != "" {
			cm.Name = alias
		}
		projCols = append(projCols, cm)
		projTypes = append(projTypes, tbl.Types[idx])
		projIdxs = append(projIdxs, idx)
	}
	projRows := make([][]any, len(matched))
	for i, r := range matched {
		pr := make([]any, len(projIdxs))
		for j, idx := range projIdxs {
			pr[j] = r[idx]
		}
		projRows[i] = pr
	}
	return applyLimit(makeSelectResult(projCols, projTypes, projRows), limitExpr)
}

func (e *sqlEngine) execSelectNoFrom(ctx SessionCtx, exprList string) SQLResult {
	e.mu.RLock()
	ver := e.version
	e.mu.RUnlock()

	items := splitTopLevelCommas(exprList)
	var cols []ColumnDef
	var types []string
	row := make([]any, 0, len(items))
	for _, item := range items {
		expr, alias := splitAlias(item)
		trim := strings.TrimSpace(expr)
		up := strings.ToUpper(trim)
		name := alias
		if name == "" {
			name = trim
		}
		switch up {
		case "@@VERSION":
			cols = append(cols, colVarChar("", "", name, 128))
			types = append(types, "VARCHAR")
			row = append(row, ver)
		case "@@VERSION_COMMENT":
			cols = append(cols, colVarChar("", "", name, 128))
			types = append(types, "VARCHAR")
			row = append(row, "ProtoSim MySQL Wire Protocol v10 Simulator")
		case "@@AUTOCOMMIT":
			cols = append(cols, colBigInt("", "", name))
			types = append(types, "BIGINT")
			if ctx.Autocommit {
				row = append(row, int64(1))
			} else {
				row = append(row, int64(0))
			}
		case "@@TX_ISOLATION", "@@TRANSACTION_ISOLATION":
			cols = append(cols, colVarChar("", "", name, 32))
			types = append(types, "VARCHAR")
			row = append(row, "REPEATABLE-READ")
		case "DATABASE()":
			cols = append(cols, colVarChar("", "", name, 64))
			types = append(types, "VARCHAR")
			if ctx.Database == "" {
				row = append(row, nil)
			} else {
				row = append(row, ctx.Database)
			}
		case "USER()", "CURRENT_USER()":
			cols = append(cols, colVarChar("", "", name, 128))
			types = append(types, "VARCHAR")
			row = append(row, fmt.Sprintf("%s@%s", ctx.User, hostOnly(ctx.Remote)))
		case "CONNECTION_ID()":
			cols = append(cols, colBigInt("", "", name))
			types = append(types, "BIGINT")
			row = append(row, int64(ctx.ConnID))
		case "NOW()":
			cols = append(cols, colDateTime("", "", name))
			types = append(types, "DATETIME")
			row = append(row, time.Now().UTC().Truncate(time.Second))
		default:
			if n, err := strconv.ParseInt(trim, 10, 64); err == nil {
				cols = append(cols, colBigInt("", "", name))
				types = append(types, "BIGINT")
				row = append(row, n)
			} else if f, err := strconv.ParseFloat(trim, 64); err == nil {
				cols = append(cols, colDouble("", "", name))
				types = append(types, "DOUBLE")
				row = append(row, f)
			} else if (strings.HasPrefix(trim, "'") && strings.HasSuffix(trim, "'")) || (strings.HasPrefix(trim, "\"") && strings.HasSuffix(trim, "\"")) {
				cols = append(cols, colVarChar("", "", name, 255))
				types = append(types, "VARCHAR")
				row = append(row, unquoteSQL(trim))
			} else {
				cols = append(cols, colVarChar("", "", name, 255))
				types = append(types, "VARCHAR")
				row = append(row, trim)
			}
		}
	}
	return makeSelectResult(cols, types, [][]any{row})
}

func hostOnly(addr string) string {
	if i := strings.LastIndexByte(addr, ':'); i > 0 {
		return addr[:i]
	}
	if addr == "" {
		return "localhost"
	}
	return addr
}

func makeSelectResult(cols []ColumnDef, types []string, rawRows [][]any) SQLResult {
	colNames := make([]string, len(cols))
	for i, c := range cols {
		colNames[i] = c.Name
	}
	strRows := make([][]string, len(rawRows))
	for i, r := range rawRows {
		sr := make([]string, len(cols))
		for j := range cols {
			if j < len(r) {
				sr[j] = formatMySQLValue(r[j])
			} else {
				sr[j] = "NULL"
			}
		}
		strRows[i] = sr
	}
	return SQLResult{
		Columns:     cols,
		ColumnNames: colNames,
		ColumnTypes: types,
		RawRows:     rawRows,
		Rows:        strRows,
	}
}

func applyLimit(res SQLResult, limitExpr string) SQLResult {
	lim := strings.TrimSpace(limitExpr)
	if lim == "" {
		return res
	}
	offset := 0
	count := len(res.RawRows)
	parts := strings.Split(lim, ",")
	if len(parts) == 2 {
		if o, err := strconv.Atoi(strings.TrimSpace(parts[0])); err == nil && o >= 0 {
			offset = o
		}
		if c, err := strconv.Atoi(strings.TrimSpace(parts[1])); err == nil && c >= 0 {
			count = c
		}
	} else {
		if c, err := strconv.Atoi(strings.TrimSpace(parts[0])); err == nil && c >= 0 {
			count = c
		}
	}
	if offset >= len(res.RawRows) {
		res.RawRows = nil
		res.Rows = nil
		return res
	}
	end := offset + count
	if end > len(res.RawRows) {
		end = len(res.RawRows)
	}
	res.RawRows = res.RawRows[offset:end]
	res.Rows = res.Rows[offset:end]
	return res
}

func (e *sqlEngine) lookupLocked(db, name string) *sqlTable {
	tbls := e.dbs[strings.ToLower(db)]
	if tbls == nil {
		return nil
	}
	return tbls[strings.ToLower(name)]
}

func findColIndex(cols []ColumnDef, name string) int {
	for i, c := range cols {
		if strings.EqualFold(c.Name, name) {
			return i
		}
	}
	return -1
}

var reAlias = regexp.MustCompile(`(?is)^(.+?)\s+AS\s+([` + "`" + `A-Za-z0-9_]+)$`)

func splitAlias(expr string) (coreExpr, alias string) {
	s := strings.TrimSpace(expr)
	if m := reAlias.FindStringSubmatch(s); m != nil {
		return strings.TrimSpace(m[1]), stripBackticks(m[2])
	}
	return s, ""
}

func splitTopLevelCommas(s string) []string {
	var parts []string
	depth := 0
	inSingle := false
	inDouble := false
	start := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\\' && (inSingle || inDouble) {
			i++
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
		} else if ch == '"' && !inSingle {
			inDouble = !inDouble
		} else if !inSingle && !inDouble {
			if ch == '(' {
				depth++
			} else if ch == ')' && depth > 0 {
				depth--
			} else if ch == ',' && depth == 0 {
				parts = append(parts, strings.TrimSpace(s[start:i]))
				start = i + 1
			}
		}
	}
	parts = append(parts, strings.TrimSpace(s[start:]))
	return parts
}

func splitValueTuples(valuesClause string) [][]string {
	var tuples [][]string
	inSingle := false
	inDouble := false
	depth := 0
	start := -1
	for i := 0; i < len(valuesClause); i++ {
		ch := valuesClause[i]
		if ch == '\\' && (inSingle || inDouble) {
			i++
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
		} else if ch == '"' && !inSingle {
			inDouble = !inDouble
		} else if !inSingle && !inDouble {
			if ch == '(' {
				if depth == 0 {
					start = i + 1
				}
				depth++
			} else if ch == ')' {
				depth--
				if depth == 0 && start >= 0 {
					tuples = append(tuples, splitTopLevelCommas(valuesClause[start:i]))
					start = -1
				}
			}
		}
	}
	return tuples
}

func unquoteSQL(s string) string {
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		inner := s[1 : len(s)-1]
		inner = strings.ReplaceAll(inner, "''", "'")
		inner = strings.ReplaceAll(inner, "\\'", "'")
		inner = strings.ReplaceAll(inner, "\\\\", "\\")
		return inner
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		inner := s[1 : len(s)-1]
		inner = strings.ReplaceAll(inner, `\"`, `"`)
		inner = strings.ReplaceAll(inner, "\\\\", "\\")
		return inner
	}
	return s
}

func parseMySQLLiteral(tok string, col ColumnDef) any {
	s := strings.TrimSpace(tok)
	up := strings.ToUpper(s)
	if up == "NULL" || s == "" {
		return nil
	}
	if up == "NOW()" {
		return time.Now().UTC().Truncate(time.Second)
	}
	s = unquoteSQL(s)
	switch col.Type {
	case FieldTypeTiny, FieldTypeShort, FieldTypeLong, FieldTypeInt24, FieldTypeLongLong:
		n, _ := strconv.ParseInt(s, 10, 64)
		return n
	case FieldTypeFloat, FieldTypeDouble:
		f, _ := strconv.ParseFloat(s, 64)
		return f
	case FieldTypeDateTime, FieldTypeTimestamp, FieldTypeDate:
		return parseFlexibleTime(s)
	default:
		return s
	}
}

var reAndSplit = regexp.MustCompile(`(?i)\s+AND\s+`)

func evalWhere(cols []ColumnDef, row []any, expr string) bool {
	parts := reAndSplit.Split(expr, -1)
	for _, p := range parts {
		p = strings.TrimSpace(p)
		op := "="
		var lhs, rhs string
		for _, candidate := range []string{"!=", "<>", ">=", "<=", "=", ">", "<"} {
			if idx := strings.Index(p, candidate); idx > 0 {
				op = candidate
				lhs = strings.TrimSpace(p[:idx])
				rhs = strings.TrimSpace(p[idx+len(candidate):])
				break
			}
		}
		idx := findColIndex(cols, stripBackticks(lhs))
		if idx < 0 {
			return false
		}
		want := parseMySQLLiteral(rhs, cols[idx])
		cmp := compareAny(row[idx], want)
		switch op {
		case "=":
			if cmp != 0 {
				return false
			}
		case "!=", "<>":
			if cmp == 0 {
				return false
			}
		case ">":
			if cmp <= 0 {
				return false
			}
		case ">=":
			if cmp < 0 {
				return false
			}
		case "<":
			if cmp >= 0 {
				return false
			}
		case "<=":
			if cmp > 0 {
				return false
			}
		}
	}
	return true
}

func compareAny(a, b any) int {
	if a == nil && b == nil {
		return 0
	}
	if a == nil {
		return -1
	}
	if b == nil {
		return 1
	}
	switch x := a.(type) {
	case int64:
		y := asInt64(b)
		if x < y {
			return -1
		}
		if x > y {
			return 1
		}
		return 0
	case float64:
		y := asFloat64(b)
		if x < y {
			return -1
		}
		if x > y {
			return 1
		}
		return 0
	default:
		return strings.Compare(strings.ToLower(formatMySQLValue(a)), strings.ToLower(formatMySQLValue(b)))
	}
}

// countPlaceholders counts `?` tokens outside single/double quoted literals.
func countPlaceholders(sqlText string) int {
	n := 0
	inSingle := false
	inDouble := false
	for i := 0; i < len(sqlText); i++ {
		ch := sqlText[i]
		if ch == '\\' && (inSingle || inDouble) {
			i++
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
		} else if ch == '"' && !inSingle {
			inDouble = !inDouble
		} else if !inSingle && !inDouble && ch == '?' {
			n++
		}
	}
	return n
}

// substitutePlaceholders replaces `?` tokens outside quotes with safely escaped SQL literals.
func substitutePlaceholders(sqlText string, params []StmtParam) string {
	if len(params) == 0 {
		return sqlText
	}
	var sb strings.Builder
	inSingle := false
	inDouble := false
	pIdx := 0
	for i := 0; i < len(sqlText); i++ {
		ch := sqlText[i]
		if ch == '\\' && (inSingle || inDouble) {
			sb.WriteByte(ch)
			if i+1 < len(sqlText) {
				i++
				sb.WriteByte(sqlText[i])
			}
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			sb.WriteByte(ch)
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			sb.WriteByte(ch)
			continue
		}
		if !inSingle && !inDouble && ch == '?' && pIdx < len(params) {
			p := params[pIdx]
			pIdx++
			if p.IsNull || p.Value == nil {
				sb.WriteString("NULL")
				continue
			}
			switch p.Type {
			case FieldTypeTiny, FieldTypeShort, FieldTypeLong, FieldTypeInt24, FieldTypeLongLong:
				sb.WriteString(strconv.FormatInt(asInt64(p.Value), 10))
			case FieldTypeFloat, FieldTypeDouble:
				sb.WriteString(strconv.FormatFloat(asFloat64(p.Value), 'f', -1, 64))
			default:
				esc := strings.ReplaceAll(formatMySQLValue(p.Value), "\\", "\\\\")
				esc = strings.ReplaceAll(esc, "'", "\\'")
				sb.WriteByte('\'')
				sb.WriteString(esc)
				sb.WriteByte('\'')
			}
			continue
		}
		sb.WriteByte(ch)
	}
	return sb.String()
}
