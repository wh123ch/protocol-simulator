package postgresql

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// PGQueryResult represents the execution outcome of one SQL statement.
type PGQueryResult struct {
	Columns     []ColumnDesc
	Rows        [][]any // raw Go values (nil, bool, int64, float64, string)
	Tag         string  // e.g. "SELECT 3", "INSERT 0 1", "BEGIN"
	EmptyQuery  bool
	RowsCount   int64
	NoticeMsg   string
	ParamChange map[string]string // emitted as ParameterStatus ('S')
	SQLState    string
	ErrMsg      string
	ErrDetail   string
	ErrHint     string
}

// TableInfo summarizes a table for the server GUI.
type TableInfo struct {
	Database string   `json:"database"`
	Schema   string   `json:"schema"`
	Name     string   `json:"name"`
	Columns  []string `json:"columns"`
	Types    []string `json:"types"`
	RowCount int      `json:"rowCount"`
}

// TableData exposes a full table snapshot for the server GUI.
type TableData struct {
	Database string     `json:"database"`
	Schema   string     `json:"schema"`
	Name     string     `json:"name"`
	Columns  []string   `json:"columns"`
	Types    []string   `json:"types"`
	Rows     [][]string `json:"rows"`
}

type pgTable struct {
	Name    string
	OID     uint32
	Columns []ColumnDesc
	Types   []string
	Rows    [][]any
}

func (t *pgTable) clone() *pgTable {
	cols := append([]ColumnDesc(nil), t.Columns...)
	types := append([]string(nil), t.Types...)
	rows := make([][]any, len(t.Rows))
	for i, r := range t.Rows {
		cp := make([]any, len(r))
		copy(cp, r)
		rows[i] = cp
	}
	return &pgTable{
		Name:    t.Name,
		OID:     t.OID,
		Columns: cols,
		Types:   types,
		Rows:    rows,
	}
}

// SessionSQLState holds per-connection transaction state and session parameters.
type SessionSQLState struct {
	Database string
	User     string
	PID      uint32
	TxState  byte // TxIdle ('I'), TxInTx ('T'), TxFailed ('E')
	Params   map[string]string
	txSnap   map[string]map[string]*pgTable // working copy during explicit transaction
}

func newSessionSQLState(db, user string, pid uint32, params map[string]string) *SessionSQLState {
	p := make(map[string]string, len(params))
	for k, v := range params {
		p[k] = v
	}
	return &SessionSQLState{
		Database: db,
		User:     user,
		PID:      pid,
		TxState:  TxIdle,
		Params:   p,
	}
}

type sqlEngine struct {
	mu      sync.RWMutex
	version string
	nextOID uint32
	dbs     map[string]map[string]*pgTable // lowercase db -> lowercase table -> table
}

func newSQLEngine(versionBanner string) *sqlEngine {
	if strings.TrimSpace(versionBanner) == "" {
		versionBanner = "16.4 (ProtoSim PostgreSQL v3)"
	}
	e := &sqlEngine{version: versionBanner, nextOID: 16384}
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

func makeCol(name string, tableOID uint32, attrNum int16, oid uint32) ColumnDesc {
	return ColumnDesc{
		Name:       name,
		TableOID:   tableOID,
		AttrNum:    attrNum,
		TypeOID:    oid,
		TypeLen:    oidTypeLen(oid),
		TypeMod:    -1,
		FormatCode: FormatText,
	}
}

func (e *sqlEngine) Reset() {
	e.mu.Lock()
	defer e.mu.Unlock()
	base := "2026-01-15 09:30:00+00"
	devOID := uint32(16385)
	measOID := uint32(16386)
	usrOID := uint32(16387)
	e.nextOID = 16400

	devices := &pgTable{
		Name: "devices",
		OID:  devOID,
		Columns: []ColumnDesc{
			makeCol("id", devOID, 1, OIDInt4),
			makeCol("code", devOID, 2, OIDText),
			makeCol("name", devOID, 3, OIDText),
			makeCol("protocol", devOID, 4, OIDText),
			makeCol("online", devOID, 5, OIDBool),
			makeCol("created_at", devOID, 6, OIDTimestampTZ),
		},
		Types: []string{"int4", "text", "text", "text", "bool", "timestamptz"},
		Rows: [][]any{
			{int64(1), "PLC-01", "Boiler Controller", "Modbus-TCP", true, base},
			{int64(2), "RTU-02", "Substation Gateway", "IEC104", true, "2026-01-16 10:00:00+00"},
			{int64(3), "MTR-03", "Feeder Meter", "DL/T 645", false, "2026-01-17 11:15:00+00"},
			{int64(4), "SEN-04", "Chiller Temp Sensor", "OPC UA", true, "2026-01-18 08:45:00+00"},
		},
	}

	measurements := &pgTable{
		Name: "measurements",
		OID:  measOID,
		Columns: []ColumnDesc{
			makeCol("id", measOID, 1, OIDInt8),
			makeCol("device_id", measOID, 2, OIDInt4),
			makeCol("metric", measOID, 3, OIDText),
			makeCol("value", measOID, 4, OIDFloat8),
			makeCol("unit", measOID, 5, OIDText),
			makeCol("recorded_at", measOID, 6, OIDTimestampTZ),
		},
		Types: []string{"int8", "int4", "text", "float8", "text", "timestamptz"},
		Rows: [][]any{
			{int64(1), int64(1), "temperature", 68.5, "C", base},
			{int64(2), int64(1), "pressure", 1.24, "MPa", "2026-01-15 09:31:00+00"},
			{int64(3), int64(2), "voltage", 220.4, "V", "2026-01-15 09:32:00+00"},
			{int64(4), int64(4), "temperature", 4.2, "C", "2026-01-15 09:33:00+00"},
		},
	}

	users := &pgTable{
		Name: "users",
		OID:  usrOID,
		Columns: []ColumnDesc{
			makeCol("id", usrOID, 1, OIDInt4),
			makeCol("username", usrOID, 2, OIDText),
			makeCol("display_name", usrOID, 3, OIDText),
			makeCol("role", usrOID, 4, OIDText),
			makeCol("active", usrOID, 5, OIDBool),
		},
		Types: []string{"int4", "text", "text", "text", "bool"},
		Rows: [][]any{
			{int64(1), "postgres", "System Superuser", "superuser", true},
			{int64(2), "admin", "Platform Admin", "rds_superuser", true},
			{int64(3), "operator", "张伟", "viewer", true},
		},
	}

	e.dbs = map[string]map[string]*pgTable{
		"postgres": {
			"devices":      devices,
			"measurements": measurements,
			"users":        users,
		},
		"template1": {},
	}
}

func cloneDBs(src map[string]map[string]*pgTable) map[string]map[string]*pgTable {
	out := make(map[string]map[string]*pgTable, len(src))
	for db, tbls := range src {
		nt := make(map[string]*pgTable, len(tbls))
		for k, t := range tbls {
			nt[k] = t.clone()
		}
		out[db] = nt
	}
	return out
}

func (e *sqlEngine) HasDatabase(name string) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	_, ok := e.dbs[strings.ToLower(strings.TrimSpace(name))]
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
				Schema:   "public",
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
	tbls := e.dbs[strings.ToLower(strings.TrimSpace(db))]
	if tbls == nil {
		return TableData{}, false
	}
	t := tbls[strings.ToLower(strings.TrimSpace(table))]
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
		for j, c := range t.Columns {
			if j < len(r) && r[j] != nil {
				sr[j] = formatPGText(r[j], c.TypeOID)
			} else {
				sr[j] = "NULL"
			}
		}
		rows[i] = sr
	}
	return TableData{
		Database: strings.ToLower(db),
		Schema:   "public",
		Name:     t.Name,
		Columns:  cols,
		Types:    append([]string(nil), t.Types...),
		Rows:     rows,
	}, true
}

// --- SQL statement splitting, comment stripping, and parameter substitution ---

func stripComments(s string) string {
	var out strings.Builder
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if !inSingle && !inDouble && ch == '-' && i+1 < len(s) && s[i+1] == '-' {
			for i < len(s) && s[i] != '\n' {
				i++
			}
			out.WriteByte(' ')
			continue
		}
		if !inSingle && !inDouble && ch == '/' && i+1 < len(s) && s[i+1] == '*' {
			i += 2
			for i+1 < len(s) && !(s[i] == '*' && s[i+1] == '/') {
				i++
			}
			i++
			out.WriteByte(' ')
			continue
		}
		if ch == '\'' && !inDouble {
			out.WriteByte(ch)
			if inSingle && i+1 < len(s) && s[i+1] == '\'' {
				out.WriteByte('\'')
				i++
				continue
			}
			inSingle = !inSingle
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
		}
		out.WriteByte(ch)
	}
	return out.String()
}

func splitStatements(sql string) []string {
	clean := stripComments(sql)
	var out []string
	inSingle := false
	inDouble := false
	start := 0
	for i := 0; i < len(clean); i++ {
		ch := clean[i]
		if ch == '\'' && !inDouble {
			if inSingle && i+1 < len(clean) && clean[i+1] == '\'' {
				i++
				continue
			}
			inSingle = !inSingle
		} else if ch == '"' && !inSingle {
			inDouble = !inDouble
		} else if !inSingle && !inDouble && ch == ';' {
			if stmt := strings.TrimSpace(clean[start:i]); stmt != "" {
				out = append(out, stmt)
			}
			start = i + 1
		}
	}
	if stmt := strings.TrimSpace(clean[start:]); stmt != "" {
		out = append(out, stmt)
	}
	return out
}

// countParamPlaceholders returns the max $N placeholder index found outside quoted literals.
func countParamPlaceholders(sql string) int {
	clean := stripComments(sql)
	maxIdx := 0
	inSingle := false
	inDouble := false
	for i := 0; i < len(clean); i++ {
		ch := clean[i]
		if ch == '\'' && !inDouble {
			if inSingle && i+1 < len(clean) && clean[i+1] == '\'' {
				i++
				continue
			}
			inSingle = !inSingle
		} else if ch == '"' && !inSingle {
			inDouble = !inDouble
		} else if !inSingle && !inDouble && ch == '$' && i+1 < len(clean) && clean[i+1] >= '1' && clean[i+1] <= '9' {
			j := i + 1
			for j < len(clean) && clean[j] >= '0' && clean[j] <= '9' {
				j++
			}
			if n, err := strconv.Atoi(clean[i+1 : j]); err == nil && n > maxIdx {
				maxIdx = n
			}
			i = j - 1
		}
	}
	return maxIdx
}

func quotePGString(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// substituteParams replaces $1, $2, ... outside quoted literals with safe SQL literals.
func substituteParams(sql string, params []BindParam, paramOIDs []uint32) string {
	if len(params) == 0 {
		return sql
	}
	var out strings.Builder
	inSingle := false
	inDouble := false
	for i := 0; i < len(sql); i++ {
		ch := sql[i]
		if ch == '\'' && !inDouble {
			out.WriteByte(ch)
			if inSingle && i+1 < len(sql) && sql[i+1] == '\'' {
				out.WriteByte('\'')
				i++
				continue
			}
			inSingle = !inSingle
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			out.WriteByte(ch)
			continue
		}
		if !inSingle && !inDouble && ch == '$' && i+1 < len(sql) && sql[i+1] >= '1' && sql[i+1] <= '9' {
			j := i + 1
			for j < len(sql) && sql[j] >= '0' && sql[j] <= '9' {
				j++
			}
			idx, err := strconv.Atoi(sql[i+1 : j])
			if err == nil && idx >= 1 && idx <= len(params) {
				p := params[idx-1]
				if p.IsNull {
					out.WriteString("NULL")
				} else {
					var oid uint32
					if idx-1 < len(paramOIDs) {
						oid = paramOIDs[idx-1]
					}
					val := decodeParamAsString(p, oid)
					switch oid {
					case OIDInt4, OIDInt8, OIDFloat8, OIDNumeric:
						if _, err := strconv.ParseFloat(strings.TrimSpace(val), 64); err == nil {
							out.WriteString(strings.TrimSpace(val))
						} else {
							out.WriteString(quotePGString(val))
						}
					case OIDBool:
						if toBool(val) {
							out.WriteString("true")
						} else {
							out.WriteString("false")
						}
					default:
						out.WriteString(quotePGString(val))
					}
				}
				i = j - 1
				continue
			}
		}
		out.WriteByte(ch)
	}
	return out.String()
}

var castSuffixRe = regexp.MustCompile(`::[a-zA-Z_][a-zA-Z0-9_\s]*(\(\s*\d+(?:\s*,\s*\d+)?\s*\))?`)

func stripTypeCasts(s string) string {
	var out strings.Builder
	inSingle := false
	for i := 0; i < len(s); i++ {
		if s[i] == '\'' {
			out.WriteByte(s[i])
			if inSingle && i+1 < len(s) && s[i+1] == '\'' {
				out.WriteByte('\'')
				i++
				continue
			}
			inSingle = !inSingle
			continue
		}
		if !inSingle && s[i] == ':' && i+1 < len(s) && s[i+1] == ':' {
			loc := castSuffixRe.FindStringIndex(s[i:])
			if loc != nil && loc[0] == 0 {
				i += loc[1] - 1
				continue
			}
		}
		out.WriteByte(s[i])
	}
	return out.String()
}

func unquoteIdent(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return strings.ReplaceAll(s[1:len(s)-1], `""`, `"`)
	}
	return s
}

func normalizeTableRef(raw string) (schema, table string) {
	parts := splitTopLevel(strings.TrimSpace(raw), '.')
	if len(parts) >= 2 {
		return strings.ToLower(unquoteIdent(parts[len(parts)-2])), strings.ToLower(unquoteIdent(parts[len(parts)-1]))
	}
	return "", strings.ToLower(unquoteIdent(raw))
}

func splitTopLevel(s string, sep byte) []string {
	var out []string
	depth := 0
	inSingle := false
	inDouble := false
	start := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\'' && !inDouble {
			if inSingle && i+1 < len(s) && s[i+1] == '\'' {
				i++
				continue
			}
			inSingle = !inSingle
		} else if ch == '"' && !inSingle {
			inDouble = !inDouble
		} else if !inSingle && !inDouble {
			if ch == '(' {
				depth++
			} else if ch == ')' && depth > 0 {
				depth--
			} else if ch == sep && depth == 0 {
				out = append(out, strings.TrimSpace(s[start:i]))
				start = i + 1
			}
		}
	}
	out = append(out, strings.TrimSpace(s[start:]))
	return out
}

func parseLiteral(expr string) (any, uint32) {
	s := strings.TrimSpace(stripTypeCasts(expr))
	if s == "" || strings.EqualFold(s, "NULL") {
		return nil, OIDText
	}
	if strings.EqualFold(s, "TRUE") {
		return true, OIDBool
	}
	if strings.EqualFold(s, "FALSE") {
		return false, OIDBool
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'"), OIDText
	}
	if strings.HasPrefix(strings.ToUpper(s), "E'") && strings.HasSuffix(s, "'") && len(s) >= 3 {
		inner := s[2 : len(s)-1]
		inner = strings.ReplaceAll(inner, `\'`, `'`)
		inner = strings.ReplaceAll(inner, `\\`, `\`)
		return inner, OIDText
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		if n >= math.MinInt32 && n <= math.MaxInt32 {
			return n, OIDInt4
		}
		return n, OIDInt8
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return f, OIDFloat8
	}
	return s, OIDText
}

func coerceForOID(val any, oid uint32) any {
	if val == nil {
		return nil
	}
	switch oid {
	case OIDBool:
		return toBool(val)
	case OIDInt4, OIDInt8:
		return toInt64(val)
	case OIDFloat8:
		return toFloat64(val)
	case OIDNumeric:
		return strconv.FormatFloat(toFloat64(val), 'f', 2, 64)
	default:
		return formatPGText(val, oid)
	}
}

func sqlTypeToOID(typ string) (uint32, string) {
	low := strings.ToLower(strings.TrimSpace(typ))
	switch {
	case strings.HasPrefix(low, "bool"):
		return OIDBool, "bool"
	case strings.HasPrefix(low, "bigint"), strings.HasPrefix(low, "int8"), strings.HasPrefix(low, "bigserial"):
		return OIDInt8, "int8"
	case strings.HasPrefix(low, "int"), strings.HasPrefix(low, "smallint"), strings.HasPrefix(low, "serial"):
		return OIDInt4, "int4"
	case strings.HasPrefix(low, "float"), strings.HasPrefix(low, "double"), strings.HasPrefix(low, "real"):
		return OIDFloat8, "float8"
	case strings.HasPrefix(low, "numeric"), strings.HasPrefix(low, "decimal"):
		return OIDNumeric, "numeric"
	case strings.HasPrefix(low, "varchar"), strings.HasPrefix(low, "character varying"):
		return OIDVarchar, "varchar"
	case strings.HasPrefix(low, "timestamp"):
		return OIDTimestampTZ, "timestamptz"
	default:
		return OIDText, "text"
	}
}

// --- Execution Entry Point ---

func (e *sqlEngine) DescribeStatement(sess *SessionSQLState, sql string) (cols []ColumnDesc, paramOIDs []uint32, hasRows bool, sqlState, errMsg string) {
	stmts := splitStatements(sql)
	if len(stmts) == 0 {
		return nil, nil, false, "", ""
	}
	stmt := stmts[0]
	nParams := countParamPlaceholders(stmt)
	if nParams > 0 {
		paramOIDs = make([]uint32, nParams)
		for i := range paramOIDs {
			paramOIDs[i] = OIDText
		}
	}
	// Replace placeholders with NULLs for dry-run column discovery.
	dummy := make([]BindParam, nParams)
	for i := range dummy {
		dummy[i] = BindParam{IsNull: true}
	}
	upper := firstKeyword(stmt)
	switch upper {
	case "SELECT", "SHOW", "VALUES":
		tmpSess := newSessionSQLState(sess.Database, sess.User, sess.PID, sess.Params)
		tmpSess.TxState = TxIdle
		if sess.txSnap != nil {
			tmpSess.txSnap = cloneDBs(sess.txSnap)
		}
		res := e.executeOne(tmpSess, substituteParams(stmt, dummy, paramOIDs), true)
		if res.ErrMsg != "" {
			// Table/column lookup error should still surface nicely or skip if placeholder-sensitive.
			if res.SQLState == "42P01" || res.SQLState == "42601" {
				return nil, paramOIDs, false, res.SQLState, res.ErrMsg
			}
			return []ColumnDesc{makeCol("result", 0, 0, OIDText)}, paramOIDs, true, "", ""
		}
		return res.Columns, paramOIDs, len(res.Columns) > 0, "", ""
	default:
		return nil, paramOIDs, false, "", ""
	}
}

func (e *sqlEngine) Execute(sess *SessionSQLState, rawSQL string) PGQueryResult {
	stmt := strings.TrimSpace(stripComments(rawSQL))
	if stmt == "" {
		return PGQueryResult{EmptyQuery: true}
	}
	kw := firstKeyword(stmt)

	// Transaction state guard: inside aborted transaction ('E'), only ROLLBACK/END/COMMIT allowed.
	if sess.TxState == TxFailed {
		switch kw {
		case "ROLLBACK", "ABORT":
			sess.txSnap = nil
			sess.TxState = TxIdle
			return PGQueryResult{Tag: "ROLLBACK"}
		case "COMMIT", "END":
			sess.txSnap = nil
			sess.TxState = TxIdle
			return PGQueryResult{Tag: "ROLLBACK"}
		default:
			return PGQueryResult{
				SQLState: "25P02",
				ErrMsg:   "current transaction is aborted, commands ignored until end of transaction block",
			}
		}
	}

	res := e.executeOne(sess, stmt, false)
	if res.ErrMsg != "" && sess.TxState == TxInTx {
		sess.TxState = TxFailed
	}
	return res
}

func firstKeyword(s string) string {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return ""
	}
	return strings.ToUpper(fields[0])
}

func (e *sqlEngine) activeDBsForRead(sess *SessionSQLState) map[string]map[string]*pgTable {
	if sess.txSnap != nil {
		return sess.txSnap
	}
	return e.dbs
}

func (e *sqlEngine) resolveTable(dbs map[string]map[string]*pgTable, dbName, schema, table string) (*pgTable, bool) {
	if schema == "information_schema" {
		return e.buildInfoSchemaTable(dbs, dbName, table)
	}
	if schema == "pg_catalog" {
		return e.buildPGCatalogTable(dbs, dbName, table)
	}
	if schema == "" && (table == "pg_tables" || table == "pg_database" || table == "pg_namespace") {
		return e.buildPGCatalogTable(dbs, dbName, table)
	}
	tbls := dbs[strings.ToLower(dbName)]
	if tbls == nil {
		return nil, false
	}
	t, ok := tbls[strings.ToLower(table)]
	return t, ok
}

func (e *sqlEngine) buildInfoSchemaTable(dbs map[string]map[string]*pgTable, dbName, table string) (*pgTable, bool) {
	dbKey := strings.ToLower(dbName)
	tbls := dbs[dbKey]
	switch table {
	case "tables":
		t := &pgTable{
			Name: "tables",
			Columns: []ColumnDesc{
				makeCol("table_catalog", 0, 1, OIDText),
				makeCol("table_schema", 0, 2, OIDText),
				makeCol("table_name", 0, 3, OIDText),
				makeCol("table_type", 0, 4, OIDText),
			},
			Types: []string{"text", "text", "text", "text"},
		}
		var names []string
		for k := range tbls {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, n := range names {
			t.Rows = append(t.Rows, []any{dbKey, "public", tbls[n].Name, "BASE TABLE"})
		}
		return t, true
	case "columns":
		t := &pgTable{
			Name: "columns",
			Columns: []ColumnDesc{
				makeCol("table_catalog", 0, 1, OIDText),
				makeCol("table_schema", 0, 2, OIDText),
				makeCol("table_name", 0, 3, OIDText),
				makeCol("column_name", 0, 4, OIDText),
				makeCol("ordinal_position", 0, 5, OIDInt4),
				makeCol("data_type", 0, 6, OIDText),
			},
			Types: []string{"text", "text", "text", "text", "int4", "text"},
		}
		var names []string
		for k := range tbls {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, n := range names {
			tbl := tbls[n]
			for i, col := range tbl.Columns {
				t.Rows = append(t.Rows, []any{dbKey, "public", tbl.Name, col.Name, int64(i + 1), oidName(col.TypeOID)})
			}
		}
		return t, true
	case "schemata":
		return &pgTable{
			Name: "schemata",
			Columns: []ColumnDesc{
				makeCol("catalog_name", 0, 1, OIDText),
				makeCol("schema_name", 0, 2, OIDText),
			},
			Types: []string{"text", "text"},
			Rows: [][]any{
				{dbKey, "public"},
				{dbKey, "information_schema"},
				{dbKey, "pg_catalog"},
			},
		}, true
	default:
		return nil, false
	}
}

func (e *sqlEngine) buildPGCatalogTable(dbs map[string]map[string]*pgTable, dbName, table string) (*pgTable, bool) {
	dbKey := strings.ToLower(dbName)
	switch table {
	case "pg_tables":
		t := &pgTable{
			Name: "pg_tables",
			Columns: []ColumnDesc{
				makeCol("schemaname", 0, 1, OIDText),
				makeCol("tablename", 0, 2, OIDText),
				makeCol("tableowner", 0, 3, OIDText),
			},
			Types: []string{"text", "text", "text"},
		}
		tbls := dbs[dbKey]
		var names []string
		for k := range tbls {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, n := range names {
			t.Rows = append(t.Rows, []any{"public", tbls[n].Name, "postgres"})
		}
		return t, true
	case "pg_database":
		t := &pgTable{
			Name: "pg_database",
			Columns: []ColumnDesc{
				makeCol("datname", 0, 1, OIDText),
				makeCol("encoding", 0, 2, OIDInt4),
			},
			Types: []string{"text", "int4"},
		}
		var names []string
		for db := range dbs {
			names = append(names, db)
		}
		sort.Strings(names)
		for _, db := range names {
			t.Rows = append(t.Rows, []any{db, int64(6)}) // UTF8=6
		}
		return t, true
	case "pg_namespace":
		return &pgTable{
			Name: "pg_namespace",
			Columns: []ColumnDesc{
				makeCol("nspname", 0, 1, OIDText),
			},
			Types: []string{"text"},
			Rows:  [][]any{{"public"}, {"pg_catalog"}, {"information_schema"}},
		}, true
	default:
		return nil, false
	}
}

func (e *sqlEngine) executeOne(sess *SessionSQLState, stmt string, dryRun bool) PGQueryResult {
	kw := firstKeyword(stmt)
	switch kw {
	case "BEGIN", "START":
		if sess.TxState == TxInTx {
			return PGQueryResult{Tag: "BEGIN", NoticeMsg: "there is already a transaction in progress"}
		}
		e.mu.RLock()
		sess.txSnap = cloneDBs(e.dbs)
		e.mu.RUnlock()
		sess.TxState = TxInTx
		return PGQueryResult{Tag: "BEGIN"}

	case "COMMIT", "END":
		if sess.TxState != TxInTx {
			return PGQueryResult{Tag: "COMMIT", NoticeMsg: "there is no transaction in progress"}
		}
		if !dryRun && sess.txSnap != nil {
			e.mu.Lock()
			e.dbs = sess.txSnap
			e.mu.Unlock()
		}
		sess.txSnap = nil
		sess.TxState = TxIdle
		return PGQueryResult{Tag: "COMMIT"}

	case "ROLLBACK", "ABORT":
		if sess.TxState != TxInTx {
			return PGQueryResult{Tag: "ROLLBACK", NoticeMsg: "there is no transaction in progress"}
		}
		sess.txSnap = nil
		sess.TxState = TxIdle
		return PGQueryResult{Tag: "ROLLBACK"}

	case "SET":
		return e.execSet(sess, stmt)

	case "SHOW":
		return e.execShow(sess, stmt)

	case "SELECT":
		if sess.txSnap != nil {
			return e.execSelect(sess.txSnap, sess, stmt)
		}
		e.mu.RLock()
		res := e.execSelect(e.dbs, sess, stmt)
		e.mu.RUnlock()
		return res

	case "INSERT":
		return e.execWrite(sess, dryRun, func(dbs map[string]map[string]*pgTable) PGQueryResult {
			return e.execInsert(dbs, sess, stmt)
		})

	case "UPDATE":
		return e.execWrite(sess, dryRun, func(dbs map[string]map[string]*pgTable) PGQueryResult {
			return e.execUpdate(dbs, sess, stmt)
		})

	case "DELETE":
		return e.execWrite(sess, dryRun, func(dbs map[string]map[string]*pgTable) PGQueryResult {
			return e.execDelete(dbs, sess, stmt)
		})

	case "CREATE":
		return e.execWrite(sess, dryRun, func(dbs map[string]map[string]*pgTable) PGQueryResult {
			return e.execCreateTable(dbs, sess, stmt)
		})

	case "DROP":
		return e.execWrite(sess, dryRun, func(dbs map[string]map[string]*pgTable) PGQueryResult {
			return e.execDropTable(dbs, sess, stmt)
		})

	default:
		return PGQueryResult{
			SQLState: "42601",
			ErrMsg:   fmt.Sprintf("syntax error at or near %q", firstToken(stmt)),
		}
	}
}

func firstToken(s string) string {
	f := strings.Fields(s)
	if len(f) == 0 {
		return ""
	}
	return f[0]
}

func (e *sqlEngine) execWrite(sess *SessionSQLState, dryRun bool, fn func(dbs map[string]map[string]*pgTable) PGQueryResult) PGQueryResult {
	if sess.txSnap != nil {
		return fn(sess.txSnap)
	}
	if dryRun {
		e.mu.RLock()
		cp := cloneDBs(e.dbs)
		e.mu.RUnlock()
		return fn(cp)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return fn(e.dbs)
}

var setRe = regexp.MustCompile(`(?is)^SET\s+(?:SESSION\s+|LOCAL\s+)?([a-zA-Z_][a-zA-Z0-9_\.]*)\s*(?:=|TO)\s*(.+)$`)

func (e *sqlEngine) execSet(sess *SessionSQLState, stmt string) PGQueryResult {
	m := setRe.FindStringSubmatch(stmt)
	if m == nil {
		return PGQueryResult{SQLState: "42601", ErrMsg: "syntax error in SET statement"}
	}
	key := strings.ToLower(strings.TrimSpace(m[1]))
	valRaw := strings.TrimSpace(m[2])
	val, _ := parseLiteral(valRaw)
	valStr := formatPGText(val, OIDText)
	if strings.EqualFold(valRaw, "DEFAULT") {
		valStr = "default"
	}
	// Normalize common PostgreSQL GUC casing.
	paramKey := key
	switch key {
	case "timezone":
		paramKey = "TimeZone"
	case "datestyle":
		paramKey = "DateStyle"
	case "intervalstyle":
		paramKey = "IntervalStyle"
	case "client_encoding":
		valStr = strings.ToUpper(valStr)
		if valStr == "UNICODE" {
			valStr = "UTF8"
		}
	}
	sess.Params[paramKey] = valStr
	return PGQueryResult{
		Tag:         "SET",
		ParamChange: map[string]string{paramKey: valStr},
	}
}

func (e *sqlEngine) execShow(sess *SessionSQLState, stmt string) PGQueryResult {
	arg := strings.TrimSpace(stmt[len("SHOW"):])
	arg = strings.Trim(unquoteIdent(arg), " ")
	low := strings.ToLower(arg)
	if low == "all" {
		cols := []ColumnDesc{makeCol("name", 0, 1, OIDText), makeCol("setting", 0, 2, OIDText)}
		var keys []string
		for k := range sess.Params {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var rows [][]any
		for _, k := range keys {
			rows = append(rows, []any{k, sess.Params[k]})
		}
		return PGQueryResult{Columns: cols, Rows: rows, Tag: "SHOW", RowsCount: int64(len(rows))}
	}
	val, ok := sess.Params[arg]
	if !ok {
		for k, v := range sess.Params {
			if strings.EqualFold(k, arg) {
				val = v
				ok = true
				break
			}
		}
	}
	if !ok {
		switch low {
		case "server_version":
			val = e.version
		case "server_encoding":
			val = "UTF8"
		case "client_encoding":
			val = "UTF8"
		case "timezone":
			val = "UTC"
		case "standard_conforming_strings":
			val = "on"
		case "transaction_isolation":
			val = "read committed"
		case "max_connections":
			val = "100"
		default:
			return PGQueryResult{
				SQLState: "42704",
				ErrMsg:   fmt.Sprintf("unrecognized configuration parameter %q", arg),
			}
		}
	}
	colName := low
	if colName == "" {
		colName = "setting"
	}
	return PGQueryResult{
		Columns:   []ColumnDesc{makeCol(colName, 0, 1, OIDText)},
		Rows:      [][]any{{val}},
		Tag:       "SHOW",
		RowsCount: 1,
	}
}

// --- SELECT ---

var clauseRe = map[string]*regexp.Regexp{
	"FROM":     regexp.MustCompile(`(?i)\bFROM\b`),
	"WHERE":    regexp.MustCompile(`(?i)\bWHERE\b`),
	"ORDER BY": regexp.MustCompile(`(?i)\bORDER\s+BY\b`),
	"LIMIT":    regexp.MustCompile(`(?i)\bLIMIT\b`),
	"OFFSET":   regexp.MustCompile(`(?i)\bOFFSET\b`),
}

func findTopLevelKeyword(s string, re *regexp.Regexp) (start, end int, found bool) {
	depth := 0
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\'' && !inDouble {
			if inSingle && i+1 < len(s) && s[i+1] == '\'' {
				i++
				continue
			}
			inSingle = !inSingle
		} else if ch == '"' && !inSingle {
			inDouble = !inDouble
		} else if !inSingle && !inDouble {
			if ch == '(' {
				depth++
			} else if ch == ')' && depth > 0 {
				depth--
			} else if depth == 0 {
				loc := re.FindStringIndex(s[i:])
				if loc != nil && loc[0] == 0 {
					return i, i + loc[1], true
				}
			}
		}
	}
	return -1, -1, false
}

func (e *sqlEngine) evalScalarExpr(expr string, sess *SessionSQLState) (val any, name string, oid uint32, ok bool) {
	expr = strings.TrimSpace(expr)
	alias := ""
	if idx := findAliasAS(expr); idx >= 0 {
		alias = unquoteIdent(strings.TrimSpace(expr[idx+4:]))
		expr = strings.TrimSpace(expr[:idx])
	}
	clean := strings.TrimSpace(stripTypeCasts(expr))
	low := strings.ToLower(clean)

	switch {
	case low == "version()":
		val, oid, name = "PostgreSQL "+e.version+" on ProtoSim (pure Go)", OIDText, "version"
	case low == "current_database()":
		val, oid, name = sess.Database, OIDText, "current_database"
	case low == "current_user", low == "session_user", low == "user":
		val, oid, name = sess.User, OIDText, "current_user"
	case low == "current_schema()", low == "current_schema":
		val, oid, name = "public", OIDText, "current_schema"
	case low == "pg_backend_pid()":
		val, oid, name = int64(sess.PID), OIDInt4, "pg_backend_pid"
	case low == "now()", low == "current_timestamp", low == "transaction_timestamp()", low == "statement_timestamp()":
		val, oid, name = time.Now().UTC().Format("2006-01-02 15:04:05+00"), OIDTimestampTZ, "now"
	case strings.HasPrefix(low, "current_setting(") && strings.HasSuffix(low, ")"):
		inner := strings.TrimSpace(clean[len("current_setting(") : len(clean)-1])
		k, _ := parseLiteral(inner)
		ks := formatPGText(k, OIDText)
		v := sess.Params[ks]
		if v == "" {
			for pk, pv := range sess.Params {
				if strings.EqualFold(pk, ks) {
					v = pv
					break
				}
			}
		}
		val, oid, name = v, OIDText, "current_setting"
	default:
		val, oid = parseLiteral(clean)
		name = "?column?"
	}
	if alias != "" {
		name = alias
	}
	return val, name, oid, true
}

func findAliasAS(expr string) int {
	depth := 0
	inSingle := false
	inDouble := false
	last := -1
	for i := 0; i < len(expr)-3; i++ {
		ch := expr[i]
		if ch == '\'' && !inDouble {
			if inSingle && i+1 < len(expr) && expr[i+1] == '\'' {
				i++
				continue
			}
			inSingle = !inSingle
		} else if ch == '"' && !inSingle {
			inDouble = !inDouble
		} else if !inSingle && !inDouble {
			if ch == '(' {
				depth++
			} else if ch == ')' && depth > 0 {
				depth--
			} else if depth == 0 && (ch == ' ' || ch == '\t') && strings.EqualFold(expr[i+1:i+3], "AS") && i+3 < len(expr) && (expr[i+3] == ' ' || expr[i+3] == '\t') {
				last = i
			}
		}
	}
	return last
}

func (e *sqlEngine) execSelect(dbs map[string]map[string]*pgTable, sess *SessionSQLState, stmt string) PGQueryResult {
	body := strings.TrimSpace(stmt[len("SELECT"):])
	if body == "" {
		return PGQueryResult{SQLState: "42601", ErrMsg: "syntax error at end of input"}
	}

	fromPos, fromEnd, hasFrom := findTopLevelKeyword(body, clauseRe["FROM"])
	if !hasFrom {
		exprs := splitTopLevel(body, ',')
		cols := make([]ColumnDesc, 0, len(exprs))
		row := make([]any, 0, len(exprs))
		for i, ex := range exprs {
			val, name, oid, _ := e.evalScalarExpr(ex, sess)
			cols = append(cols, makeCol(name, 0, int16(i+1), oid))
			row = append(row, val)
		}
		return PGQueryResult{
			Columns:   cols,
			Rows:      [][]any{row},
			Tag:       "SELECT 1",
			RowsCount: 1,
		}
	}

	selectList := strings.TrimSpace(body[:fromPos])
	rest := strings.TrimSpace(body[fromEnd:])

	// Extract optional WHERE, ORDER BY, LIMIT, OFFSET in positional order.
	whereClause := ""
	orderClause := ""
	limitVal := -1
	offsetVal := 0

	type kwHit struct {
		name  string
		start int
		end   int
	}
	var hits []kwHit
	for _, nm := range []string{"WHERE", "ORDER BY", "LIMIT", "OFFSET"} {
		s, en, ok := findTopLevelKeyword(rest, clauseRe[nm])
		if ok {
			hits = append(hits, kwHit{name: nm, start: s, end: en})
		}
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].start < hits[j].start })

	tableRaw := rest
	if len(hits) > 0 {
		tableRaw = strings.TrimSpace(rest[:hits[0].start])
	}
	// Strip optional table alias ("FROM devices d").
	tblFields := strings.Fields(tableRaw)
	if len(tblFields) == 0 {
		return PGQueryResult{SQLState: "42601", ErrMsg: "missing table name in FROM clause"}
	}
	schema, tblName := normalizeTableRef(tblFields[0])

	for i, h := range hits {
		next := len(rest)
		if i+1 < len(hits) {
			next = hits[i+1].start
		}
		val := strings.TrimSpace(rest[h.end:next])
		switch h.name {
		case "WHERE":
			whereClause = val
		case "ORDER BY":
			orderClause = val
		case "LIMIT":
			if !strings.EqualFold(val, "ALL") {
				n, err := strconv.Atoi(strings.Fields(val)[0])
				if err != nil || n < 0 {
					return PGQueryResult{SQLState: "2201W", ErrMsg: fmt.Sprintf("invalid LIMIT value %q", val)}
				}
				limitVal = n
			}
		case "OFFSET":
			n, err := strconv.Atoi(strings.Fields(val)[0])
			if err != nil || n < 0 {
				return PGQueryResult{SQLState: "2201X", ErrMsg: fmt.Sprintf("invalid OFFSET value %q", val)}
			}
			offsetVal = n
		}
	}

	tbl, ok := e.resolveTable(dbs, sess.Database, schema, tblName)
	if !ok {
		return PGQueryResult{
			SQLState: "42P01",
			ErrMsg:   fmt.Sprintf("relation %q does not exist", tblFields[0]),
		}
	}

	// Filter rows with WHERE.
	filtered := make([][]any, 0, len(tbl.Rows))
	for _, r := range tbl.Rows {
		if whereClause == "" || evalWhere(tbl, r, whereClause) {
			filtered = append(filtered, r)
		}
	}

	// Check for COUNT(*) / COUNT(col) aggregate.
	selExprs := splitTopLevel(selectList, ',')
	if len(selExprs) == 1 && isCountExpr(selExprs[0]) {
		alias, arg := parseCountExpr(selExprs[0])
		var cnt int64
		if arg == "*" || arg == "1" {
			cnt = int64(len(filtered))
		} else {
			colIdx := findColIndex(tbl, unquoteIdent(arg))
			if colIdx < 0 {
				return PGQueryResult{SQLState: "42703", ErrMsg: fmt.Sprintf("column %q does not exist", arg)}
			}
			for _, r := range filtered {
				if colIdx < len(r) && r[colIdx] != nil {
					cnt++
				}
			}
		}
		return PGQueryResult{
			Columns:   []ColumnDesc{makeCol(alias, 0, 1, OIDInt8)},
			Rows:      [][]any{{cnt}},
			Tag:       "SELECT 1",
			RowsCount: 1,
		}
	}

	// Sort with ORDER BY.
	if orderClause != "" {
		orderParts := splitTopLevel(orderClause, ',')
		type sortSpec struct {
			idx  int
			desc bool
		}
		var specs []sortSpec
		for _, p := range orderParts {
			fs := strings.Fields(p)
			if len(fs) == 0 {
				continue
			}
			_, colRef := normalizeTableRef(fs[0])
			idx := findColIndex(tbl, colRef)
			if idx < 0 {
				return PGQueryResult{SQLState: "42703", ErrMsg: fmt.Sprintf("column %q does not exist", fs[0])}
			}
			desc := false
			for _, f := range fs[1:] {
				if strings.EqualFold(f, "DESC") {
					desc = true
				}
			}
			specs = append(specs, sortSpec{idx: idx, desc: desc})
		}
		if len(specs) > 0 {
			sort.SliceStable(filtered, func(i, j int) bool {
				for _, sp := range specs {
					var a, b any
					if sp.idx < len(filtered[i]) {
						a = filtered[i][sp.idx]
					}
					if sp.idx < len(filtered[j]) {
						b = filtered[j][sp.idx]
					}
					cmp := compareValues(a, b)
					if cmp == 0 {
						continue
					}
					if sp.desc {
						return cmp > 0
					}
					return cmp < 0
				}
				return false
			})
		}
	}

	// Apply OFFSET and LIMIT.
	if offsetVal > len(filtered) {
		filtered = nil
	} else if offsetVal > 0 {
		filtered = filtered[offsetVal:]
	}
	if limitVal >= 0 && limitVal < len(filtered) {
		filtered = filtered[:limitVal]
	}

	// Project columns.
	type projItem struct {
		colIdx int // -1 for literal/func
		col    ColumnDesc
		expr   string
	}
	var proj []projItem
	for _, ex := range selExprs {
		ex = strings.TrimSpace(ex)
		if ex == "*" || strings.HasSuffix(ex, ".*") {
			for i, c := range tbl.Columns {
				proj = append(proj, projItem{colIdx: i, col: c})
			}
			continue
		}
		alias := ""
		rawEx := ex
		if idx := findAliasAS(ex); idx >= 0 {
			alias = unquoteIdent(strings.TrimSpace(ex[idx+4:]))
			rawEx = strings.TrimSpace(ex[:idx])
		}
		_, colRef := normalizeTableRef(rawEx)
		if idx := findColIndex(tbl, colRef); idx >= 0 {
			c := tbl.Columns[idx]
			if alias != "" {
				c.Name = alias
			}
			proj = append(proj, projItem{colIdx: idx, col: c})
			continue
		}
		// Fallback scalar expression (e.g. SELECT 1, name FROM devices).
		_, nm, oid, _ := e.evalScalarExpr(ex, sess)
		if alias != "" {
			nm = alias
		}
		proj = append(proj, projItem{colIdx: -1, col: makeCol(nm, 0, 0, oid), expr: ex})
	}

	outCols := make([]ColumnDesc, len(proj))
	for i, p := range proj {
		outCols[i] = p.col
	}
	outRows := make([][]any, len(filtered))
	for ri, r := range filtered {
		row := make([]any, len(proj))
		for ci, p := range proj {
			if p.colIdx >= 0 && p.colIdx < len(r) {
				row[ci] = r[p.colIdx]
			} else if p.colIdx == -1 {
				v, _, _, _ := e.evalScalarExpr(p.expr, sess)
				row[ci] = v
			}
		}
		outRows[ri] = row
	}
	return PGQueryResult{
		Columns:   outCols,
		Rows:      outRows,
		Tag:       fmt.Sprintf("SELECT %d", len(outRows)),
		RowsCount: int64(len(outRows)),
	}
}

var countRe = regexp.MustCompile(`(?is)^COUNT\s*\(\s*([^)]+)\s*\)(?:\s+AS\s+("[^"]+"|[a-zA-Z_][a-zA-Z0-9_]*))?$`)

func isCountExpr(ex string) bool {
	return countRe.MatchString(strings.TrimSpace(ex))
}

func parseCountExpr(ex string) (alias, arg string) {
	m := countRe.FindStringSubmatch(strings.TrimSpace(ex))
	if m == nil {
		return "count", "*"
	}
	arg = strings.TrimSpace(m[1])
	alias = "count"
	if m[2] != "" {
		alias = unquoteIdent(m[2])
	}
	return alias, arg
}

func findColIndex(tbl *pgTable, name string) int {
	for i, c := range tbl.Columns {
		if strings.EqualFold(c.Name, name) {
			return i
		}
	}
	return -1
}

// --- WHERE evaluation ---

func evalWhere(tbl *pgTable, row []any, cond string) bool {
	cond = strings.TrimSpace(cond)
	for len(cond) >= 2 && cond[0] == '(' && cond[len(cond)-1] == ')' && balancedOuterParens(cond) {
		cond = strings.TrimSpace(cond[1 : len(cond)-1])
	}
	if cond == "" {
		return true
	}
	orParts := splitBoolOp(cond, "OR")
	if len(orParts) > 1 {
		for _, p := range orParts {
			if evalWhere(tbl, row, p) {
				return true
			}
		}
		return false
	}
	andParts := splitBoolOp(cond, "AND")
	if len(andParts) > 1 {
		for _, p := range andParts {
			if !evalWhere(tbl, row, p) {
				return false
			}
		}
		return true
	}
	if strings.HasPrefix(strings.ToUpper(cond), "NOT ") {
		return !evalWhere(tbl, row, cond[4:])
	}

	// IS NOT NULL / IS NULL
	isNotNullRe := regexp.MustCompile(`(?is)^(.+?)\s+IS\s+NOT\s+NULL$`)
	if m := isNotNullRe.FindStringSubmatch(cond); m != nil {
		v := evalOperand(tbl, row, m[1])
		return v != nil
	}
	isNullRe := regexp.MustCompile(`(?is)^(.+?)\s+IS\s+NULL$`)
	if m := isNullRe.FindStringSubmatch(cond); m != nil {
		v := evalOperand(tbl, row, m[1])
		return v == nil
	}

	// IN (...)
	inRe := regexp.MustCompile(`(?is)^(.+?)\s+IN\s*\((.+)\)$`)
	if m := inRe.FindStringSubmatch(cond); m != nil {
		lhs := evalOperand(tbl, row, m[1])
		for _, item := range splitTopLevel(m[2], ',') {
			rhs, _ := parseLiteral(item)
			if compareValues(lhs, rhs) == 0 {
				return true
			}
		}
		return false
	}

	// ILIKE / LIKE
	likeRe := regexp.MustCompile(`(?is)^(.+?)\s+(I?LIKE)\s+(.+)$`)
	if m := likeRe.FindStringSubmatch(cond); m != nil {
		lhs := evalOperand(tbl, row, m[1])
		rhs := evalOperand(tbl, row, m[3])
		if lhs == nil || rhs == nil {
			return false
		}
		return matchLike(fmt.Sprint(lhs), fmt.Sprint(rhs), strings.EqualFold(m[2], "ILIKE"))
	}

	// Binary comparison operators.
	for _, op := range []string{"!=", "<>", "<=", ">=", "=", "<", ">"} {
		idx := findOperatorOutsideQuotes(cond, op)
		if idx > 0 {
			lhs := evalOperand(tbl, row, cond[:idx])
			rhs := evalOperand(tbl, row, cond[idx+len(op):])
			if lhs == nil || rhs == nil {
				return false
			}
			cmp := compareValues(lhs, rhs)
			switch op {
			case "=":
				return cmp == 0
			case "!=", "<>":
				return cmp != 0
			case "<":
				return cmp < 0
			case "<=":
				return cmp <= 0
			case ">":
				return cmp > 0
			case ">=":
				return cmp >= 0
			}
		}
	}
	v := evalOperand(tbl, row, cond)
	return toBool(v)
}

func balancedOuterParens(s string) bool {
	depth := 0
	inSingle := false
	for i := 0; i < len(s); i++ {
		if s[i] == '\'' {
			inSingle = !inSingle
		} else if !inSingle {
			if s[i] == '(' {
				depth++
			} else if s[i] == ')' {
				depth--
				if depth == 0 && i < len(s)-1 {
					return false
				}
			}
		}
	}
	return depth == 0
}

func splitBoolOp(s, op string) []string {
	var out []string
	depth := 0
	inSingle := false
	inDouble := false
	start := 0
	opLen := len(op)
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\'' && !inDouble {
			if inSingle && i+1 < len(s) && s[i+1] == '\'' {
				i++
				continue
			}
			inSingle = !inSingle
		} else if ch == '"' && !inSingle {
			inDouble = !inDouble
		} else if !inSingle && !inDouble {
			if ch == '(' {
				depth++
			} else if ch == ')' && depth > 0 {
				depth--
			} else if depth == 0 && i+opLen <= len(s) && strings.EqualFold(s[i:i+opLen], op) {
				beforeOK := i == 0 || s[i-1] == ' ' || s[i-1] == '\t' || s[i-1] == ')'
				afterOK := i+opLen == len(s) || s[i+opLen] == ' ' || s[i+opLen] == '\t' || s[i+opLen] == '('
				if beforeOK && afterOK {
					out = append(out, strings.TrimSpace(s[start:i]))
					start = i + opLen
					i += opLen - 1
				}
			}
		}
	}
	out = append(out, strings.TrimSpace(s[start:]))
	return out
}

func findOperatorOutsideQuotes(s, op string) int {
	depth := 0
	inSingle := false
	inDouble := false
	for i := 0; i <= len(s)-len(op); i++ {
		ch := s[i]
		if ch == '\'' && !inDouble {
			if inSingle && i+1 < len(s) && s[i+1] == '\'' {
				i++
				continue
			}
			inSingle = !inSingle
		} else if ch == '"' && !inSingle {
			inDouble = !inDouble
		} else if !inSingle && !inDouble && depth == 0 && s[i:i+len(op)] == op {
			if op == "=" && i > 0 && (s[i-1] == '!' || s[i-1] == '<' || s[i-1] == '>') {
				continue
			}
			return i
		} else if !inSingle && !inDouble {
			if ch == '(' {
				depth++
			} else if ch == ')' && depth > 0 {
				depth--
			}
		}
	}
	return -1
}

func evalOperand(tbl *pgTable, row []any, expr string) any {
	s := strings.TrimSpace(stripTypeCasts(expr))
	if s == "" || strings.EqualFold(s, "NULL") {
		return nil
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
	}
	_, colRef := normalizeTableRef(s)
	if idx := findColIndex(tbl, colRef); idx >= 0 && idx < len(row) {
		return row[idx]
	}
	v, _ := parseLiteral(s)
	return v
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
	if ab, okA := a.(bool); okA {
		bb := toBool(b)
		if ab == bb {
			return 0
		}
		if !ab && bb {
			return -1
		}
		return 1
	}
	af, errA := strconv.ParseFloat(fmt.Sprint(a), 64)
	bf, errB := strconv.ParseFloat(fmt.Sprint(b), 64)
	if errA == nil && errB == nil {
		if af < bf {
			return -1
		}
		if af > bf {
			return 1
		}
		return 0
	}
	as, bs := fmt.Sprint(a), fmt.Sprint(b)
	return strings.Compare(as, bs)
}

func matchLike(val, pattern string, caseInsensitive bool) bool {
	if caseInsensitive {
		val = strings.ToLower(val)
		pattern = strings.ToLower(pattern)
	}
	var re strings.Builder
	re.WriteString("^")
	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '%':
			re.WriteString(".*")
		case '_':
			re.WriteString(".")
		default:
			re.WriteString(regexp.QuoteMeta(string(pattern[i])))
		}
	}
	re.WriteString("$")
	ok, _ := regexp.MatchString("(?s)"+re.String(), val)
	return ok
}

// --- DML & DDL ---

var insertRe = regexp.MustCompile(`(?is)^INSERT\s+INTO\s+([^\s(]+)\s*(?:\(([^)]*)\))?\s*VALUES\s*(.+)$`)

func (e *sqlEngine) execInsert(dbs map[string]map[string]*pgTable, sess *SessionSQLState, stmt string) PGQueryResult {
	m := insertRe.FindStringSubmatch(stmt)
	if m == nil {
		return PGQueryResult{SQLState: "42601", ErrMsg: "syntax error in INSERT statement"}
	}
	_, tblName := normalizeTableRef(m[1])
	tbls := dbs[strings.ToLower(sess.Database)]
	if tbls == nil {
		return PGQueryResult{SQLState: "3D000", ErrMsg: fmt.Sprintf("database %q does not exist", sess.Database)}
	}
	tbl := tbls[tblName]
	if tbl == nil {
		return PGQueryResult{SQLState: "42P01", ErrMsg: fmt.Sprintf("relation %q does not exist", m[1])}
	}
	var colIdxs []int
	if strings.TrimSpace(m[2]) != "" {
		for _, cn := range splitTopLevel(m[2], ',') {
			idx := findColIndex(tbl, unquoteIdent(cn))
			if idx < 0 {
				return PGQueryResult{SQLState: "42703", ErrMsg: fmt.Sprintf("column %q of relation %q does not exist", cn, tbl.Name)}
			}
			colIdxs = append(colIdxs, idx)
		}
	} else {
		for i := range tbl.Columns {
			colIdxs = append(colIdxs, i)
		}
	}
	tuples := extractValueTuples(m[3])
	if len(tuples) == 0 {
		return PGQueryResult{SQLState: "42601", ErrMsg: "missing VALUES tuple"}
	}
	inserted := int64(0)
	for _, tup := range tuples {
		vals := splitTopLevel(tup, ',')
		if len(vals) != len(colIdxs) {
			return PGQueryResult{SQLState: "42601", ErrMsg: "INSERT has mismatched expressions and target columns"}
		}
		row := make([]any, len(tbl.Columns))
		for i, rawVal := range vals {
			idx := colIdxs[i]
			v, _ := parseLiteral(rawVal)
			row[idx] = coerceForOID(v, tbl.Columns[idx].TypeOID)
		}
		tbl.Rows = append(tbl.Rows, row)
		inserted++
	}
	return PGQueryResult{Tag: fmt.Sprintf("INSERT 0 %d", inserted), RowsCount: inserted}
}

func extractValueTuples(s string) []string {
	var out []string
	depth := 0
	inSingle := false
	start := -1
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\'' {
			if inSingle && i+1 < len(s) && s[i+1] == '\'' {
				i++
				continue
			}
			inSingle = !inSingle
		} else if !inSingle {
			if ch == '(' {
				if depth == 0 {
					start = i + 1
				}
				depth++
			} else if ch == ')' && depth > 0 {
				depth--
				if depth == 0 && start >= 0 {
					out = append(out, s[start:i])
					start = -1
				}
			}
		}
	}
	return out
}

var updateRe = regexp.MustCompile(`(?is)^UPDATE\s+([^\s]+)\s+SET\s+(.+)$`)

func (e *sqlEngine) execUpdate(dbs map[string]map[string]*pgTable, sess *SessionSQLState, stmt string) PGQueryResult {
	m := updateRe.FindStringSubmatch(stmt)
	if m == nil {
		return PGQueryResult{SQLState: "42601", ErrMsg: "syntax error in UPDATE statement"}
	}
	_, tblName := normalizeTableRef(m[1])
	tbl := dbs[strings.ToLower(sess.Database)][tblName]
	if tbl == nil {
		return PGQueryResult{SQLState: "42P01", ErrMsg: fmt.Sprintf("relation %q does not exist", m[1])}
	}
	rest := m[2]
	whereClause := ""
	if ws, we, ok := findTopLevelKeyword(rest, clauseRe["WHERE"]); ok {
		whereClause = strings.TrimSpace(rest[we:])
		rest = strings.TrimSpace(rest[:ws])
	}
	type assign struct {
		idx int
		val any
	}
	var assigns []assign
	for _, part := range splitTopLevel(rest, ',') {
		eq := findOperatorOutsideQuotes(part, "=")
		if eq <= 0 {
			return PGQueryResult{SQLState: "42601", ErrMsg: fmt.Sprintf("invalid SET assignment %q", part)}
		}
		cn := unquoteIdent(part[:eq])
		idx := findColIndex(tbl, cn)
		if idx < 0 {
			return PGQueryResult{SQLState: "42703", ErrMsg: fmt.Sprintf("column %q of relation %q does not exist", cn, tbl.Name)}
		}
		v, _ := parseLiteral(part[eq+1:])
		assigns = append(assigns, assign{idx: idx, val: coerceForOID(v, tbl.Columns[idx].TypeOID)})
	}
	var updated int64
	for _, r := range tbl.Rows {
		if whereClause == "" || evalWhere(tbl, r, whereClause) {
			for _, a := range assigns {
				r[a.idx] = a.val
			}
			updated++
		}
	}
	return PGQueryResult{Tag: fmt.Sprintf("UPDATE %d", updated), RowsCount: updated}
}

var deleteRe = regexp.MustCompile(`(?is)^DELETE\s+FROM\s+([^\s]+)(?:\s+WHERE\s+(.+))?$`)

func (e *sqlEngine) execDelete(dbs map[string]map[string]*pgTable, sess *SessionSQLState, stmt string) PGQueryResult {
	m := deleteRe.FindStringSubmatch(stmt)
	if m == nil {
		return PGQueryResult{SQLState: "42601", ErrMsg: "syntax error in DELETE statement"}
	}
	_, tblName := normalizeTableRef(m[1])
	tbl := dbs[strings.ToLower(sess.Database)][tblName]
	if tbl == nil {
		return PGQueryResult{SQLState: "42P01", ErrMsg: fmt.Sprintf("relation %q does not exist", m[1])}
	}
	whereClause := strings.TrimSpace(m[2])
	var kept [][]any
	var deleted int64
	for _, r := range tbl.Rows {
		if whereClause == "" || evalWhere(tbl, r, whereClause) {
			deleted++
		} else {
			kept = append(kept, r)
		}
	}
	tbl.Rows = kept
	return PGQueryResult{Tag: fmt.Sprintf("DELETE %d", deleted), RowsCount: deleted}
}

var createTableRe = regexp.MustCompile(`(?is)^CREATE\s+TABLE\s+(IF\s+NOT\s+EXISTS\s+)?([^\s(]+)\s*\((.+)\)$`)

func (e *sqlEngine) execCreateTable(dbs map[string]map[string]*pgTable, sess *SessionSQLState, stmt string) PGQueryResult {
	m := createTableRe.FindStringSubmatch(stmt)
	if m == nil {
		return PGQueryResult{SQLState: "42601", ErrMsg: "syntax error in CREATE TABLE statement"}
	}
	ifNotExists := strings.TrimSpace(m[1]) != ""
	_, tblName := normalizeTableRef(m[2])
	dbKey := strings.ToLower(sess.Database)
	tbls := dbs[dbKey]
	if tbls == nil {
		tbls = make(map[string]*pgTable)
		dbs[dbKey] = tbls
	}
	if _, exists := tbls[tblName]; exists {
		if ifNotExists {
			return PGQueryResult{Tag: "CREATE TABLE", NoticeMsg: fmt.Sprintf("relation %q already exists, skipping", tblName)}
		}
		return PGQueryResult{SQLState: "42P07", ErrMsg: fmt.Sprintf("relation %q already exists", tblName)}
	}
	defs := splitTopLevel(m[3], ',')
	e.nextOID++
	tOID := e.nextOID
	var cols []ColumnDesc
	var types []string
	for i, d := range defs {
		fs := strings.Fields(d)
		if len(fs) < 2 {
			continue
		}
		firstUp := strings.ToUpper(fs[0])
		if firstUp == "PRIMARY" || firstUp == "UNIQUE" || firstUp == "CONSTRAINT" || firstUp == "FOREIGN" || firstUp == "CHECK" {
			continue
		}
		colName := unquoteIdent(fs[0])
		oid, typName := sqlTypeToOID(fs[1])
		cols = append(cols, makeCol(colName, tOID, int16(i+1), oid))
		types = append(types, typName)
	}
	if len(cols) == 0 {
		return PGQueryResult{SQLState: "42601", ErrMsg: "CREATE TABLE requires at least one column"}
	}
	tbls[tblName] = &pgTable{
		Name:    tblName,
		OID:     tOID,
		Columns: cols,
		Types:   types,
	}
	return PGQueryResult{Tag: "CREATE TABLE"}
}

var dropTableRe = regexp.MustCompile(`(?is)^DROP\s+TABLE\s+(IF\s+EXISTS\s+)?([^\s]+)$`)

func (e *sqlEngine) execDropTable(dbs map[string]map[string]*pgTable, sess *SessionSQLState, stmt string) PGQueryResult {
	m := dropTableRe.FindStringSubmatch(stmt)
	if m == nil {
		return PGQueryResult{SQLState: "42601", ErrMsg: "syntax error in DROP TABLE statement"}
	}
	ifExists := strings.TrimSpace(m[1]) != ""
	_, tblName := normalizeTableRef(m[2])
	tbls := dbs[strings.ToLower(sess.Database)]
	if tbls == nil || tbls[tblName] == nil {
		if ifExists {
			return PGQueryResult{Tag: "DROP TABLE", NoticeMsg: fmt.Sprintf("table %q does not exist, skipping", tblName)}
		}
		return PGQueryResult{SQLState: "42P01", ErrMsg: fmt.Sprintf("table %q does not exist", tblName)}
	}
	delete(tbls, tblName)
	return PGQueryResult{Tag: "DROP TABLE"}
}
