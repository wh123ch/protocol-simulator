package sqlserver

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SQLResult holds either a tabular result set, rows-affected count, DB switch, or SQL error.
type SQLResult struct {
	Columns      []ColumnMeta `json:"-"`
	ColumnNames  []string     `json:"columns"`
	ColumnTypes  []string     `json:"columnTypes"`
	RawRows      [][]any      `json:"-"`
	Rows         [][]string   `json:"rows"`
	RowsAffected uint64       `json:"rowsAffected"`
	CurCmd       uint16       `json:"curCmd"`
	DBChanged    string       `json:"dbChanged,omitempty"`
	InfoMsg      string       `json:"infoMsg,omitempty"`
	ErrorNum     int32        `json:"errorNum,omitempty"`
	ErrorClass   uint8        `json:"errorClass,omitempty"`
	ErrorMsg     string       `json:"error,omitempty"`
}

// TableInfo summarizes a table in the built-in memory SQL engine for UI display.
type TableInfo struct {
	Database string   `json:"database"`
	Name     string   `json:"name"`
	Columns  []string `json:"columns"`
	Types    []string `json:"types"`
	RowCount int      `json:"rowCount"`
}

// TableData returns full column names, types, and rows of a table.
type TableData struct {
	Database string     `json:"database"`
	Name     string     `json:"name"`
	Columns  []string   `json:"columns"`
	Types    []string   `json:"types"`
	Rows     [][]string `json:"rows"`
}

type sqlTable struct {
	Name    string
	Columns []ColumnMeta
	Types   []string // friendly SQL type labels
	Rows    [][]any
}

type sqlEngine struct {
	mu      sync.RWMutex
	version string
	dbs     map[string]map[string]*sqlTable // lowercase db -> lowercase table name -> table
}

func newSQLEngine(versionBanner string) *sqlEngine {
	if versionBanner == "" {
		versionBanner = "Microsoft SQL Server 2019 (ProtoSim MS-TDS 7.4 Simulator) - 15.0.4000.0"
	}
	e := &sqlEngine{version: versionBanner}
	e.Reset()
	return e
}

func colInt(name string) ColumnMeta {
	return ColumnMeta{Name: name, Flags: ColFlagNullable, TypeID: TypeIntN, MaxLen: 4}
}

func colBigInt(name string) ColumnMeta {
	return ColumnMeta{Name: name, Flags: ColFlagNullable, TypeID: TypeIntN, MaxLen: 8}
}

func colTinyInt(name string) ColumnMeta {
	return ColumnMeta{Name: name, Flags: ColFlagNullable, TypeID: TypeIntN, MaxLen: 1}
}

func colSmallInt(name string) ColumnMeta {
	return ColumnMeta{Name: name, Flags: ColFlagNullable, TypeID: TypeIntN, MaxLen: 2}
}

func colBit(name string) ColumnMeta {
	return ColumnMeta{Name: name, Flags: ColFlagNullable, TypeID: TypeBitN, MaxLen: 1}
}

func colFloat(name string) ColumnMeta {
	return ColumnMeta{Name: name, Flags: ColFlagNullable, TypeID: TypeFltN, MaxLen: 8}
}

func colDecimal(name string, prec, scale uint8) ColumnMeta {
	return ColumnMeta{Name: name, Flags: ColFlagNullable, TypeID: TypeDecimalN, MaxLen: 9, Precision: prec, Scale: scale}
}

func colNVarChar(name string, maxBytes uint16) ColumnMeta {
	return ColumnMeta{Name: name, Flags: ColFlagNullable, TypeID: TypeNVarChar, MaxLen: maxBytes, Collation: DefaultCollation}
}

func colVarChar(name string, maxBytes uint16) ColumnMeta {
	return ColumnMeta{Name: name, Flags: ColFlagNullable, TypeID: TypeBigVarChar, MaxLen: maxBytes, Collation: DefaultCollation}
}

func colGUID(name string) ColumnMeta {
	return ColumnMeta{Name: name, Flags: ColFlagNullable, TypeID: TypeGUID, MaxLen: 16}
}

func colDateTime(name string) ColumnMeta {
	return ColumnMeta{Name: name, Flags: ColFlagNullable, TypeID: TypeDateTimeN, MaxLen: 8}
}

// Reset restores pre-seeded master and demo databases with employees and sensors tables.
func (e *sqlEngine) Reset() {
	e.mu.Lock()
	defer e.mu.Unlock()
	baseTime := time.Date(2026, 1, 15, 9, 30, 0, 0, time.UTC)
	e.dbs = map[string]map[string]*sqlTable{
		"master": {
			"sim_info": {
				Name:    "sim_info",
				Columns: []ColumnMeta{colInt("id"), colNVarChar("item", 200), colNVarChar("val", 400)},
				Types:   []string{"INT", "NVARCHAR", "NVARCHAR"},
				Rows: [][]any{
					{int64(1), "protocol", "MS-TDS 7.4 (TCP 1433, plaintext)"},
					{int64(2), "encryption", "ENCRYPT_NOT_SUP (0x02)"},
				},
			},
		},
		"demo": {
			"employees": {
				Name: "employees",
				Columns: []ColumnMeta{
					colInt("id"),
					colNVarChar("name", 200),
					colVarChar("dept", 100),
					colDecimal("salary", 10, 2),
					colBit("active"),
					colGUID("emp_uid"),
					colDateTime("hired_at"),
				},
				Types: []string{"INT", "NVARCHAR", "VARCHAR", "DECIMAL(10,2)", "BIT", "UNIQUEIDENTIFIER", "DATETIME"},
				Rows: [][]any{
					{int64(1), "Alice", "R&D", "18500.50", true, "11111111-2222-3333-4444-555555555501", baseTime},
					{int64(2), "Bob", "Ops", "14200.00", true, "11111111-2222-3333-4444-555555555502", baseTime.Add(24 * time.Hour)},
					{int64(3), "Carol", "QA", "15800.75", false, "11111111-2222-3333-4444-555555555503", baseTime.Add(72 * time.Hour)},
					{int64(4), "张伟", "Platform", "21000.00", true, "11111111-2222-3333-4444-555555555504", baseTime.Add(120 * time.Hour)},
				},
			},
			"sensors": {
				Name: "sensors",
				Columns: []ColumnMeta{
					colInt("id"),
					colNVarChar("tag", 200),
					colFloat("temp"),
					colVarChar("status", 64),
					colBit("online"),
					colDateTime("recorded_at"),
				},
				Types: []string{"INT", "NVARCHAR", "FLOAT", "VARCHAR", "BIT", "DATETIME"},
				Rows: [][]any{
					{int64(1), "Boiler-T1", 68.5, "OK", true, baseTime},
					{int64(2), "Chiller-T2", 4.2, "OK", true, baseTime.Add(time.Minute)},
					{int64(3), "Pump-T3", 91.8, "WARN", false, baseTime.Add(2 * time.Minute)},
				},
			},
		},
	}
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
		for j := range t.Columns {
			if j < len(r) {
				sr[j] = formatTokenValue(r[j])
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

func stripIdentifierBrackets(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	return strings.TrimSpace(s)
}

func normalizeTableRef(raw, currentDB string) (db, name string) {
	parts := strings.Split(raw, ".")
	switch len(parts) {
	case 3:
		return strings.ToLower(stripIdentifierBrackets(parts[0])), strings.ToLower(stripIdentifierBrackets(parts[2]))
	case 2:
		first := strings.ToLower(stripIdentifierBrackets(parts[0]))
		second := strings.ToLower(stripIdentifierBrackets(parts[1]))
		if first == "dbo" || first == "sys" || first == "information_schema" {
			return strings.ToLower(currentDB), first + "." + second
		}
		return strings.ToLower(currentDB), second
	default:
		return strings.ToLower(currentDB), strings.ToLower(stripIdentifierBrackets(raw))
	}
}

func stripComments(sqlText string) string {
	lines := strings.Split(sqlText, "\n")
	for i, line := range lines {
		inStr := false
		for j := 0; j < len(line)-1; j++ {
			if line[j] == '\'' {
				inStr = !inStr
			} else if !inStr && line[j] == '-' && line[j+1] == '-' {
				lines[i] = line[:j]
				break
			}
		}
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}

var (
	reUseDB     = regexp.MustCompile(`(?is)^USE\s+([\[\]A-Za-z0-9_]+)$`)
	reCreateTbl = regexp.MustCompile(`(?is)^CREATE\s+TABLE\s+([\[\]\.A-Za-z0-9_]+)\s*\((.+)\)$`)
	reDropTbl   = regexp.MustCompile(`(?is)^DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?([\[\]\.A-Za-z0-9_]+)$`)
	reSelectFrm = regexp.MustCompile(`(?is)^SELECT\s+(?:TOP\s*\(?(\d+)\)?\s+)?(.+?)\s+FROM\s+([\[\]\.A-Za-z0-9_]+)(?:\s+WHERE\s+(.+?))?(?:\s+ORDER\s+BY\s+(.+?))?$`)
	reInsert    = regexp.MustCompile(`(?is)^INSERT\s+INTO\s+([\[\]\.A-Za-z0-9_]+)(?:\s*\(([^)]+)\))?\s*VALUES\s*(.+)$`)
	reUpdate    = regexp.MustCompile(`(?is)^UPDATE\s+([\[\]\.A-Za-z0-9_]+)\s+SET\s+(.+?)(?:\s+WHERE\s+(.+))?$`)
	reDelete    = regexp.MustCompile(`(?is)^DELETE\s+FROM\s+([\[\]\.A-Za-z0-9_]+)(?:\s+WHERE\s+(.+))?$`)
)

func (e *sqlEngine) Execute(currentDB string, spid uint16, sqlText string) SQLResult {
	q := strings.TrimSpace(strings.TrimSuffix(stripComments(sqlText), ";"))
	if q == "" {
		return SQLResult{ErrorNum: 102, ErrorClass: 15, ErrorMsg: "Empty SQL batch."}
	}
	if currentDB == "" {
		currentDB = "master"
	}
	curDB := strings.ToLower(currentDB)
	upper := strings.ToUpper(q)

	// No-op compatibility statements used by real TDS drivers (go-mssqldb / sqlcmd)
	if strings.HasPrefix(upper, "SET ") || strings.HasPrefix(upper, "BEGIN TRAN") ||
		upper == "COMMIT" || upper == "COMMIT TRAN" || upper == "COMMIT TRANSACTION" ||
		upper == "ROLLBACK" || upper == "ROLLBACK TRAN" || upper == "ROLLBACK TRANSACTION" {
		return SQLResult{CurCmd: CmdNone, RowsAffected: 0}
	}

	if m := reUseDB.FindStringSubmatch(q); m != nil {
		target := strings.ToLower(stripIdentifierBrackets(m[1]))
		e.mu.RLock()
		_, ok := e.dbs[target]
		e.mu.RUnlock()
		if !ok {
			return SQLResult{ErrorNum: 911, ErrorClass: 16, ErrorMsg: fmt.Sprintf("Database '%s' does not exist.", target)}
		}
		return SQLResult{
			CurCmd:    CmdNone,
			DBChanged: target,
			InfoMsg:   fmt.Sprintf("Changed database context to '%s'.", target),
		}
	}

	if m := reCreateTbl.FindStringSubmatch(q); m != nil {
		return e.execCreateTable(curDB, m[1], m[2])
	}
	if m := reDropTbl.FindStringSubmatch(q); m != nil {
		return e.execDropTable(curDB, m[1])
	}
	if m := reInsert.FindStringSubmatch(q); m != nil {
		return e.execInsert(curDB, m[1], m[2], m[3])
	}
	if m := reUpdate.FindStringSubmatch(q); m != nil {
		return e.execUpdate(curDB, m[1], m[2], m[3])
	}
	if m := reDelete.FindStringSubmatch(q); m != nil {
		return e.execDelete(curDB, m[1], m[2])
	}
	if m := reSelectFrm.FindStringSubmatch(q); m != nil {
		return e.execSelectFrom(curDB, m[1], m[2], m[3], m[4], m[5])
	}
	if strings.HasPrefix(upper, "SELECT ") {
		return e.execSelectNoFrom(curDB, spid, strings.TrimSpace(q[6:]))
	}
	return SQLResult{ErrorNum: 102, ErrorClass: 15, ErrorMsg: fmt.Sprintf("Incorrect syntax near '%s'.", firstToken(q))}
}

func firstToken(s string) string {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return s
	}
	return fields[0]
}

func mapSQLType(typeDecl string) (ColumnMeta, string) {
	u := strings.ToUpper(strings.TrimSpace(typeDecl))
	switch {
	case strings.HasPrefix(u, "BIGINT"):
		return colBigInt(""), "BIGINT"
	case strings.HasPrefix(u, "TINYINT"):
		return colTinyInt(""), "TINYINT"
	case strings.HasPrefix(u, "SMALLINT"):
		return colSmallInt(""), "SMALLINT"
	case strings.HasPrefix(u, "INT"):
		return colInt(""), "INT"
	case strings.HasPrefix(u, "BIT"):
		return colBit(""), "BIT"
	case strings.HasPrefix(u, "REAL"):
		return ColumnMeta{Flags: ColFlagNullable, TypeID: TypeFltN, MaxLen: 4}, "REAL"
	case strings.HasPrefix(u, "FLOAT"):
		return colFloat(""), "FLOAT"
	case strings.HasPrefix(u, "DECIMAL"), strings.HasPrefix(u, "NUMERIC"):
		prec, scale := uint8(18), uint8(2)
		if i := strings.IndexByte(u, '('); i >= 0 {
			if j := strings.IndexByte(u[i:], ')'); j > 0 {
				parts := strings.Split(u[i+1:i+j], ",")
				if len(parts) >= 1 {
					if p, err := strconv.Atoi(strings.TrimSpace(parts[0])); err == nil && p > 0 && p <= 38 {
						prec = uint8(p)
					}
				}
				if len(parts) >= 2 {
					if sc, err := strconv.Atoi(strings.TrimSpace(parts[1])); err == nil && sc >= 0 && sc <= int(prec) {
						scale = uint8(sc)
					}
				}
			}
		}
		return colDecimal("", prec, scale), fmt.Sprintf("DECIMAL(%d,%d)", prec, scale)
	case strings.HasPrefix(u, "UNIQUEIDENTIFIER"):
		return colGUID(""), "UNIQUEIDENTIFIER"
	case strings.HasPrefix(u, "DATETIME"), strings.HasPrefix(u, "DATE"):
		return colDateTime(""), "DATETIME"
	case strings.HasPrefix(u, "VARCHAR"), strings.HasPrefix(u, "CHAR"):
		return colVarChar("", 512), "VARCHAR"
	default:
		return colNVarChar("", 512), "NVARCHAR"
	}
}

func splitTopLevelCommas(s string) []string {
	var parts []string
	depth := 0
	inStr := false
	start := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\'' {
			if inStr && i+1 < len(s) && s[i+1] == '\'' {
				i++
				continue
			}
			inStr = !inStr
		} else if !inStr {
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

func (e *sqlEngine) execCreateTable(curDB, rawRef, colsExpr string) SQLResult {
	db, ref := normalizeTableRef(rawRef, curDB)
	name := strings.TrimPrefix(ref, "dbo.")
	parts := splitTopLevelCommas(colsExpr)
	var cols []ColumnMeta
	var types []string
	for _, p := range parts {
		if p == "" {
			continue
		}
		fields := strings.Fields(p)
		if len(fields) == 0 {
			continue
		}
		colName := stripIdentifierBrackets(fields[0])
		typeDecl := "NVARCHAR(255)"
		if len(fields) >= 2 {
			typeDecl = strings.Join(fields[1:], " ")
		}
		meta, friendly := mapSQLType(typeDecl)
		meta.Name = colName
		cols = append(cols, meta)
		types = append(types, friendly)
	}
	if len(cols) == 0 {
		return SQLResult{ErrorNum: 102, ErrorClass: 15, ErrorMsg: "Table definition must contain at least one column."}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	tbls, ok := e.dbs[db]
	if !ok {
		return SQLResult{ErrorNum: 911, ErrorClass: 16, ErrorMsg: fmt.Sprintf("Database '%s' does not exist.", db)}
	}
	if _, exists := tbls[name]; exists {
		return SQLResult{ErrorNum: 2714, ErrorClass: 16, ErrorMsg: fmt.Sprintf("There is already an object named '%s' in the database.", name)}
	}
	tbls[name] = &sqlTable{Name: name, Columns: cols, Types: types}
	return SQLResult{CurCmd: CmdNone, RowsAffected: 0}
}

func (e *sqlEngine) execDropTable(curDB, rawRef string) SQLResult {
	db, ref := normalizeTableRef(rawRef, curDB)
	name := strings.TrimPrefix(ref, "dbo.")
	e.mu.Lock()
	defer e.mu.Unlock()
	tbls := e.dbs[db]
	if tbls == nil {
		return SQLResult{ErrorNum: 3701, ErrorClass: 11, ErrorMsg: fmt.Sprintf("Cannot drop the table '%s', because it does not exist.", name)}
	}
	if _, exists := tbls[name]; !exists {
		return SQLResult{ErrorNum: 3701, ErrorClass: 11, ErrorMsg: fmt.Sprintf("Cannot drop the table '%s', because it does not exist.", name)}
	}
	delete(tbls, name)
	return SQLResult{CurCmd: CmdNone, RowsAffected: 0}
}

func parseLiteral(tok string, col ColumnMeta) any {
	s := strings.TrimSpace(tok)
	up := strings.ToUpper(s)
	if up == "NULL" || s == "" {
		return nil
	}
	if up == "GETDATE()" {
		return time.Now().UTC()
	}
	if up == "NEWID()" {
		var b [16]byte
		_, _ = rand.Read(b[:])
		b[6] = (b[6] & 0x0F) | 0x40
		b[8] = (b[8] & 0x3F) | 0x80
		return strings.ToUpper(fmt.Sprintf("%s-%s-%s-%s-%s",
			hex.EncodeToString(b[0:4]),
			hex.EncodeToString(b[4:6]),
			hex.EncodeToString(b[6:8]),
			hex.EncodeToString(b[8:10]),
			hex.EncodeToString(b[10:16])))
	}
	if strings.HasPrefix(up, "N'") && strings.HasSuffix(s, "'") && len(s) >= 3 {
		s = strings.ReplaceAll(s[2:len(s)-1], "''", "'")
	} else if strings.HasPrefix(s, "'") && strings.HasSuffix(s, "'") && len(s) >= 2 {
		s = strings.ReplaceAll(s[1:len(s)-1], "''", "'")
	}
	switch col.TypeID {
	case TypeInt1, TypeInt2, TypeInt4, TypeInt8, TypeIntN:
		n, _ := strconv.ParseInt(s, 10, 64)
		return n
	case TypeBit, TypeBitN:
		return asBool(s)
	case TypeFlt4, TypeFlt8, TypeFltN:
		f, _ := strconv.ParseFloat(s, 64)
		return f
	case TypeDateTime, TypeDateTimeN:
		return parseFlexibleTime(s)
	default:
		return s
	}
}

func splitValueTuples(valuesClause string) [][]string {
	var tuples [][]string
	inStr := false
	depth := 0
	start := -1
	for i := 0; i < len(valuesClause); i++ {
		ch := valuesClause[i]
		if ch == '\'' {
			if inStr && i+1 < len(valuesClause) && valuesClause[i+1] == '\'' {
				i++
				continue
			}
			inStr = !inStr
		} else if !inStr {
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

func (e *sqlEngine) execInsert(curDB, rawRef, colList, valsExpr string) SQLResult {
	db, ref := normalizeTableRef(rawRef, curDB)
	name := strings.TrimPrefix(ref, "dbo.")
	tuples := splitValueTuples(valsExpr)
	if len(tuples) == 0 {
		return SQLResult{ErrorNum: 102, ErrorClass: 15, ErrorMsg: "Invalid VALUES clause."}
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	tbl := e.lookupTableLocked(db, name)
	if tbl == nil {
		return SQLResult{ErrorNum: 208, ErrorClass: 16, ErrorMsg: fmt.Sprintf("Invalid object name '%s'.", name)}
	}
	var colIdxs []int
	if strings.TrimSpace(colList) != "" {
		for _, cn := range splitTopLevelCommas(colList) {
			idx := findColIndex(tbl.Columns, stripIdentifierBrackets(cn))
			if idx < 0 {
				return SQLResult{ErrorNum: 207, ErrorClass: 16, ErrorMsg: fmt.Sprintf("Invalid column name '%s'.", cn)}
			}
			colIdxs = append(colIdxs, idx)
		}
	}
	var affected uint64
	for _, tup := range tuples {
		row := make([]any, len(tbl.Columns))
		if len(colIdxs) > 0 {
			for i, idx := range colIdxs {
				if i < len(tup) {
					row[idx] = parseLiteral(tup[i], tbl.Columns[idx])
				}
			}
		} else {
			for i := range tbl.Columns {
				if i < len(tup) {
					row[i] = parseLiteral(tup[i], tbl.Columns[i])
				}
			}
		}
		tbl.Rows = append(tbl.Rows, row)
		affected++
	}
	return SQLResult{CurCmd: CmdInsert, RowsAffected: affected}
}

func (e *sqlEngine) execUpdate(curDB, rawRef, setExpr, whereExpr string) SQLResult {
	db, ref := normalizeTableRef(rawRef, curDB)
	name := strings.TrimPrefix(ref, "dbo.")
	e.mu.Lock()
	defer e.mu.Unlock()
	tbl := e.lookupTableLocked(db, name)
	if tbl == nil {
		return SQLResult{ErrorNum: 208, ErrorClass: 16, ErrorMsg: fmt.Sprintf("Invalid object name '%s'.", name)}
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
		idx := findColIndex(tbl.Columns, stripIdentifierBrackets(kv[0]))
		if idx < 0 {
			return SQLResult{ErrorNum: 207, ErrorClass: 16, ErrorMsg: fmt.Sprintf("Invalid column name '%s'.", strings.TrimSpace(kv[0]))}
		}
		assigns = append(assigns, assign{idx: idx, val: parseLiteral(kv[1], tbl.Columns[idx])})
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
	return SQLResult{CurCmd: CmdUpdate, RowsAffected: affected}
}

func (e *sqlEngine) execDelete(curDB, rawRef, whereExpr string) SQLResult {
	db, ref := normalizeTableRef(rawRef, curDB)
	name := strings.TrimPrefix(ref, "dbo.")
	e.mu.Lock()
	defer e.mu.Unlock()
	tbl := e.lookupTableLocked(db, name)
	if tbl == nil {
		return SQLResult{ErrorNum: 208, ErrorClass: 16, ErrorMsg: fmt.Sprintf("Invalid object name '%s'.", name)}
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
	return SQLResult{CurCmd: CmdDelete, RowsAffected: affected}
}

func (e *sqlEngine) execSelectFrom(curDB, topStr, selExpr, rawRef, whereExpr, orderExpr string) SQLResult {
	db, ref := normalizeTableRef(rawRef, curDB)
	refLower := strings.ToLower(ref)

	e.mu.RLock()
	defer e.mu.RUnlock()

	if refLower == "sys.tables" || refLower == "information_schema.tables" {
		cols := []ColumnMeta{colNVarChar("name", 256), colVarChar("schema_name", 64), colInt("row_count")}
		types := []string{"NVARCHAR", "VARCHAR", "INT"}
		tbls := e.dbs[db]
		var names []string
		for k := range tbls {
			names = append(names, k)
		}
		sort.Strings(names)
		var rows [][]any
		for _, n := range names {
			rows = append(rows, []any{tbls[n].Name, "dbo", int64(len(tbls[n].Rows))})
		}
		return finalizeSelect(cols, types, rows, topStr)
	}
	if refLower == "sys.databases" {
		cols := []ColumnMeta{colInt("database_id"), colNVarChar("name", 256), colVarChar("state_desc", 64)}
		types := []string{"INT", "NVARCHAR", "VARCHAR"}
		var names []string
		for k := range e.dbs {
			names = append(names, k)
		}
		sort.Strings(names)
		var rows [][]any
		for i, n := range names {
			rows = append(rows, []any{int64(i + 1), n, "ONLINE"})
		}
		return finalizeSelect(cols, types, rows, topStr)
	}

	name := strings.TrimPrefix(refLower, "dbo.")
	tbl := e.lookupTableLocked(db, name)
	if tbl == nil {
		return SQLResult{ErrorNum: 208, ErrorClass: 16, ErrorMsg: fmt.Sprintf("Invalid object name '%s'.", name)}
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
			idx := findColIndex(tbl.Columns, stripIdentifierBrackets(fields[0]))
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
		return finalizeSelect([]ColumnMeta{colInt("count")}, []string{"INT"}, [][]any{{int64(len(matched))}}, "")
	}

	if strings.TrimSpace(selExpr) == "*" {
		return finalizeSelect(tbl.Columns, tbl.Types, matched, topStr)
	}

	// Column projection
	var projCols []ColumnMeta
	var projTypes []string
	var projIdxs []int
	for _, item := range splitTopLevelCommas(selExpr) {
		colExpr, alias := splitAlias(item)
		idx := findColIndex(tbl.Columns, stripIdentifierBrackets(colExpr))
		if idx < 0 {
			return SQLResult{ErrorNum: 207, ErrorClass: 16, ErrorMsg: fmt.Sprintf("Invalid column name '%s'.", colExpr)}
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
	return finalizeSelect(projCols, projTypes, projRows, topStr)
}

func (e *sqlEngine) execSelectNoFrom(curDB string, spid uint16, exprList string) SQLResult {
	items := splitTopLevelCommas(exprList)
	var cols []ColumnMeta
	var types []string
	row := make([]any, 0, len(items))
	for i, item := range items {
		expr, alias := splitAlias(item)
		up := strings.ToUpper(strings.TrimSpace(expr))
		switch up {
		case "@@VERSION":
			name := alias
			if name == "" {
				name = "version"
			}
			cols = append(cols, colNVarChar(name, 1024))
			types = append(types, "NVARCHAR")
			row = append(row, e.version)
		case "@@SPID":
			name := alias
			if name == "" {
				name = "spid"
			}
			cols = append(cols, colSmallInt(name))
			types = append(types, "SMALLINT")
			row = append(row, int64(spid))
		case "DB_NAME()":
			name := alias
			if name == "" {
				name = "db_name"
			}
			cols = append(cols, colNVarChar(name, 256))
			types = append(types, "NVARCHAR")
			row = append(row, curDB)
		case "GETDATE()":
			name := alias
			if name == "" {
				name = "now"
			}
			cols = append(cols, colDateTime(name))
			types = append(types, "DATETIME")
			row = append(row, time.Now().UTC())
		case "NEWID()":
			name := alias
			if name == "" {
				name = "newid"
			}
			cols = append(cols, colGUID(name))
			types = append(types, "UNIQUEIDENTIFIER")
			row = append(row, parseLiteral("NEWID()", colGUID(name)))
		default:
			name := alias
			if name == "" {
				name = fmt.Sprintf("col%d", i+1)
			}
			if n, err := strconv.ParseInt(strings.TrimSpace(expr), 10, 64); err == nil {
				cols = append(cols, colInt(name))
				types = append(types, "INT")
				row = append(row, n)
			} else if f, err := strconv.ParseFloat(strings.TrimSpace(expr), 64); err == nil {
				cols = append(cols, colFloat(name))
				types = append(types, "FLOAT")
				row = append(row, f)
			} else if strings.HasPrefix(up, "N'") && strings.HasSuffix(expr, "'") {
				cols = append(cols, colNVarChar(name, 512))
				types = append(types, "NVARCHAR")
				row = append(row, strings.ReplaceAll(expr[2:len(expr)-1], "''", "'"))
			} else if strings.HasPrefix(expr, "'") && strings.HasSuffix(expr, "'") {
				cols = append(cols, colVarChar(name, 512))
				types = append(types, "VARCHAR")
				row = append(row, strings.ReplaceAll(expr[1:len(expr)-1], "''", "'"))
			} else {
				cols = append(cols, colNVarChar(name, 512))
				types = append(types, "NVARCHAR")
				row = append(row, expr)
			}
		}
	}
	return finalizeSelect(cols, types, [][]any{row}, "")
}

func splitAlias(expr string) (coreExpr, alias string) {
	s := strings.TrimSpace(expr)
	re := regexp.MustCompile(`(?is)^(.+?)\s+AS\s+([\[\]A-Za-z0-9_]+)$`)
	if m := re.FindStringSubmatch(s); m != nil {
		return strings.TrimSpace(m[1]), stripIdentifierBrackets(m[2])
	}
	return s, ""
}

func finalizeSelect(cols []ColumnMeta, types []string, rawRows [][]any, topStr string) SQLResult {
	if topStr != "" {
		if n, err := strconv.Atoi(topStr); err == nil && n >= 0 && n < len(rawRows) {
			rawRows = rawRows[:n]
		}
	}
	colNames := make([]string, len(cols))
	for i, c := range cols {
		colNames[i] = c.Name
	}
	strRows := make([][]string, len(rawRows))
	for i, r := range rawRows {
		sr := make([]string, len(cols))
		for j := range cols {
			if j < len(r) {
				sr[j] = formatTokenValue(r[j])
			} else {
				sr[j] = "NULL"
			}
		}
		strRows[i] = sr
	}
	return SQLResult{
		Columns:      cols,
		ColumnNames:  colNames,
		ColumnTypes:  types,
		RawRows:      rawRows,
		Rows:         strRows,
		RowsAffected: uint64(len(rawRows)),
		CurCmd:       CmdSelect,
	}
}

func (e *sqlEngine) lookupTableLocked(db, name string) *sqlTable {
	tbls := e.dbs[strings.ToLower(db)]
	if tbls == nil {
		return nil
	}
	return tbls[strings.ToLower(name)]
}

func findColIndex(cols []ColumnMeta, name string) int {
	for i, c := range cols {
		if strings.EqualFold(c.Name, name) {
			return i
		}
	}
	return -1
}

var reAndSplit = regexp.MustCompile(`(?i)\s+AND\s+`)

func evalWhere(cols []ColumnMeta, row []any, expr string) bool {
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
		idx := findColIndex(cols, stripIdentifierBrackets(lhs))
		if idx < 0 {
			return false
		}
		want := parseLiteral(rhs, cols[idx])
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
	case bool:
		y := asBool(b)
		if x == y {
			return 0
		}
		if !x && y {
			return -1
		}
		return 1
	default:
		sa := strings.ToLower(formatTokenValue(a))
		sb := strings.ToLower(formatTokenValue(b))
		return strings.Compare(sa, sb)
	}
}

// substituteSQLParams safely replaces @param tokens outside quoted string literals for sp_executesql.
func substituteSQLParams(sqlText string, params []RPCParam) string {
	if len(params) == 0 {
		return sqlText
	}
	valMap := make(map[string]string, len(params))
	for _, p := range params {
		name := strings.ToLower(strings.TrimSpace(p.Name))
		if name == "" {
			continue
		}
		if !strings.HasPrefix(name, "@") {
			name = "@" + name
		}
		if p.IsNull || p.Value == nil {
			valMap[name] = "NULL"
			continue
		}
		switch p.TypeID {
		case TypeInt1, TypeInt2, TypeInt4, TypeInt8, TypeIntN:
			valMap[name] = strconv.FormatInt(asInt64(p.Value), 10)
		case TypeBit, TypeBitN:
			if asBool(p.Value) {
				valMap[name] = "1"
			} else {
				valMap[name] = "0"
			}
		case TypeFlt4, TypeFlt8, TypeFltN:
			valMap[name] = strconv.FormatFloat(asFloat64(p.Value), 'f', -1, 64)
		case TypeNVarChar, TypeNChar:
			escaped := strings.ReplaceAll(fmt.Sprint(p.Value), "'", "''")
			valMap[name] = "N'" + escaped + "'"
		default:
			escaped := strings.ReplaceAll(formatTokenValue(p.Value), "'", "''")
			valMap[name] = "'" + escaped + "'"
		}
	}

	var sb strings.Builder
	inStr := false
	for i := 0; i < len(sqlText); i++ {
		ch := sqlText[i]
		if ch == '\'' {
			inStr = !inStr
			sb.WriteByte(ch)
			continue
		}
		if !inStr && ch == '@' && (i == 0 || sqlText[i-1] != '@') {
			j := i + 1
			for j < len(sqlText) && (isIdentChar(sqlText[j])) {
				j++
			}
			key := strings.ToLower(sqlText[i:j])
			if repl, ok := valMap[key]; ok {
				sb.WriteString(repl)
				i = j - 1
				continue
			}
		}
		sb.WriteByte(ch)
	}
	return sb.String()
}

func isIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}
