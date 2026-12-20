package oracle

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type memTable struct {
	Columns []string
	Rows    [][]string
}

func cloneTables(src map[string]*memTable) map[string]*memTable {
	dst := make(map[string]*memTable, len(src))
	for k, t := range src {
		cp := &memTable{Columns: append([]string(nil), t.Columns...), Rows: make([][]string, len(t.Rows))}
		for i, r := range t.Rows {
			cp.Rows[i] = append([]string(nil), r...)
		}
		dst[k] = cp
	}
	return dst
}

var (
	reCreateTbl = regexp.MustCompile(`(?is)^CREATE\s+TABLE\s+([A-Z0-9_\$]+)\s*\(([^)]+)\)$`)
	reDropTbl   = regexp.MustCompile(`(?is)^DROP\s+TABLE\s+([A-Z0-9_\$]+)$`)
	reSelectExt = regexp.MustCompile(`(?is)^SELECT\s+(.+?)\s+FROM\s+([A-Z0-9_\$]+)(?:\s+WHERE\s+(.+?))?(?:\s+ORDER\s+BY\s+([A-Z0-9_]+)(?:\s+(ASC|DESC))?)?(?:\s+LIMIT\s+(\d+))?$`)
	reInsertAny = regexp.MustCompile(`(?is)^INSERT\s+INTO\s+([A-Z0-9_\$]+)\s*(?:\([^)]+\))?\s*VALUES\s*\((.+)\)$`)
	reUpdateAny = regexp.MustCompile(`(?is)^UPDATE\s+([A-Z0-9_\$]+)\s+SET\s+([A-Z0-9_]+)\s*=\s*'?([^']*?)'?(?:\s+WHERE\s+([A-Z0-9_]+)\s*=\s*'?([^']*?)'?)?$`)
	reDeleteAny = regexp.MustCompile(`(?is)^DELETE\s+FROM\s+([A-Z0-9_\$]+)(?:\s+WHERE\s+([A-Z0-9_]+)\s*=\s*'?([^']*?)'?)?$`)
)

func execOnTables(tables map[string]*memTable, banner, sqlText string) SQLResult {
	q := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(sqlText), ";"))
	if q == "" {
		return SQLResult{Error: "ORA-00900: invalid SQL statement"}
	}
	upper := strings.ToUpper(q)

	if m := reCreateTbl.FindStringSubmatch(q); m != nil {
		name := strings.ToUpper(m[1])
		if _, exists := tables[name]; exists {
			return SQLResult{Error: fmt.Sprintf("ORA-00955: name is already used by an existing object (%s)", name)}
		}
		var cols []string
		for _, part := range strings.Split(m[2], ",") {
			fields := strings.Fields(strings.TrimSpace(part))
			if len(fields) > 0 {
				cols = append(cols, strings.ToUpper(fields[0]))
			}
		}
		if len(cols) == 0 {
			return SQLResult{Error: "ORA-00904: missing column definition"}
		}
		tables[name] = &memTable{Columns: cols}
		return SQLResult{RowsAffected: 0}
	}
	if m := reDropTbl.FindStringSubmatch(q); m != nil {
		name := strings.ToUpper(m[1])
		if _, exists := tables[name]; !exists {
			return SQLResult{Error: fmt.Sprintf("ORA-00942: table or view does not exist (%s)", name)}
		}
		delete(tables, name)
		return SQLResult{RowsAffected: 0}
	}
	if m := reSelectExt.FindStringSubmatch(q); m != nil {
		selExpr := strings.TrimSpace(m[1])
		tblName := strings.ToUpper(m[2])
		whereExpr := strings.TrimSpace(m[3])
		orderCol := strings.ToUpper(strings.TrimSpace(m[4]))
		orderDir := strings.ToUpper(strings.TrimSpace(m[5]))
		limitStr := m[6]

		switch tblName {
		case "DUAL":
			if strings.Contains(strings.ToUpper(selExpr), "SYSDATE") {
				return SQLResult{Columns: []string{"SYSDATE"}, Rows: [][]string{{time.Now().Format("2006-01-02 15:04:05")}}}
			}
			val := strings.Trim(selExpr, "' ")
			return SQLResult{Columns: []string{"EXPR"}, Rows: [][]string{{val}}}
		case "V$VERSION":
			return SQLResult{Columns: []string{"BANNER"}, Rows: [][]string{{banner}}}
		case "USER_TABLES":
			var names []string
			for k := range tables {
				names = append(names, k)
			}
			sort.Strings(names)
			rows := make([][]string, 0, len(names))
			for _, n := range names {
				rows = append(rows, []string{n, strconv.Itoa(len(tables[n].Rows))})
			}
			return SQLResult{Columns: []string{"TABLE_NAME", "NUM_ROWS"}, Rows: rows}
		}
		tbl, ok := tables[tblName]
		if !ok {
			return SQLResult{Error: fmt.Sprintf("ORA-00942: table or view does not exist (%s)", tblName)}
		}
		var rows [][]string
		for _, r := range tbl.Rows {
			if whereExpr != "" && !evalSimpleWhere(tbl.Columns, r, whereExpr) {
				continue
			}
			rows = append(rows, append([]string(nil), r...))
		}
		if orderCol != "" {
			idx := colIndex(tbl.Columns, orderCol)
			if idx >= 0 {
				sort.Slice(rows, func(i, j int) bool {
					if orderDir == "DESC" {
						return rows[i][idx] > rows[j][idx]
					}
					return rows[i][idx] < rows[j][idx]
				})
			}
		}
		if limitStr != "" {
			if lim, err := strconv.Atoi(limitStr); err == nil && lim >= 0 && lim < len(rows) {
				rows = rows[:lim]
			}
		}
		if strings.EqualFold(strings.ReplaceAll(selExpr, " ", ""), "COUNT(*)") {
			return SQLResult{Columns: []string{"COUNT(*)"}, Rows: [][]string{{strconv.Itoa(len(rows))}}}
		}
		return SQLResult{Columns: append([]string(nil), tbl.Columns...), Rows: rows}
	}
	if m := reInsertAny.FindStringSubmatch(q); m != nil {
		tblName := strings.ToUpper(m[1])
		tbl, ok := tables[tblName]
		if !ok {
			return SQLResult{Error: fmt.Sprintf("ORA-00942: table or view does not exist (%s)", tblName)}
		}
		var row []string
		for _, part := range strings.Split(m[2], ",") {
			row = append(row, strings.Trim(strings.TrimSpace(part), "'"))
		}
		for len(row) < len(tbl.Columns) {
			row = append(row, "")
		}
		tbl.Rows = append(tbl.Rows, row[:len(tbl.Columns)])
		return SQLResult{RowsAffected: 1}
	}
	if m := reUpdateAny.FindStringSubmatch(q); m != nil {
		tblName := strings.ToUpper(m[1])
		tbl, ok := tables[tblName]
		if !ok {
			return SQLResult{Error: fmt.Sprintf("ORA-00942: table or view does not exist (%s)", tblName)}
		}
		setIdx := colIndex(tbl.Columns, strings.ToUpper(m[2]))
		if setIdx < 0 {
			return SQLResult{Error: fmt.Sprintf("ORA-00904: invalid identifier (%s)", m[2])}
		}
		wIdx := -1
		if m[4] != "" {
			wIdx = colIndex(tbl.Columns, strings.ToUpper(m[4]))
		}
		n := 0
		for _, r := range tbl.Rows {
			if wIdx >= 0 && !strings.EqualFold(r[wIdx], m[5]) {
				continue
			}
			r[setIdx] = m[3]
			n++
		}
		return SQLResult{RowsAffected: n}
	}
	if m := reDeleteAny.FindStringSubmatch(q); m != nil {
		tblName := strings.ToUpper(m[1])
		tbl, ok := tables[tblName]
		if !ok {
			return SQLResult{Error: fmt.Sprintf("ORA-00942: table or view does not exist (%s)", tblName)}
		}
		wIdx := -1
		if m[2] != "" {
			wIdx = colIndex(tbl.Columns, strings.ToUpper(m[2]))
		}
		n := 0
		kept := tbl.Rows[:0]
		for _, r := range tbl.Rows {
			if wIdx >= 0 && !strings.EqualFold(r[wIdx], m[3]) {
				kept = append(kept, r)
				continue
			}
			n++
		}
		tbl.Rows = kept
		return SQLResult{RowsAffected: n}
	}
	if upper == "PING" {
		return SQLResult{Columns: []string{"PING"}, Rows: [][]string{{"OK"}}}
	}
	return SQLResult{Error: "ORA-00900: invalid SQL statement"}
}

func colIndex(cols []string, name string) int {
	for i, c := range cols {
		if strings.EqualFold(c, name) {
			return i
		}
	}
	return -1
}

func evalSimpleWhere(cols, row []string, expr string) bool {
	parts := regexp.MustCompile(`(?i)\s+AND\s+`).Split(expr, -1)
	for _, p := range parts {
		kv := strings.SplitN(p, "=", 2)
		if len(kv) != 2 {
			continue
		}
		idx := colIndex(cols, strings.TrimSpace(kv[0]))
		if idx < 0 {
			return false
		}
		want := strings.Trim(strings.TrimSpace(kv[1]), "'")
		if !strings.EqualFold(row[idx], want) {
			return false
		}
	}
	return true
}
