package oracle

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type SessionInfo struct {
	ID          uint64 `json:"id"`
	Remote      string `json:"remote"`
	ServiceName string `json:"serviceName"`
	UserName    string `json:"userName"`
	State       string `json:"state"`
	ConnectedAt string `json:"connectedAt"`
}

type ServerStats struct {
	ActiveSessions int    `json:"activeSessions"`
	Connections    uint64 `json:"connections"`
	Queries        uint64 `json:"queries"`
	Refused        uint64 `json:"refused"`
	Errors         uint64 `json:"errors"`
}

type SQLResult struct {
	Columns      []string   `json:"columns"`
	Rows         [][]string `json:"rows"`
	RowsAffected int        `json:"rowsAffected"`
	Error        string     `json:"error"`
}

type Server struct {
	host core.Host

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	ln         net.Listener
	listenAddr string

	users    map[string]OracleUser
	rows     []SimRow
	sessions map[uint64]*SessionInfo
	conns    map[uint64]net.Conn

	nextSID atomic.Uint64
	connCnt atomic.Uint64
	qryCnt  atomic.Uint64
	refCnt  atomic.Uint64
	errCnt  atomic.Uint64
	wg      sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	s := &Server{
		host:     host,
		cfg:      DefaultServerConfig(),
		users:    make(map[string]OracleUser),
		sessions: make(map[uint64]*SessionInfo),
		conns:    make(map[uint64]net.Conn),
	}
	s.loadStateLocked(s.cfg)
	return s
}

func (s *Server) loadStateLocked(cfg ServerConfig) {
	s.users = make(map[string]OracleUser, len(cfg.Users))
	for _, u := range cfg.Users {
		s.users[strings.ToUpper(u.UserName)] = u
	}
	s.rows = append([]SimRow(nil), cfg.Rows...)
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.ServiceNames = append([]string(nil), s.cfg.ServiceNames...)
	cp.Users = append([]OracleUser(nil), s.cfg.Users...)
	cp.Rows = append([]SimRow(nil), s.rows...)
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.mu.Lock()
	s.cfg = cfg
	s.loadStateLocked(cfg)
	s.mu.Unlock()
}

func (s *Server) ListenAddr() string { s.mu.RLock(); defer s.mu.RUnlock(); return s.listenAddr }

func (s *Server) ListSessions() []SessionInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]SessionInfo, 0, len(s.sessions))
	for _, ss := range s.sessions {
		out = append(out, *ss)
	}
	return out
}

func (s *Server) ListRows() []SimRow {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]SimRow(nil), s.rows...)
}

func (s *Server) Stats() ServerStats {
	s.mu.RLock()
	n := len(s.sessions)
	s.mu.RUnlock()
	return ServerStats{
		ActiveSessions: n,
		Connections:    s.connCnt.Load(),
		Queries:        s.qryCnt.Load(),
		Refused:        s.refCnt.Load(),
		Errors:         s.errCnt.Load(),
	}
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New("Oracle TNS 服务端已在运行中")
	}
	s.cfg = cfg
	s.loadStateLocked(cfg)
	ln, err := net.Listen("tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		s.mu.Unlock()
		return err
	}
	s.ln = ln
	s.listenAddr = ln.Addr().String()
	s.running = true
	s.mu.Unlock()

	s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "START", Summary: fmt.Sprintf("Oracle TNS 监听器已启动，监听 TCP %s", s.listenAddr)})
	s.wg.Add(1)
	go s.acceptLoop(ln)
	return nil
}

func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	ln := s.ln
	s.ln = nil
	conns := make([]net.Conn, 0, len(s.conns))
	for _, c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: "Oracle TNS 监听器已停止"})
	return nil
}

func (s *Server) acceptLoop(ln net.Listener) {
	defer s.wg.Done()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		sid := s.nextSID.Add(1)
		s.connCnt.Add(1)
		s.mu.Lock()
		s.conns[sid] = c
		s.sessions[sid] = &SessionInfo{ID: sid, Remote: c.RemoteAddr().String(), State: "Connecting", ConnectedAt: time.Now().Format("15:04:05")}
		s.mu.Unlock()
		s.host.Emit("oracle:sessions", s.ListSessions())
		s.wg.Add(1)
		go s.handleConn(sid, c)
	}
}

func (s *Server) handleConn(sid uint64, conn net.Conn) {
	defer s.wg.Done()
	defer func() {
		_ = conn.Close()
		s.mu.Lock()
		delete(s.conns, sid)
		delete(s.sessions, sid)
		s.mu.Unlock()
		s.host.Emit("oracle:sessions", s.ListSessions())
	}()

	authed := false
	for {
		pkt, raw, err := readTNSPacket(conn)
		if err != nil {
			return
		}
		s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: conn.RemoteAddr().String(), FC: tnsTypeName(pkt.Type), Summary: fmt.Sprintf("TNS %s (%d B)", tnsTypeName(pkt.Type), len(raw)), RawHex: formatHex(raw)})

		switch pkt.Type {
		case TNSTypeConnect:
			ver, sdu, cd, err := decodeConnect(pkt.Body)
			if err != nil {
				s.refCnt.Add(1)
				_, _ = conn.Write(encodeRefuse(0x04, 0x00, "(DESCRIPTION=(ERR=12502)(ERROR_STACK=(ERROR=(CODE=12502))))"))
				return
			}
			svc := extractServiceName(cd)
			if !s.matchService(svc) {
				s.refCnt.Add(1)
				ref := encodeRefuse(0x22, 0x00, fmt.Sprintf("(DESCRIPTION=(TMP=)(VSNNUM=318767104)(ERR=12514)(ERROR_STACK=(ERROR=(CODE=12514)(EMFI=4)))(MSG=ORA-12514: TNS:listener does not currently know of service '%s'))", svc))
				_, _ = conn.Write(ref)
				s.host.Log(core.FrameLog{Direction: core.DirTX, Peer: conn.RemoteAddr().String(), FC: "Refuse", Summary: fmt.Sprintf("ORA-12514 未知服务 %s", svc), IsError: true})
				return
			}
			s.mu.Lock()
			cfgSDU := s.cfg.SDUSize
			if ss, ok := s.sessions[sid]; ok {
				ss.ServiceName = svc
				ss.State = "Negotiating"
			}
			s.mu.Unlock()
			s.host.Emit("oracle:sessions", s.ListSessions())
			if sdu == 0 || sdu > cfgSDU {
				sdu = cfgSDU
			}
			if ver == 0 {
				ver = TNSVersion
			}
			acc := encodeAccept(ver, sdu, "")
			_, _ = conn.Write(acc)
			s.host.Log(core.FrameLog{Direction: core.DirTX, Peer: conn.RemoteAddr().String(), FC: "Accept", Summary: fmt.Sprintf("Accept ver=%d sdu=%d svc=%s", ver, sdu, svc)})

		case TNSTypeMarker:
			_, _ = conn.Write(encodeMarker(1, 2))
			s.host.Log(core.FrameLog{Direction: core.DirTX, Peer: conn.RemoteAddr().String(), FC: "Marker", Summary: "Marker Reset ACK"})

		case TNSTypeData:
			_, fc, payload, err := decodeData(pkt.Body)
			if err != nil {
				s.errCnt.Add(1)
				continue
			}
			switch fc {
			case TTCFuncPRO:
				out := encodeData(TNSFlagNormal, TTCFuncPRO, []byte(`{"protocol":6,"server":"ProtoSim-Oracle"}`))
				_, _ = conn.Write(out)
			case TTCFuncDTY:
				out := encodeData(TNSFlagNormal, TTCFuncDTY, []byte(`{"charset":"AL32UTF8","types":"OK"}`))
				_, _ = conn.Write(out)
			case TTCFuncAuth:
				var cred struct {
					UserName string `json:"userName"`
					Password string `json:"password"`
				}
				_ = json.Unmarshal(payload, &cred)
				s.mu.RLock()
				u, ok := s.users[strings.ToUpper(strings.TrimSpace(cred.UserName))]
				s.mu.RUnlock()
				if !ok || u.Password != cred.Password {
					s.errCnt.Add(1)
					res, _ := json.Marshal(map[string]any{"ok": false, "error": "ORA-01017: invalid username/password; logon denied"})
					_, _ = conn.Write(encodeData(TNSFlagNormal, TTCFuncAuth, res))
					s.host.Log(core.FrameLog{Direction: core.DirTX, Peer: conn.RemoteAddr().String(), FC: "AUTH-ERR", Summary: "ORA-01017 认证失败", IsError: true})
					continue
				}
				authed = true
				s.mu.Lock()
				if ss, ok := s.sessions[sid]; ok {
					ss.UserName = u.UserName
					ss.State = "Authenticated"
				}
				s.mu.Unlock()
				s.host.Emit("oracle:sessions", s.ListSessions())
				res, _ := json.Marshal(map[string]any{"ok": true, "role": u.Role})
				_, _ = conn.Write(encodeData(TNSFlagNormal, TTCFuncAuth, res))

			case TTCFuncSQL:
				s.qryCnt.Add(1)
				if !authed {
					s.errCnt.Add(1)
					res, _ := json.Marshal(SQLResult{Error: "ORA-01012: not logged on"})
					_, _ = conn.Write(encodeData(TNSFlagNormal, TTCFuncSQL, res))
					continue
				}
				qres := s.execSimSQL(string(payload))
				if qres.Error != "" {
					s.errCnt.Add(1)
				}
				res, _ := json.Marshal(qres)
				_, _ = conn.Write(encodeData(TNSFlagNormal, TTCFuncSQL, res))
				s.host.Log(core.FrameLog{Direction: core.DirTX, Peer: conn.RemoteAddr().String(), FC: "SQL", Summary: fmt.Sprintf("SQL rows=%d affected=%d err=%s", len(qres.Rows), qres.RowsAffected, qres.Error), IsError: qres.Error != ""})

			case TTCFuncLogoff:
				_, _ = conn.Write(encodeData(TNSFlagEOF, TTCFuncLogoff, []byte(`{"ok":true}`)))
				return
			}
		}
	}
}

func (s *Server) matchService(svc string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.cfg.ServiceNames) == 0 {
		return true
	}
	for _, n := range s.cfg.ServiceNames {
		if strings.EqualFold(strings.TrimSpace(n), strings.TrimSpace(svc)) {
			return true
		}
	}
	return false
}

var (
	reSelectWhere = regexp.MustCompile(`(?is)^SELECT\s+.+\s+FROM\s+([A-Z0-9_\$]+)(?:\s+WHERE\s+ID\s*=\s*(\d+))?$`)
	reInsertSim   = regexp.MustCompile(`(?is)^INSERT\s+INTO\s+SIM_TABLE\s*(?:\([^)]+\))?\s*VALUES\s*\(\s*(\d+)\s*,\s*'([^']*)'\s*,\s*'([^']*)'\s*\)$`)
	reUpdateSim   = regexp.MustCompile(`(?is)^UPDATE\s+SIM_TABLE\s+SET\s+VAL\s*=\s*'([^']*)'\s+WHERE\s+ID\s*=\s*(\d+)$`)
	reDeleteSim   = regexp.MustCompile(`(?is)^DELETE\s+FROM\s+SIM_TABLE\s+WHERE\s+ID\s*=\s*(\d+)$`)
)

func (s *Server) execSimSQL(sqlText string) SQLResult {
	q := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(sqlText), ";"))
	if q == "" {
		return SQLResult{Error: "ORA-00900: invalid SQL statement"}
	}
	if m := reSelectWhere.FindStringSubmatch(q); m != nil {
		tbl := strings.ToUpper(m[1])
		switch tbl {
		case "DUAL":
			if strings.Contains(strings.ToUpper(q), "SYSDATE") {
				return SQLResult{Columns: []string{"SYSDATE"}, Rows: [][]string{{time.Now().Format("2006-01-02 15:04:05")}}}
			}
			return SQLResult{Columns: []string{"DUMMY"}, Rows: [][]string{{"1"}}}
		case "V$VERSION":
			s.mu.RLock()
			b := s.cfg.Banner
			s.mu.RUnlock()
			return SQLResult{Columns: []string{"BANNER"}, Rows: [][]string{{b}}}
		case "SIM_TABLE":
			filterID := -1
			if m[2] != "" {
				filterID, _ = strconv.Atoi(m[2])
			}
			s.mu.RLock()
			var out [][]string
			for _, r := range s.rows {
				if filterID >= 0 && r.ID != filterID {
					continue
				}
				out = append(out, []string{strconv.Itoa(r.ID), r.Name, r.Val})
			}
			s.mu.RUnlock()
			return SQLResult{Columns: []string{"ID", "NAME", "VAL"}, Rows: out}
		default:
			return SQLResult{Error: fmt.Sprintf("ORA-00942: table or view does not exist (%s)", tbl)}
		}
	}
	if m := reInsertSim.FindStringSubmatch(q); m != nil {
		id, _ := strconv.Atoi(m[1])
		s.mu.Lock()
		s.rows = append(s.rows, SimRow{ID: id, Name: m[2], Val: m[3]})
		s.mu.Unlock()
		s.host.Emit("oracle:rows", s.ListRows())
		return SQLResult{RowsAffected: 1}
	}
	if m := reUpdateSim.FindStringSubmatch(q); m != nil {
		id, _ := strconv.Atoi(m[2])
		n := 0
		s.mu.Lock()
		for i := range s.rows {
			if s.rows[i].ID == id {
				s.rows[i].Val = m[1]
				n++
			}
		}
		s.mu.Unlock()
		if n > 0 {
			s.host.Emit("oracle:rows", s.ListRows())
		}
		return SQLResult{RowsAffected: n}
	}
	if m := reDeleteSim.FindStringSubmatch(q); m != nil {
		id, _ := strconv.Atoi(m[1])
		n := 0
		s.mu.Lock()
		kept := s.rows[:0]
		for _, r := range s.rows {
			if r.ID == id {
				n++
				continue
			}
			kept = append(kept, r)
		}
		s.rows = kept
		s.mu.Unlock()
		if n > 0 {
			s.host.Emit("oracle:rows", s.ListRows())
		}
		return SQLResult{RowsAffected: n}
	}
	return SQLResult{Error: "ORA-00900: invalid SQL statement (支持 DUAL / V$VERSION / SIM_TABLE 的 SELECT/INSERT/UPDATE/DELETE)"}
}
