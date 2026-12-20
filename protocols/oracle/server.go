package oracle

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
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
	tlsLn      net.Listener
	listenAddr string
	tlsAddr    string

	users    map[string]OracleUser
	tables   map[string]*memTable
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
		tables:   make(map[string]*memTable),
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
	tbl := &memTable{Columns: []string{"ID", "NAME", "VAL"}}
	for _, r := range cfg.Rows {
		tbl.Rows = append(tbl.Rows, []string{strconv.Itoa(r.ID), r.Name, r.Val})
	}
	s.tables = map[string]*memTable{"SIM_TABLE": tbl}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.ServiceNames = append([]string(nil), s.cfg.ServiceNames...)
	cp.Users = append([]OracleUser(nil), s.cfg.Users...)
	cp.Rows = s.rowsFromSimTableLocked()
	return cp
}

func (s *Server) rowsFromSimTableLocked() []SimRow {
	tbl := s.tables["SIM_TABLE"]
	if tbl == nil {
		return []SimRow{}
	}
	out := make([]SimRow, 0, len(tbl.Rows))
	for _, r := range tbl.Rows {
		if len(r) < 3 {
			continue
		}
		id, _ := strconv.Atoi(r[0])
		out = append(out, SimRow{ID: id, Name: r[1], Val: r[2]})
	}
	return out
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.mu.Lock()
	s.cfg = cfg
	s.loadStateLocked(cfg)
	s.mu.Unlock()
}

func (s *Server) ListenAddr() string    { s.mu.RLock(); defer s.mu.RUnlock(); return s.listenAddr }
func (s *Server) TLSListenAddr() string { s.mu.RLock(); defer s.mu.RUnlock(); return s.tlsAddr }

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
	return s.rowsFromSimTableLocked()
}

func (s *Server) Stats() ServerStats {
	s.mu.RLock()
	n := len(s.sessions)
	s.mu.RUnlock()
	return ServerStats{ActiveSessions: n, Connections: s.connCnt.Load(), Queries: s.qryCnt.Load(), Refused: s.refCnt.Load(), Errors: s.errCnt.Load()}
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
	if cfg.EnableTLS {
		if cert, cerr := generateSelfSignedTLS("oracle-tns"); cerr == nil {
			tcfg := &tls.Config{Certificates: []tls.Certificate{cert}}
			if sln, serr := tls.Listen("tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.TLSPort)), tcfg); serr == nil {
				s.tlsLn = sln
				s.tlsAddr = sln.Addr().String()
				s.wg.Add(1)
				go s.acceptLoop(sln)
			}
		}
	}
	s.running = true
	s.mu.Unlock()

	s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "START", Summary: fmt.Sprintf("Oracle TNS 监听器已启动: TCP %s | TCPS %s (二进制 TTC)", s.listenAddr, s.tlsAddr)})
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
	ln, sl := s.ln, s.tlsLn
	s.ln, s.tlsLn = nil, nil
	conns := make([]net.Conn, 0, len(s.conns))
	for _, c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	if sl != nil {
		_ = sl.Close()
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
	authNonce := ""
	authUser := ""
	var txTables map[string]*memTable // per-session uncommitted working copy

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
			_, _ = conn.Write(encodeAccept(ver, sdu, ""))

		case TNSTypeMarker:
			_, _ = conn.Write(encodeMarker(1, 2))

		case TNSTypeData:
			_, fc, payload, err := decodeData(pkt.Body)
			if err != nil {
				s.errCnt.Add(1)
				continue
			}
			switch fc {
			case TTCFuncPRO:
				kv := encodeTTCKV([][2]string{{"TTC_PROTO", "6"}, {"SERVER", "ProtoSim-Oracle-BinaryTTC"}})
				_, _ = conn.Write(encodeData(TNSFlagNormal, TTCFuncPRO, kv))
			case TTCFuncDTY:
				kv := encodeTTCKV([][2]string{{"CHARSET", "AL32UTF8"}, {"NCHARSET", "AL16UTF16"}, {"DTY", "OK"}})
				_, _ = conn.Write(encodeData(TNSFlagNormal, TTCFuncDTY, kv))

			case TTCFuncOSessKey:
				kv, _ := decodeTTCKV(payload)
				authUser = strings.ToUpper(strings.TrimSpace(kv["AUTH_USER"]))
				authNonce = newAuthNonce()
				reply := encodeTTCKV([][2]string{{"AUTH_SESSKEY_NONCE", authNonce}, {"AUTH_ALG", "HMAC-SHA256"}})
				_, _ = conn.Write(encodeData(TNSFlagNormal, TTCFuncOSessKey, reply))

			case TTCFuncOAuth:
				kv, _ := decodeTTCKV(payload)
				uName := strings.ToUpper(strings.TrimSpace(kv["AUTH_USER"]))
				if uName == "" {
					uName = authUser
				}
				proof := kv["AUTH_PASSWORD"]
				s.mu.RLock()
				u, ok := s.users[uName]
				s.mu.RUnlock()
				exp := ""
				if ok && authNonce != "" {
					exp = computeAuthProof(uName, u.Password, authNonce)
				}
				if !ok || authNonce == "" || !strings.EqualFold(exp, proof) {
					s.errCnt.Add(1)
					reply := encodeTTCKV([][2]string{{"STATUS", "ERR"}, {"ERROR", "ORA-01017: invalid username/password; logon denied"}})
					_, _ = conn.Write(encodeData(TNSFlagNormal, TTCFuncOAuth, reply))
					continue
				}
				authed = true
				s.mu.Lock()
				if ss, ok := s.sessions[sid]; ok {
					ss.UserName = u.UserName
					ss.State = "Authenticated"
				}
				txTables = cloneTables(s.tables)
				s.mu.Unlock()
				s.host.Emit("oracle:sessions", s.ListSessions())
				reply := encodeTTCKV([][2]string{{"STATUS", "OK"}, {"ROLE", u.Role}})
				_, _ = conn.Write(encodeData(TNSFlagNormal, TTCFuncOAuth, reply))

			case TTCFuncOPing:
				_, _ = conn.Write(encodeData(TNSFlagNormal, TTCFuncOPing, []byte{TTCRetOK}))

			case TTCFuncOCommit:
				if authed && txTables != nil {
					s.mu.Lock()
					s.tables = cloneTables(txTables)
					s.mu.Unlock()
					s.host.Emit("oracle:rows", s.ListRows())
				}
				_, _ = conn.Write(encodeData(TNSFlagNormal, TTCFuncOCommit, encodeBinarySQLResult(SQLResult{})))

			case TTCFuncORollbk:
				if authed {
					s.mu.RLock()
					txTables = cloneTables(s.tables)
					s.mu.RUnlock()
				}
				_, _ = conn.Write(encodeData(TNSFlagNormal, TTCFuncORollbk, encodeBinarySQLResult(SQLResult{})))

			case TTCFuncSQL, TTCFuncOAll8:
				s.qryCnt.Add(1)
				if !authed {
					s.errCnt.Add(1)
					_, _ = conn.Write(encodeData(TNSFlagNormal, fc, encodeBinarySQLResult(SQLResult{Error: "ORA-01012: not logged on"})))
					continue
				}
				sqlText := string(payload)
				if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(sqlText)), "COMMIT") {
					s.mu.Lock()
					s.tables = cloneTables(txTables)
					s.mu.Unlock()
					s.host.Emit("oracle:rows", s.ListRows())
					_, _ = conn.Write(encodeData(TNSFlagNormal, fc, encodeBinarySQLResult(SQLResult{})))
					continue
				}
				if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(sqlText)), "ROLLBACK") {
					s.mu.RLock()
					txTables = cloneTables(s.tables)
					s.mu.RUnlock()
					_, _ = conn.Write(encodeData(TNSFlagNormal, fc, encodeBinarySQLResult(SQLResult{})))
					continue
				}
				s.mu.RLock()
				banner := s.cfg.Banner
				s.mu.RUnlock()
				qres := execOnTables(txTables, banner, sqlText)
				if qres.Error != "" {
					s.errCnt.Add(1)
				}
				// Auto-commit DDL (CREATE/DROP) so table catalog stays visible across sessions.
				up := strings.ToUpper(strings.TrimSpace(sqlText))
				if qres.Error == "" && (strings.HasPrefix(up, "CREATE ") || strings.HasPrefix(up, "DROP ")) {
					s.mu.Lock()
					s.tables = cloneTables(txTables)
					s.mu.Unlock()
					s.host.Emit("oracle:rows", s.ListRows())
				}
				_, _ = conn.Write(encodeData(TNSFlagNormal, fc, encodeBinarySQLResult(qres)))

			case TTCFuncLogoff:
				_, _ = conn.Write(encodeData(TNSFlagEOF, TTCFuncLogoff, []byte{TTCRetOK}))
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
