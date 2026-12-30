package dlmscosem

import (
	"encoding/binary"
	"encoding/hex"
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

type Client struct {
	host core.Host

	mu        sync.RWMutex
	cfg       ClientConfig
	tcpCli    *core.TCPReqRespClient
	state     string
	lastError string
	invokeSeq atomic.Uint32
}

func NewClient(host core.Host) *Client {
	return &Client{host: host, cfg: DefaultClientConfig(), state: core.ConnStateStopped}
}

func (c *Client) GetConfig() ClientConfig { c.mu.RLock(); defer c.mu.RUnlock(); return c.cfg }

func (c *Client) Status() map[string]any {
	c.mu.RLock()
	cli := c.tcpCli
	st := c.state
	lastErr := c.lastError
	cfg := c.cfg
	c.mu.RUnlock()
	connected := false
	if cli != nil {
		st, lastErr, connected, _ = cli.State()
	}
	if st == "" {
		st = core.ConnStateStopped
	}
	return map[string]any{
		"connected":  connected,
		"associated": connected,
		"state":      st,
		"lastError":  lastErr,
		"target":     net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)),
	}
}

func (c *Client) Start(cfg ClientConfig) error {
	if cfg.Host == "" {
		cfg.Host = "127.0.0.1"
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		cfg.Port = DefaultPort
	}
	if cfg.ClientWPort == 0 {
		cfg.ClientWPort = 16
	}
	if cfg.ServerWPort == 0 {
		cfg.ServerWPort = 1
	}
	if cfg.MaxPDUSize < 128 {
		cfg.MaxPDUSize = 1024
	}
	if cfg.TimeoutMs < 300 {
		cfg.TimeoutMs = 3000
	}
	cfg.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(cfg.ReconnectIntervalMs)
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	timeout := time.Duration(cfg.TimeoutMs) * time.Millisecond

	c.mu.Lock()
	c.cfg = cfg
	c.mu.Unlock()

	cli := core.NewTCPReqRespClient(core.TCPReqRespOptions{
		AutoReconnect:     cfg.AutoReconnect,
		ReconnectInterval: time.Duration(cfg.ReconnectIntervalMs) * time.Millisecond,
		RequestTimeout:    timeout,
		DialAndHandshake: func() (net.Conn, error) {
			conn, err := net.DialTimeout("tcp", addr, timeout)
			if err != nil {
				return nil, err
			}
			_ = conn.SetDeadline(time.Now().Add(timeout))
			apdu := BuildAARQ(cfg.Password, cfg.MaxPDUSize)
			out := EncodeWrapper(cfg.ClientWPort, cfg.ServerWPort, apdu)
			if _, err := conn.Write(out); err != nil {
				_ = conn.Close()
				return nil, err
			}
			fc, sum := DescribeAPDU(apdu)
			c.logFrame(core.DirTX, conn.RemoteAddr().String(), fc, sum, apdu, false)
			wf, err := ReadWrapper(conn)
			if err != nil {
				_ = conn.Close()
				return nil, err
			}
			rfc, rsum := DescribeAPDU(wf.Payload)
			c.logFrame(core.DirRX, addr, rfc, rsum, wf.Payload, rfc == "EXC")
			if !ParseAAREAccepted(wf.Payload) {
				_ = conn.Close()
				return nil, errors.New(core.Tr("DLMS AARE 拒绝建立应用关联（请检查 LLS 密码）", "DLMS AARE rejected application association (check LLS password)"))
			}
			_ = conn.SetDeadline(time.Time{})
			return conn, nil
		},
		ReadFrame: func(conn net.Conn) ([]byte, error) {
			wf, err := ReadWrapper(conn)
			if err != nil {
				return nil, err
			}
			return wf.Payload, nil
		},
		OnDisconnected: func(peer string, err error, _ bool) {
			c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("与 DLMS/COSEM 服务端 %s 连接已断开: %v", "Disconnected from DLMS/COSEM server %s: %v"), peer, err))
		},
		OnReconnectResult: func(peer string, err error) {
			if err != nil {
				c.logFrame(core.DirSYS, addr, "RECONNECT", fmt.Sprintf(core.Tr("重连 DLMS/COSEM %s 失败: %v", "Failed to reconnect DLMS/COSEM %s: %v"), addr, err), nil, true)
			} else {
				c.logFrame(core.DirSYS, addr, "RECONNECT", fmt.Sprintf(core.Tr("重新连接并建立 DLMS/COSEM 关联成功: %s", "Reconnected and established DLMS/COSEM association: %s"), addr), nil, false)
			}
		},
		OnStateChange: func(state, lastErr string) {
			c.mu.Lock()
			c.state = state
			c.lastError = lastErr
			c.mu.Unlock()
		},
	})

	if _, err := cli.Start(); err != nil {
		c.logFrame(core.DirSYS, addr, "ERROR", fmt.Sprintf(core.Tr("连接/握手 DLMS/COSEM 服务端 %s 失败: %v", "Failed to connect/handshake DLMS/COSEM server %s: %v"), addr, err), nil, true)
		return err
	}
	c.mu.Lock()
	c.tcpCli = cli
	c.mu.Unlock()
	c.logSys("CONNECT", fmt.Sprintf(core.Tr("已建立 DLMS/COSEM 关联 %s (WPort %d→%d)", "Established DLMS/COSEM association %s (WPort %d→%d)"), addr, cfg.ClientWPort, cfg.ServerWPort))
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.RLock()
	cli := c.tcpCli
	c.mu.RUnlock()
	if cli == nil {
		return errors.New(core.Tr("DLMS/COSEM 客户端未启动", "DLMS/COSEM client is not started"))
	}
	return cli.Reconnect()
}

func (c *Client) Stop() error {
	c.mu.Lock()
	cli := c.tcpCli
	cfg := c.cfg
	c.tcpCli = nil
	c.state = core.ConnStateStopped
	c.lastError = ""
	c.mu.Unlock()
	if cli != nil {
		cli.Stop(func(conn net.Conn) {
			_, _ = conn.Write(EncodeWrapper(cfg.ClientWPort, cfg.ServerWPort, berTLV(TagRLRQ, berTLV(0x80, []byte{0x00}))))
		})
	}
	c.logSys("STOP", core.Tr("DLMS/COSEM 客户端已断开", "DLMS/COSEM client disconnected"))
	return nil
}

func (c *Client) exchange(apdu []byte) ([]byte, error) {
	c.mu.RLock()
	cli := c.tcpCli
	cfg := c.cfg
	c.mu.RUnlock()
	if cli == nil {
		return nil, errors.New(core.Tr("DLMS/COSEM 客户端未连接", "DLMS/COSEM client is not connected"))
	}
	out := EncodeWrapper(cfg.ClientWPort, cfg.ServerWPort, apdu)
	fc, sum := DescribeAPDU(apdu)
	resp, err := cli.RoundTrip(out, time.Duration(cfg.TimeoutMs)*time.Millisecond, func(peer string) {
		c.logFrame(core.DirTX, peer, fc, sum, apdu, false)
	})
	if err != nil {
		return nil, err
	}
	rfc, rsum := DescribeAPDU(resp)
	c.logFrame(core.DirRX, fmt.Sprintf("%s:%d", cfg.Host, cfg.Port), rfc, rsum, resp, rfc == "EXC")
	return resp, nil
}

func (c *Client) Get(classID uint16, obisStr string, attr byte) (COSEMValue, error) {
	ob, err := ParseOBIS(obisStr)
	if err != nil {
		return COSEMValue{}, err
	}
	inv := byte(c.invokeSeq.Add(1) & 0x7F)
	req := make([]byte, 13)
	req[0], req[1], req[2] = TagGetRequest, 0x01, inv
	binary.BigEndian.PutUint16(req[3:5], classID)
	copy(req[5:11], ob[:])
	req[11], req[12] = attr, 0x00 // access-selection absent
	resp, err := c.exchange(req)
	if err != nil {
		return COSEMValue{}, err
	}
	if len(resp) < 5 || resp[0] != TagGetResponse {
		return COSEMValue{}, fmt.Errorf(core.Tr("异常 GET 应答: % X", "Unexpected GET response: % X"), resp)
	}
	if resp[3] != 0x00 {
		return COSEMValue{}, fmt.Errorf(core.Tr("Data-Access-Result 错误码: %d", "Data-Access-Result error code: %d"), resp[4])
	}
	val, _, err := DecodeCOSEMData(resp[4:])
	return val, err
}

func (c *Client) Set(classID uint16, obisStr string, attr byte, val COSEMValue) error {
	ob, err := ParseOBIS(obisStr)
	if err != nil {
		return err
	}
	enc, err := EncodeCOSEMData(val)
	if err != nil {
		return err
	}
	inv := byte(c.invokeSeq.Add(1) & 0x7F)
	req := make([]byte, 13)
	req[0], req[1], req[2] = TagSetRequest, 0x01, inv
	binary.BigEndian.PutUint16(req[3:5], classID)
	copy(req[5:11], ob[:])
	req[11], req[12] = attr, 0x00
	req = append(req, enc...)
	resp, err := c.exchange(req)
	if err != nil {
		return err
	}
	if len(resp) < 4 || resp[0] != TagSetResponse || resp[3] != ResSuccess {
		return fmt.Errorf(core.Tr("SET 失败: % X", "SET failed: % X"), resp)
	}
	return nil
}

func (c *Client) Action(classID uint16, obisStr string, method byte) error {
	ob, err := ParseOBIS(obisStr)
	if err != nil {
		return err
	}
	inv := byte(c.invokeSeq.Add(1) & 0x7F)
	req := make([]byte, 13)
	req[0], req[1], req[2] = TagActionRequest, 0x01, inv
	binary.BigEndian.PutUint16(req[3:5], classID)
	copy(req[5:11], ob[:])
	req[11], req[12] = method, 0x00
	resp, err := c.exchange(req)
	if err != nil {
		return err
	}
	if len(resp) < 4 || resp[0] != TagActionResponse || resp[3] != ResSuccess {
		return fmt.Errorf(core.Tr("ACTION 失败: % X", "ACTION failed: % X"), resp)
	}
	return nil
}

func (c *Client) logSys(fc, msg string) { c.logFrame(core.DirSYS, "", fc, msg, nil, false) }
func (c *Client) logFrame(dir core.Direction, peer, fc, summary string, raw []byte, isErr bool) {
	if c.host == nil {
		return
	}
	var hx string
	if len(raw) > 0 {
		hx = strings.ToUpper(hex.EncodeToString(raw))
	}
	c.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: dir, Peer: peer, FC: fc, Summary: summary, RawHex: hx, Fields: DescribeFields(raw), IsError: isErr})
}
