package profibus

import (
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"protosim/core"
)

const (
	StateInit   = "INIT"
	StateWDiag  = "WDIAG"
	StateWPrm   = "WPRM"
	StateWCfg   = "WCFG"
	StateWDXRdy = "WDXRDY"
	StateDX     = "DX"
)

type ClientConfig struct {
	core.SerialConfig
	MasterAddr  byte   `json:"masterAddr"`
	SlaveAddr   byte   `json:"slaveAddr"`
	IdentNumber uint16 `json:"identNumber"`
	CfgHex      string `json:"cfgHex"`
	WDFact1     byte   `json:"wdFact1"`
	WDFact2     byte   `json:"wdFact2"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		SerialConfig: core.DefaultSerialConfig(9600, 8, "E", "1", 1000),
		MasterAddr:   2,
		SlaveAddr:    3,
		IdentNumber:  0x0515,
		CfgHex:       "31",
		WDFact1:      10,
		WDFact2:      10,
	}
}

type ClientStatus struct {
	State     string `json:"state"`
	Connected bool   `json:"connected"`
	PortName  string `json:"portName"`
	DPMState  string `json:"dpmState"`
	LastError string `json:"lastError"`
}

type PollTask struct {
	ID         string `json:"id"`
	Enabled    bool   `json:"enabled"`
	OutputHex  string `json:"outputHex"`
	IntervalMs int    `json:"intervalMs"`
	LastValue  string `json:"lastValue"`
	LastError  string `json:"lastError"`
	UpdatedAt  string `json:"updatedAt"`
}

type Client struct {
	host core.Host

	mu        sync.RWMutex
	reqMu     sync.Mutex
	cfg       ClientConfig
	rwc       io.ReadWriteCloser
	running   bool
	dpmState  string
	fcb       bool
	fcv       bool
	lastError string
	stopCh    chan struct{}

	pollsMu sync.RWMutex
	polls   []PollTask
	wg      sync.WaitGroup
}

func NewClient(host core.Host) *Client {
	return &Client{host: host, cfg: DefaultClientConfig(), dpmState: StateInit, fcb: true}
}

func (c *Client) GetConfig() ClientConfig { c.mu.RLock(); defer c.mu.RUnlock(); return c.cfg }

func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	st := core.ConnStateStopped
	if c.running {
		st = core.ConnStateConnected
	}
	return ClientStatus{
		State: st, Connected: c.running, PortName: c.cfg.PortName, DPMState: c.dpmState, LastError: c.lastError,
	}
}

func (c *Client) ListPolls() []PollTask {
	c.pollsMu.RLock()
	defer c.pollsMu.RUnlock()
	return append([]PollTask(nil), c.polls...)
}

func (c *Client) SetPolls(tasks []PollTask) []PollTask {
	c.pollsMu.Lock()
	c.polls = append([]PollTask(nil), tasks...)
	c.pollsMu.Unlock()
	return c.ListPolls()
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.SerialConfig = core.NormalizeSerialConfig(cfg.SerialConfig, 9600, 8, "E", "1", 1000)
	port, err := core.OpenSerial(cfg.SerialConfig)
	if err != nil {
		return err
	}
	return c.StartWithIO(cfg, port)
}

func (c *Client) StartWithIO(cfg ClientConfig, rwc io.ReadWriteCloser) error {
	cfg.SerialConfig = core.NormalizeSerialConfig(cfg.SerialConfig, 9600, 8, "E", "1", 1000)
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		_ = rwc.Close()
		return errors.New(core.Tr("PROFIBUS 主站已打开", "PROFIBUS master is already open"))
	}
	c.cfg = cfg
	c.rwc = rwc
	c.running = true
	c.dpmState = StateInit
	c.fcb = true
	c.fcv = false
	c.lastError = ""
	c.stopCh = make(chan struct{})
	stopCh := c.stopCh
	c.mu.Unlock()

	c.host.Log(core.FrameLog{
		Direction: core.DirSYS, FC: "CONNECT",
		Summary: fmt.Sprintf(core.Tr("已打开 PROFIBUS DP-V0 主站串口 %s (%s)", "Opened PROFIBUS DP-V0 master serial port %s (%s)"), cfg.PortName, core.FormatSerialSummary(cfg.SerialConfig)),
	})
	c.host.Emit("pb:client_status", c.Status())
	c.wg.Add(1)
	go c.pollLoop(stopCh)
	return nil
}

func (c *Client) Stop() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	c.running = false
	stopCh := c.stopCh
	rwc := c.rwc
	c.rwc = nil
	c.dpmState = StateInit
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if rwc != nil {
		_ = rwc.Close()
	}
	c.wg.Wait()
	c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: core.Tr("PROFIBUS DP-V0 主站串口已关闭", "PROFIBUS DP-V0 master serial port closed")})
	c.host.Emit("pb:client_status", c.Status())
	return nil
}

func (c *Client) nextFC(baseFunc byte, useFCB bool) byte {
	fc := FCReq | baseFunc
	if useFCB {
		fc |= FCFCV
		if c.fcb {
			fc |= FCFCB
		}
	}
	return fc
}

func (c *Client) transact(f FDLFrame, label string, expectResp bool) (FDLFrame, error) {
	c.reqMu.Lock()
	defer c.reqMu.Unlock()
	c.mu.RLock()
	rwc := c.rwc
	timeout := time.Duration(c.cfg.TimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if rwc == nil {
		return FDLFrame{}, errors.New(core.Tr("PROFIBUS 串口未打开", "PROFIBUS serial port is not open"))
	}
	raw, err := EncodeFDL(f)
	if err != nil {
		return FDLFrame{}, err
	}
	if _, err := rwc.Write(raw); err != nil {
		return FDLFrame{}, err
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirTX, Peer: fmt.Sprintf("Slave#%d", f.DA), FC: label,
		Summary: fmt.Sprintf("PROFIBUS %s DA=%d", label, f.DA),
		RawHex:  formatHex(raw), Fields: DescribeFDLFields(raw),
	})
	if !expectResp {
		return FDLFrame{}, nil
	}

	deadline := time.Now().Add(timeout)
	var acc []byte
	buf := make([]byte, 256)
	for time.Now().Before(deadline) {
		n, rerr := rwc.Read(buf)
		if n > 0 {
			acc = append(acc, buf[:n]...)
			for len(acc) > 0 {
				rf, consumed, needMore, ferr := ExtractFDLFrame(acc)
				if needMore {
					if consumed > 0 {
						acc = acc[consumed:]
					}
					break
				}
				rraw := append([]byte(nil), acc[:consumed]...)
				acc = acc[consumed:]
				if ferr != nil {
					continue
				}
				c.mu.Lock()
				c.fcb = !c.fcb // Toggle FCB after valid response per fdl.py:55-58
				c.mu.Unlock()
				c.host.Log(core.FrameLog{
					Direction: core.DirRX, Peer: fmt.Sprintf("Slave#%d", rf.SA), FC: label + "_Res",
					Summary: fmt.Sprintf(core.Tr("PROFIBUS %s 应答 (%dB)", "PROFIBUS %s response (%dB)"), label, len(rraw)),
					RawHex:  formatHex(rraw), Fields: DescribeFDLFields(rraw),
				})
				return rf, nil
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return FDLFrame{}, rerr
			}
		}
	}
	return FDLFrame{}, fmt.Errorf(core.Tr("PROFIBUS %s 等待从站应答超时", "PROFIBUS %s timed out waiting for slave response"), label)
}

func (c *Client) FDLStat() (map[string]any, error) {
	cfg := c.GetConfig()
	rf, err := c.transact(FDLFrame{SD: SD1, DA: cfg.SlaveAddr, SA: cfg.MasterAddr, FC: c.nextFC(FCFDLStat, false)}, "FDL_Stat", true)
	if err != nil {
		return nil, err
	}
	c.setDPMState(StateWDiag)
	return map[string]any{"fc": fcSummary(rf.FC), "slaveReady": rf.FC&FCSTypeMask == FCSlave}, nil
}

func (c *Client) SlaveDiag() (map[string]any, error) {
	cfg := c.GetConfig()
	rf, err := c.transact(FDLFrame{
		SD: SD2, DA: cfg.SlaveAddr, SA: cfg.MasterAddr, FC: c.nextFC(FCSRDhi, c.fcv),
		DAE: []byte{DSAP_SLAVE_DIAG}, SAE: []byte{SSAP_MS0},
	}, "Slave_Diag", true)
	if err != nil {
		return nil, err
	}
	d, err := DecodeSlaveDiag(rf.DU)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.fcv = true
	c.mu.Unlock()
	if d.IsReadyDataEx() {
		c.setDPMState(StateDX)
	}
	return map[string]any{
		"b0":          fmt.Sprintf("0x%02X", d.B0),
		"b1":          fmt.Sprintf("0x%02X", d.B1),
		"b2":          fmt.Sprintf("0x%02X", d.B2),
		"masterAdd":   d.MasterAdd,
		"identNumber": fmt.Sprintf("0x%04X", d.IdentNumber),
		"readyDX":     d.IsReadyDataEx(),
		"extDiagHex":  formatHex(d.ExtDiag),
	}, nil
}

func (c *Client) SetPrm() (map[string]any, error) {
	cfg := c.GetConfig()
	du := EncodeSetPrm(SetPrm{
		StationStatus: PrmLockReq | PrmWdOn,
		WDFact1:       cfg.WDFact1,
		WDFact2:       cfg.WDFact2,
		IdentNumber:   cfg.IdentNumber,
	})
	rf, err := c.transact(FDLFrame{
		SD: SD2, DA: cfg.SlaveAddr, SA: cfg.MasterAddr, FC: c.nextFC(FCSRDhi, true),
		DAE: []byte{DSAP_SET_PRM}, SAE: []byte{SSAP_MS0}, DU: du,
	}, "Set_Prm", true)
	if err != nil {
		return nil, err
	}
	ok := rf.SD == SC
	if ok {
		c.setDPMState(StateWCfg)
	}
	return map[string]any{"ackSC": ok}, nil
}

func (c *Client) ChkCfg(cfgHex string) (map[string]any, error) {
	cfg := c.GetConfig()
	if cfgHex == "" {
		cfgHex = cfg.CfgHex
	}
	b, err := parseHex(cfgHex)
	if err != nil {
		return nil, err
	}
	rf, err := c.transact(FDLFrame{
		SD: SD2, DA: cfg.SlaveAddr, SA: cfg.MasterAddr, FC: c.nextFC(FCSRDhi, true),
		DAE: []byte{DSAP_CHK_CFG}, SAE: []byte{SSAP_MS0}, DU: b,
	}, "Chk_Cfg", true)
	if err != nil {
		return nil, err
	}
	ok := rf.SD == SC
	if ok {
		c.setDPMState(StateWDXRdy)
	}
	return map[string]any{"ackSC": ok}, nil
}

func (c *Client) BringUp() (map[string]any, error) {
	r1, err := c.FDLStat()
	if err != nil {
		return nil, err
	}
	r2, err := c.SlaveDiag()
	if err != nil {
		return nil, err
	}
	r3, err := c.SetPrm()
	if err != nil {
		return nil, err
	}
	r4, err := c.ChkCfg("")
	if err != nil {
		return nil, err
	}
	r5, err := c.SlaveDiag()
	if err != nil {
		return nil, err
	}
	return map[string]any{"fdlStat": r1, "diag1": r2, "setPrm": r3, "chkCfg": r4, "diag2": r5, "dpmState": c.Status().DPMState}, nil
}

func (c *Client) DataExchange(outputHex string) (map[string]any, error) {
	cfg := c.GetConfig()
	outB, err := parseHex(outputHex)
	if err != nil {
		return nil, err
	}
	rf, err := c.transact(FDLFrame{
		SD: SD2, DA: cfg.SlaveAddr, SA: cfg.MasterAddr, FC: c.nextFC(FCSRDhi, true), DU: outB,
	}, "Data_Exchange", true)
	if err != nil {
		return nil, err
	}
	needDiag := rf.FC&FCResMask == FCDH || rf.FC&FCResMask == FCRDH
	if needDiag {
		c.setDPMState(StateWDXRdy)
	}
	return map[string]any{"ackSC": rf.SD == SC, "inputHex": formatHex(rf.DU), "diagReq": needDiag, "fc": fcSummary(rf.FC)}, nil
}

func (c *Client) GlobalControl(cmd, grp byte) error {
	cfg := c.GetConfig()
	_, err := c.transact(FDLFrame{
		SD: SD2, DA: AddrMCast, SA: cfg.MasterAddr, FC: FCReq | FCSDNhi,
		DAE: []byte{DSAP_GLOBAL_CONTROL}, SAE: []byte{SSAP_MS0}, DU: []byte{cmd, grp},
	}, "Global_Control", false)
	return err
}

func (c *Client) setDPMState(st string) {
	c.mu.Lock()
	c.dpmState = st
	c.mu.Unlock()
	c.host.Emit("pb:client_status", c.Status())
}

func (c *Client) pollLoop(stopCh <-chan struct{}) {
	defer c.wg.Done()
	t := time.NewTicker(200 * time.Millisecond)
	defer t.Stop()
	last := make(map[string]time.Time)
	for {
		select {
		case <-stopCh:
			return
		case now := <-t.C:
			c.pollsMu.RLock()
			snap := append([]PollTask(nil), c.polls...)
			c.pollsMu.RUnlock()
			changed := false
			for _, task := range snap {
				if !task.Enabled {
					continue
				}
				iv := task.IntervalMs
				if iv < 200 {
					iv = 1000
				}
				if l, ok := last[task.ID]; ok && now.Sub(l) < time.Duration(iv)*time.Millisecond {
					continue
				}
				last[task.ID] = now
				res, err := c.DataExchange(task.OutputHex)
				c.pollsMu.Lock()
				for j := range c.polls {
					if c.polls[j].ID == task.ID {
						c.polls[j].UpdatedAt = now.Format("15:04:05.000")
						if err != nil {
							c.polls[j].LastError = err.Error()
							c.polls[j].LastValue = ""
						} else {
							c.polls[j].LastError = ""
							c.polls[j].LastValue = fmt.Sprintf("%v (diag=%v)", res["inputHex"], res["diagReq"])
						}
						changed = true
						break
					}
				}
				c.pollsMu.Unlock()
			}
			if changed {
				c.host.Emit("pb:polls", c.ListPolls())
			}
		}
	}
}
