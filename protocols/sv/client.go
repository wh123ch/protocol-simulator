package sv

import (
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

// ClientStats holds SV Subscriber health and anomaly counters.
type ClientStats struct {
	RxFrames         uint64 `json:"rxFrames"`
	RxASDUs          uint64 `json:"rxAsdus"`
	RxBytes          uint64 `json:"rxBytes"`
	DecodeErrors     uint64 `json:"decodeErrors"`
	SkippedMismatch  uint64 `json:"skippedMismatch"`
	SelfEchoSkipped  uint64 `json:"selfEchoSkipped"`
	SmpCntGaps       uint64 `json:"smpCntGaps"`
	SmpCntMissing    uint64 `json:"smpCntMissing"`
	SmpCntDuplicates uint64 `json:"smpCntDuplicates"`
	SmpCntOutOfOrder uint64 `json:"smpCntOutOfOrder"`
	ConfRevMismatch  uint64 `json:"confRevMismatch"`
	SmpSynchLoss     uint64 `json:"smpSynchLoss"`
	QualityAbnormal  uint64 `json:"qualityAbnormal"`
	SimulatedFrames  uint64 `json:"simulatedFrames"`
	LastSvID         string `json:"lastSvId"`
	LastDatSet       string `json:"lastDatSet"`
	LastAPPID        string `json:"lastAppId"`
	LastSmpCnt       uint16 `json:"lastSmpCnt"`
	LastConfRev      uint32 `json:"lastConfRev"`
	LastSmpSynch     uint8  `json:"lastSmpSynch"`
	LastSmpSynchText string `json:"lastSmpSynchText"`
	LastSimulated    bool   `json:"lastSimulated"`
	LastPeer         string `json:"lastPeer"`
	LastAnomaly      string `json:"lastAnomaly"`
	LastUpdateTime   string `json:"lastUpdateTime"`
}

// ClientStatus describes the SV Subscriber runtime state.
type ClientStatus struct {
	State      string `json:"state"`
	Transport  string `json:"transport"`
	RemoteAddr string `json:"remoteAddr"`
	LastError  string `json:"lastError"`
}

// ClientStateView is emitted to SvClient.vue (zero raw []byte).
type ClientStateView struct {
	Status    ClientStatus             `json:"status"`
	Stats     ClientStats              `json:"stats"`
	Channels  []ChannelMetrics         `json:"channels"`
	Waveforms [ChannelCount][]float64  `json:"waveforms"`
}

// Client implements an IEC 61850-9-2LE SV Subscriber.
type Client struct {
	host   core.Host
	openL2 func(adapter string) (core.L2Handle, error)

	mu              sync.RWMutex
	cfg             ClientConfig
	running         bool
	state           string
	remoteAddr      string
	lastError       string
	l2              core.L2Handle
	l2SelfMAC       [6]byte
	hasSelfMAC      bool
	filterDstMAC    [6]byte
	hasFilterDstMAC bool
	udpConn         *net.UDPConn
	srvAddr         *net.UDPAddr
	stopCh          chan struct{}

	stats        ClientStats
	hasLastSmp   bool
	lastSmpCnt   uint16
	lockedConf   uint32
	hasConf      bool
	est          *rmsEstimator
	lastSamples  [ChannelCount]ChannelSample
	logSeq       atomic.Uint64
	wg           sync.WaitGroup
}

// NewClient creates a stopped SV Subscriber instance.
func NewClient(host core.Host) *Client {
	cfg := DefaultClientConfig()
	return &Client{
		host:   host,
		openL2: defaultOpenL2,
		cfg:    cfg,
		state:  core.ConnStateStopped,
		est:    newRMSEstimator(cfg.SamplesPerCycle),
	}
}

func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return ClientStatus{
		State:      c.state,
		Transport:  c.cfg.Transport,
		RemoteAddr: c.remoteAddr,
		LastError:  c.lastError,
	}
}

func (c *Client) StateView() ClientStateView {
	c.mu.RLock()
	defer c.mu.RUnlock()
	st := c.stats
	st.LastSmpSynchText = SmpSynchLabel(st.LastSmpSynch)
	return ClientStateView{
		Status: ClientStatus{
			State:      c.state,
			Transport:  c.cfg.Transport,
			RemoteAddr: c.remoteAddr,
			LastError:  c.lastError,
		},
		Stats:     st,
		Channels:  c.est.metrics(c.lastSamples),
		Waveforms: c.est.waveforms(),
	}
}

func (c *Client) ResetStats() {
	c.mu.Lock()
	c.stats = ClientStats{}
	c.hasLastSmp = false
	c.lockedConf = 0
	c.hasConf = false
	c.lastSamples = [ChannelCount]ChannelSample{}
	c.est.reset(c.cfg.SamplesPerCycle)
	c.mu.Unlock()
	c.logSeq.Store(0)
	c.emitState()
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("SV 订阅端已在运行", "SV subscriber is already running"))
	}
	c.cfg = cfg
	c.stats = ClientStats{}
	c.hasLastSmp = false
	c.lockedConf = cfg.ExpectedConfRev
	c.hasConf = cfg.ExpectedConfRev > 0
	c.lastSamples = [ChannelCount]ChannelSample{}
	c.est.reset(cfg.SamplesPerCycle)
	c.logSeq.Store(0)

	c.hasSelfMAC = false
	if m, err := core.ParseMAC(cfg.L2MAC); err == nil {
		c.l2SelfMAC = m
		c.hasSelfMAC = true
	}
	c.hasFilterDstMAC = false
	if strings.TrimSpace(cfg.FilterDstMAC) != "" {
		if m, err := core.ParseMAC(cfg.FilterDstMAC); err == nil {
			c.filterDstMAC = m
			c.hasFilterDstMAC = true
		}
	}

	c.stopCh = make(chan struct{})
	stopCh := c.stopCh

	var lh core.L2Handle
	var uc *net.UDPConn
	var srvAddr *net.UDPAddr
	var remoteAddr string

	if cfg.Transport == TransportL2 {
		opener := c.openL2
		if opener == nil {
			opener = defaultOpenL2
		}
		h, err := opener(cfg.L2Adapter)
		if err != nil {
			c.state = core.ConnStateDisconnected
			c.lastError = err.Error()
			c.mu.Unlock()
			c.logSys("ERROR", core.Tr("打开 SV L2 (0x88BA) 失败: ", "Failed to open SV L2 (0x88BA): ")+err.Error(), true)
			c.emitState()
			return err
		}
		lh = h
		remoteAddr = fmt.Sprintf("l2://%s (0x88BA)", cfg.L2Adapter)
	} else {
		target := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.UDPPort))
		ua, err := net.ResolveUDPAddr("udp4", target)
		if err != nil {
			c.state = core.ConnStateDisconnected
			c.lastError = err.Error()
			c.mu.Unlock()
			c.logSys("ERROR", err.Error(), true)
			return err
		}
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
		if err != nil {
			c.state = core.ConnStateDisconnected
			c.lastError = err.Error()
			c.mu.Unlock()
			c.logSys("ERROR", err.Error(), true)
			return err
		}
		uc = conn
		srvAddr = ua
		remoteAddr = "udp-sim://" + target
	}

	c.l2 = lh
	c.udpConn = uc
	c.srvAddr = srvAddr
	c.remoteAddr = remoteAddr
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.running = true
	c.wg.Add(1)
	c.mu.Unlock()

	c.logSys("CONNECT", fmt.Sprintf(core.Tr("SV 订阅端已启动 (%s)", "SV subscriber started (%s)"), remoteAddr), false)
	if uc != nil && srvAddr != nil {
		sub := []byte(udpSimSubMagic)
		if _, err := uc.WriteToUDP(sub, srvAddr); err == nil {
			c.logFrame(core.DirTX, srvAddr.String(), "SUB", core.Tr("发送 UDP-Sim 订阅注册信标", "Sent UDP-Sim subscribe beacon"), sub, DescribeSVFrameFields(sub, false), false)
		}
		go c.udpReadLoop(uc, stopCh)
	} else if lh != nil {
		go c.l2ReadLoop(lh, stopCh)
	}
	c.emitState()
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
	lh := c.l2
	uc := c.udpConn
	sa := c.srvAddr
	peer := c.remoteAddr
	c.l2 = nil
	c.udpConn = nil
	c.srvAddr = nil
	c.stopCh = nil
	c.state = core.ConnStateStopped
	c.lastError = ""
	c.mu.Unlock()

	if uc != nil && sa != nil {
		unsub := []byte(udpSimUnsubMagic)
		if _, err := uc.WriteToUDP(unsub, sa); err == nil {
			c.logFrame(core.DirTX, sa.String(), "UNSUB", core.Tr("发送 UDP-Sim 取消订阅信标", "Sent UDP-Sim unsubscribe beacon"), unsub, DescribeSVFrameFields(unsub, false), false)
		}
	}
	if stopCh != nil {
		close(stopCh)
	}
	if lh != nil {
		_ = lh.Close()
	}
	if uc != nil {
		_ = uc.Close()
	}
	c.wg.Wait()
	c.logSys("STOP", fmt.Sprintf(core.Tr("SV 订阅端已停止 (%s)", "SV subscriber stopped (%s)"), peer), false)
	c.emitState()
	return nil
}

func (c *Client) l2ReadLoop(lh core.L2Handle, stopCh <-chan struct{}) {
	defer c.wg.Done()
	emitTicker := time.NewTicker(200 * time.Millisecond)
	defer emitTicker.Stop()

	for {
		select {
		case <-stopCh:
			return
		case <-emitTicker.C:
			c.emitState()
		default:
		}
		raw, err := lh.ReadPacket()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				c.markError(err)
				return
			}
		}
		if len(raw) == 0 {
			continue
		}
		c.handleEthPacket(raw)
	}
}

func (c *Client) udpReadLoop(uc *net.UDPConn, stopCh <-chan struct{}) {
	defer c.wg.Done()
	buf := make([]byte, 4096)
	lastEmit := time.Now()
	for {
		_ = uc.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, remote, err := uc.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if time.Since(lastEmit) >= 200*time.Millisecond {
					c.emitState()
					lastEmit = time.Now()
				}
				continue
			}
			c.markError(err)
			return
		}
		if n > 0 {
			raw := append([]byte(nil), buf[:n]...)
			c.handleSVPDU(remote.String(), raw, false, raw)
		}
		if time.Since(lastEmit) >= 200*time.Millisecond {
			c.emitState()
			lastEmit = time.Now()
		}
	}
}

func (c *Client) markError(err error) {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return
	}
	c.state = core.ConnStateDisconnected
	c.lastError = err.Error()
	c.mu.Unlock()
	c.logSys("ERROR", err.Error(), true)
	c.emitState()
}

func (c *Client) handleEthPacket(raw []byte) {
	eth, err := core.DecodeEthFrame(raw)
	if err != nil {
		c.mu.Lock()
		c.stats.DecodeErrors++
		c.mu.Unlock()
		c.logFrame(core.DirRX, "", "BAD", err.Error(), raw, DescribeSVFrameFields(raw, true), true)
		return
	}
	if eth.EtherType != EtherTypeSV {
		return
	}
	c.mu.Lock()
	if c.hasSelfMAC && eth.Src == c.l2SelfMAC {
		c.stats.SelfEchoSkipped++
		c.mu.Unlock()
		return
	}
	if c.hasFilterDstMAC && eth.Dst != c.filterDstMAC {
		c.stats.SkippedMismatch++
		c.mu.Unlock()
		return
	}
	c.mu.Unlock()
	c.handleSVPDU(core.FormatMAC(eth.Src), eth.Payload, true, raw)
}

func (c *Client) handleSVPDU(peer string, pdu []byte, isEth bool, logRaw []byte) {
	f, err := DecodeSVPDU(pdu)
	if err != nil {
		c.mu.Lock()
		c.stats.DecodeErrors++
		c.stats.LastAnomaly = err.Error()
		c.mu.Unlock()
		c.logFrame(core.DirRX, peer, "BAD", err.Error(), logRaw, DescribeSVFrameFields(logRaw, isEth), true)
		return
	}

	c.mu.Lock()
	if c.cfg.FilterAPPID >= 0 && int(f.APPID) != c.cfg.FilterAPPID {
		c.stats.SkippedMismatch++
		c.mu.Unlock()
		return
	}

	c.stats.RxFrames++
	c.stats.RxBytes += uint64(len(logRaw))
	c.stats.LastAPPID = fmt.Sprintf("0x%04X", f.APPID)
	c.stats.LastSimulated = f.Simulated()
	c.stats.LastPeer = peer
	c.stats.LastUpdateTime = time.Now().Format("15:04:05.000")
	if f.Simulated() {
		c.stats.SimulatedFrames++
	}

	limit := c.cfg.smpCntLimit()
	var anomalies []string
	var lastSmp uint16
	var lastSynch uint8

	for _, a := range f.SavPdu.ASDUs {
		c.stats.RxASDUs++
		c.stats.LastSvID = a.SvID
		c.stats.LastDatSet = a.DatSet
		c.stats.LastSmpCnt = a.SmpCnt
		c.stats.LastConfRev = a.ConfRev
		lastSmp = a.SmpCnt

		// confRev check
		if !c.hasConf {
			c.lockedConf = a.ConfRev
			c.hasConf = true
		} else if a.ConfRev != c.lockedConf {
			c.stats.ConfRevMismatch++
			anomalies = append(anomalies, fmt.Sprintf("confRev=%d!=%d", a.ConfRev, c.lockedConf))
		}

		// smpSynch check
		if a.HasSmpSynch {
			c.stats.LastSmpSynch = a.SmpSynch
			lastSynch = a.SmpSynch
			if a.SmpSynch == SmpSynchNone {
				c.stats.SmpSynchLoss++
				anomalies = append(anomalies, "smpSynch=0")
			}
		}

		// smpCnt sequence check (gap / duplicate / out-of-order)
		if c.hasLastSmp {
			expected := (c.lastSmpCnt + 1) % limit
			if a.SmpCnt == c.lastSmpCnt {
				c.stats.SmpCntDuplicates++
				anomalies = append(anomalies, fmt.Sprintf("dup(%d)", a.SmpCnt))
			} else if a.SmpCnt != expected {
				diff := (int(a.SmpCnt) - int(expected) + int(limit)) % int(limit)
				if diff > 0 && diff < int(limit)/2 {
					c.stats.SmpCntGaps++
					c.stats.SmpCntMissing += uint64(diff)
					anomalies = append(anomalies, fmt.Sprintf("gap(%d->%d,miss=%d)", c.lastSmpCnt, a.SmpCnt, diff))
					c.lastSmpCnt = a.SmpCnt
				} else {
					c.stats.SmpCntOutOfOrder++
					anomalies = append(anomalies, fmt.Sprintf("ooo(%d->%d)", c.lastSmpCnt, a.SmpCnt))
				}
			} else {
				c.lastSmpCnt = a.SmpCnt
			}
		} else {
			c.lastSmpCnt = a.SmpCnt
			c.hasLastSmp = true
		}

		// PhsMeas1 decoding & Quality inspection
		if len(a.SeqData) == PhsMeas1Size {
			chs, cerr := DecodePhsMeas1(a.SeqData)
			if cerr == nil {
				c.lastSamples = chs
				c.est.push(a.SmpCnt, chs)
				abn := false
				for ci := 0; ci < ChannelCount; ci++ {
					if chs[ci].Quality != 0 {
						abn = true
						break
					}
				}
				if abn {
					c.stats.QualityAbnormal++
					anomalies = append(anomalies, firstAbnormalQuality(chs))
				}
			} else {
				c.stats.DecodeErrors++
				anomalies = append(anomalies, cerr.Error())
			}
		}
	}

	isErr := len(anomalies) > 0
	if isErr {
		c.stats.LastAnomaly = strings.Join(anomalies, "; ")
	}
	everyN := c.cfg.LogSampleEveryN
	svID := c.stats.LastSvID
	c.mu.Unlock()

	seq := c.logSeq.Add(1)
	if isErr || everyN <= 1 || seq == 1 || seq%uint64(everyN) == 0 {
		summary := fmt.Sprintf("SV %s smpCnt=%d noASDU=%d synch=%d", svID, lastSmp, len(f.SavPdu.ASDUs), lastSynch)
		if isErr {
			summary += " [" + strings.Join(anomalies, ", ") + "]"
		}
		c.logFrame(core.DirRX, peer, "SV", summary, logRaw, DescribeSVFrameFields(logRaw, isEth), isErr)
	}
}

func (c *Client) logSys(fc, summary string, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (c *Client) logFrame(dir core.Direction, peer, fc, summary string, raw []byte, fields []core.FieldDetail, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    core.FormatHexBytes(raw),
		Fields:    fields,
		IsError:   isErr,
	})
}

func (c *Client) emitState() {
	if c.host == nil {
		return
	}
	c.host.Emit("sv:client_state", c.StateView())
}
