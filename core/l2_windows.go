//go:build windows

package core

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Pure-Go dynamic binding to Npcap wpcap.dll (zero CGO, zero gcc, zero SDK headers).
// Supports both native Npcap path (C:\Windows\System32\Npcap\wpcap.dll, WinPcapCompatible=0)
// and WinPcap API-compatible path (wpcap.dll in System32).

const (
	pcapIfLoopback = 0x00000001
	pcapIfUp       = 0x00000002
	pcapErrBufSize = 256
)

type pcapIf struct {
	next        *pcapIf
	name        *byte
	description *byte
	addresses   *pcapAddr
	flags       uint32
}

type pcapAddr struct {
	next      *pcapAddr
	addr      *rawSockaddr
	netmask   *rawSockaddr
	broadaddr *rawSockaddr
	dstaddr   *rawSockaddr
}

type rawSockaddr struct {
	family uint16
	data   [14]byte
}

// Windows x64 pcap_pkthdr uses 32-bit long tv_sec/tv_usec (16B total).
type pcapPktHdr struct {
	tvSec  int32
	tvUsec int32
	caplen uint32
	len    uint32
}

type bpfProgram struct {
	bfLen   uint32
	_       uint32
	bfInsns uintptr
}

var (
	pcapOnce sync.Once
	pcapErr  error
	pcapPath string
	pcapDLL  *windows.DLL

	procLibVersion   *windows.Proc
	procFindAllDevs  *windows.Proc
	procFreeAllDevs  *windows.Proc
	procOpenLive     *windows.Proc
	procClose        *windows.Proc
	procNextEx       *windows.Proc
	procSendPacket   *windows.Proc
	procGetErr       *windows.Proc
	procCompile      *windows.Proc
	procSetFilter    *windows.Proc
	procFreeCode     *windows.Proc
	procSetMinToCopy *windows.Proc
)

func loadNpcap() error {
	pcapOnce.Do(func() {
		sysDir, err := windows.GetSystemDirectory()
		if err != nil {
			sysDir = `C:\Windows\System32`
		}
		candidates := []string{
			filepath.Join(sysDir, "Npcap", "wpcap.dll"),
			filepath.Join(sysDir, "wpcap.dll"),
		}
		var handle windows.Handle
		var loadedPath string
		var lastErr error
		for _, cand := range candidates {
			// LOAD_WITH_ALTERED_SEARCH_PATH lets wpcap.dll resolve sibling Packet.dll in System32\Npcap\.
			h, e := windows.LoadLibraryEx(cand, 0, windows.LOAD_WITH_ALTERED_SEARCH_PATH)
			if e == nil {
				handle = h
				loadedPath = cand
				break
			}
			lastErr = e
		}
		if handle == 0 {
			pcapErr = fmt.Errorf(Tr("未找到或无法加载 Npcap wpcap.dll: %w", "Npcap wpcap.dll not found or failed to load: %w"), lastErr)
			return
		}
		pcapPath = loadedPath
		pcapDLL = &windows.DLL{Name: loadedPath, Handle: handle}

		lookup := func(name string) (*windows.Proc, error) {
			return pcapDLL.FindProc(name)
		}
		if procLibVersion, pcapErr = lookup("pcap_lib_version"); pcapErr != nil {
			return
		}
		if procFindAllDevs, pcapErr = lookup("pcap_findalldevs"); pcapErr != nil {
			return
		}
		if procFreeAllDevs, pcapErr = lookup("pcap_freealldevs"); pcapErr != nil {
			return
		}
		if procOpenLive, pcapErr = lookup("pcap_open_live"); pcapErr != nil {
			return
		}
		if procClose, pcapErr = lookup("pcap_close"); pcapErr != nil {
			return
		}
		if procNextEx, pcapErr = lookup("pcap_next_ex"); pcapErr != nil {
			return
		}
		if procSendPacket, pcapErr = lookup("pcap_sendpacket"); pcapErr != nil {
			return
		}
		if procGetErr, pcapErr = lookup("pcap_geterr"); pcapErr != nil {
			return
		}
		if procCompile, pcapErr = lookup("pcap_compile"); pcapErr != nil {
			return
		}
		if procSetFilter, pcapErr = lookup("pcap_setfilter"); pcapErr != nil {
			return
		}
		if procFreeCode, pcapErr = lookup("pcap_freecode"); pcapErr != nil {
			return
		}
		// Optional low-latency helper present in Npcap/WinPcap.
		procSetMinToCopy, _ = lookup("pcap_setmintocopy")
	})
	return pcapErr
}

func cString(ptr *byte) string {
	if ptr == nil {
		return ""
	}
	var out []byte
	for i := 0; i < 4096; i++ {
		b := *(*byte)(unsafe.Add(unsafe.Pointer(ptr), i))
		if b == 0 {
			break
		}
		out = append(out, b)
	}
	return string(out)
}

// cStringAddr reads a NUL-terminated C string returned as a uintptr by a Win32/Npcap DLL call
// without converting uintptr directly to unsafe.Pointer (satisfies go vet unsafeptr).
func cStringAddr(addr uintptr) string {
	if addr == 0 {
		return ""
	}
	proc := windows.CurrentProcess()
	var out []byte
	var buf [64]byte
	for off := uintptr(0); off < 4096; {
		var n uintptr
		if err := windows.ReadProcessMemory(proc, addr+off, &buf[0], uintptr(len(buf)), &n); err != nil || n == 0 {
			// Fall back to byte-by-byte read near page boundary.
			if err := windows.ReadProcessMemory(proc, addr+off, &buf[0], 1, &n); err != nil || n == 0 {
				break
			}
		}
		chunk := buf[:n]
		if idx := bytes.IndexByte(chunk, 0); idx >= 0 {
			out = append(out, chunk[:idx]...)
			break
		}
		out = append(out, chunk...)
		off += n
	}
	return string(out)
}

func cBytes(s string) []byte {
	b := make([]byte, len(s)+1)
	copy(b, s)
	return b
}

// GetNpcapInfo probes Npcap DLL presence and version without opening any adapter.
func GetNpcapInfo() NpcapInfo {
	if err := loadNpcap(); err != nil {
		return NpcapInfo{Available: false, Error: err.Error()}
	}
	vptr, _, _ := procLibVersion.Call()
	ver := cStringAddr(vptr)
	return NpcapInfo{
		Available: true,
		Version:   ver,
		DLLPath:   pcapPath,
	}
}

type winAdapterMeta struct {
	Friendly string
	MAC      string
	IPv4     []string
}

func readWinAdapterMeta() map[string]winAdapterMeta {
	meta := make(map[string]winAdapterMeta)
	size := uint32(15000)
	var buf []byte
	for i := 0; i < 4; i++ {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_INCLUDE_PREFIX, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW {
			return meta
		}
	}
	aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
	for ; aa != nil; aa = aa.Next {
		guid := strings.ToUpper(cString(aa.AdapterName))
		if guid == "" {
			continue
		}
		var m winAdapterMeta
		if aa.FriendlyName != nil {
			m.Friendly = windows.UTF16PtrToString(aa.FriendlyName)
		}
		if aa.PhysicalAddressLength == 6 {
			m.MAC = fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X",
				aa.PhysicalAddress[0], aa.PhysicalAddress[1], aa.PhysicalAddress[2],
				aa.PhysicalAddress[3], aa.PhysicalAddress[4], aa.PhysicalAddress[5])
		}
		for ua := aa.FirstUnicastAddress; ua != nil; ua = ua.Next {
			sa := ua.Address.Sockaddr
			if sa != nil && sa.Addr.Family == windows.AF_INET {
				raw := (*windows.RawSockaddrInet4)(unsafe.Pointer(sa))
				ip := net.IPv4(raw.Addr[0], raw.Addr[1], raw.Addr[2], raw.Addr[3]).String()
				m.IPv4 = append(m.IPv4, ip)
			}
		}
		meta[guid] = m
	}
	return meta
}

// ListNetworkAdapters enumerates Npcap-accessible interfaces enriched with MAC & friendly name.
func ListNetworkAdapters() ([]NetworkAdapter, error) {
	if err := loadNpcap(); err != nil {
		return nil, err
	}
	var allDevs *pcapIf
	errBuf := make([]byte, pcapErrBufSize)
	ret, _, _ := procFindAllDevs.Call(uintptr(unsafe.Pointer(&allDevs)), uintptr(unsafe.Pointer(&errBuf[0])))
	if int32(ret) != 0 {
		return nil, fmt.Errorf(Tr("pcap_findalldevs 失败: %s", "pcap_findalldevs failed: %s"), string(bytes.TrimRight(errBuf, "\x00")))
	}
	defer procFreeAllDevs.Call(uintptr(unsafe.Pointer(allDevs)))

	winMeta := readWinAdapterMeta()
	var out []NetworkAdapter
	for d := allDevs; d != nil; d = d.next {
		name := cString(d.name)
		desc := cString(d.description)
		a := NetworkAdapter{
			Name:        name,
			Description: desc,
			IsLoopback:  d.flags&pcapIfLoopback != 0,
			IsUp:        d.flags&pcapIfUp != 0,
		}
		for pa := d.addresses; pa != nil; pa = pa.next {
			if pa.addr != nil && pa.addr.family == windows.AF_INET {
				ip := net.IPv4(pa.addr.data[2], pa.addr.data[3], pa.addr.data[4], pa.addr.data[5]).String()
				a.IPv4 = append(a.IPv4, ip)
			}
		}
		// Match \Device\NPF_{GUID} against GetAdaptersAddresses AdapterName ({GUID})
		if idx := strings.Index(name, "{"); idx >= 0 {
			guid := strings.ToUpper(name[idx:])
			if m, ok := winMeta[guid]; ok {
				a.Friendly = m.Friendly
				a.MAC = m.MAC
				if len(a.IPv4) == 0 {
					a.IPv4 = m.IPv4
				}
			}
		}
		if a.MAC == "" && a.IsLoopback {
			a.MAC = "00:00:00:00:00:00"
		}
		out = append(out, a)
	}
	return out, nil
}

type wpcapHandle struct {
	mu      sync.Mutex
	rmu     sync.Mutex
	handle  uintptr
	adapter string
	closed  bool
}

// OpenL2 opens an Npcap adapter in promiscuous mode with short timeout for responsive Stop().
func OpenL2(adapterName string, snaplen int, promisc bool, timeoutMs int, bpfFilter string) (L2Handle, error) {
	if err := loadNpcap(); err != nil {
		return nil, err
	}
	adapterName = strings.TrimSpace(adapterName)
	if adapterName == "" {
		return nil, errors.New(Tr("请先选择 Npcap 网卡接口", "Please select an Npcap network adapter first"))
	}
	if snaplen <= 0 {
		snaplen = 1600
	}
	if timeoutMs <= 0 {
		timeoutMs = 50
	}
	pFlag := uintptr(0)
	if promisc {
		pFlag = 1
	}
	devC := cBytes(adapterName)
	errBuf := make([]byte, pcapErrBufSize)
	h, _, _ := procOpenLive.Call(
		uintptr(unsafe.Pointer(&devC[0])),
		uintptr(snaplen),
		pFlag,
		uintptr(timeoutMs),
		uintptr(unsafe.Pointer(&errBuf[0])),
	)
	if h == 0 {
		return nil, fmt.Errorf(Tr("打开网卡 %s 失败: %s", "Failed to open adapter %s: %s"), adapterName, string(bytes.TrimRight(errBuf, "\x00")))
	}
	if procSetMinToCopy != nil {
		_, _, _ = procSetMinToCopy.Call(h, 0)
	}
	wh := &wpcapHandle{handle: h, adapter: adapterName}
	if strings.TrimSpace(bpfFilter) != "" {
		if err := wh.SetFilter(bpfFilter); err != nil {
			_ = wh.Close()
			return nil, err
		}
	}
	return wh, nil
}

func (w *wpcapHandle) AdapterName() string { return w.adapter }

func (w *wpcapHandle) SetFilter(bpf string) error {
	w.mu.Lock()
	h := w.handle
	closed := w.closed
	w.mu.Unlock()
	if closed || h == 0 {
		return io.EOF
	}
	fC := cBytes(bpf)
	var prog bpfProgram
	ret, _, _ := procCompile.Call(h, uintptr(unsafe.Pointer(&prog)), uintptr(unsafe.Pointer(&fC[0])), 1, 0xFFFFFFFF)
	if int32(ret) != 0 {
		eptr, _, _ := procGetErr.Call(h)
		return fmt.Errorf(Tr("BPF 过滤编译失败 (%s): %s", "Failed to compile BPF filter (%s): %s"), bpf, cStringAddr(eptr))
	}
	defer procFreeCode.Call(uintptr(unsafe.Pointer(&prog)))
	ret, _, _ = procSetFilter.Call(h, uintptr(unsafe.Pointer(&prog)))
	if int32(ret) != 0 {
		eptr, _, _ := procGetErr.Call(h)
		return fmt.Errorf(Tr("BPF 过滤应用失败 (%s): %s", "Failed to apply BPF filter (%s): %s"), bpf, cStringAddr(eptr))
	}
	return nil
}

func (w *wpcapHandle) ReadPacket() ([]byte, error) {
	w.rmu.Lock()
	defer w.rmu.Unlock()
	w.mu.Lock()
	h := w.handle
	closed := w.closed
	w.mu.Unlock()
	if closed || h == 0 {
		return nil, io.EOF
	}
	var hdr *pcapPktHdr
	var data *byte
	ret, _, _ := procNextEx.Call(h, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data)))
	switch int32(ret) {
	case 1:
		if hdr == nil || data == nil || hdr.caplen == 0 {
			return nil, nil
		}
		out := make([]byte, hdr.caplen)
		copy(out, unsafe.Slice(data, hdr.caplen))
		return out, nil
	case 0:
		return nil, nil // read timeout
	case -2:
		return nil, io.EOF
	default:
		w.mu.Lock()
		isClosed := w.closed
		w.mu.Unlock()
		if isClosed {
			return nil, io.EOF
		}
		eptr, _, _ := procGetErr.Call(h)
		return nil, fmt.Errorf(Tr("pcap_next_ex 错误: %s", "pcap_next_ex error: %s"), cStringAddr(eptr))
	}
}

func (w *wpcapHandle) SendPacket(frame []byte) error {
	if len(frame) == 0 {
		return errors.New(Tr("空以太网帧", "Empty Ethernet frame"))
	}
	w.mu.Lock()
	h := w.handle
	closed := w.closed
	w.mu.Unlock()
	if closed || h == 0 {
		return io.EOF
	}
	ret, _, _ := procSendPacket.Call(h, uintptr(unsafe.Pointer(&frame[0])), uintptr(len(frame)))
	if int32(ret) != 0 {
		eptr, _, _ := procGetErr.Call(h)
		return fmt.Errorf(Tr("pcap_sendpacket 发送失败: %s", "pcap_sendpacket failed: %s"), cStringAddr(eptr))
	}
	return nil
}

func (w *wpcapHandle) Close() error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}
	w.closed = true
	h := w.handle
	w.handle = 0
	w.mu.Unlock()
	if h != 0 {
		// Wait until any in-flight ReadPacket finishes (bounded by timeoutMs=50ms).
		w.rmu.Lock()
		procClose.Call(h)
		w.rmu.Unlock()
	}
	return nil
}
