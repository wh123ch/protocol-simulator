package core

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func TestEthAndDHCPFrameCodec(t *testing.T) {
	src := [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	dst := PNMCastIdentify
	raw := EncodeEthFrame(dst, src, EtherTypePROFINET, []byte{0xFE, 0xFE, 0x05, 0x00})
	if len(raw) != 60 {
		t.Fatalf("expected 60B padded Ethernet frame, got %d", len(raw))
	}
	dec, err := DecodeEthFrame(raw)
	if err != nil || dec.EtherType != EtherTypePROFINET || dec.Dst != dst || dec.Src != src {
		t.Fatalf("DecodeEthFrame mismatch: %+v err=%v", dec, err)
	}
	vraw := EncodeEthVLANFrame(dst, src, 6, 0, EtherTypePROFINET, []byte{0xFC, 0x01})
	vdec, err := DecodeEthFrame(vraw)
	if err != nil || !vdec.HasVLAN || vdec.VLANPrio != 6 || vdec.EtherType != EtherTypePROFINET {
		t.Fatalf("DecodeEthVLANFrame mismatch: %+v err=%v", vdec, err)
	}
	dhcpFrame, err := BuildEthIPv4UDPFrame([6]byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}, src, net.IPv4(192, 168, 1, 1), net.IPv4(192, 168, 1, 100), 67, 68, []byte("BOOTP"))
	if err != nil || len(dhcpFrame) != 60 {
		t.Fatalf("BuildEthIPv4UDPFrame failed: len=%d err=%v", len(dhcpFrame), err)
	}
	dEth, err := DecodeEthFrame(dhcpFrame)
	if err != nil || dEth.EtherType != EtherTypeIPv4 || dEth.Payload[9] != 17 || !bytes.Contains(dEth.Payload, []byte("BOOTP")) {
		t.Fatalf("DHCP L2 frame mismatch: %+v err=%v", dEth, err)
	}
}

func TestNpcapDriverLiveProbe(t *testing.T) {
	info := GetNpcapInfo()
	t.Logf("NpcapInfo: %+v", info)
	if !info.Available {
		t.Skipf("Npcap unavailable in this environment: %s", info.Error)
	}
	adapters, err := ListNetworkAdapters()
	if err != nil {
		t.Fatalf("ListNetworkAdapters failed: %v", err)
	}
	t.Logf("Found %d Npcap adapter(s):", len(adapters))
	var chosen *NetworkAdapter
	for i := range adapters {
		a := &adapters[i]
		t.Logf("  [%d] %s | %s | MAC=%s | IP=%v | Up=%v Loopback=%v", i, a.Name, a.Friendly, a.MAC, a.IPv4, a.IsUp, a.IsLoopback)
		if chosen == nil && !a.IsLoopback && a.IsUp {
			chosen = a
		}
	}
	if chosen == nil && len(adapters) > 0 {
		chosen = &adapters[0]
	}
	if chosen == nil {
		t.Skip("no adapters returned by Npcap")
	}
	bpf := "ether proto 0x8892 or ether proto 0x88a4"
	if chosen.IsLoopback {
		bpf = "" // Npcap Loopback uses DLT_NULL (BSD loopback), not Ethernet
	}
	h, err := OpenL2(chosen.Name, 1600, true, 50, bpf)
	if err != nil {
		t.Fatalf("OpenL2(%s) failed: %v", chosen.Name, err)
	}
	defer func() { _ = h.Close() }()

	// Quick read/timeout sanity check + send sanity check on non-loopback or loopback.
	if _, err := h.ReadPacket(); err != nil {
		t.Fatalf("ReadPacket failed: %v", err)
	}
	if chosen.IsLoopback {
		t.Logf("Adapter %s is Npcap Loopback (uses Null/Loopback linktype, skipping raw 802.3 send test)", chosen.Name)
		return
	}
	// Send a harmless PN-DCP Identify probe or skip? Better verify Read+BPF+Close without putting traffic on live LAN unless requested.
	// Note: Verify BPF update & clean Close timing (<1s).
	start := time.Now()
	if err := h.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	t.Logf("OpenL2 + BPF + ReadPacket + Close succeeded in %v", time.Since(start))
}
