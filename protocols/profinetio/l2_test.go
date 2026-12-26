package profinetio

import (
	"testing"

	"protosim/core"
)

func TestPNDCPL2CodecAndFields(t *testing.T) {
	cfg := DefaultServerConfig()
	cfg.L2IP = "192.168.0.50"
	cfg.L2Mask = "255.255.255.0"
	cfg.L2GW = "192.168.0.1"

	// Identify Req (ALL)
	req := BuildDCPIdentifyReq(0x11223344, "")
	rawReq := EncodeDCPFrame(req)
	decReq, err := DecodeDCPFrame(rawReq)
	if err != nil || decReq.FrameID != FrameIDDCPIdentReq || decReq.Xid != 0x11223344 || len(decReq.Blocks) != 1 {
		t.Fatalf("DecodeDCPFrame Identify Req mismatch: %+v err=%v", decReq, err)
	}
	src := [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	ethReq, _ := core.DecodeEthFrame(core.EncodeEthFrame(core.PNMCastIdentify, src, core.EtherTypePROFINET, rawReq))
	if fields := DescribeDCPL2Fields(ethReq, decReq); len(fields) == 0 {
		t.Fatal("expected non-empty DCP Identify Req fields")
	}

	// Identify Res (blocks incl. odd-length NameOfStation padding check)
	cfg.StationName = "dev-odd" // 7 bytes + 2B BlockInfo = 9B (odd -> padded!)
	res := DCPFrame{
		FrameID:     FrameIDDCPIdentRes,
		ServiceID:   DCPSvcIdentify,
		ServiceType: DCPSvcTypeResOK,
		Xid:         0x11223344,
		Blocks:      BuildDCPDeviceBlocks(cfg, true),
	}
	rawRes := EncodeDCPFrame(res)
	decRes, err := DecodeDCPFrame(rawRes)
	if err != nil || len(decRes.Blocks) != len(res.Blocks) {
		t.Fatalf("DecodeDCPFrame Identify Res mismatch: got %d blocks want %d err=%v", len(decRes.Blocks), len(res.Blocks), err)
	}
	info := ParseDCPDeviceInfo(src, decRes)
	if info.StationName != "dev-odd" || info.IP != "192.168.0.50" || info.VendorID != "0x002A" {
		t.Fatalf("ParseDCPDeviceInfo mismatch: %+v", info)
	}

	// PTCP Announce codec
	var sub [16]byte
	sub[0] = 0xAB
	ptcp := EncodePTCPAnnounce(42, sub)
	ethPTCP, _ := core.DecodeEthFrame(core.EncodeEthFrame(core.PNMCastPTCPSync, src, core.EtherTypePROFINET, ptcp))
	if fields := DescribePTCPL2Fields(ethPTCP, ptcp); len(fields) < 2 {
		t.Fatalf("expected >=2 PTCP fields, got %+v", fields)
	}
}
