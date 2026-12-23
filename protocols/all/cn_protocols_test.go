package all_test

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"protosim/core"
	_ "protosim/protocols/all"
	"protosim/protocols/cjt188"
	"protosim/protocols/dlt645"
	"protosim/protocols/dlt698"
	"protosim/protocols/gbt26875"
	"protosim/protocols/gbt32960"
	"protosim/protocols/jtt808"
	"protosim/protocols/qgdw1376"
	"protosim/protocols/sl651"
	"protosim/protocols/szy206"
	"protosim/protocols/ykc"
)

func assertTXRXFields(t *testing.T, label string, logs []core.FrameLog) {
	t.Helper()
	tx, rx := 0, 0
	for i, l := range logs {
		if l.Direction != core.DirTX && l.Direction != core.DirRX {
			continue
		}
		if l.Direction == core.DirTX {
			tx++
		} else {
			rx++
		}
		if len(l.Fields) == 0 {
			t.Errorf("%s log[%d] %s fc=%q summary=%q has EMPTY Fields", label, i, l.Direction, l.FC, l.Summary)
		}
		for _, f := range l.Fields {
			if f.Name == "" {
				t.Errorf("%s log[%d] has empty Field Name", label, i)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Errorf("%s expected TX and RX logs, got TX=%d RX=%d", label, tx, rx)
	}
}

func TestCNProtocolOfficialVectors(t *testing.T) {
	// Standard Modbus CRC-16 vector: 01 03 00 00 00 02 -> 0x0BC4
	if crc := core.CRC16Modbus([]byte{0x01, 0x03, 0x00, 0x00, 0x00, 0x02}); crc != 0x0BC4 {
		t.Fatalf("CRC16-Modbus standard vector got 0x%04X, want 0x0BC4", crc)
	}

	// SL 651-2014 verified heartbeat vector (CRC covers 7E 7E .. ETX, big-endian on wire: 6B CA)
	sl651Full := []byte{
		0x7E, 0x7E, 0x01, 0x00, 0x12, 0x34, 0x56, 0x78, 0x12, 0x34,
		0x2F, 0x00, 0x08, 0x02, 0x00, 0x03, 0x59, 0x10, 0x11, 0x15, 0x51, 0x11, 0x03,
		0x6B, 0xCA,
	}
	if crc := core.CRC16Modbus(sl651Full[:len(sl651Full)-2]); crc != 0x6BCA {
		t.Fatalf("SL651 CRC16-Modbus got 0x%04X, want 0x6BCA", crc)
	}
	if df, err := sl651.DecodeFrame(sl651Full); err != nil || !df.CRCValid || df.FC != sl651.FCHeartbeat {
		t.Fatalf("SL651 official vector decode failed: %+v err=%v", df, err)
	}
	enc651 := sl651.EncodeFrame(0x01, "0012345678", 0x1234, sl651.FCHeartbeat, false, []byte{0x00, 0x03, 0x59, 0x10, 0x11, 0x15, 0x51, 0x11})
	if !bytes.Equal(enc651, sl651Full) {
		t.Fatalf("SL651 EncodeFrame mismatch:\n got=%X\nwant=%X", enc651, sl651Full)
	}

	// JT/T 808 escape round-trip (contains both 0x7D and 0x7E)
	orig := []byte{0x01, 0x7E, 0x02, 0x7D, 0x03}
	unesc, err := jtt808.Unescape(jtt808.Escape(orig))
	if err != nil || !bytes.Equal(unesc, orig) {
		t.Fatalf("JT/T 808 escape roundtrip failed: %X err=%v", unesc, err)
	}
	f808 := jtt808.EncodeFrame(jtt808.MsgTermHeartbeat, "013800138000", 7, nil, true)
	if df, err := jtt808.DecodeFrame(f808); err != nil || !df.Is2019 || df.Serial != 7 {
		t.Fatalf("JT/T 808 2019 decode failed: %+v err=%v", df, err)
	}

	// GB/T 32960 encode/decode
	f32 := gbt32960.EncodePacket(gbt32960.CmdHeartbeat, gbt32960.AckCmd, "LNBSCU3H9JU000001", nil)
	if dp, err := gbt32960.DecodePacket(f32); err != nil || dp.VIN != "LNBSCU3H9JU000001" {
		t.Fatalf("GB/T 32960 decode failed: %+v err=%v", dp, err)
	}

	// DL/T 645-2007 (+0x33 and CS)
	f645 := dlt645.EncodeFrame("000000000001", dlt645.CtrlReadData, []byte{0x00, 0x00, 0x01, 0x00}, true)
	if df, err := dlt645.DecodeFrame(f645); err != nil || df.Addr != "000000000001" || df.Data[2] != 0x01 {
		t.Fatalf("DL/T 645 decode failed: %+v err=%v", df, err)
	}

	// CJ/T 188
	f188 := cjt188.EncodeFrame(0x10, "00000000000001", cjt188.CtrlReadData, []byte{0x90, 0x1F, 0x01}, true)
	if df, err := cjt188.DecodeFrame(f188); err != nil || df.MeterType != 0x10 {
		t.Fatalf("CJ/T 188 decode failed: %+v err=%v", df, err)
	}

	// DL/T 698.45 (HCS + FCS CRC16/X.25)
	f698 := dlt698.EncodeFrame(0x43, "000000000001", 0x01, []byte{0x05, 0x01, 0x01, 0x00, 0x10, 0x02, 0x00})
	if df, err := dlt698.DecodeFrame(f698); err != nil || !df.HCSValid || !df.FCSValid {
		t.Fatalf("DL/T 698.45 decode failed: %+v err=%v", df, err)
	}

	// Q/GDW 1376.1
	f1376 := qgdw1376.EncodeFrame(0x4B, "1101", 1, 2, qgdw1376.AFNClass1, 0x71, []byte{0x00, 0x00, 0x01, 0x03})
	if df, err := qgdw1376.DecodeFrame(f1376); err != nil || df.AFN != qgdw1376.AFNClass1 {
		t.Fatalf("Q/GDW 1376.1 decode failed: %+v err=%v", df, err)
	}

	// SL 651
	f651 := sl651.EncodeFrame(1, "0012345678", 0x1234, sl651.FCHeartbeat, false, []byte{0x00, 0x01, 0x26, 0x12, 0x23, 0x00, 0x00, 0x00})
	if df, err := sl651.DecodeFrame(f651); err != nil || !df.CRCValid {
		t.Fatalf("SL 651 decode failed: %+v err=%v", df, err)
	}

	// SZY 206-2016 (CRC8 poly 0xE5)
	f206 := szy206.EncodeFrame(0x32, "110100", 1, szy206.AFNReadRT, []byte{0x00})
	if df, err := szy206.DecodeFrame(f206); err != nil || !df.CRCValid {
		t.Fatalf("SZY 206 decode failed: %+v err=%v", df, err)
	}

	// YKC V1.5/V1.6 (CRC16-Modbus LE, verified against V1.6 PDF Appendix 13.2 and 0x02/0x06 samples)
	ykc02 := []byte{0x68, 0x0C, 0x00, 0x00, 0x00, 0x02, 0x55, 0x03, 0x14, 0x12, 0x78, 0x23, 0x05, 0x00, 0xDA, 0x4C}
	if df, err := ykc.DecodeFrame(ykc02); err != nil || !df.CRCValid || df.Type != ykc.TypeLoginAck {
		t.Fatalf("YKC 0x02 PDF sample decode failed: %+v err=%v", df, err)
	}
	fykc := ykc.EncodeFrame(1, ykc.TypeLoginReq, ykc.BuildLoginBody("32010200000001", 0, 2, ykc.ProtoVerV16, "V1.6.0", 1, "00000000000000000000", 4))
	if df, err := ykc.DecodeFrame(fykc); err != nil || !df.CRCValid || df.Type != 0x01 || len(df.Body) != 30 {
		t.Fatalf("YKC 0x01 decode failed: %+v err=%v", df, err)
	}

	// GB/T 26875.3
	f26 := gbt26875.EncodeFrame(1, [6]byte{1}, [6]byte{2}, gbt26875.CmdSendData, []byte{2, 1, 1})
	if df, err := gbt26875.DecodeFrame(f26); err != nil || !df.CSValid || df.Cmd != gbt26875.CmdSendData {
		t.Fatalf("GB/T 26875.3 decode failed: %+v err=%v", df, err)
	}
}

func TestCNProtocolsE2EAndFields(t *testing.T) {
	// TCP/UDP plugin E2E cases
	cases := []struct {
		id     string
		proto  string
		method string
		params string
	}{
		{"jtt808", "tcp", "register", "{}"},
		{"gbt32960", "tcp", "login", "{}"},
		{"ykc", "tcp", "login", "{}"},
		{"dlt698", "tcp", "get_oad", `{"oad":"00100200"}`},
		{"qgdw1376", "tcp", "send_afn", `{"afn":12}`},
		{"sl651", "tcp", "send_fc", `{"fc":55}`},
		{"sl651", "udp", "send_fc", `{"fc":55}`},
		{"szy206", "tcp", "send_afn", `{"afn":176}`},
		{"szy206", "udp", "send_afn", `{"afn":176}`},
		{"gbt26875", "tcp", "send_alarm", "{}"},
		{"gbt26875", "udp", "send_alarm", "{}"},
	}

	for _, tc := range cases {
		t.Run(tc.id+"_"+tc.proto, func(t *testing.T) {
			f, ok := core.Lookup(tc.id)
			if !ok {
				t.Fatalf("protocol %s not registered", tc.id)
			}
			var port int
			if tc.proto == "udp" {
				port = freeUDPPort(t)
			} else {
				port = freeTCPPort(t)
			}
			sh, ch := &captureHost{dir: t.TempDir()}, &captureHost{dir: t.TempDir()}
			srv, err := f.New(core.RoleServer, sh)
			if err != nil {
				t.Fatal(err)
			}
			cli, err := f.New(core.RoleClient, ch)
			if err != nil {
				t.Fatal(err)
			}
			scfg, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "transport": tc.proto, "mode": "tcp"})
			ccfg, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "transport": tc.proto, "mode": "tcp", "timeoutMs": 1500})
			if err := srv.Start(scfg); err != nil {
				t.Fatal(err)
			}
			defer mustStopWithin(t, tc.id+"-"+tc.proto+"-srv", srv.Stop)
			if err := cli.Start(ccfg); err != nil {
				t.Fatal(err)
			}
			defer mustStopWithin(t, tc.id+"-"+tc.proto+"-cli", cli.Stop)

			if _, err := cli.Invoke(tc.method, json.RawMessage(tc.params)); err != nil {
				t.Fatalf("%s invoke %s failed: %v", tc.id, tc.method, err)
			}
			time.Sleep(40 * time.Millisecond)
			assertTXRXFields(t, tc.id+"/"+tc.proto+"/server", sh.snapshot())
			assertTXRXFields(t, tc.id+"/"+tc.proto+"/client", ch.snapshot())
		})
	}
}
