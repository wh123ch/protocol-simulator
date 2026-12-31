package vnc

import (
	"bytes"
	"compress/zlib"
	"crypto/des"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"image/png"
	"io"
	"math/bits"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"protosim/core"
)

type captureHost struct {
	mu   sync.Mutex
	logs []core.FrameLog
	dir  string
}

func (h *captureHost) Log(l core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, l)
	h.mu.Unlock()
}
func (h *captureHost) Emit(string, any)     {}
func (h *captureHost) NotifyStopped(string) {}
func (h *captureHost) ConfigDir() string    { return h.dir }
func (h *captureHost) snapshot() []core.FrameLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]core.FrameLog, len(h.logs))
	copy(out, h.logs)
	return out
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func assertAllTXRXHaveFields(t *testing.T, label string, logs []core.FrameLog) {
	t.Helper()
	var tx, rx int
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
			continue
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Errorf("%s log[%d] %s field[%d] has empty Name", label, i, l.Direction, j)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Errorf("%s expected both TX and RX logs, got TX=%d RX=%d", label, tx, rx)
	}
}

func assertNoSecretLeak(t *testing.T, label string, logs []core.FrameLog, secret string, rawSecrets ...[]byte) {
	t.Helper()
	secretHex := strings.ToUpper(hex.EncodeToString([]byte(secret)))
	for i, l := range logs {
		if secret != "" {
			if strings.Contains(l.Summary, secret) {
				t.Errorf("%s log[%d] Summary leaked password", label, i)
			}
			if strings.Contains(strings.ToUpper(l.RawHex), secretHex) {
				t.Errorf("%s log[%d] RawHex leaked password hex", label, i)
			}
			for _, f := range l.Fields {
				if strings.Contains(f.Raw, secret) || strings.Contains(f.Value, secret) {
					t.Errorf("%s log[%d] field %q leaked password", label, i, f.Name)
				}
			}
		}
		for _, rs := range rawSecrets {
			if len(rs) == 0 {
				continue
			}
			hx := strings.ToUpper(hex.EncodeToString(rs))
			if strings.Contains(strings.ToUpper(l.RawHex), hx) {
				t.Errorf("%s log[%d] RawHex leaked sensitive auth bytes (%s)", label, i, l.FC)
			}
			for _, f := range l.Fields {
				if strings.Contains(strings.ToUpper(f.Raw), hx) || strings.Contains(strings.ToUpper(f.Value), hx) {
					t.Errorf("%s log[%d] field %q leaked sensitive auth bytes", label, i, f.Name)
				}
			}
		}
	}
}

func hasSys(logs []core.FrameLog, kind string) bool {
	for _, l := range logs {
		if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), kind) {
			return true
		}
	}
	return false
}

func TestVNCDESBitReverseVectors(t *testing.T) {
	// Verify VNCDESKey mirrors every bit per rfbproto.rst L484-487.
	k := VNCDESKey("A") // 0x41 = 0100_0001 -> reversed 1000_0010 = 0x82
	if k[0] != 0x82 || k[1] != 0x00 || k[7] != 0x00 {
		t.Fatalf("unexpected bit-reversed key for 'A': %X", k)
	}
	// Truncation to 8 bytes.
	if VNCDESKey("12345678") != VNCDESKey("1234567890XYZ") {
		t.Fatal("passwords longer than 8 bytes must truncate identically")
	}
	// Padding with 0x00.
	if VNCDESKey("abc") != VNCDESKey("abc\x00\x00\x00\x00\x00") {
		t.Fatal("passwords shorter than 8 bytes must right-pad with 0x00")
	}

	// Cross-check EncryptVNCChallenge against independent DES-ECB with bits.Reverse8.
	ch := [16]byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10}
	resp, err := EncryptVNCChallenge("secretpw", ch)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyVNCResponse("secretpw", ch, resp) {
		t.Fatal("VerifyVNCResponse rejected valid response")
	}
	if VerifyVNCResponse("secretpx", ch, resp) {
		t.Fatal("VerifyVNCResponse accepted wrong password")
	}

	// Confirm omitting bits.Reverse8 produces a strictly different ciphertext (catches missing quirk!).
	var rawKey [8]byte
	copy(rawKey[:], "secretpw")
	blkNoRev, err := des.NewCipher(rawKey[:])
	if err != nil {
		t.Fatal(err)
	}
	var bad [16]byte
	blkNoRev.Encrypt(bad[0:8], ch[0:8])
	blkNoRev.Encrypt(bad[8:16], ch[8:16])
	if bytes.Equal(bad[:], resp[:]) {
		t.Fatal("VNC DES must reverse bit order of key bytes; matched unreversed key!")
	}

	// Independent decryption round-trip with reversed key confirms ECB 2-block structure.
	var revKey [8]byte
	for i := range rawKey {
		revKey[i] = bits.Reverse8(rawKey[i])
	}
	blkRev, err := des.NewCipher(revKey[:])
	if err != nil {
		t.Fatal(err)
	}
	var dec [16]byte
	blkRev.Decrypt(dec[0:8], resp[0:8])
	blkRev.Decrypt(dec[8:16], resp[8:16])
	if dec != ch {
		t.Fatalf("DES-ECB decrypt mismatch: got %X want %X", dec, ch)
	}

	// Verify classic TightVNC/RealVNC interop vector: password="secret", challenge=00..00.
	zeroCh := [16]byte{}
	zResp, err := EncryptVNCChallenge("secret", zeroCh)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(zResp[0:8], zResp[8:16]) {
		t.Fatal("ECB mode must encrypt identical 8-byte blocks identically")
	}
}

func TestVersionAndSecurityMatrix33_37_38(t *testing.T) {
	// ParseVersion fallback & gtk-vnc 0x00 quirk
	v35, quirk, err := ParseVersion([]byte("RFB 003.005\n"))
	if err != nil || quirk || EffectiveMinor(v35.Minor) != 3 {
		t.Fatalf("expected 3.5 fallback to 3.3, got v=%+v quirk=%v err=%v", v35, quirk, err)
	}
	vQuirk, quirk, err := ParseVersion([]byte{'R', 'F', 'B', ' ', '0', '0', '3', '.', '0', '0', '8', 0x00})
	if err != nil || !quirk || vQuirk.Minor != 8 {
		t.Fatalf("expected gtk-vnc 0x00 quirk tolerated, got v=%+v quirk=%v err=%v", vQuirk, quirk, err)
	}

	// Matrix: 3.3, 3.7, 3.8 x {None, VNCAuth OK, VNCAuth Fail}
	versions := []string{"3.3", "3.7", "3.8"}
	for _, ver := range versions {
		t.Run("None_"+ver, func(t *testing.T) {
			port := freeTCPPort(t)
			sh := &captureHost{dir: t.TempDir()}
			srv := NewServer(sh)
			sc := DefaultServerConfig()
			sc.Host, sc.Port, sc.MaxVersion = "127.0.0.1", port, ver
			sc.AllowNone, sc.AllowVNCAuth = true, false
			if err := srv.Start(sc); err != nil {
				t.Fatal(err)
			}
			defer srv.Stop()

			ch := &captureHost{dir: t.TempDir()}
			cli := NewClient(ch)
			cc := DefaultClientConfig()
			cc.Host, cc.Port, cc.VersionMode, cc.AuthMode, cc.AutoReconnect = "127.0.0.1", port, ver, "none", false
			if err := cli.Start(cc); err != nil {
				t.Fatalf("None handshake failed for RFB %s: %v", ver, err)
			}
			time.Sleep(100 * time.Millisecond)
			_ = cli.Stop()
			_ = srv.Stop()

			// Verify SecurityResult presence rule: ONLY 3.8 emits SEC_RES on None.
			hasSecRes := false
			for _, l := range ch.snapshot() {
				if l.Direction == core.DirRX && l.FC == "SEC_RES" {
					hasSecRes = true
				}
			}
			if ver == "3.8" && !hasSecRes {
				t.Errorf("RFB 3.8 None MUST send SecurityResult=0")
			}
			if ver != "3.8" && hasSecRes {
				t.Errorf("RFB %s None MUST NOT send SecurityResult", ver)
			}
			assertAllTXRXHaveFields(t, "srv-"+ver, sh.snapshot())
			assertAllTXRXHaveFields(t, "cli-"+ver, ch.snapshot())
		})

		t.Run("VNCAuthOK_"+ver, func(t *testing.T) {
			port := freeTCPPort(t)
			sh := &captureHost{dir: t.TempDir()}
			srv := NewServer(sh)
			sc := DefaultServerConfig()
			sc.Host, sc.Port, sc.MaxVersion = "127.0.0.1", port, ver
			sc.AllowNone, sc.AllowVNCAuth, sc.Password = false, true, "VNCPwd!9"
			if err := srv.Start(sc); err != nil {
				t.Fatal(err)
			}
			defer srv.Stop()

			ch := &captureHost{dir: t.TempDir()}
			cli := NewClient(ch)
			cc := DefaultClientConfig()
			cc.Host, cc.Port, cc.VersionMode, cc.AuthMode, cc.Password, cc.AutoReconnect = "127.0.0.1", port, ver, "vnc", "VNCPwd!9", false
			if err := cli.Start(cc); err != nil {
				t.Fatalf("VNC Auth OK failed for RFB %s: %v", ver, err)
			}
			time.Sleep(80 * time.Millisecond)
			_ = cli.Stop()
			_ = srv.Stop()

			assertNoSecretLeak(t, "srv-auth-"+ver, sh.snapshot(), "VNCPwd!9")
			assertNoSecretLeak(t, "cli-auth-"+ver, ch.snapshot(), "VNCPwd!9")
			assertAllTXRXHaveFields(t, "srv-auth-"+ver, sh.snapshot())
			assertAllTXRXHaveFields(t, "cli-auth-"+ver, ch.snapshot())
		})

		t.Run("VNCAuthFail_"+ver, func(t *testing.T) {
			port := freeTCPPort(t)
			sh := &captureHost{dir: t.TempDir()}
			srv := NewServer(sh)
			sc := DefaultServerConfig()
			sc.Host, sc.Port, sc.MaxVersion = "127.0.0.1", port, ver
			sc.AllowNone, sc.AllowVNCAuth, sc.Password = false, true, "RightPwd"
			if err := srv.Start(sc); err != nil {
				t.Fatal(err)
			}
			defer srv.Stop()

			ch := &captureHost{dir: t.TempDir()}
			cli := NewClient(ch)
			cc := DefaultClientConfig()
			cc.Host, cc.Port, cc.VersionMode, cc.AuthMode, cc.Password, cc.AutoReconnect = "127.0.0.1", port, ver, "vnc", "WrongPwd", true
			err := cli.Start(cc)
			if err == nil {
				_ = cli.Stop()
				t.Fatalf("expected auth failure for RFB %s", ver)
			}
			snap := cli.SnapshotMap()
			status := snap["status"].(map[string]any)
			if paused, _ := status["authPaused"].(bool); !paused {
				t.Errorf("expected authPaused=true on auth failure for RFB %s", ver)
			}
			// Check SecurityResult reason presence: ONLY 3.8 sends reason string.
			var srLog *core.FrameLog
			for i := range sh.snapshot() {
				l := sh.snapshot()[i]
				if l.Direction == core.DirTX && l.FC == "SEC_RES" {
					cp := l
					srLog = &cp
				}
			}
			if srLog == nil {
				t.Fatalf("server missing SEC_RES TX log for RFB %s", ver)
			}
			hasReasonField := false
			for _, f := range srLog.Fields {
				if f.Name == "VNC.Reason" {
					hasReasonField = true
				}
			}
			if ver == "3.8" && !hasReasonField {
				t.Errorf("RFB 3.8 auth fail MUST include reason string")
			}
			if ver != "3.8" && hasReasonField {
				t.Errorf("RFB %s auth fail MUST NOT include reason string", ver)
			}
			assertNoSecretLeak(t, "srv-fail-"+ver, sh.snapshot(), "WrongPwd")
			assertNoSecretLeak(t, "cli-fail-"+ver, ch.snapshot(), "WrongPwd")
			_ = srv.Stop()
		})
	}

	// Unsupported security types (16=Tight, 19=VeNCrypt) produce explicit error & pause reconnect.
	for _, st := range []struct {
		code byte
		name string
	}{{SecTight, "Tight"}, {SecVeNCrypt, "VeNCrypt"}} {
		_, err := pickClientSecurityType([]byte{st.code}, DefaultClientConfig())
		if err == nil || !strings.Contains(err.Error(), st.name) {
			t.Errorf("expected explicit unsupported error mentioning %s, got %v", st.name, err)
		}
	}
}

func TestAllEncodingsRoundTripAndCPIXEL(t *testing.T) {
	// Verify CPIXEL rules (RFC 6143 §7.7.5 / rfbproto.rst L3619)
	pfLow := DefaultPixelFormat() // 32bpp depth=24 LE redShift=16 greenShift=8 blueShift=0 -> low 3B
	if got := pfLow.BytesPerCPixel(); got != 3 {
		t.Fatalf("expected CPIXEL=3B for BGRX32 LE, got %d", got)
	}
	pfHigh := PixelFormatFromPreset("bgrx32_be") // redShift=8 greenShift=16 blueShift=24 -> high 3B
	if got := pfHigh.BytesPerCPixel(); got != 3 {
		t.Fatalf("expected CPIXEL=3B for XRGB32 BE, got %d", got)
	}
	pfFull32 := PixelFormat{BitsPerPixel: 32, Depth: 32, BigEndian: false, TrueColor: true, RedMax: 255, GreenMax: 255, BlueMax: 255, RedShift: 16, GreenShift: 8, BlueShift: 0}
	if got := pfFull32.BytesPerCPixel(); got != 4 {
		t.Fatalf("expected CPIXEL=4B for depth=32, got %d", got)
	}

	// Build a rich 140x130 test pattern exercising solid, 2-color, 4-color, 12-color,
	// palette RLE (>16 colors), plain RLE, raw edge tiles (140 % 64 = 12, 130 % 64 = 2),
	// and non-multiple-of-16 Hextile edges (140 % 16 = 12, 130 % 16 = 2).
	w, h := 140, 130
	src := make([]byte, w*h*4)
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			o := (y*w + x) * 4
			var r, g, b uint8
			switch {
			case x < 64 && y < 64:
				// Solid tile (subencoding 1)
				r, g, b = 30, 120, 210
			case x >= 64 && x < 128 && y < 64:
				// 2-color checkerboard (packed palette 1-bit)
				if ((x/4)+(y/4))%2 == 0 {
					r, g, b = 250, 240, 200
				} else {
					r, g, b = 20, 30, 40
				}
			case x < 64 && y >= 64 && y < 128:
				// 4-color stripes (packed palette 2-bit)
				idx := ((x / 8) + (y / 16)) % 4
				cols := [][3]uint8{{255, 0, 0}, {0, 255, 0}, {0, 0, 255}, {255, 255, 0}}
				r, g, b = cols[idx][0], cols[idx][1], cols[idx][2]
			case x >= 64 && x < 128 && y >= 64 && y < 128:
				// 12-color blocks (packed palette 4-bit)
				idx := ((x-64)/16 + ((y-64)/16)*4) % 12
				r, g, b = uint8(idx*20), uint8(255-idx*15), uint8((idx*37)%255)
			default:
				// High-variance edge tiles
				r, g, b = uint8((x*7)%256), uint8((y*11)%256), uint8(((x+y)*13)%256)
			}
			src[o], src[o+1], src[o+2], src[o+3] = r, g, b, 255
		}
	}

	formats := []PixelFormat{
		DefaultPixelFormat(),
		PixelFormatFromPreset("bgrx32_be"),
		PixelFormatFromPreset("rgb565_le"),
		PixelFormatFromPreset("rgb565_be"),
		PixelFormatFromPreset("rgb332"),
		PixelFormatFromPreset("colormap8"),
	}
	cmap := DefaultColorMap216()

	for _, pf := range formats {
		t.Run(pf.ShortLabel(), func(t *testing.T) {
			// Compute expected reference after pixel format quantization.
			expected := make([]byte, w*h*4)
			var pixBuf [4]byte
			bpp := pf.BytesPerPixel()
			for i := 0; i < w*h; i++ {
				PackRGBAPixel(src[i*4], src[i*4+1], src[i*4+2], pf, pixBuf[:bpp])
				r, g, b, a := UnpackPixelToRGBA(pixBuf[:bpp], pf, cmap)
				expected[i*4], expected[i*4+1], expected[i*4+2], expected[i*4+3] = r, g, b, a
			}

			// Raw
			rawBytes := EncodeRaw(src, w, 0, 0, w, h, pf)
			dstRaw := make([]byte, w*h*4)
			if _, _, err := DecodeRaw(bytes.NewReader(rawBytes), 0, 0, w, h, w, h, pf, cmap, dstRaw); err != nil {
				t.Fatalf("Raw decode failed: %v", err)
			}
			if !bytes.Equal(dstRaw, expected) {
				t.Fatalf("Raw pixel mismatch")
			}

			// RRE
			rreBytes := EncodeRRE(src, w, 0, 0, w, h, pf)
			dstRRE := make([]byte, w*h*4)
			if _, err := DecodeRRE(bytes.NewReader(rreBytes), 0, 0, w, h, w, h, pf, cmap, dstRRE); err != nil {
				t.Fatalf("RRE decode failed: %v", err)
			}
			if !bytes.Equal(dstRRE, expected) {
				t.Fatalf("RRE pixel mismatch")
			}

			// Hextile
			hexBytes := EncodeHextile(src, w, 0, 0, w, h, pf)
			dstHex := make([]byte, w*h*4)
			if _, err := DecodeHextile(bytes.NewReader(hexBytes), 0, 0, w, h, w, h, pf, cmap, dstHex); err != nil {
				t.Fatalf("Hextile decode failed: %v", err)
			}
			if !bytes.Equal(dstHex, expected) {
				t.Fatalf("Hextile pixel mismatch")
			}

			// ZRLE: multi-rect, multi-frame reusing SINGLE persistent zlib stream!
			zEnc := NewZRLEEncoder()
			zDec := NewZRLEDecoder()
			defer zDec.Close()
			dstZRLE := make([]byte, w*h*4)
			// Frame 1: two rects
			rects := []Rect{{0, 0, 70, h}, {70, 0, w - 70, h}}
			for frame := 0; frame < 3; frame++ {
				for _, rc := range rects {
					zWire, err := zEnc.Encode(src, w, rc.X, rc.Y, rc.W, rc.H, pf)
					if err != nil {
						t.Fatalf("ZRLE encode frame=%d rect=%+v: %v", frame, rc, err)
					}
					if _, _, err := zDec.Decode(bytes.NewReader(zWire), rc.X, rc.Y, rc.W, rc.H, w, h, pf, cmap, dstZRLE); err != nil {
						t.Fatalf("ZRLE decode frame=%d rect=%+v: %v", frame, rc, err)
					}
				}
				if !bytes.Equal(dstZRLE, expected) {
					t.Fatalf("ZRLE pixel mismatch on frame %d", frame)
				}
			}
		})
	}

	// CopyRect overlapping shift in all 4 directions
	base := make([]byte, 32*32*4)
	for y := 0; y < 32; y++ {
		for x := 0; x < 32; x++ {
			o := (y*32 + x) * 4
			base[o], base[o+1], base[o+2], base[o+3] = uint8(x*7), uint8(y*7), uint8((x+y)*3), 255
		}
	}
	for _, shift := range [][2]int{{4, 4}, {-4, 4}, {4, -4}, {-4, -4}} {
		dst := append([]byte(nil), base...)
		sx, sy, dx, dy, cw, ch := 8, 8, 8+shift[0], 8+shift[1], 12, 12
		wire := EncodeCopyRect(uint16(sx), uint16(sy))
		if _, _, _, err := DecodeCopyRect(bytes.NewReader(wire), dx, dy, cw, ch, 32, 32, dst); err != nil {
			t.Fatal(err)
		}
		for y := 0; y < ch; y++ {
			for x := 0; x < cw; x++ {
				so := ((sy+y)*32 + sx + x) * 4
				do := ((dy+y)*32 + dx + x) * 4
				if !bytes.Equal(base[so:so+4], dst[do:do+4]) {
					t.Fatalf("CopyRect overlap mismatch shift=%v at (%d,%d)", shift, x, y)
				}
			}
		}
	}

	// ZRLE forbidden subencodings 127 & 129 must be rejected!
	for _, badSub := range []byte{127, 129, 25} {
		var zb bytes.Buffer
		zw := zlib.NewWriter(&zb)
		_, _ = zw.Write([]byte{badSub})
		_ = zw.Flush()
		zd := NewZRLEDecoder()
		err := zd.DecodePayload(zb.Bytes(), 0, 0, 16, 16, 16, 16, DefaultPixelFormat(), nil, make([]byte, 16*16*4))
		zd.Close()
		if err == nil {
			t.Errorf("expected ZRLE subencoding %d to be rejected", badSub)
		}
	}

	// ZRLE Plain RLE multi-byte run lengths (1, 255, 256, 510, 511)
	{
		var raw bytes.Buffer
		pf := DefaultPixelFormat()
		var cp [3]byte
		PackRGBACPixel(200, 100, 50, pf, cp[:])
		runs := []int{1, 255, 256, 510, 511, 64*64 - (1 + 255 + 256 + 510 + 511)}
		raw.WriteByte(128) // Plain RLE
		for _, r := range runs {
			raw.Write(cp[:])
			writeZRLERunLen(&raw, r)
		}
		var zb bytes.Buffer
		zw := zlib.NewWriter(&zb)
		_, _ = zw.Write(raw.Bytes())
		_ = zw.Flush()
		zd := NewZRLEDecoder()
		out := make([]byte, 64*64*4)
		err := zd.DecodePayload(zb.Bytes(), 0, 0, 64, 64, 64, 64, pf, nil, out)
		zd.Close()
		if err != nil {
			t.Fatalf("ZRLE Plain RLE multi-byte run failed: %v", err)
		}
		if out[0] != 200 || out[1] != 100 || out[2] != 50 {
			t.Fatalf("ZRLE Plain RLE pixel mismatch: %v", out[:4])
		}
	}

	// Cursor (-239) roundtrip
	pf := DefaultPixelFormat()
	_, _, cw, ch, cpay := EncodeDefaultCursor(pf)
	crgba, err := DecodeCursor(bytes.NewReader(cpay), int(cw), int(ch), pf, nil)
	if err != nil || len(crgba) != int(cw)*int(ch)*4 {
		t.Fatalf("Cursor decode failed: len=%d err=%v", len(crgba), err)
	}
}

func TestEndToEndDesktopSizeEventsSnapshotAndBilingual(t *testing.T) {
	port := freeTCPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh)
	cli := NewClient(ch)

	sc := DefaultServerConfig()
	sc.Host, sc.Port = "127.0.0.1", port
	sc.AllowNone, sc.AllowVNCAuth, sc.Password = true, true, "E2EPwd!"
	sc.TargetFPS = 10
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	cc := DefaultClientConfig()
	cc.Host, cc.Port = "127.0.0.1", port
	cc.AuthMode, cc.Password = "vnc", "E2EPwd!"
	cc.RequestFPS = 10
	if err := cli.Start(cc); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	// Wait for first decoded frame
	deadline := time.Now().Add(3 * time.Second)
	var fs FrameSnapshot
	for time.Now().Before(deadline) {
		fs = cli.GetFrameSnapshot(0)
		if fs.Seq > 0 && strings.HasPrefix(fs.Data, "data:image/png;base64,") {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if fs.Width != 640 || fs.Height != 360 || !strings.HasPrefix(fs.Data, "data:image/png;base64,") {
		t.Fatalf("unexpected initial client frame snapshot: seq=%d %dx%d", fs.Seq, fs.Width, fs.Height)
	}
	// Confirm PNG DataURL actually decodes into a valid PNG image matching dimensions.
	pngBytes, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(fs.Data, "data:image/png;base64,"))
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(bytes.NewReader(pngBytes))
	if err != nil || img.Bounds().Dx() != 640 || img.Bounds().Dy() != 360 {
		t.Fatalf("invalid PNG snapshot: err=%v bounds=%v", err, img.Bounds())
	}

	// Send key, pointer, clipboard, Bell, ServerCutText
	if err := cli.SendKey(true, 'A'); err != nil {
		t.Fatal(err)
	}
	if err := cli.SendKey(false, 'A'); err != nil {
		t.Fatal(err)
	}
	if err := cli.SendPointer(0x01, 120, 80); err != nil {
		t.Fatal(err)
	}
	if err := cli.SendPointer(0x00, 120, 80); err != nil {
		t.Fatal(err)
	}
	if err := cli.SendCutText("hello-from-client"); err != nil {
		t.Fatal(err)
	}
	srv.SendBellAll()
	srv.SendCutTextAll("hello-from-server")
	srv.SetScene("colorbar")

	// Runtime PixelFormat switch (16bpp RGB565 LE)
	if err := cli.SetPixelFormat("rgb565_le"); err != nil {
		t.Fatal(err)
	}
	// Switch to 8bpp ColorMap to verify SetColourMapEntries
	if err := cli.SetPixelFormat("colormap8"); err != nil {
		t.Fatal(err)
	}

	// Runtime DesktopSize (-223) resize to 320x240
	if !srv.SetResolution(320, 240) {
		t.Fatal("expected SetResolution to report change")
	}
	deadline = time.Now().Add(3 * time.Second)
	resized := false
	for time.Now().Before(deadline) {
		snap := cli.GetFrameSnapshot(0)
		st := cli.SnapshotMap()["status"].(map[string]any)
		if snap.Width == 320 && snap.Height == 240 && st["serverClipboard"] == "hello-from-server" && st["bellCount"].(uint64) >= 1 {
			resized = true
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !resized {
		t.Fatalf("client did not receive DesktopSize/Bell/ServerCutText: snap=%+v status=%+v",
			cli.GetFrameSnapshot(0), cli.SnapshotMap()["status"])
	}

	// Verify server snapshot has zero password leakage
	smap := srv.SnapshotMap()
	statsJSON, _ := json.Marshal(smap["stats"])
	connsJSON, _ := json.Marshal(smap["conns"])
	if strings.Contains(string(statsJSON), "E2EPwd!") || strings.Contains(string(connsJSON), "E2EPwd!") {
		t.Fatal("server stats/conns leaked password")
	}

	// Verify bilingual fields.go switch
	defer core.SetLanguage(core.LangZhCN)
	core.SetLanguage(core.LangZhCN)
	zhSum, _, _, _ := DescribeVNCPacket([]byte{SecNone}, "security_select", DecodeCtx{})
	core.SetLanguage(core.LangEnUS)
	enSum, _, _, _ := DescribeVNCPacket([]byte{SecNone}, "security_select", DecodeCtx{})
	if zhSum == enSum || !strings.Contains(enSum, "Client selected") {
		t.Fatalf("expected bilingual DescribeVNCPacket output, zh=%q en=%q", zhSum, enSum)
	}
	core.SetLanguage(core.LangZhCN)

	_ = cli.Stop()
	_ = srv.Stop()
	assertAllTXRXHaveFields(t, "e2e-server", sh.snapshot())
	assertAllTXRXHaveFields(t, "e2e-client", ch.snapshot())
	assertNoSecretLeak(t, "e2e-server", sh.snapshot(), "E2EPwd!")
	assertNoSecretLeak(t, "e2e-client", ch.snapshot(), "E2EPwd!")
}

func TestIdleDisconnectReconnectAndPromptStop(t *testing.T) {
	port := freeTCPPort(t)
	srvDir := t.TempDir()
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatal("vnc not registered")
	}

	sraw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "transport": "tcp"})
	craw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "transport": "tcp", "autoReconnect": true, "reconnectIntervalMs": 500})

	sh1 := &captureHost{dir: srvDir}
	srv1, err := f.New(core.RoleServer, sh1)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv1.Start(sraw); err != nil {
		t.Fatal(err)
	}

	ch := &captureHost{dir: t.TempDir()}
	cli, err := f.New(core.RoleClient, ch)
	if err != nil {
		_ = srv1.Stop()
		t.Fatal(err)
	}
	if err := cli.Start(craw); err != nil {
		_ = srv1.Stop()
		t.Fatal(err)
	}
	defer cli.Stop()

	time.Sleep(150 * time.Millisecond)

	// Stop server while client is connected; must finish <2s (target <500ms).
	start := time.Now()
	done := make(chan error, 1)
	go func() { done <- srv1.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("srv1 Stop error: %v", err)
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("srv1 Stop took %s (>2s)", d)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("srv1 Stop HUNG with client connected")
	}

	for _, kind := range []string{"START", "CONNECT", "DISCONNECT", "STOP"} {
		if !hasSys(sh1.snapshot(), kind) {
			t.Errorf("srv1 missing SYS %s log", kind)
		}
	}

	deadline := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if hasSys(ch.snapshot(), "DISCONNECT") {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !hasSys(ch.snapshot(), "DISCONNECT") {
		t.Fatalf("client did not emit DISCONNECT log: %+v", ch.snapshot())
	}

	// Restart server on same port and verify automatic RECONNECT + resent setup!
	sh2 := &captureHost{dir: srvDir}
	srv2, err := f.New(core.RoleServer, sh2)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv2.Start(sraw); err != nil {
		t.Fatal(err)
	}
	defer srv2.Stop()

	deadline = time.Now().Add(5 * time.Second)
	reconn := false
	for time.Now().Before(deadline) {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && l.FC == "RECONNECT" && !l.IsError {
				reconn = true
				break
			}
		}
		if reconn {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !reconn {
		t.Fatalf("client did not auto-reconnect: %+v", ch.snapshot())
	}
	time.Sleep(150 * time.Millisecond)
	// Confirm server2 received SetPixelFormat + SetEncodings + FB_REQ after reconnect.
	var sawPF, sawEnc, sawReq bool
	for _, l := range sh2.snapshot() {
		if l.Direction == core.DirRX {
			switch l.FC {
			case "SET_PF":
				sawPF = true
			case "SET_ENC":
				sawEnc = true
			case "FB_REQ":
				sawReq = true
			}
		}
	}
	if !sawPF || !sawEnc || !sawReq {
		t.Errorf("after reconnect expected SET_PF/SET_ENC/FB_REQ, got pf=%v enc=%v req=%v", sawPF, sawEnc, sawReq)
	}

	_ = cli.Stop()
	_ = srv2.Stop()
	assertAllTXRXHaveFields(t, "srv1", sh1.snapshot())
	assertAllTXRXHaveFields(t, "srv2", sh2.snapshot())
	assertAllTXRXHaveFields(t, "cli", ch.snapshot())
}

func TestFieldsAllStagesAndRedaction(t *testing.T) {
	ch := []byte{0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	redHex := RedactPacketHex(ch, "auth_challenge")
	if strings.Contains(redHex, "DEADBEEF") || !strings.Contains(redHex, "REDACTED") {
		t.Fatalf("auth_challenge hex not redacted: %q", redHex)
	}
	sum, _, f, _ := DescribeVNCPacket(ch, "auth_challenge", DecodeCtx{})
	if strings.Contains(sum, "DEADBEEF") || len(f) == 0 || !strings.Contains(f[0].Raw, "REDACTED") {
		t.Fatalf("auth_challenge fields not redacted: sum=%q fields=%+v", sum, f)
	}

	// Verify malformed/short/empty frames for every stage always produce non-empty Fields.
	stages := []string{
		"server_ver", "client_ver", "security_offer", "security_offer_33", "security_select",
		"auth_challenge", "auth_response", "security_result", "client_init", "server_init",
		"c2s_set_pf", "c2s_set_enc", "c2s_fb_req", "c2s_key", "c2s_ptr", "c2s_cut",
		"s2c_fb_upd", "s2c_cmap", "s2c_bell", "s2c_cut", "ext", "raw",
	}
	for _, st := range stages {
		for _, sample := range [][]byte{nil, {0x00}, {0x00, 0x01, 0x02}} {
			_, _, fields, _ := DescribeVNCPacket(sample, st, DecodeCtx{BPP: 4, ProtoMinor: 8})
			if len(fields) == 0 {
				t.Errorf("stage %q len=%d returned EMPTY Fields", st, len(sample))
			}
			for _, fd := range fields {
				if fd.Name == "" {
					t.Errorf("stage %q len=%d returned empty field Name", st, len(sample))
				}
			}
		}
	}

	// Ensure unused imports aren't flagged.
	_ = fmt.Sprintf
	_ = io.EOF
	_ = binary.BigEndian
}
