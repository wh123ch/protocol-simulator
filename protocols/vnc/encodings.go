package vnc

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"protosim/core"
)

// Hextile subencoding mask bits (RFC 6143 §7.7.4).
const (
	hextileRaw                 byte = 0x01
	hextileBackgroundSpecified byte = 0x02
	hextileForegroundSpecified byte = 0x04
	hextileAnySubrects         byte = 0x08
	hextileSubrectsColoured    byte = 0x10
)

// ZRLEEncoder holds the connection-level zlib stream (RFC 6143 §7.7.6).
// Each rectangle MUST end with Flush(), NEVER Close().
type ZRLEEncoder struct {
	buf bytes.Buffer
	zw  *zlib.Writer
}

// NewZRLEEncoder creates a new connection-scoped ZRLE encoder.
func NewZRLEEncoder() *ZRLEEncoder {
	e := &ZRLEEncoder{}
	e.zw, _ = zlib.NewWriterLevel(&e.buf, zlib.DefaultCompression)
	return e
}

// Encode compresses rectangle (rx, ry, rw, rh) from srcRGBA using ZRLE (64x64 tiles, CPIXEL).
// Returns the complete wire payload: U32 length + zlibData.
func (e *ZRLEEncoder) Encode(srcRGBA []byte, srcW, rx, ry, rw, rh int, pf PixelFormat) ([]byte, error) {
	if rw <= 0 || rh <= 0 {
		e.buf.Reset()
		if err := e.zw.Flush(); err != nil {
			return nil, err
		}
		zdata := append([]byte(nil), e.buf.Bytes()...)
		out := make([]byte, 4+len(zdata))
		binary.BigEndian.PutUint32(out[0:4], uint32(len(zdata)))
		copy(out[4:], zdata)
		return out, nil
	}

	cp := pf.BytesPerCPixel()
	var rawTileBuf [64 * 64 * 4]byte
	var encTile bytes.Buffer

	e.buf.Reset()
	for ty := 0; ty < rh; ty += 64 {
		th := 64
		if ty+th > rh {
			th = rh - ty
		}
		for tx := 0; tx < rw; tx += 64 {
			tw := 64
			if tx+tw > rw {
				tw = rw - tx
			}
			// Extract tile pixels as CPIXEL.
			tileBytes := rawTileBuf[:tw*th*cp]
			for y := 0; y < th; y++ {
				srcOff := ((ry+ty+y)*srcW + rx + tx) * 4
				dstOff := y * tw * cp
				for x := 0; x < tw; x++ {
					so := srcOff + x*4
					PackRGBACPixel(srcRGBA[so], srcRGBA[so+1], srcRGBA[so+2], pf, tileBytes[dstOff+x*cp:])
				}
			}
			encTile.Reset()
			encodeZRLETile(&encTile, tileBytes, tw, th, cp)
			if _, err := e.zw.Write(encTile.Bytes()); err != nil {
				return nil, err
			}
		}
	}
	// Sync flush keeps the zlib stream alive across subsequent rectangles & frames.
	if err := e.zw.Flush(); err != nil {
		return nil, err
	}
	zdata := e.buf.Bytes()
	out := make([]byte, 4+len(zdata))
	binary.BigEndian.PutUint32(out[0:4], uint32(len(zdata)))
	copy(out[4:], zdata)
	return out, nil
}

// encodeZRLETile chooses the smallest valid ZRLE subencoding (0, 1, 2..16, 128, 130..255).
// Strictly avoids 127 and 129 (forbidden in ZRLE per RFC 6143 §7.7.6).
func encodeZRLETile(dst *bytes.Buffer, pixels []byte, tw, th, cp int) {
	total := tw * th
	if total == 0 {
		dst.WriteByte(0)
		return
	}

	// Build palette up to 127 unique colors (using uint32 packed key).
	pal := make([]uint32, 0, 17)
	palIdx := make(map[uint32]byte, 32)
	indices := make([]byte, total)
	canPalette := true
	for i := 0; i < total; i++ {
		k := cpixelKey(pixels[i*cp:(i+1)*cp], cp)
		if idx, ok := palIdx[k]; ok {
			indices[i] = idx
		} else {
			if len(pal) >= 127 {
				canPalette = false
				break
			}
			idx = byte(len(pal))
			palIdx[k] = idx
			pal = append(pal, k)
			indices[i] = idx
		}
	}

	// Subencoding 1: Solid tile.
	if canPalette && len(pal) == 1 {
		dst.WriteByte(1)
		dst.Write(pixels[0:cp])
		return
	}

	// Best candidate starts as Raw (0).
	var best bytes.Buffer
	best.WriteByte(0)
	best.Write(pixels)

	// Candidate: Packed palette (2..16).
	if canPalette && len(pal) >= 2 && len(pal) <= 16 {
		var cand bytes.Buffer
		pSize := len(pal)
		cand.WriteByte(byte(pSize))
		writePaletteKeys(&cand, pal, cp)
		var bpb int
		switch {
		case pSize == 2:
			bpb = 1
		case pSize <= 4:
			bpb = 2
		default:
			bpb = 4
		}
		for y := 0; y < th; y++ {
			var cur byte
			bitsUsed := 0
			for x := 0; x < tw; x++ {
				idx := indices[y*tw+x]
				cur = (cur << bpb) | idx
				bitsUsed += bpb
				if bitsUsed == 8 {
					cand.WriteByte(cur)
					cur = 0
					bitsUsed = 0
				}
			}
			if bitsUsed > 0 {
				cand.WriteByte(cur << (8 - bitsUsed))
			}
		}
		if cand.Len() < best.Len() {
			best = cand
		}
	}

	// Candidate: Palette RLE (130..255, paletteSize 2..127).
	if canPalette && len(pal) >= 2 && len(pal) <= 127 {
		var cand bytes.Buffer
		cand.WriteByte(byte(128 + len(pal)))
		writePaletteKeys(&cand, pal, cp)
		i := 0
		for i < total {
			idx := indices[i]
			run := 1
			for i+run < total && indices[i+run] == idx {
				run++
			}
			if run == 1 {
				cand.WriteByte(idx)
			} else {
				cand.WriteByte(idx | 0x80)
				writeZRLERunLen(&cand, run)
			}
			i += run
		}
		if cand.Len() < best.Len() {
			best = cand
		}
	}

	// Candidate: Plain RLE (128).
	{
		var cand bytes.Buffer
		cand.WriteByte(128)
		i := 0
		for i < total {
			p := pixels[i*cp : (i+1)*cp]
			run := 1
			for i+run < total && bytes.Equal(pixels[(i+run)*cp:(i+run+1)*cp], p) {
				run++
			}
			cand.Write(p)
			writeZRLERunLen(&cand, run)
			i += run
		}
		if cand.Len() < best.Len() {
			best = cand
		}
	}

	dst.Write(best.Bytes())
}

func cpixelKey(p []byte, cp int) uint32 {
	var k uint32
	for i := 0; i < cp; i++ {
		k = (k << 8) | uint32(p[i])
	}
	return k
}

func writePaletteKeys(dst *bytes.Buffer, pal []uint32, cp int) {
	var tmp [4]byte
	for _, k := range pal {
		for i := cp - 1; i >= 0; i-- {
			tmp[i] = byte(k)
			k >>= 8
		}
		dst.Write(tmp[:cp])
	}
}

func writeZRLERunLen(dst *bytes.Buffer, run int) {
	rem := run - 1
	for rem >= 255 {
		dst.WriteByte(0xFF)
		rem -= 255
	}
	dst.WriteByte(byte(rem))
}

// feedReader lets a single persistent zlib.Reader consume strictly bounded
// per-rectangle byte slices without ever seeing permanent EOF or closing.
type feedReader struct {
	data []byte
	pos  int
}

func (f *feedReader) set(b []byte) {
	f.data = b
	f.pos = 0
}

func (f *feedReader) Read(p []byte) (int, error) {
	if f.pos >= len(f.data) {
		return 0, io.ErrUnexpectedEOF
	}
	n := copy(p, f.data[f.pos:])
	f.pos += n
	return n, nil
}

func (f *feedReader) ReadByte() (byte, error) {
	if f.pos >= len(f.data) {
		return 0, io.ErrUnexpectedEOF
	}
	b := f.data[f.pos]
	f.pos++
	return b, nil
}

// ZRLEDecoder maintains a single connection-scoped zlib.Reader (RFC 6143 §7.7.6).
type ZRLEDecoder struct {
	feed feedReader
	zr   io.ReadCloser
}

// NewZRLEDecoder creates a new persistent ZRLE decoder.
func NewZRLEDecoder() *ZRLEDecoder {
	return &ZRLEDecoder{}
}

// Close releases the underlying zlib reader when the RFB connection terminates.
func (d *ZRLEDecoder) Close() {
	if d.zr != nil {
		_ = d.zr.Close()
		d.zr = nil
	}
}

// Decode consumes length bytes of zlibData from r, inflates across the persistent
// zlib stream (capped against zlib bombs), and paints (rx, ry, rw, rh) into dstRGBA.
func (d *ZRLEDecoder) Decode(r io.Reader, rx, ry, rw, rh, dstW, dstH int, pf PixelFormat, cmap []ColorMapEntry, dstRGBA []byte) ([]byte, uint32, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return lenBuf[:], 0, err
	}
	zlen := binary.BigEndian.Uint32(lenBuf[:])
	if zlen > MaxZRLEComp {
		return lenBuf[:], zlen, fmt.Errorf(core.Tr("ZRLE 载荷长度超限: %dB (上限 %dB)", "ZRLE payload too large: %dB (max %dB)"), zlen, MaxZRLEComp)
	}
	zdata := make([]byte, int(zlen))
	if zlen > 0 {
		if _, err := io.ReadFull(r, zdata); err != nil {
			return zdata, zlen, err
		}
	}
	if err := d.DecodePayload(zdata, rx, ry, rw, rh, dstW, dstH, pf, cmap, dstRGBA); err != nil {
		return zdata, zlen, err
	}
	return zdata, zlen, nil
}

// DecodePayload decodes an already-read zlibData slice into dstRGBA.
func (d *ZRLEDecoder) DecodePayload(zdata []byte, rx, ry, rw, rh, dstW, dstH int, pf PixelFormat, cmap []ColorMapEntry, dstRGBA []byte) error {
	if len(zdata) == 0 {
		if rw == 0 || rh == 0 {
			return nil
		}
		return errors.New(core.Tr("ZRLE 压缩数据为空", "ZRLE compressed data is empty"))
	}
	d.feed.set(zdata)
	if d.zr == nil {
		zr, err := zlib.NewReader(&d.feed)
		if err != nil {
			return fmt.Errorf(core.Tr("初始化 ZRLE zlib 流失败: %v", "Failed to initialize ZRLE zlib stream: %v"), err)
		}
		d.zr = zr
	}

	cp := pf.BytesPerCPixel()
	tilesX := (rw + 63) / 64
	tilesY := (rh + 63) / 64
	budget := int64(rw)*int64(rh)*int64(cp+1) + int64(tilesX*tilesY)*int64(1+128*cp)
	if budget > MaxZRLEUncomp || budget <= 0 {
		budget = MaxZRLEUncomp
	}
	lim := &io.LimitedReader{R: d.zr, N: budget}

	var subBuf [1]byte
	var palBuf [128 * 4]byte
	var tmp [64 * 64 * 4]byte

	for ty := 0; ty < rh; ty += 64 {
		th := 64
		if ty+th > rh {
			th = rh - ty
		}
		for tx := 0; tx < rw; tx += 64 {
			tw := 64
			if tx+tw > rw {
				tw = rw - tx
			}
			if _, err := io.ReadFull(lim, subBuf[:]); err != nil {
				return fmt.Errorf(core.Tr("读取 ZRLE tile 子编码失败: %v", "Failed to read ZRLE tile subencoding: %v"), err)
			}
			sub := subBuf[0]
			rle := (sub & 0x80) != 0
			pSize := int(sub & 0x7F)

			if pSize == 127 || (!rle && pSize >= 17 && pSize <= 126) || (rle && pSize == 1) {
				// Per RFC 6143 §7.7.6: 127 (reuse palette) and 129 (reuse palette RLE) are forbidden in ZRLE;
				// 17..126 are unused.
				return fmt.Errorf(core.Tr("ZRLE 非法子编码值: %d", "Illegal ZRLE subencoding value: %d"), sub)
			}

			switch {
			case !rle && pSize == 0:
				// Raw tile
				need := tw * th * cp
				if _, err := io.ReadFull(lim, tmp[:need]); err != nil {
					return err
				}
				for y := 0; y < th; y++ {
					for x := 0; x < tw; x++ {
						off := (y*tw + x) * cp
						r, g, b, a := UnpackCPixelToRGBA(tmp[off:off+cp], pf, cmap)
						putPixelSafe(dstRGBA, dstW, dstH, rx+tx+x, ry+ty+y, r, g, b, a)
					}
				}
			case !rle && pSize == 1:
				// Solid tile
				if _, err := io.ReadFull(lim, tmp[:cp]); err != nil {
					return err
				}
				r, g, b, a := UnpackCPixelToRGBA(tmp[:cp], pf, cmap)
				fillRectSafe(dstRGBA, dstW, dstH, rx+tx, ry+ty, tw, th, r, g, b, a)
			case !rle && pSize >= 2 && pSize <= 16:
				// Packed palette
				if _, err := io.ReadFull(lim, palBuf[:pSize*cp]); err != nil {
					return err
				}
				var bpb, rowBytes int
				switch {
				case pSize == 2:
					bpb, rowBytes = 1, (tw+7)/8
				case pSize <= 4:
					bpb, rowBytes = 2, (tw+3)/4
				default:
					bpb, rowBytes = 4, (tw+1)/2
				}
				mask := byte((1 << bpb) - 1)
				need := rowBytes * th
				if _, err := io.ReadFull(lim, tmp[:need]); err != nil {
					return err
				}
				for y := 0; y < th; y++ {
					row := tmp[y*rowBytes : (y+1)*rowBytes]
					for x := 0; x < tw; x++ {
						bitPos := x * bpb
						byteIdx := bitPos / 8
						shift := 8 - bpb - (bitPos % 8)
						idx := int((row[byteIdx] >> shift) & mask)
						if idx >= pSize {
							return fmt.Errorf(core.Tr("ZRLE 打包调色板索引越界: %d >= %d", "ZRLE packed palette index out of range: %d >= %d"), idx, pSize)
						}
						po := idx * cp
						r, g, b, a := UnpackCPixelToRGBA(palBuf[po:po+cp], pf, cmap)
						putPixelSafe(dstRGBA, dstW, dstH, rx+tx+x, ry+ty+y, r, g, b, a)
					}
				}
			case rle && pSize == 0:
				// Plain RLE (128)
				total := tw * th
				pos := 0
				for pos < total {
					if _, err := io.ReadFull(lim, tmp[:cp]); err != nil {
						return err
					}
					run, err := readZRLERunLen(lim)
					if err != nil {
						return err
					}
					if pos+run > total {
						return fmt.Errorf(core.Tr("ZRLE Plain RLE 游程越界: %d+%d > %d", "ZRLE plain RLE run overflow: %d+%d > %d"), pos, run, total)
					}
					r, g, b, a := UnpackCPixelToRGBA(tmp[:cp], pf, cmap)
					for k := 0; k < run; k++ {
						px := pos % tw
						py := pos / tw
						putPixelSafe(dstRGBA, dstW, dstH, rx+tx+px, ry+ty+py, r, g, b, a)
						pos++
					}
				}
			case rle && pSize >= 2 && pSize <= 127:
				// Palette RLE (130..255)
				if _, err := io.ReadFull(lim, palBuf[:pSize*cp]); err != nil {
					return err
				}
				total := tw * th
				pos := 0
				var ib [1]byte
				for pos < total {
					if _, err := io.ReadFull(lim, ib[:]); err != nil {
						return err
					}
					idx := int(ib[0] & 0x7F)
					if idx >= pSize {
						return fmt.Errorf(core.Tr("ZRLE Palette RLE 索引越界: %d >= %d", "ZRLE palette RLE index out of range: %d >= %d"), idx, pSize)
					}
					run := 1
					if ib[0]&0x80 != 0 {
						var err error
						run, err = readZRLERunLen(lim)
						if err != nil {
							return err
						}
					}
					if pos+run > total {
						return fmt.Errorf(core.Tr("ZRLE Palette RLE 游程越界: %d+%d > %d", "ZRLE palette RLE run overflow: %d+%d > %d"), pos, run, total)
					}
					po := idx * cp
					r, g, b, a := UnpackCPixelToRGBA(palBuf[po:po+cp], pf, cmap)
					for k := 0; k < run; k++ {
						px := pos % tw
						py := pos / tw
						putPixelSafe(dstRGBA, dstW, dstH, rx+tx+px, ry+ty+py, r, g, b, a)
						pos++
					}
				}
			default:
				return fmt.Errorf(core.Tr("ZRLE 未处理的子编码: %d", "Unhandled ZRLE subencoding: %d"), sub)
			}
		}
	}
	return nil
}

func readZRLERunLen(r io.Reader) (int, error) {
	run := 1
	var b [1]byte
	for {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, err
		}
		run += int(b[0])
		if b[0] != 0xFF {
			return run, nil
		}
		if run > 64*64+255 {
			return 0, errors.New(core.Tr("ZRLE 游程长度异常过大", "ZRLE run length exceeds tile size"))
		}
	}
}

// EncodeRaw encodes rectangle (rx, ry, rw, rh) as Raw (encoding 0).
func EncodeRaw(srcRGBA []byte, srcW, rx, ry, rw, rh int, pf PixelFormat) []byte {
	return ConvertRGBARectToPixels(srcRGBA, srcW, rx, ry, rw, rh, pf)
}

// DecodeRaw reads and decodes a Raw rectangle into dstRGBA.
func DecodeRaw(r io.Reader, rx, ry, rw, rh, dstW, dstH int, pf PixelFormat, cmap []ColorMapEntry, dstRGBA []byte) (int, []byte, error) {
	bpp := pf.BytesPerPixel()
	need := rw * rh * bpp
	raw := make([]byte, need)
	if need > 0 {
		if _, err := io.ReadFull(r, raw); err != nil {
			return 0, nil, err
		}
	}
	for y := 0; y < rh; y++ {
		for x := 0; x < rw; x++ {
			off := (y*rw + x) * bpp
			cr, cg, cb, ca := UnpackPixelToRGBA(raw[off:off+bpp], pf, cmap)
			putPixelSafe(dstRGBA, dstW, dstH, rx+x, ry+y, cr, cg, cb, ca)
		}
	}
	preview := raw
	if len(preview) > 24 {
		preview = preview[:24]
	}
	return need, preview, nil
}

// EncodeCopyRect encodes src-x, src-y (4 bytes).
func EncodeCopyRect(srcX, srcY uint16) []byte {
	var b [4]byte
	binary.BigEndian.PutUint16(b[0:2], srcX)
	binary.BigEndian.PutUint16(b[2:4], srcY)
	return b[:]
}

// ApplyCopyRect copies (srcX, srcY, rw, rh) to (dx, dy, rw, rh) safely handling overlaps.
func ApplyCopyRect(dstRGBA []byte, dstW, dstH, srcX, srcY, dx, dy, rw, rh int) {
	if rw <= 0 || rh <= 0 {
		return
	}
	tmp := make([]byte, rw*rh*4)
	for y := 0; y < rh; y++ {
		sy := srcY + y
		if sy < 0 || sy >= dstH {
			continue
		}
		for x := 0; x < rw; x++ {
			sx := srcX + x
			if sx < 0 || sx >= dstW {
				continue
			}
			so := (sy*dstW + sx) * 4
			to := (y*rw + x) * 4
			copy(tmp[to:to+4], dstRGBA[so:so+4])
		}
	}
	for y := 0; y < rh; y++ {
		ty := dy + y
		if ty < 0 || ty >= dstH {
			continue
		}
		for x := 0; x < rw; x++ {
			tx := dx + x
			if tx < 0 || tx >= dstW {
				continue
			}
			to := (y*rw + x) * 4
			do := (ty*dstW + tx) * 4
			copy(dstRGBA[do:do+4], tmp[to:to+4])
		}
	}
}

// DecodeCopyRect reads 4 bytes (src-x, src-y) and executes overlap-safe copy.
func DecodeCopyRect(r io.Reader, dx, dy, rw, rh, dstW, dstH int, dstRGBA []byte) (srcX, srcY uint16, raw []byte, err error) {
	var b [4]byte
	if _, err = io.ReadFull(r, b[:]); err != nil {
		return 0, 0, nil, err
	}
	srcX = binary.BigEndian.Uint16(b[0:2])
	srcY = binary.BigEndian.Uint16(b[2:4])
	ApplyCopyRect(dstRGBA, dstW, dstH, int(srcX), int(srcY), dx, dy, rw, rh)
	return srcX, srcY, b[:], nil
}

type subRect struct {
	x, y, w, h uint16
	pix        [4]byte
}

// EncodeRRE encodes rectangle (rx, ry, rw, rh) using Rise-and-Run-Length encoding (2).
func EncodeRRE(srcRGBA []byte, srcW, rx, ry, rw, rh int, pf PixelFormat) []byte {
	bpp := pf.BytesPerPixel()
	pixels := ConvertRGBARectToPixels(srcRGBA, srcW, rx, ry, rw, rh, pf)
	bg := dominantPixel(pixels, rw*rh, bpp)
	subs := extractSubrects(pixels, rw, rh, bpp, bg, MaxRRESubrects)

	var out bytes.Buffer
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(subs)))
	out.Write(hdr[:])
	out.Write(bg[:bpp])
	var xywh [8]byte
	for _, sr := range subs {
		out.Write(sr.pix[:bpp])
		binary.BigEndian.PutUint16(xywh[0:2], sr.x)
		binary.BigEndian.PutUint16(xywh[2:4], sr.y)
		binary.BigEndian.PutUint16(xywh[4:6], sr.w)
		binary.BigEndian.PutUint16(xywh[6:8], sr.h)
		out.Write(xywh[:])
	}
	return out.Bytes()
}

// DecodeRRE reads and decodes an RRE rectangle into dstRGBA.
func DecodeRRE(r io.Reader, rx, ry, rw, rh, dstW, dstH int, pf PixelFormat, cmap []ColorMapEntry, dstRGBA []byte) (numSub uint32, err error) {
	bpp := pf.BytesPerPixel()
	var cntBuf [4]byte
	if _, err := io.ReadFull(r, cntBuf[:]); err != nil {
		return 0, err
	}
	numSub = binary.BigEndian.Uint32(cntBuf[:])
	if numSub > MaxRRESubrects {
		return numSub, fmt.Errorf(core.Tr("RRE 子矩形数量超限: %d (上限 %d)", "RRE subrect count too large: %d (max %d)"), numSub, MaxRRESubrects)
	}
	bg := make([]byte, bpp)
	if _, err := io.ReadFull(r, bg); err != nil {
		return numSub, err
	}
	br, bgc, bb, ba := UnpackPixelToRGBA(bg, pf, cmap)
	fillRectSafe(dstRGBA, dstW, dstH, rx, ry, rw, rh, br, bgc, bb, ba)

	entry := make([]byte, bpp+8)
	for i := uint32(0); i < numSub; i++ {
		if _, err := io.ReadFull(r, entry); err != nil {
			return numSub, err
		}
		sx := int(binary.BigEndian.Uint16(entry[bpp : bpp+2]))
		sy := int(binary.BigEndian.Uint16(entry[bpp+2 : bpp+4]))
		sw := int(binary.BigEndian.Uint16(entry[bpp+4 : bpp+6]))
		sh := int(binary.BigEndian.Uint16(entry[bpp+6 : bpp+8]))
		cr, cg, cb, ca := UnpackPixelToRGBA(entry[:bpp], pf, cmap)
		fillRectSafe(dstRGBA, dstW, dstH, rx+sx, ry+sy, sw, sh, cr, cg, cb, ca)
	}
	return numSub, nil
}

// EncodeHextile encodes rectangle (rx, ry, rw, rh) using Hextile (5) with 16x16 tiles.
// Strictly preserves bg/fg inheritance rules from RFC 6143 §7.7.4.
func EncodeHextile(srcRGBA []byte, srcW, rx, ry, rw, rh int, pf PixelFormat) []byte {
	bpp := pf.BytesPerPixel()
	var out bytes.Buffer
	var bgValid, fgValid bool
	var curBg, curFg [4]byte

	for ty := 0; ty < rh; ty += 16 {
		th := 16
		if ty+th > rh {
			th = rh - ty
		}
		for tx := 0; tx < rw; tx += 16 {
			tw := 16
			if tx+tw > rw {
				tw = rw - tx
			}
			pixels := ConvertRGBARectToPixels(srcRGBA, srcW, rx+tx, ry+ty, tw, th, pf)
			bg := dominantPixel(pixels, tw*th, bpp)
			subs := extractSubrects(pixels, tw, th, bpp, bg, 256)

			rawCost := 1 + len(pixels)
			if len(subs) > 255 {
				out.WriteByte(hextileRaw)
				out.Write(pixels)
				bgValid = false
				fgValid = false
				continue
			}

			var mask byte
			needBg := !bgValid || !bytes.Equal(curBg[:bpp], bg[:bpp])
			if needBg {
				mask |= hextileBackgroundSpecified
			}
			var colored bool
			var monoFg [4]byte
			var needFg bool
			if len(subs) > 0 {
				mask |= hextileAnySubrects
				monoFg = subs[0].pix
				for _, sr := range subs[1:] {
					if !bytes.Equal(sr.pix[:bpp], monoFg[:bpp]) {
						colored = true
						break
					}
				}
				if colored {
					mask |= hextileSubrectsColoured
				} else if !fgValid || !bytes.Equal(curFg[:bpp], monoFg[:bpp]) {
					mask |= hextileForegroundSpecified
					needFg = true
				}
			}

			var tileBuf bytes.Buffer
			tileBuf.WriteByte(mask)
			if needBg {
				tileBuf.Write(bg[:bpp])
			}
			if needFg {
				tileBuf.Write(monoFg[:bpp])
			}
			if len(subs) > 0 {
				tileBuf.WriteByte(byte(len(subs)))
				for _, sr := range subs {
					if colored {
						tileBuf.Write(sr.pix[:bpp])
					}
					tileBuf.WriteByte(byte((sr.x << 4) | (sr.y & 0x0F)))
					tileBuf.WriteByte(byte(((sr.w - 1) << 4) | ((sr.h - 1) & 0x0F)))
				}
			}

			if tileBuf.Len() >= rawCost {
				out.WriteByte(hextileRaw)
				out.Write(pixels)
				bgValid = false
				fgValid = false
				continue
			}

			out.Write(tileBuf.Bytes())
			curBg = bg
			bgValid = true
			if colored {
				fgValid = false
			} else if len(subs) > 0 {
				curFg = monoFg
				fgValid = true
			}
			// If AnySubrects==0, preserve previous fgValid/curFg per RFC 6143 §7.7.4.
		}
	}
	return out.Bytes()
}

// DecodeHextile reads and decodes a Hextile rectangle (16x16 tiles) into dstRGBA.
func DecodeHextile(r io.Reader, rx, ry, rw, rh, dstW, dstH int, pf PixelFormat, cmap []ColorMapEntry, dstRGBA []byte) (tileCount int, err error) {
	bpp := pf.BytesPerPixel()
	var bgValid, fgValid bool
	var bg, fg [4]byte
	var maskBuf [1]byte
	var cntBuf [1]byte
	var xywh [2]byte
	var rawBuf [16 * 16 * 4]byte

	for ty := 0; ty < rh; ty += 16 {
		th := 16
		if ty+th > rh {
			th = rh - ty
		}
		for tx := 0; tx < rw; tx += 16 {
			tw := 16
			if tx+tw > rw {
				tw = rw - tx
			}
			tileCount++
			if _, err := io.ReadFull(r, maskBuf[:]); err != nil {
				return tileCount, err
			}
			mask := maskBuf[0]
			if mask&hextileRaw != 0 {
				need := tw * th * bpp
				if _, err := io.ReadFull(r, rawBuf[:need]); err != nil {
					return tileCount, err
				}
				for y := 0; y < th; y++ {
					for x := 0; x < tw; x++ {
						off := (y*tw + x) * bpp
						cr, cg, cb, ca := UnpackPixelToRGBA(rawBuf[off:off+bpp], pf, cmap)
						putPixelSafe(dstRGBA, dstW, dstH, rx+tx+x, ry+ty+y, cr, cg, cb, ca)
					}
				}
				bgValid = false
				fgValid = false
				continue
			}

			if mask&hextileBackgroundSpecified != 0 {
				if _, err := io.ReadFull(r, bg[:bpp]); err != nil {
					return tileCount, err
				}
				bgValid = true
			} else if !bgValid {
				return tileCount, errors.New(core.Tr("Hextile 缺少必需的背景色", "Hextile missing required background color"))
			}
			br, bgc, bb, ba := UnpackPixelToRGBA(bg[:bpp], pf, cmap)
			fillRectSafe(dstRGBA, dstW, dstH, rx+tx, ry+ty, tw, th, br, bgc, bb, ba)

			fgSpec := (mask & hextileForegroundSpecified) != 0
			colored := (mask & hextileSubrectsColoured) != 0
			if fgSpec && colored {
				return tileCount, errors.New(core.Tr("Hextile ForegroundSpecified 与 SubrectsColoured 不能同时置位", "Hextile ForegroundSpecified and SubrectsColoured cannot both be set"))
			}
			if fgSpec {
				if _, err := io.ReadFull(r, fg[:bpp]); err != nil {
					return tileCount, err
				}
				fgValid = true
			}
			if colored {
				fgValid = false
			}
			if mask&hextileAnySubrects == 0 {
				continue
			}
			if _, err := io.ReadFull(r, cntBuf[:]); err != nil {
				return tileCount, err
			}
			subCnt := int(cntBuf[0])
			var pix [4]byte
			for i := 0; i < subCnt; i++ {
				if colored {
					if _, err := io.ReadFull(r, pix[:bpp]); err != nil {
						return tileCount, err
					}
				} else {
					if !fgValid {
						return tileCount, errors.New(core.Tr("Hextile 缺少必需的前景色", "Hextile missing required foreground color"))
					}
					pix = fg
				}
				if _, err := io.ReadFull(r, xywh[:]); err != nil {
					return tileCount, err
				}
				sx := int(xywh[0] >> 4)
				sy := int(xywh[0] & 0x0F)
				sw := int(xywh[1]>>4) + 1
				sh := int(xywh[1]&0x0F) + 1
				cr, cg, cb, ca := UnpackPixelToRGBA(pix[:bpp], pf, cmap)
				fillRectSafe(dstRGBA, dstW, dstH, rx+tx+sx, ry+ty+sy, sw, sh, cr, cg, cb, ca)
			}
		}
	}
	return tileCount, nil
}

// DecodeCursor reads Cursor pseudo-encoding (-239) pixels and 1-bit transparency mask.
func DecodeCursor(r io.Reader, w, h int, pf PixelFormat, cmap []ColorMapEntry) (rgba []byte, err error) {
	if w == 0 || h == 0 {
		return nil, nil
	}
	if w > MaxCursorDim || h > MaxCursorDim {
		return nil, fmt.Errorf(core.Tr("光标尺寸超限: %dx%d", "Cursor dimensions too large: %dx%d"), w, h)
	}
	bpp := pf.BytesPerPixel()
	pixLen := w * h * bpp
	maskRow := (w + 7) / 8
	maskLen := maskRow * h
	pix := make([]byte, pixLen)
	mask := make([]byte, maskLen)
	if _, err := io.ReadFull(r, pix); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(r, mask); err != nil {
		return nil, err
	}
	rgba = make([]byte, w*h*4)
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			off := (y*w + x) * bpp
			cr, cg, cb, _ := UnpackPixelToRGBA(pix[off:off+bpp], pf, cmap)
			opaque := (mask[y*maskRow+x/8]>>(7-(x%8)))&1 != 0
			do := (y*w + x) * 4
			rgba[do], rgba[do+1], rgba[do+2] = cr, cg, cb
			if opaque {
				rgba[do+3] = 255
			}
		}
	}
	return rgba, nil
}

// EncodeDefaultCursor returns a crisp 12x16 arrow cursor encoded for pseudo-encoding -239.
func EncodeDefaultCursor(pf PixelFormat) (hotX, hotY, w, h uint16, payload []byte) {
	art := []string{
		"X...........",
		"XX..........",
		"XOX.........",
		"XOOX........",
		"XOOOX.......",
		"XOOOOX......",
		"XOOOOOX.....",
		"XOOOOOOX....",
		"XOOOOOOOX...",
		"XOOOOOOOOX..",
		"XOOOOOXXXXX.",
		"XOOXOOX.....",
		"XOX.XOOX....",
		"XX..XOOX....",
		"X....XOOX...",
		".....XXXX...",
	}
	w, h = 12, 16
	hotX, hotY = 0, 0
	bpp := pf.BytesPerPixel()
	maskRow := (int(w) + 7) / 8
	pix := make([]byte, int(w)*int(h)*bpp)
	mask := make([]byte, maskRow*int(h))
	for y, row := range art {
		for x := 0; x < int(w); x++ {
			ch := row[x]
			po := (y*int(w) + x) * bpp
			switch ch {
			case 'X':
				PackRGBAPixel(20, 24, 34, pf, pix[po:])
				mask[y*maskRow+x/8] |= 1 << (7 - (x % 8))
			case 'O':
				PackRGBAPixel(255, 255, 255, pf, pix[po:])
				mask[y*maskRow+x/8] |= 1 << (7 - (x % 8))
			}
		}
	}
	payload = append(pix, mask...)
	return
}

func dominantPixel(pixels []byte, count, bpp int) [4]byte {
	var best [4]byte
	if count == 0 {
		return best
	}
	freq := make(map[uint32]int, 64)
	bestCnt := 0
	for i := 0; i < count; i++ {
		p := pixels[i*bpp : (i+1)*bpp]
		k := cpixelKey(p, bpp)
		c := freq[k] + 1
		freq[k] = c
		if c > bestCnt {
			bestCnt = c
			copy(best[:bpp], p)
		}
	}
	return best
}

func extractSubrects(pixels []byte, w, h, bpp int, bg [4]byte, limit int) []subRect {
	visited := make([]bool, w*h)
	subs := make([]subRect, 0, 32)
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			idx := y*w + x
			if visited[idx] {
				continue
			}
			p := pixels[idx*bpp : (idx+1)*bpp]
			if bytes.Equal(p, bg[:bpp]) {
				visited[idx] = true
				continue
			}
			// Expand width horizontally.
			rw := 1
			for x+rw < w && !visited[idx+rw] && bytes.Equal(pixels[(idx+rw)*bpp:(idx+rw+1)*bpp], p) {
				rw++
			}
			// Expand height vertically while entire row matches.
			rh := 1
			for y+rh < h {
				ok := true
				for dx := 0; dx < rw; dx++ {
					ni := (y+rh)*w + x + dx
					if visited[ni] || !bytes.Equal(pixels[ni*bpp:(ni+1)*bpp], p) {
						ok = false
						break
					}
				}
				if !ok {
					break
				}
				rh++
			}
			for dy := 0; dy < rh; dy++ {
				for dx := 0; dx < rw; dx++ {
					visited[(y+dy)*w+x+dx] = true
				}
			}
			var sr subRect
			sr.x, sr.y, sr.w, sr.h = uint16(x), uint16(y), uint16(rw), uint16(rh)
			copy(sr.pix[:bpp], p)
			subs = append(subs, sr)
			if len(subs) >= limit {
				return subs
			}
		}
	}
	return subs
}

func putPixelSafe(dst []byte, dstW, dstH, x, y int, r, g, b, a uint8) {
	if x < 0 || y < 0 || x >= dstW || y >= dstH {
		return
	}
	o := (y*dstW + x) * 4
	dst[o] = r
	dst[o+1] = g
	dst[o+2] = b
	dst[o+3] = a
}

func fillRectSafe(dst []byte, dstW, dstH, rx, ry, rw, rh int, r, g, b, a uint8) {
	x, y, w, h := ClampRect(rx, ry, rw, rh, dstW, dstH)
	for py := y; py < y+h; py++ {
		off := (py*dstW + x) * 4
		for px := 0; px < w; px++ {
			dst[off] = r
			dst[off+1] = g
			dst[off+2] = b
			dst[off+3] = a
			off += 4
		}
	}
}
