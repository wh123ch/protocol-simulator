package rdp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	"protosim/core"
)

const (
	TileWidth         = 64
	TileHeight        = 32
	UpdateTypeBitmap  uint16 = 0x0001
	BitmapCompression uint16 = 0x0001
	NoBmpCompHdr      uint16 = 0x0400

	MaxFBWidth  = 1920
	MaxFBHeight = 1200
)

// Rect represents a pixel rectangle.
type Rect struct {
	X, Y, W, H int
}

// BitmapRect represents one TS_BITMAP_DATA rectangle (MS-RDPBCGR 2.2.9.1.1.3.1.2.2).
type BitmapRect struct {
	DestLeft   uint16
	DestTop    uint16
	DestRight  uint16
	DestBottom uint16
	Width      uint16
	Height     uint16
	BPP        uint16
	Flags      uint16
	Data       []byte
}

// SplitRectIntoTiles partitions dirty into tiles of at most TileWidth x TileHeight (64x32).
// For 32bpp uncompressed BGRX, each 64x32 tile is exactly 8192B, fitting comfortably in a
// single unfragmented Fast-Path Output PDU (max 16383B).
func SplitRectIntoTiles(dirty Rect, fbW, fbH int) []Rect {
	x0 := max(0, dirty.X)
	y0 := max(0, dirty.Y)
	x1 := min(fbW, dirty.X+dirty.W)
	y1 := min(fbH, dirty.Y+dirty.H)
	if x1 <= x0 || y1 <= y0 {
		return nil
	}
	var tiles []Rect
	for y := y0; y < y1; y += TileHeight {
		th := min(TileHeight, y1-y)
		for x := x0; x < x1; x += TileWidth {
			tw := min(TileWidth, x1-x)
			tiles = append(tiles, Rect{X: x, Y: y, W: tw, H: th})
		}
	}
	return tiles
}

// EncodeRGBA32ToTileBGRX extracts a sub-rectangle from a top-down RGBA framebuffer and encodes
// it as an uncompressed bottom-up 32bpp BGRX bitmap (4-byte row aligned).
func EncodeRGBA32ToTileBGRX(rgba []byte, fbW, fbH, x, y, tw, th int) BitmapRect {
	if x < 0 {
		x = 0
	}
	if y < 0 {
		y = 0
	}
	if x+tw > fbW {
		tw = fbW - x
	}
	if y+th > fbH {
		th = fbH - y
	}
	stride := tw * 4
	pix := make([]byte, stride*th)
	for row := 0; row < th; row++ {
		// bottom-up: row 0 in wire buffer corresponds to y + th - 1 in top-down framebuffer
		srcY := y + (th - 1 - row)
		srcOff := (srcY*fbW + x) * 4
		dstOff := row * stride
		for col := 0; col < tw; col++ {
			r := rgba[srcOff+col*4]
			g := rgba[srcOff+col*4+1]
			b := rgba[srcOff+col*4+2]
			pix[dstOff+col*4] = b
			pix[dstOff+col*4+1] = g
			pix[dstOff+col*4+2] = r
			pix[dstOff+col*4+3] = 0x00
		}
	}
	return BitmapRect{
		DestLeft:   uint16(x),
		DestTop:    uint16(y),
		DestRight:  uint16(x + tw - 1),
		DestBottom: uint16(y + th - 1),
		Width:      uint16(tw),
		Height:     uint16(th),
		BPP:        32,
		Flags:      0x0000, // uncompressed
		Data:       pix,
	}
}

// DecodeBitmapRectToRGBA decodes an uncompressed bottom-up 16/24/32bpp TS_BITMAP_DATA rectangle
// (4-byte row aligned) into a top-down RGBA framebuffer slice.
func DecodeBitmapRectToRGBA(rect BitmapRect, dst []byte, fbW, fbH int) error {
	if rect.Flags&BitmapCompression != 0 {
		return errors.New(core.Tr("收到 RLE 压缩位图，本版仅解码未压缩位图", "Received RLE-compressed bitmap; only uncompressed bitmaps are decoded in this version"))
	}
	w := int(rect.Width)
	h := int(rect.Height)
	dx := int(rect.DestLeft)
	dy := int(rect.DestTop)
	if w <= 0 || h <= 0 {
		return nil
	}
	if len(dst) < fbW*fbH*4 {
		return errors.New(core.Tr("目标帧缓冲尺寸不足", "Destination framebuffer buffer too small"))
	}

	var bppBytes int
	switch rect.BPP {
	case 16:
		bppBytes = 2
	case 24:
		bppBytes = 3
	case 32:
		bppBytes = 4
	default:
		return fmt.Errorf(core.Tr("不支持的位图色深: %dbpp", "Unsupported bitmap color depth: %dbpp"), rect.BPP)
	}
	stride := (w*bppBytes + 3) &^ 3
	if len(rect.Data) < stride*h {
		return fmt.Errorf(core.Tr("位图像素数据不足: 需 %dB 实有 %dB", "Bitmap pixel data truncated: need %dB, have %dB"), stride*h, len(rect.Data))
	}

	for row := 0; row < h; row++ {
		dstY := dy + (h - 1 - row)
		if dstY < 0 || dstY >= fbH {
			continue
		}
		srcRow := rect.Data[row*stride : row*stride+w*bppBytes]
		for col := 0; col < w; col++ {
			dstX := dx + col
			if dstX < 0 || dstX >= fbW {
				continue
			}
			var r, g, b byte
			switch rect.BPP {
			case 32:
				b = srcRow[col*4]
				g = srcRow[col*4+1]
				r = srcRow[col*4+2]
			case 24:
				b = srcRow[col*3]
				g = srcRow[col*3+1]
				r = srcRow[col*3+2]
			case 16:
				v := binary.LittleEndian.Uint16(srcRow[col*2 : col*2+2])
				r5 := (v >> 11) & 0x1F
				g6 := (v >> 5) & 0x3F
				b5 := v & 0x1F
				r = byte((r5 << 3) | (r5 >> 2))
				g = byte((g6 << 2) | (g6 >> 4))
				b = byte((b5 << 3) | (b5 >> 2))
			}
			di := (dstY*fbW + dstX) * 4
			dst[di] = r
			dst[di+1] = g
			dst[di+2] = b
			dst[di+3] = 0xFF
		}
	}
	return nil
}

// BuildBitmapUpdateData serializes TS_UPDATE_BITMAP_DATA (shared by Slow-Path and Fast-Path).
func BuildBitmapUpdateData(rects []BitmapRect) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, UpdateTypeBitmap)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(len(rects)))
	for _, r := range rects {
		_ = binary.Write(&buf, binary.LittleEndian, r.DestLeft)
		_ = binary.Write(&buf, binary.LittleEndian, r.DestTop)
		_ = binary.Write(&buf, binary.LittleEndian, r.DestRight)
		_ = binary.Write(&buf, binary.LittleEndian, r.DestBottom)
		_ = binary.Write(&buf, binary.LittleEndian, r.Width)
		_ = binary.Write(&buf, binary.LittleEndian, r.Height)
		_ = binary.Write(&buf, binary.LittleEndian, r.BPP)
		_ = binary.Write(&buf, binary.LittleEndian, r.Flags)
		_ = binary.Write(&buf, binary.LittleEndian, uint16(len(r.Data)))
		buf.Write(r.Data)
	}
	return buf.Bytes()
}

// ParseBitmapUpdateData decodes TS_UPDATE_BITMAP_DATA.
func ParseBitmapUpdateData(data []byte) ([]BitmapRect, error) {
	if len(data) < 4 {
		return nil, errors.New(core.Tr("TS_UPDATE_BITMAP_DATA 过短", "TS_UPDATE_BITMAP_DATA too short"))
	}
	ut := binary.LittleEndian.Uint16(data[0:2])
	if ut != UpdateTypeBitmap {
		return nil, fmt.Errorf(core.Tr("非 Bitmap Update 类型: 0x%04X", "Not a Bitmap Update: 0x%04X"), ut)
	}
	cnt := int(binary.LittleEndian.Uint16(data[2:4]))
	off := 4
	rects := make([]BitmapRect, 0, cnt)
	for i := 0; i < cnt; i++ {
		if off+18 > len(data) {
			return rects, errors.New(core.Tr("TS_BITMAP_DATA 头部越界", "TS_BITMAP_DATA header truncated"))
		}
		blen := int(binary.LittleEndian.Uint16(data[off+16 : off+18]))
		if off+18+blen > len(data) {
			return rects, fmt.Errorf(core.Tr("TS_BITMAP_DATA 像素流越界: 需 %dB 实有 %dB", "TS_BITMAP_DATA payload truncated: need %dB, have %dB"), blen, len(data)-off-18)
		}
		pix := make([]byte, blen)
		copy(pix, data[off+18:off+18+blen])
		rects = append(rects, BitmapRect{
			DestLeft:   binary.LittleEndian.Uint16(data[off : off+2]),
			DestTop:    binary.LittleEndian.Uint16(data[off+2 : off+4]),
			DestRight:  binary.LittleEndian.Uint16(data[off+4 : off+6]),
			DestBottom: binary.LittleEndian.Uint16(data[off+6 : off+8]),
			Width:      binary.LittleEndian.Uint16(data[off+8 : off+10]),
			Height:     binary.LittleEndian.Uint16(data[off+10 : off+12]),
			BPP:        binary.LittleEndian.Uint16(data[off+12 : off+14]),
			Flags:      binary.LittleEndian.Uint16(data[off+14 : off+16]),
			Data:       pix,
		})
		off += 18 + blen
	}
	return rects, nil
}

// BuildFastPathBitmapPDU wraps a single BitmapRect in an unfragmented Fast-Path Output Update PDU.
func BuildFastPathBitmapPDU(rect BitmapRect) []byte {
	return EncodeFastPathOutputPDU(FPUpdateTypeBitmap, BuildBitmapUpdateData([]BitmapRect{rect}))
}

// BuildSlowPathBitmapPDU wraps a single BitmapRect in TPKT + X.224 DT + MCS SendDataIndication + ShareControl + ShareData.
func BuildSlowPathBitmapPDU(initiator uint16, shareID uint32, pduSource uint16, rect BitmapRect) []byte {
	sd := EncodeShareDataPDU(shareID, pduSource, PDUType2Update, BuildBitmapUpdateData([]BitmapRect{rect}))
	return EncodeSendDataIndication(initiator, MCSGlobalChannelID, sd)
}
