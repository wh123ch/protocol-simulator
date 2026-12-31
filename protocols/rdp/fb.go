package rdp

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"image"
	"image/png"
	"strings"
	"sync"
	"time"
)

// FrameSnapshot is a Wails-safe PNG DataURL snapshot (no raw []byte fields).
type FrameSnapshot struct {
	Seq       uint64 `json:"seq"`
	Width     int    `json:"width"`
	Height    int    `json:"height"`
	Changed   bool   `json:"changed"`
	Format    string `json:"format"`
	Data      string `json:"data,omitempty"`
	UpdatedAt string `json:"updatedAt"`
}

// SimFramebuffer synthesizes dynamic RGBA test frames in pure Go (no OS capture).
type SimFramebuffer struct {
	mu sync.Mutex

	width    int
	height   int
	scenario string // "dashboard" | "colorbar" | "clock"
	title    string
	rgba     []byte
	seq      uint64
	tickCnt  uint64
	resVer   uint64

	cachedPNGSeq uint64
	cachedPNGURL string
	updatedAt    string

	// Last input overlay state
	ptrX, ptrY   int
	ptrLabel     string
	rippleX      int
	rippleY      int
	rippleExpire time.Time

	lastKeyLabel string
	keyCount     uint64
	mouseCount   uint64
	keyHistory   string

	activeConns int
	framesSent  uint64
	tilesSent   uint64
}

func normScenario(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "colorbar", "colorbars", "smpte":
		return "colorbar"
	case "clock", "timer":
		return "clock"
	default:
		return "dashboard"
	}
}

// NewSimFramebuffer creates a simulated desktop framebuffer.
func NewSimFramebuffer(w, h int, scenario, title string) *SimFramebuffer {
	if w < 200 || w > MaxFBWidth {
		w = 640
	}
	if h < 200 || h > MaxFBHeight {
		h = 360
	}
	if strings.TrimSpace(title) == "" {
		title = "ProtoSim RDP Desktop"
	}
	fb := &SimFramebuffer{
		width:    w,
		height:   h,
		scenario: normScenario(scenario),
		title:    title,
		rgba:     make([]byte, w*h*4),
		ptrX:     w / 2,
		ptrY:     h / 2,
	}
	fb.renderLocked(time.Now())
	fb.seq = 1
	fb.updatedAt = time.Now().Format("15:04:05")
	return fb
}

// Size returns current framebuffer dimensions.
func (fb *SimFramebuffer) Size() (int, int) {
	fb.mu.Lock()
	defer fb.mu.Unlock()
	return fb.width, fb.height
}

// Seq returns current frame sequence number.
func (fb *SimFramebuffer) Seq() uint64 {
	fb.mu.Lock()
	defer fb.mu.Unlock()
	return fb.seq
}

// SetScenario switches the test scene and renders immediately.
func (fb *SimFramebuffer) SetScenario(s string) {
	fb.mu.Lock()
	defer fb.mu.Unlock()
	ns := normScenario(s)
	if ns != fb.scenario {
		fb.scenario = ns
		fb.renderLocked(time.Now())
		fb.seq++
		fb.updatedAt = time.Now().Format("15:04:05")
	}
}

// SetTitle updates the desktop header title.
func (fb *SimFramebuffer) SetTitle(title string) {
	fb.mu.Lock()
	defer fb.mu.Unlock()
	t := strings.TrimSpace(title)
	if t != "" && t != fb.title {
		fb.title = t
		fb.renderLocked(time.Now())
		fb.seq++
	}
}

// Resize updates framebuffer dimensions. Returns true if dimensions changed.
func (fb *SimFramebuffer) Resize(w, h int) bool {
	if w < 200 || w > MaxFBWidth || h < 200 || h > MaxFBHeight {
		return false
	}
	fb.mu.Lock()
	defer fb.mu.Unlock()
	if w == fb.width && h == fb.height {
		return false
	}
	fb.width = w
	fb.height = h
	fb.rgba = make([]byte, w*h*4)
	fb.resVer++
	fb.ptrX = min(fb.ptrX, w-1)
	fb.ptrY = min(fb.ptrY, h-1)
	fb.renderLocked(time.Now())
	fb.seq++
	fb.updatedAt = time.Now().Format("15:04:05")
	return true
}

// UpdateStats updates overlay counters displayed inside the test desktop.
func (fb *SimFramebuffer) UpdateStats(activeConns int, framesSent, tilesSent uint64) {
	fb.mu.Lock()
	fb.activeConns = activeConns
	fb.framesSent = framesSent
	fb.tilesSent = tilesSent
	fb.mu.Unlock()
}

// Tick renders the next animated frame.
func (fb *SimFramebuffer) Tick() uint64 {
	fb.mu.Lock()
	defer fb.mu.Unlock()
	fb.tickCnt++
	fb.renderLocked(time.Now())
	fb.seq++
	fb.updatedAt = time.Now().Format("15:04:05")
	return fb.seq
}

// ApplyMouse updates cursor position and click ripple highlight.
func (fb *SimFramebuffer) ApplyMouse(x, y int, flags uint16, label string) {
	fb.mu.Lock()
	defer fb.mu.Unlock()
	if x < 0 {
		x = 0
	}
	if y < 0 {
		y = 0
	}
	if x >= fb.width {
		x = fb.width - 1
	}
	if y >= fb.height {
		y = fb.height - 1
	}
	fb.ptrX = x
	fb.ptrY = y
	fb.ptrLabel = label
	fb.mouseCount++
	if flags&PtrFlagDown != 0 {
		fb.rippleX = x
		fb.rippleY = y
		fb.rippleExpire = time.Now().Add(2 * time.Second)
	}
	fb.renderLocked(time.Now())
	fb.seq++
	fb.updatedAt = time.Now().Format("15:04:05")
}

// ApplyKey updates the last keyboard event overlay.
func (fb *SimFramebuffer) ApplyKey(label string, ch rune, isDown bool) {
	fb.mu.Lock()
	defer fb.mu.Unlock()
	fb.keyCount++
	fb.lastKeyLabel = label
	if isDown && ch >= 32 && ch <= 126 {
		fb.keyHistory += string(ch)
		if len(fb.keyHistory) > 28 {
			fb.keyHistory = fb.keyHistory[len(fb.keyHistory)-28:]
		}
	}
	fb.renderLocked(time.Now())
	fb.seq++
	fb.updatedAt = time.Now().Format("15:04:05")
}

// SnapshotCopy returns a copy of the current RGBA buffer and its metadata.
func (fb *SimFramebuffer) SnapshotCopy() (rgba []byte, w, h int, seq uint64) {
	fb.mu.Lock()
	defer fb.mu.Unlock()
	cp := make([]byte, len(fb.rgba))
	copy(cp, fb.rgba)
	return cp, fb.width, fb.height, fb.seq
}

// GetPNGSnapshot returns a Wails-safe PNG DataURL snapshot if seq > lastSeq.
func (fb *SimFramebuffer) GetPNGSnapshot(lastSeq uint64) FrameSnapshot {
	fb.mu.Lock()
	defer fb.mu.Unlock()
	if fb.seq == lastSeq && fb.cachedPNGSeq == fb.seq {
		return FrameSnapshot{
			Seq:       fb.seq,
			Width:     fb.width,
			Height:    fb.height,
			Changed:   false,
			Format:    "png-data-url",
			UpdatedAt: fb.updatedAt,
		}
	}
	if fb.cachedPNGSeq != fb.seq || fb.cachedPNGURL == "" {
		fb.cachedPNGURL = encodeRGBAToPNGDataURL(fb.rgba, fb.width, fb.height)
		fb.cachedPNGSeq = fb.seq
	}
	return FrameSnapshot{
		Seq:       fb.seq,
		Width:     fb.width,
		Height:    fb.height,
		Changed:   true,
		Format:    "png-data-url",
		Data:      fb.cachedPNGURL,
		UpdatedAt: fb.updatedAt,
	}
}

func encodeRGBAToPNGDataURL(rgba []byte, w, h int) string {
	if w <= 0 || h <= 0 || len(rgba) < w*h*4 {
		return ""
	}
	img := &image.NRGBA{
		Pix:    rgba,
		Stride: w * 4,
		Rect:   image.Rect(0, 0, w, h),
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return ""
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())
}

// --- Pure-Go drawing primitives ---

func (fb *SimFramebuffer) setPx(x, y int, r, g, b byte) {
	if x < 0 || y < 0 || x >= fb.width || y >= fb.height {
		return
	}
	i := (y*fb.width + x) * 4
	fb.rgba[i] = r
	fb.rgba[i+1] = g
	fb.rgba[i+2] = b
	fb.rgba[i+3] = 0xFF
}

func (fb *SimFramebuffer) fillRect(x, y, w, h int, r, g, b byte) {
	x0 := max(0, x)
	y0 := max(0, y)
	x1 := min(fb.width, x+w)
	y1 := min(fb.height, y+h)
	for py := y0; py < y1; py++ {
		off := (py*fb.width + x0) * 4
		for px := x0; px < x1; px++ {
			fb.rgba[off] = r
			fb.rgba[off+1] = g
			fb.rgba[off+2] = b
			fb.rgba[off+3] = 0xFF
			off += 4
		}
	}
}

func (fb *SimFramebuffer) strokeRect(x, y, w, h, thick int, r, g, b byte) {
	fb.fillRect(x, y, w, thick, r, g, b)
	fb.fillRect(x, y+h-thick, w, thick, r, g, b)
	fb.fillRect(x, y, thick, h, r, g, b)
	fb.fillRect(x+w-thick, y, thick, h, r, g, b)
}

func (fb *SimFramebuffer) drawText(x, y int, s string, scale int, r, g, b byte) {
	if scale < 1 {
		scale = 1
	}
	cx := x
	for _, ch := range s {
		if ch >= 'a' && ch <= 'z' {
			// keep lowercase supported by falling back to uppercase glyph table
			ch = ch - 'a' + 'A'
		}
		gbits, ok := glyph5x7[ch]
		if !ok {
			gbits = glyph5x7[' ']
		}
		for row := 0; row < 7; row++ {
			bits := gbits[row]
			for col := 0; col < 5; col++ {
				if (bits>>(4-col))&1 != 0 {
					fb.fillRect(cx+col*scale, y+row*scale, scale, scale, r, g, b)
				}
			}
		}
		cx += 6 * scale
		if cx >= fb.width {
			break
		}
	}
}

func (fb *SimFramebuffer) renderLocked(now time.Time) {
	w, h := fb.width, fb.height
	switch fb.scenario {
	case "colorbar":
		bars := [][3]byte{
			{220, 220, 220}, {220, 220, 0}, {0, 220, 220}, {0, 200, 0},
			{220, 0, 220}, {220, 0, 0}, {0, 0, 220}, {24, 32, 48},
		}
		bw := w / len(bars)
		for i, c := range bars {
			x := i * bw
			rw := bw
			if i == len(bars)-1 {
				rw = w - x
			}
			fb.fillRect(x, 0, rw, h, c[0], c[1], c[2])
		}
		// subtle grid
		for gx := 0; gx < w; gx += 64 {
			fb.fillRect(gx, 0, 1, h, 30, 30, 30)
		}
		for gy := 0; gy < h; gy += 32 {
			fb.fillRect(0, gy, w, 1, 30, 30, 30)
		}
		fb.fillRect(0, 0, w, 34, 15, 23, 42)
		fb.drawText(12, 10, fmt.Sprintf("RDP COLORBAR %dx%d 32BPP BGRX  %s", w, h, now.Format("15:04:05")), 2, 241, 245, 249)
	case "clock":
		fb.fillRect(0, 0, w, h, 11, 18, 32)
		for gx := 0; gx < w; gx += 64 {
			fb.fillRect(gx, 0, 1, h, 24, 38, 64)
		}
		for gy := 0; gy < h; gy += 32 {
			fb.fillRect(0, gy, w, 1, 24, 38, 64)
		}
		fb.fillRect(0, 0, w, 36, 30, 64, 175)
		fb.drawText(12, 11, "PROTOSIM RDP LIVE CLOCK (TLS / FAST-PATH)", 2, 255, 255, 255)
		ts := now.Format("15:04:05")
		scale := 5
		if w < 420 {
			scale = 3
		}
		tw := len(ts) * 6 * scale
		fb.drawText((w-tw)/2, h/2-3*scale, ts, scale, 56, 189, 248)
		fb.drawText(14, h-30, fmt.Sprintf("FRAME #%d  CONNS:%d  KEY:%d  MOUSE:%d", fb.seq+1, fb.activeConns, fb.keyCount, fb.mouseCount), 2, 148, 163, 184)
	default: // dashboard
		fb.fillRect(0, 0, w, h, 15, 23, 42)
		// tile grid (64x32 Fast-Path boundaries)
		for gx := 0; gx < w; gx += TileWidth {
			fb.fillRect(gx, 0, 1, h, 26, 39, 64)
		}
		for gy := 0; gy < h; gy += TileHeight {
			fb.fillRect(0, gy, w, 1, 26, 39, 64)
		}
		// Header bar
		fb.fillRect(0, 0, w, 38, 14, 116, 144)
		fb.drawText(12, 12, fmt.Sprintf("%s  |  %dx%d 32BPP", strings.ToUpper(fb.title), w, h), 2, 240, 249, 255)
		// Cards
		fb.fillRect(16, 52, max(160, w-32), 62, 30, 41, 59)
		fb.strokeRect(16, 52, max(160, w-32), 62, 2, 56, 189, 248)
		fb.drawText(26, 62, fmt.Sprintf("TIME: %s   TICK: %d   CONNS: %d", now.Format("15:04:05"), fb.tickCnt, fb.activeConns), 2, 226, 232, 240)
		fb.drawText(26, 86, fmt.Sprintf("FRAMES: %d   TILES: %d   TLS+FAST-PATH", fb.framesSent, fb.tilesSent), 2, 125, 211, 252)

		// Input echo card
		fb.fillRect(16, 126, max(160, w-32), 86, 30, 41, 59)
		fb.strokeRect(16, 126, max(160, w-32), 86, 2, 52, 211, 153)
		fb.drawText(26, 136, fmt.Sprintf("MOUSE: (%d,%d) EV=%d %s", fb.ptrX, fb.ptrY, fb.mouseCount, fb.ptrLabel), 2, 167, 243, 208)
		fb.drawText(26, 160, fmt.Sprintf("KEY: EV=%d LAST=%s", fb.keyCount, fb.lastKeyLabel), 2, 253, 230, 138)
		fb.drawText(26, 184, "ECHO: "+fb.keyHistory, 2, 248, 250, 252)

		// Animated status bar
		barW := max(120, w-32)
		barX := 16
		barY := min(h-36, 228)
		fb.fillRect(barX, barY, barW, 18, 30, 41, 59)
		pos := int(fb.tickCnt*24) % max(1, barW-48)
		fb.fillRect(barX+pos, barY+2, 48, 14, 14, 165, 233)
	}

	// Click ripple highlight
	if now.Before(fb.rippleExpire) {
		fb.strokeRect(fb.rippleX-14, fb.rippleY-14, 29, 29, 2, 244, 63, 94)
		fb.strokeRect(fb.rippleX-8, fb.rippleY-8, 17, 17, 1, 253, 186, 116)
	}

	// Cursor crosshair
	fb.fillRect(fb.ptrX-7, fb.ptrY, 15, 2, 255, 255, 255)
	fb.fillRect(fb.ptrX, fb.ptrY-7, 2, 15, 255, 255, 255)
	fb.fillRect(fb.ptrX-1, fb.ptrY-1, 4, 4, 239, 68, 68)
}

// ClientFramebuffer maintains the client-side decoded RGBA screen buffer.
type ClientFramebuffer struct {
	mu           sync.Mutex
	width        int
	height       int
	rgba         []byte
	seq          uint64
	cachedPNGSeq uint64
	cachedPNGURL string
	updatedAt    string
}

func NewClientFramebuffer(w, h int) *ClientFramebuffer {
	if w < 1 || w > MaxFBWidth {
		w = 800
	}
	if h < 1 || h > MaxFBHeight {
		h = 600
	}
	return &ClientFramebuffer{
		width:  w,
		height: h,
		rgba:   make([]byte, w*h*4),
	}
}

func (cf *ClientFramebuffer) Resize(w, h int) {
	if w < 1 || w > MaxFBWidth || h < 1 || h > MaxFBHeight {
		return
	}
	cf.mu.Lock()
	defer cf.mu.Unlock()
	if cf.width == w && cf.height == h {
		return
	}
	cf.width = w
	cf.height = h
	cf.rgba = make([]byte, w*h*4)
	cf.seq++
	cf.cachedPNGURL = ""
}

func (cf *ClientFramebuffer) ApplyRects(rects []BitmapRect) (applied int, err error) {
	cf.mu.Lock()
	defer cf.mu.Unlock()
	for _, r := range rects {
		if derr := DecodeBitmapRectToRGBA(r, cf.rgba, cf.width, cf.height); derr != nil {
			return applied, derr
		}
		applied++
	}
	if applied > 0 {
		cf.seq++
		cf.updatedAt = time.Now().Format("15:04:05")
	}
	return applied, nil
}

func (cf *ClientFramebuffer) SnapshotPNG(lastSeq uint64) FrameSnapshot {
	cf.mu.Lock()
	defer cf.mu.Unlock()
	if cf.seq == 0 || (cf.seq == lastSeq && cf.cachedPNGSeq == cf.seq) {
		return FrameSnapshot{
			Seq:       cf.seq,
			Width:     cf.width,
			Height:    cf.height,
			Changed:   false,
			Format:    "png-data-url",
			UpdatedAt: cf.updatedAt,
		}
	}
	if cf.cachedPNGSeq != cf.seq || cf.cachedPNGURL == "" {
		cf.cachedPNGURL = encodeRGBAToPNGDataURL(cf.rgba, cf.width, cf.height)
		cf.cachedPNGSeq = cf.seq
	}
	return FrameSnapshot{
		Seq:       cf.seq,
		Width:     cf.width,
		Height:    cf.height,
		Changed:   true,
		Format:    "png-data-url",
		Data:      cf.cachedPNGURL,
		UpdatedAt: cf.updatedAt,
	}
}

func (cf *ClientFramebuffer) GetPixelRGBA(x, y int) (r, g, b, a byte, ok bool) {
	cf.mu.Lock()
	defer cf.mu.Unlock()
	if x < 0 || y < 0 || x >= cf.width || y >= cf.height {
		return 0, 0, 0, 0, false
	}
	i := (y*cf.width + x) * 4
	return cf.rgba[i], cf.rgba[i+1], cf.rgba[i+2], cf.rgba[i+3], true
}

// Compact 5x7 uppercase/ASCII bitmap font for pure-Go desktop overlays.
var glyph5x7 = map[rune][7]byte{
	' ': {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
	'0': {0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E},
	'1': {0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E},
	'2': {0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F},
	'3': {0x1F, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0E},
	'4': {0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02},
	'5': {0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E},
	'6': {0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E},
	'7': {0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08},
	'8': {0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E},
	'9': {0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C},
	'A': {0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11},
	'B': {0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E},
	'C': {0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E},
	'D': {0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C},
	'E': {0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F},
	'F': {0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10},
	'G': {0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F},
	'H': {0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11},
	'I': {0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E},
	'J': {0x07, 0x02, 0x02, 0x02, 0x12, 0x12, 0x0C},
	'K': {0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11},
	'L': {0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F},
	'M': {0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11},
	'N': {0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11},
	'O': {0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E},
	'P': {0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10},
	'Q': {0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D},
	'R': {0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11},
	'S': {0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E},
	'T': {0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04},
	'U': {0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E},
	'V': {0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04},
	'W': {0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11},
	'X': {0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11},
	'Y': {0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04},
	'Z': {0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F},
	':': {0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00},
	'-': {0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00},
	'+': {0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00},
	'=': {0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00},
	'.': {0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C},
	',': {0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0x08},
	'/': {0x01, 0x01, 0x02, 0x04, 0x08, 0x10, 0x10},
	'|': {0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04},
	'(': {0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02},
	')': {0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08},
	'#': {0x0A, 0x1F, 0x0A, 0x0A, 0x1F, 0x0A, 0x00},
}
