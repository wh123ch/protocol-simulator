package vnc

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

// Rect represents an integer pixel rectangle.
type Rect struct {
	X, Y, W, H int
}

// FrameSnapshot is a Wails-safe PNG DataURL snapshot (no raw []byte fields).
type FrameSnapshot struct {
	Seq       uint64 `json:"seq"`
	Width     int    `json:"width"`
	Height    int    `json:"height"`
	Changed   bool   `json:"changed"`
	Format    string `json:"format"`
	Data      string `json:"data,omitempty"`
	DirtyX    int    `json:"dirtyX"`
	DirtyY    int    `json:"dirtyY"`
	DirtyW    int    `json:"dirtyW"`
	DirtyH    int    `json:"dirtyH"`
	UpdatedAt string `json:"updatedAt"`
}

// CopyRectHint describes a cleanly shifted rectangular region (for CopyRect demo).
type CopyRectHint struct {
	SrcX, SrcY int
	DstX, DstY int
	W, H       int
}

// SimFramebuffer synthesizes dynamic RGBA test frames in pure Go (no OS capture).
type SimFramebuffer struct {
	mu sync.Mutex

	width    int
	height   int
	scenario string // "dashboard" | "colorbar" | "checker"
	rgba     []byte
	prevRGBA []byte

	seq        uint64
	resVersion uint64
	tickCount  uint64
	dirty      bool
	dirtyRect  Rect
	updatedAt  string

	// Cached PNG snapshot
	cachedPNGSeq uint64
	cachedPNGURL string

	// Pointer & click ripple state
	ptrX, ptrY   int
	ptrMask      uint8
	rippleX      int
	rippleY      int
	rippleBtn    uint8
	rippleExpire time.Time

	// Key echo & modifiers
	keyEcho  []string
	modShift bool
	modCtrl  bool
	modAlt   bool
	lastKey  string

	// Clipboard preview
	clipboard string

	// Animated moving block state (for CopyRect demonstration)
	blockX     int
	blockPrevX int
	blockY     int
	blockW     int
	blockH     int
	blockDir   int

	// Status overlay info supplied by server
	activeConns int
	framesSent  uint64
	encLabel    string
}

// NewSimFramebuffer creates a simulated framebuffer initialized to w x h.
func NewSimFramebuffer(w, h int, scenario string) *SimFramebuffer {
	if w < 64 || w > MaxFBWidth {
		w = 640
	}
	if h < 64 || h > MaxFBHeight {
		h = 360
	}
	fb := &SimFramebuffer{
		width:    w,
		height:   h,
		scenario: normScenario(scenario),
		rgba:     make([]byte, w*h*4),
		prevRGBA: make([]byte, w*h*4),
		blockW:   56,
		blockH:   28,
		blockDir: 1,
		ptrX:     w / 2,
		ptrY:     h / 2,
		encLabel: "ZRLE",
	}
	fb.blockX = 24
	fb.blockPrevX = 24
	fb.blockY = fb.animBlockY()
	fb.renderLocked(time.Now())
	fb.seq = 1
	fb.dirty = true
	fb.dirtyRect = Rect{0, 0, w, h}
	fb.updatedAt = time.Now().Format("15:04:05")
	copy(fb.prevRGBA, fb.rgba)
	return fb
}

func normScenario(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "colorbar", "colorbars", "smpte":
		return "colorbar"
	case "checker", "checkerboard":
		return "checker"
	default:
		return "dashboard"
	}
}

func (fb *SimFramebuffer) animBlockY() int {
	y := fb.height / 2
	if y < 96 {
		y = 96
	}
	if y+fb.blockH+80 > fb.height {
		y = fb.height - fb.blockH - 80
		if y < 24 {
			y = 24
		}
	}
	return y
}

// Size returns current framebuffer dimensions.
func (fb *SimFramebuffer) Size() (int, int) {
	fb.mu.Lock()
	defer fb.mu.Unlock()
	return fb.width, fb.height
}

// ResVersion increments only when framebuffer dimensions actually change.
func (fb *SimFramebuffer) ResVersion() uint64 {
	fb.mu.Lock()
	defer fb.mu.Unlock()
	return fb.resVersion
}

// SetScenario changes the active scene and marks the whole frame dirty.
func (fb *SimFramebuffer) SetScenario(s string) {
	fb.mu.Lock()
	defer fb.mu.Unlock()
	ns := normScenario(s)
	if ns != fb.scenario {
		fb.scenario = ns
		fb.tickRenderLocked(time.Now(), true)
	}
}

// Resize updates framebuffer dimensions. Returns true iff dimensions actually changed.
func (fb *SimFramebuffer) Resize(w, h int) bool {
	if w < 64 || w > MaxFBWidth || h < 64 || h > MaxFBHeight {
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
	fb.prevRGBA = make([]byte, w*h*4)
	fb.resVersion++
	fb.blockX = 24
	fb.blockPrevX = 24
	fb.blockY = fb.animBlockY()
	if fb.ptrX >= w {
		fb.ptrX = w / 2
	}
	if fb.ptrY >= h {
		fb.ptrY = h / 2
	}
	fb.renderLocked(time.Now())
	fb.seq++
	fb.dirty = true
	fb.dirtyRect = Rect{0, 0, w, h}
	fb.updatedAt = time.Now().Format("15:04:05")
	copy(fb.prevRGBA, fb.rgba)
	return true
}

// SetStatusInfo updates overlay metadata displayed on the dashboard.
func (fb *SimFramebuffer) SetStatusInfo(activeConns int, framesSent uint64, encLabel string) {
	fb.mu.Lock()
	defer fb.mu.Unlock()
	fb.activeConns = activeConns
	fb.framesSent = framesSent
	if encLabel != "" {
		fb.encLabel = encLabel
	}
}

// ApplyPointer records a PointerEvent and triggers highlight ripple on clicks.
func (fb *SimFramebuffer) ApplyPointer(mask uint8, x, y int) {
	fb.mu.Lock()
	defer fb.mu.Unlock()
	if x < 0 {
		x = 0
	} else if x >= fb.width {
		x = fb.width - 1
	}
	if y < 0 {
		y = 0
	} else if y >= fb.height {
		y = fb.height - 1
	}
	prev := fb.ptrMask
	fb.ptrX, fb.ptrY = x, y
	fb.ptrMask = mask
	if mask != 0 && mask != prev {
		fb.rippleX, fb.rippleY = x, y
		fb.rippleBtn = mask
		fb.rippleExpire = time.Now().Add(600 * time.Millisecond)
	}
	fb.dirty = true
}

// ApplyKey records a KeyEvent for modifier indicators and echo bar.
func (fb *SimFramebuffer) ApplyKey(down bool, keysym uint32) {
	fb.mu.Lock()
	defer fb.mu.Unlock()
	switch keysym {
	case 0xFFE1, 0xFFE2:
		fb.modShift = down
	case 0xFFE3, 0xFFE4:
		fb.modCtrl = down
	case 0xFFE9, 0xFFEA:
		fb.modAlt = down
	}
	if down {
		lbl := KeysymName(keysym)
		if len(lbl) > 1 {
			lbl = "[" + lbl + "]"
		}
		fb.lastKey = lbl
		fb.keyEcho = append(fb.keyEcho, lbl)
		if len(fb.keyEcho) > 16 {
			fb.keyEcho = fb.keyEcho[len(fb.keyEcho)-16:]
		}
	}
	fb.dirty = true
}

// ApplyCutText records clipboard text for display on the dashboard.
func (fb *SimFramebuffer) ApplyCutText(text string) {
	fb.mu.Lock()
	defer fb.mu.Unlock()
	t := strings.ReplaceAll(strings.ReplaceAll(text, "\r", " "), "\n", " ")
	if len(t) > 48 {
		t = t[:48] + "..."
	}
	fb.clipboard = t
	fb.dirty = true
}

// ForceDirty marks the full framebuffer dirty and bumps sequence.
func (fb *SimFramebuffer) ForceDirty() {
	fb.mu.Lock()
	defer fb.mu.Unlock()
	fb.tickRenderLocked(time.Now(), true)
}

// Step advances animation and re-renders the framebuffer, returning whether pixels changed.
func (fb *SimFramebuffer) Step() bool {
	fb.mu.Lock()
	defer fb.mu.Unlock()
	return fb.tickRenderLocked(time.Now(), false)
}

func (fb *SimFramebuffer) tickRenderLocked(now time.Time, forceFull bool) bool {
	fb.tickCount++
	fb.blockPrevX = fb.blockX
	if fb.scenario == "dashboard" {
		maxX := fb.width - fb.blockW - 24
		if maxX < 24 {
			maxX = 24
		}
		fb.blockX += fb.blockDir * 8
		if fb.blockX >= maxX {
			fb.blockX = maxX
			fb.blockDir = -1
		} else if fb.blockX <= 24 {
			fb.blockX = 24
			fb.blockDir = 1
		}
	}

	copy(fb.prevRGBA, fb.rgba)
	fb.renderLocked(now)

	if forceFull {
		fb.seq++
		fb.dirty = true
		fb.dirtyRect = Rect{0, 0, fb.width, fb.height}
		fb.updatedAt = now.Format("15:04:05")
		return true
	}

	dr, changed := diffRGBA(fb.prevRGBA, fb.rgba, fb.width, fb.height)
	if !changed {
		return false
	}
	fb.seq++
	fb.dirty = true
	fb.dirtyRect = dr
	fb.updatedAt = now.Format("15:04:05")
	return true
}

// CopyRGBA returns a snapshot copy of the current RGBA pixels, dims, seq, resVersion, and dirty rect.
func (fb *SimFramebuffer) CopyRGBA() (pix []byte, w, h int, seq, resVer uint64, dirty Rect) {
	fb.mu.Lock()
	defer fb.mu.Unlock()
	pix = make([]byte, len(fb.rgba))
	copy(pix, fb.rgba)
	return pix, fb.width, fb.height, fb.seq, fb.resVersion, fb.dirtyRect
}

// SnapshotPNG returns a PNG DataURL snapshot if seq > lastSeq.
func (fb *SimFramebuffer) SnapshotPNG(lastSeq uint64) FrameSnapshot {
	fb.mu.Lock()
	defer fb.mu.Unlock()
	if fb.seq == lastSeq && fb.cachedPNGSeq == fb.seq && fb.cachedPNGURL != "" {
		return FrameSnapshot{
			Seq:       fb.seq,
			Width:     fb.width,
			Height:    fb.height,
			Changed:   false,
			Format:    "png_data_url",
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
		Format:    "png_data_url",
		Data:      fb.cachedPNGURL,
		DirtyX:    fb.dirtyRect.X,
		DirtyY:    fb.dirtyRect.Y,
		DirtyW:    fb.dirtyRect.W,
		DirtyH:    fb.dirtyRect.H,
		UpdatedAt: fb.updatedAt,
	}
}

func (fb *SimFramebuffer) renderLocked(now time.Time) {
	w, h := fb.width, fb.height
	switch fb.scenario {
	case "colorbar":
		fb.renderColorbar(w, h)
	case "checker":
		fb.renderChecker(w, h)
	default:
		fb.renderDashboard(w, h, now)
	}
	fb.drawPointerOverlay(now)
}

func (fb *SimFramebuffer) renderDashboard(w, h int, now time.Time) {
	// Deep slate background
	fillRectSafe(fb.rgba, w, h, 0, 0, w, h, 18, 25, 38, 255)

	// Top gradient bar
	topH := 34
	for x := 0; x < w; x++ {
		t := float64(x) / float64(w)
		r := uint8(15 + t*20)
		g := uint8(95 + (1-t)*45)
		b := uint8(165 + t*55)
		for y := 0; y < topH; y++ {
			putPixelSafe(fb.rgba, w, h, x, y, r, g, b, 255)
		}
	}
	drawText(fb.rgba, w, h, 12, 10, 2, "PROTOSIM VNC / RFB 3.8", 255, 255, 255)
	clockStr := now.Format("15:04:05")
	cw := len(clockStr) * 12
	if w > cw+220 {
		drawText(fb.rgba, w, h, w-cw-12, 10, 2, clockStr, 254, 240, 138)
	}

	// Color verification patches row
	patchY := 46
	patchH := 32
	swatches := [][3]uint8{
		{239, 68, 68},   // Red
		{245, 158, 11},  // Amber
		{34, 197, 94},   // Green
		{6, 182, 212},   // Cyan
		{59, 130, 246},  // Blue
		{168, 85, 247},  // Purple
		{255, 255, 255}, // White
		{30, 41, 59},    // Dark
	}
	pw := (w - 140) / len(swatches)
	if pw < 16 {
		pw = 16
	}
	for i, c := range swatches {
		px := 16 + i*pw
		if px+pw > w-110 {
			break
		}
		fillRectSafe(fb.rgba, w, h, px, patchY, pw-4, patchH, c[0], c[1], c[2], 255)
	}
	// Mini checkerboard verification area on right
	cbX := w - 96
	cbY := patchY
	for cy := 0; cy < 4; cy++ {
		for cx := 0; cx < 10; cx++ {
			if (cx+cy)%2 == 0 {
				fillRectSafe(fb.rgba, w, h, cbX+cx*8, cbY+cy*8, 8, 8, 241, 245, 249, 255)
			} else {
				fillRectSafe(fb.rgba, w, h, cbX+cx*8, cbY+cy*8, 8, 8, 30, 41, 59, 255)
			}
		}
	}

	// Track rail + moving test block (demonstrates incremental dirty rects & CopyRect)
	railY := fb.blockY - 6
	fillRectSafe(fb.rgba, w, h, 16, railY, w-32, fb.blockH+12, 30, 41, 59, 255)
	drawRectBorder(fb.rgba, w, h, 16, railY, w-32, fb.blockH+12, 71, 85, 105)
	fillRectSafe(fb.rgba, w, h, fb.blockX, fb.blockY, fb.blockW, fb.blockH, 14, 165, 233, 255)
	fillRectSafe(fb.rgba, w, h, fb.blockX+4, fb.blockY+4, fb.blockW-8, fb.blockH-8, 2, 132, 199, 255)
	drawText(fb.rgba, w, h, fb.blockX+12, fb.blockY+10, 1, "RFB", 255, 255, 255)

	// Center info banner
	infoY := 92
	if infoY+40 < railY {
		drawText(fb.rgba, w, h, 18, infoY, 1, fmt.Sprintf("SCENE: DASHBOARD  RES: %dx%d  CLIENTS: %d  FRAMES: %d", w, h, fb.activeConns, fb.framesSent), 203, 213, 225)
		drawText(fb.rgba, w, h, 18, infoY+16, 1, fmt.Sprintf("ENC: %s   PTR: (%d,%d) MASK=0x%02X", fb.encLabel, fb.ptrX, fb.ptrY, fb.ptrMask), 125, 211, 252)
	}

	// Bottom status panel
	panelH := 70
	panelY := h - panelH
	fillRectSafe(fb.rgba, w, h, 0, panelY, w, panelH, 15, 23, 42, 255)
	fillRectSafe(fb.rgba, w, h, 0, panelY, w, 2, 56, 189, 248, 255)

	keyStr := strings.Join(fb.keyEcho, "")
	if keyStr == "" {
		keyStr = "(none)"
	}
	if len(keyStr) > 42 {
		keyStr = keyStr[len(keyStr)-42:]
	}
	drawText(fb.rgba, w, h, 14, panelY+12, 1, "KEYS: "+keyStr, 226, 232, 240)

	// Modifier indicator lamps
	lampX := w - 196
	if lampX > 260 {
		drawLamp(fb.rgba, w, h, lampX, panelY+10, "SHIFT", fb.modShift)
		drawLamp(fb.rgba, w, h, lampX+62, panelY+10, "CTRL", fb.modCtrl)
		drawLamp(fb.rgba, w, h, lampX+124, panelY+10, "ALT", fb.modAlt)
	}

	clip := fb.clipboard
	if clip == "" {
		clip = "(empty)"
	}
	drawText(fb.rgba, w, h, 14, panelY+32, 1, "CLIP: "+clip, 148, 163, 184)
	drawText(fb.rgba, w, h, 14, panelY+50, 1, fmt.Sprintf("POS: %d,%d  RES: %dx%d  SEQ: %d  ENC: %s", fb.ptrX, fb.ptrY, w, h, fb.seq, fb.encLabel), 100, 116, 139)
}

func (fb *SimFramebuffer) renderColorbar(w, h int) {
	bars := [][3]uint8{
		{255, 255, 255}, // White
		{255, 255, 0},   // Yellow
		{0, 255, 255},   // Cyan
		{0, 255, 0},     // Green
		{255, 0, 255},   // Magenta
		{255, 0, 0},     // Red
		{0, 0, 255},     // Blue
		{0, 0, 0},       // Black
	}
	barH := h * 2 / 3
	for i, c := range bars {
		x0 := i * w / len(bars)
		x1 := (i + 1) * w / len(bars)
		fillRectSafe(fb.rgba, w, h, x0, 0, x1-x0, barH, c[0], c[1], c[2], 255)
	}
	// Grayscale gradient ramp
	rampY := barH
	rampH := h - barH - 36
	if rampH < 16 {
		rampH = 16
	}
	for x := 0; x < w; x++ {
		v := uint8(x * 255 / maxInt(1, w-1))
		for y := rampY; y < rampY+rampH && y < h; y++ {
			putPixelSafe(fb.rgba, w, h, x, y, v, v, v, 255)
		}
	}
	// Bottom legend
	fillRectSafe(fb.rgba, w, h, 0, h-36, w, 36, 15, 23, 42, 255)
	drawText(fb.rgba, w, h, 14, h-22, 1, fmt.Sprintf("COLORBAR R/G/B SHIFT TEST  RES:%dx%d  PTR:%d,%d  LAST:%s", w, h, fb.ptrX, fb.ptrY, fb.lastKey), 248, 250, 252)
}

func (fb *SimFramebuffer) renderChecker(w, h int) {
	cell := 32
	for y := 0; y < h; y += cell {
		for x := 0; x < w; x += cell {
			if ((x/cell)+(y/cell))%2 == 0 {
				fillRectSafe(fb.rgba, w, h, x, y, cell, cell, 248, 250, 252, 255)
			} else {
				fillRectSafe(fb.rgba, w, h, x, y, cell, cell, 30, 41, 59, 255)
			}
		}
	}
	// Scrolling color band for animation/delta updates
	bandY := int(fb.tickCount*6) % maxInt(1, h-28)
	fillRectSafe(fb.rgba, w, h, 0, bandY, w, 12, 14, 165, 233, 255)
	fillRectSafe(fb.rgba, w, h, 0, h-28, w, 28, 15, 23, 42, 255)
	drawText(fb.rgba, w, h, 12, h-18, 1, fmt.Sprintf("CHECKERBOARD %dx%d  TICK:%d  PTR:%d,%d", w, h, fb.tickCount, fb.ptrX, fb.ptrY), 248, 250, 252)
}

func (fb *SimFramebuffer) drawPointerOverlay(now time.Time) {
	w, h := fb.width, fb.height
	// Click highlight ripple (600ms TTL)
	if now.Before(fb.rippleExpire) {
		col := [3]uint8{250, 204, 21} // yellow left
		if fb.rippleBtn&0x04 != 0 {
			col = [3]uint8{244, 63, 94} // rose right
		} else if fb.rippleBtn&0x02 != 0 {
			col = [3]uint8{52, 211, 153} // emerald middle
		}
		drawRectBorder(fb.rgba, w, h, fb.rippleX-14, fb.rippleY-14, 28, 28, col[0], col[1], col[2])
		drawRectBorder(fb.rgba, w, h, fb.rippleX-8, fb.rippleY-8, 16, 16, 255, 255, 255)
	}
	// Crosshair cursor
	for d := -8; d <= 8; d++ {
		putPixelSafe(fb.rgba, w, h, fb.ptrX+d, fb.ptrY, 255, 255, 255, 255)
		putPixelSafe(fb.rgba, w, h, fb.ptrX, fb.ptrY+d, 255, 255, 255, 255)
	}
	fillRectSafe(fb.rgba, w, h, fb.ptrX-2, fb.ptrY-2, 5, 5, 239, 68, 68, 255)
}

func drawLamp(dst []byte, w, h, x, y int, label string, on bool) {
	bg := [3]uint8{51, 65, 85}
	fg := [3]uint8{148, 163, 184}
	if on {
		bg = [3]uint8{22, 163, 74}
		fg = [3]uint8{255, 255, 255}
	}
	lw := len(label)*6 + 10
	fillRectSafe(dst, w, h, x, y, lw, 14, bg[0], bg[1], bg[2], 255)
	drawText(dst, w, h, x+5, y+4, 1, label, fg[0], fg[1], fg[2])
}

func drawRectBorder(dst []byte, w, h, x, y, rw, rh int, r, g, b uint8) {
	for px := x; px < x+rw; px++ {
		putPixelSafe(dst, w, h, px, y, r, g, b, 255)
		putPixelSafe(dst, w, h, px, y+rh-1, r, g, b, 255)
	}
	for py := y; py < y+rh; py++ {
		putPixelSafe(dst, w, h, x, py, r, g, b, 255)
		putPixelSafe(dst, w, h, x+rw-1, py, r, g, b, 255)
	}
}

func diffRGBA(a, b []byte, w, h int) (Rect, bool) {
	if len(a) != len(b) {
		return Rect{0, 0, w, h}, true
	}
	minX, minY := w, h
	maxX, maxY := -1, -1
	for y := 0; y < h; y++ {
		row := y * w * 4
		for x := 0; x < w; x++ {
			o := row + x*4
			if a[o] != b[o] || a[o+1] != b[o+1] || a[o+2] != b[o+2] {
				if x < minX {
					minX = x
				}
				if x > maxX {
					maxX = x
				}
				if y < minY {
					minY = y
				}
				if y > maxY {
					maxY = y
				}
			}
		}
	}
	if maxX < 0 {
		return Rect{}, false
	}
	return Rect{X: minX, Y: minY, W: maxX - minX + 1, H: maxY - minY + 1}, true
}

func encodeRGBAToPNGDataURL(rgba []byte, w, h int) string {
	if w <= 0 || h <= 0 || len(rgba) < w*h*4 {
		return ""
	}
	img := &image.RGBA{
		Pix:    rgba[:w*h*4],
		Stride: w * 4,
		Rect:   image.Rect(0, 0, w, h),
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return ""
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// drawText renders ASCII strings with the built-in 5x7 bitmap font.
func drawText(dst []byte, w, h, x, y, scale int, s string, r, g, b uint8) {
	if scale < 1 {
		scale = 1
	}
	cx := x
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch >= 'a' && ch <= 'z' {
			ch = ch - 'a' + 'A'
		}
		glyph, ok := font5x7[ch]
		if ok {
			for row := 0; row < 7; row++ {
				bits := glyph[row]
				for col := 0; col < 5; col++ {
					if (bits>>(4-col))&1 != 0 {
						fillRectSafe(dst, w, h, cx+col*scale, y+row*scale, scale, scale, r, g, b, 255)
					}
				}
			}
		}
		cx += 6 * scale
		if cx >= w {
			break
		}
	}
}

// Minimal built-in 5x7 uppercase/digits/symbol bitmap font (zero external deps).
var font5x7 = map[byte][7]byte{
	' ':  {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
	'!':  {0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04},
	'-':  {0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00},
	'_':  {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F},
	'.':  {0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C},
	',':  {0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0x08},
	':':  {0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00},
	'/':  {0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10},
	'(':  {0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02},
	')':  {0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08},
	'[':  {0x0E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0E},
	']':  {0x0E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0E},
	'=':  {0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00},
	'+':  {0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00},
	'0':  {0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E},
	'1':  {0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E},
	'2':  {0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F},
	'3':  {0x1F, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0E},
	'4':  {0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02},
	'5':  {0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E},
	'6':  {0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E},
	'7':  {0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08},
	'8':  {0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E},
	'9':  {0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C},
	'A':  {0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11},
	'B':  {0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E},
	'C':  {0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E},
	'D':  {0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C},
	'E':  {0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F},
	'F':  {0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10},
	'G':  {0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F},
	'H':  {0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11},
	'I':  {0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E},
	'J':  {0x07, 0x02, 0x02, 0x02, 0x02, 0x12, 0x0C},
	'K':  {0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11},
	'L':  {0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F},
	'M':  {0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11},
	'N':  {0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11},
	'O':  {0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E},
	'P':  {0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10},
	'Q':  {0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D},
	'R':  {0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11},
	'S':  {0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E},
	'T':  {0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04},
	'U':  {0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E},
	'V':  {0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04},
	'W':  {0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11},
	'X':  {0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11},
	'Y':  {0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04},
	'Z':  {0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F},
	'\\': {0x10, 0x08, 0x08, 0x04, 0x02, 0x02, 0x01},
}
