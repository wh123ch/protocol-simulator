package core

import (
	"sync"
	"time"
)

const (
	defaultMaxLogs     = 3000
	defaultFlushEvery  = 80 * time.Millisecond
	defaultFlushMaxLen = 128
)

// LogBus stores recent FrameLog entries and pushes batches to a listener at a bounded rate
// so high-frequency polling never overwhelms the GUI IPC channel.
type LogBus struct {
	mu      sync.Mutex
	maxLogs int
	nextID  uint64
	history []FrameLog
	pending []FrameLog
	onFlush func([]FrameLog)

	stopCh chan struct{}
	doneCh chan struct{}
	closed bool
}

// NewLogBus creates and starts a LogBus.
func NewLogBus(onFlush func([]FrameLog)) *LogBus {
	b := &LogBus{
		maxLogs: defaultMaxLogs,
		onFlush: onFlush,
		stopCh:  make(chan struct{}),
		doneCh:  make(chan struct{}),
	}
	go b.loop()
	return b
}

func (b *LogBus) loop() {
	defer close(b.doneCh)
	ticker := time.NewTicker(defaultFlushEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			b.flush()
		case <-b.stopCh:
			b.flush()
			return
		}
	}
}

// Push records a frame log entry and queues it for batched UI delivery.
func (b *LogBus) Push(entry FrameLog) {
	b.mu.Lock()
	b.nextID++
	entry.ID = b.nextID
	if entry.Time == "" {
		entry.Time = time.Now().Format("15:04:05.000")
	}
	b.history = append(b.history, entry)
	if len(b.history) > b.maxLogs {
		drop := len(b.history) - b.maxLogs
		copy(b.history, b.history[drop:])
		b.history = b.history[:b.maxLogs]
	}
	b.pending = append(b.pending, entry)
	shouldFlush := len(b.pending) >= defaultFlushMaxLen
	b.mu.Unlock()

	if shouldFlush {
		b.flush()
	}
}

func (b *LogBus) flush() {
	b.mu.Lock()
	if len(b.pending) == 0 {
		b.mu.Unlock()
		return
	}
	batch := b.pending
	b.pending = nil
	cb := b.onFlush
	b.mu.Unlock()

	if cb != nil {
		cb(batch)
	}
}

// Recent returns up to limit most recent log entries (0 or negative returns all retained).
func (b *LogBus) Recent(limit int) []FrameLog {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.history) == 0 {
		return []FrameLog{}
	}
	start := 0
	if limit > 0 && limit < len(b.history) {
		start = len(b.history) - limit
	}
	out := make([]FrameLog, len(b.history)-start)
	copy(out, b.history[start:])
	return out
}

// Clear empties retained and pending logs.
func (b *LogBus) Clear() {
	b.mu.Lock()
	b.history = nil
	b.pending = nil
	b.mu.Unlock()
}

// Close flushes remaining entries and stops the background ticker.
func (b *LogBus) Close() {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.closed = true
	close(b.stopCh)
	b.mu.Unlock()
	<-b.doneCh
}
