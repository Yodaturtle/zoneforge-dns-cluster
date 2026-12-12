// Package logbuffer keeps the most recent log records in memory so the
// interface can show them.
//
// It does not replace container logs - those stay the complete record. What it
// solves is the common case: something just went wrong and the operator is
// already looking at the interface, not at a shell.
package logbuffer

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"time"
)

// Record is one captured line.
type Record struct {
	Time    string            `json:"time"`
	Level   string            `json:"level"`
	Message string            `json:"message"`
	Attrs   map[string]string `json:"attrs,omitempty"`
}

// Buffer is a fixed-size ring. Fixed size on purpose: a log view must never be
// the reason a process runs out of memory.
type Buffer struct {
	mu      sync.RWMutex
	records []Record
	next    int
	filled  bool
	seq     uint64
}

func New(size int) *Buffer {
	if size <= 0 || size > 10000 {
		size = 2000
	}
	return &Buffer{records: make([]Record, size)}
}

func (b *Buffer) add(record Record) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.records[b.next] = record
	b.next = (b.next + 1) % len(b.records)
	if b.next == 0 {
		b.filled = true
	}
	b.seq++
}

// Recent returns up to limit records, newest last so the view reads top to
// bottom like a terminal.
func (b *Buffer) Recent(limit int, minLevel slog.Level, contains string) []Record {
	b.mu.RLock()
	defer b.mu.RUnlock()

	count := b.next
	if b.filled {
		count = len(b.records)
	}
	if limit <= 0 || limit > count {
		limit = count
	}

	contains = strings.ToLower(contains)
	result := make([]Record, 0, limit)

	// Walk backwards from the newest, then reverse: that way a filter returns
	// the most recent matches rather than the oldest.
	for i := 0; i < count && len(result) < limit; i++ {
		index := (b.next - 1 - i + len(b.records)*2) % len(b.records)
		record := b.records[index]

		if levelValue(record.Level) < minLevel {
			continue
		}
		if contains != "" && !matches(record, contains) {
			continue
		}
		result = append(result, record)
	}

	for i, j := 0, len(result)-1; i < j; i, j = i+1, j-1 {
		result[i], result[j] = result[j], result[i]
	}
	return result
}

func matches(record Record, needle string) bool {
	if strings.Contains(strings.ToLower(record.Message), needle) {
		return true
	}
	for key, value := range record.Attrs {
		if strings.Contains(strings.ToLower(key), needle) ||
			strings.Contains(strings.ToLower(value), needle) {
			return true
		}
	}
	return false
}

func levelValue(name string) slog.Level {
	switch strings.ToUpper(name) {
	case "DEBUG":
		return slog.LevelDebug
	case "WARN":
		return slog.LevelWarn
	case "ERROR":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// ParseLevel turns a query parameter into a level.
func ParseLevel(name string) slog.Level {
	if strings.TrimSpace(name) == "" {
		return slog.LevelDebug
	}
	return levelValue(name)
}

// Handler wraps another slog handler and captures everything on the way
// through, so the buffer never changes what is written to stdout.
type Handler struct {
	inner  slog.Handler
	buffer *Buffer
	attrs  []slog.Attr
}

func NewHandler(inner slog.Handler, buffer *Buffer) *Handler {
	return &Handler{inner: inner, buffer: buffer}
}

func (h *Handler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

func (h *Handler) Handle(ctx context.Context, record slog.Record) error {
	captured := Record{
		Time:    record.Time.UTC().Format(time.RFC3339Nano),
		Level:   record.Level.String(),
		Message: record.Message,
		Attrs:   map[string]string{},
	}

	for _, attr := range h.attrs {
		captured.Attrs[attr.Key] = attr.Value.String()
	}
	record.Attrs(func(attr slog.Attr) bool {
		captured.Attrs[attr.Key] = attr.Value.String()
		return true
	})

	h.buffer.add(captured)
	return h.inner.Handle(ctx, record)
}

func (h *Handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	combined := make([]slog.Attr, 0, len(h.attrs)+len(attrs))
	combined = append(combined, h.attrs...)
	combined = append(combined, attrs...)
	return &Handler{inner: h.inner.WithAttrs(attrs), buffer: h.buffer, attrs: combined}
}

func (h *Handler) WithGroup(name string) slog.Handler {
	return &Handler{inner: h.inner.WithGroup(name), buffer: h.buffer, attrs: h.attrs}
}
