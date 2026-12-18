// Package audit emits structured JSON audit events on stdout, one per line, the way a
// SIEM shipper would collect them from a container. scripts/audit_report.py merges them.
package audit

import (
	"io"
	"log/slog"
	"os"
)

const tsLayout = "2006-01-02T15:04:05.000Z"

// New returns a logger whose records look like
// {"ts":"…Z","event":"token.issued","service":"idp","audit":true,…}.
// The record message is the event name; attributes become top-level fields.
func New(service string) *slog.Logger {
	return NewWriter(os.Stdout, service)
}

func NewWriter(w io.Writer, service string) *slog.Logger {
	h := slog.NewJSONHandler(w, &slog.HandlerOptions{ReplaceAttr: replace})
	return slog.New(h).With("service", service, "audit", true)
}

func replace(groups []string, a slog.Attr) slog.Attr {
	if len(groups) > 0 {
		return a
	}
	switch a.Key {
	case slog.TimeKey:
		return slog.String("ts", a.Value.Time().UTC().Format(tsLayout))
	case slog.MessageKey:
		return slog.String("event", a.Value.String())
	case slog.LevelKey:
		return slog.Attr{}
	}
	return a
}
