package main

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"
)

const (
	modeBlock    = "block"
	modeSanitize = "sanitize"
	modeMonitor  = "monitor"
)

// policy hot-reloads the injection mode from a JSON file so operators can change enforcement
// without restarting (and losing the audit trail of) the gateway.
type policy struct {
	path string
	log  *slog.Logger

	mu      sync.Mutex
	mtime   time.Time
	current string
	lastErr string
}

func newPolicy(path string, log *slog.Logger) *policy {
	return &policy{path: path, log: log, current: modeBlock}
}

// mode returns the current injection mode, re-reading the file when its mtime changes.
// Any unreadable or invalid policy fails closed to block.
func (p *policy) mode() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.refresh(); err != nil {
		if reason := err.Error(); reason != p.lastErr {
			p.log.Info("policy.reload_failed", "decision", "error", "reason", reason, "injection_mode", modeBlock)
			p.lastErr = reason
		}
		p.mtime, p.current = time.Time{}, modeBlock
	}
	return p.current
}

func (p *policy) refresh() error {
	info, err := os.Stat(p.path)
	if err != nil {
		return err
	}
	if info.ModTime().Equal(p.mtime) {
		return nil
	}
	data, err := os.ReadFile(p.path)
	if err != nil {
		return err
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("invalid policy %s: %w", p.path, err)
	}
	mode, _ := doc["injection_mode"].(string)
	switch mode {
	case modeBlock, modeSanitize, modeMonitor:
	default:
		raw, _ := json.Marshal(doc["injection_mode"])
		return fmt.Errorf("unknown injection_mode %s", raw)
	}
	p.log.Info("policy.reloaded", "decision", "allow", "injection_mode", mode, "previous", p.current)
	p.mtime, p.current, p.lastErr = info.ModTime(), mode, ""
	return nil
}
