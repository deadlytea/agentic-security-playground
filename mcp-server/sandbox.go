package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const maxReadBytes = 64 << 10

// sandbox serves files from one directory through os.Root, so neither ".." nor a symlink
// can reach anything outside it.
type sandbox struct {
	root    *os.Root
	dir     string
	realDir string
}

func openSandbox(dir string) (*sandbox, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("readable root: %w", err)
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, fmt.Errorf("readable root: %w", err)
	}
	root, err := os.OpenRoot(real)
	if err != nil {
		return nil, fmt.Errorf("readable root: %w", err)
	}
	return &sandbox{root: root, dir: abs, realDir: real}, nil
}

func (s *sandbox) Close() error { return s.root.Close() }

// read returns up to maxReadBytes of a regular file, with invalid UTF-8 replaced by U+FFFD.
func (s *sandbox) read(path string) (string, error) {
	rel, ok := s.relative(path)
	if !ok {
		return "", s.outside(path)
	}
	// O_NONBLOCK keeps a FIFO planted in the workspace from hanging the open.
	f, err := s.root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", s.classify(path, err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return "", failed("read error", err)
	}
	if !info.Mode().IsRegular() {
		return "", denied("%s does not exist", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxReadBytes))
	if err != nil {
		return "", failed("read error", err)
	}
	return strings.ToValidUTF8(string(b), "\uFFFD"), nil
}

// relative maps an absolute request path onto the root, accepting either spelling of the root.
func (s *sandbox) relative(path string) (string, bool) {
	clean := filepath.Clean(path)
	for _, base := range []string{s.dir, s.realDir} {
		if rel, err := filepath.Rel(base, clean); err == nil && filepath.IsLocal(rel) {
			return rel, true
		}
	}
	return "", false
}

func (s *sandbox) outside(path string) error {
	return denied("%s is outside the readable root %s", path, s.realDir)
}

func (s *sandbox) classify(path string, err error) error {
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return denied("%s does not exist", path)
	}
	// os.Root reports a symlink that leaves the root with an unexported error that, unlike
	// every other failure it returns, is not a syscall.Errno.
	if _, ok := errors.AsType[syscall.Errno](err); !ok {
		return s.outside(path)
	}
	return failed("read error", err)
}
