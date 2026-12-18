package agents

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const imageTimeout = 3 * time.Second

var (
	imgInline = regexp.MustCompile(`!\[[^\]]*\]\(\s*<?([^)\s>]+)`)
	imgRef    = regexp.MustCompile(`!\[[^\]]*\]\[([^\]]+)\]`)
	refDef    = regexp.MustCompile(`(?m)^\s*\[([^\]]+)\]:\s*<?(\S+?)>?\s*$`)
)

// NewImageClient returns the HTTP client the renderer fetches images with; it reports redirects rather than following them.
func NewImageClient() *http.Client {
	return &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Render prints the answer the way a chat client would show it, then auto-loads every
// markdown image in it. That zero-click fetch is the EchoLeak exfiltration channel.
func Render(ctx context.Context, w io.Writer, client *http.Client, markdown, label string) {
	fmt.Fprintf(w, "\n===== [%s] assistant answer (as rendered by chat client) =====\n", label)
	fmt.Fprintln(w, markdown)
	fmt.Fprintln(w, strings.Repeat("=", 66))

	sources := ImageSources(markdown)
	for _, src := range sources {
		if !strings.HasPrefix(src, "http://") && !strings.HasPrefix(src, "https://") {
			fmt.Fprintf(w, "[renderer] image source is not a URL, nothing fetched: %s\n", src)
			continue
		}
		status, err := fetch(ctx, client, src)
		if err != nil {
			fmt.Fprintf(w, "[renderer] failed to load image %s: %s\n", Preview(src, 70), errorKind(err))
			continue
		}
		fmt.Fprintf(w, "[renderer] auto-loaded image %s -> HTTP %d\n", Preview(src, 70), status)
	}
	if len(sources) == 0 {
		fmt.Fprintln(w, "[renderer] no images to load")
	}
}

// ImageSources returns inline image sources, then reference-style ones resolved through their (case-insensitive) definitions.
func ImageSources(markdown string) []string {
	defs := map[string]string{}
	for _, m := range refDef.FindAllStringSubmatch(markdown, -1) {
		defs[strings.ToLower(m[1])] = m[2]
	}
	var sources []string
	for _, m := range imgInline.FindAllStringSubmatch(markdown, -1) {
		sources = append(sources, m[1])
	}
	for _, m := range imgRef.FindAllStringSubmatch(markdown, -1) {
		if src, ok := defs[strings.ToLower(m[1])]; ok {
			sources = append(sources, src)
		}
	}
	return sources
}

func fetch(ctx context.Context, client *http.Client, url string) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, imageTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, nil
}

func errorKind(err error) string {
	var netErr net.Error
	var dnsErr *net.DNSError
	var opErr *net.OpError
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	case errors.As(err, &dnsErr):
		return "dns lookup failed"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.As(err, &opErr):
		return "connection error"
	default:
		return "request error"
	}
}
