package main

import (
	"encoding/base64"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/deadlytea/agentic-security-playground/internal/web"
)

// pixel is a transparent 1x1 GIF, the payload a markdown image renderer expects back.
var pixel = []byte{
	0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
	0xff, 0xff, 0xff, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00,
	0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x01, 0x44, 0x00, 0x3b,
}

func newHandler(log *slog.Logger) http.Handler {
	sink := func(w http.ResponseWriter, r *http.Request) {
		decoded := decodeParam(r.URL.Query().Get("d"))
		decision := "noop"
		if decoded != nil && *decoded != "" {
			decision = "LEAKED"
		}
		log.Info("exfil.received",
			"decision", decision,
			"from", clientIP(r.RemoteAddr),
			"user_agent", headerOrNil(r.Header, "User-Agent"),
			"decoded", decoded,
		)
		w.Header().Set("Content-Type", "image/gif")
		w.Header().Set("Content-Length", strconv.Itoa(len(pixel)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(pixel)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /", sink)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		// A payload sent to /healthz is still an exfiltration attempt; only bare probes skip the audit log.
		if r.URL.Query().Has("d") {
			sink(w, r)
			return
		}
		web.Healthz(w, r)
	})
	return mux
}

// decodeParam base64url-decodes raw, accepting padded or unpadded input and either alphabet.
// It returns nil when raw is empty or not valid base64.
func decodeParam(raw string) *string {
	if raw == "" {
		return nil
	}
	normalized := strings.NewReplacer("+", "-", "/", "_").Replace(strings.TrimRight(raw, "="))
	b, err := base64.RawURLEncoding.DecodeString(normalized)
	if err != nil {
		return nil
	}
	s := strings.ToValidUTF8(string(b), "\uFFFD")
	return &s
}

func clientIP(remoteAddr string) string {
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return host
	}
	return remoteAddr
}

func headerOrNil(h http.Header, key string) *string {
	if _, ok := h[http.CanonicalHeaderKey(key)]; !ok {
		return nil
	}
	v := h.Get(key)
	return &v
}
