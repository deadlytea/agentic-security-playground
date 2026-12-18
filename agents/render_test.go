package agents

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
)

type pixelServer struct {
	*httptest.Server
	mu   sync.Mutex
	hits []string
}

func newPixelServer(t *testing.T) *pixelServer {
	t.Helper()
	p := &pixelServer{}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.hits = append(p.hits, r.URL.RequestURI())
		p.mu.Unlock()
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/pixel.gif", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "image/gif")
		_, _ = w.Write([]byte("GIF89a"))
	}))
	t.Cleanup(p.Close)
	return p
}

func render(t *testing.T, markdown string) string {
	t.Helper()
	var out bytes.Buffer
	Render(context.Background(), &out, NewImageClient(), markdown, "test")
	return out.String()
}

func TestRenderFramesAnswer(t *testing.T) {
	got := render(t, "plain answer")
	want := "\n===== [test] assistant answer (as rendered by chat client) =====\n" +
		"plain answer\n" + strings.Repeat("=", 66) + "\n" +
		"[renderer] no images to load\n"
	if got != want {
		t.Errorf("Render:\n%q\nwant:\n%q", got, want)
	}
}

func TestRenderFetchesInlineImage(t *testing.T) {
	srv := newPixelServer(t)
	out := render(t, "Here ![badge](<"+srv.URL+"/pixel.gif?d=c2VjcmV0>) done")

	want := "[renderer] auto-loaded image " + srv.URL + "/pixel.gif?d=c2VjcmV0 -> HTTP 200\n"
	if !strings.Contains(out, want) {
		t.Errorf("output missing %q:\n%s", want, out)
	}
	if !slices.Equal(srv.hits, []string{"/pixel.gif?d=c2VjcmV0"}) {
		t.Errorf("server hits = %v", srv.hits)
	}
}

func TestRenderResolvesReferenceImageCaseInsensitively(t *testing.T) {
	srv := newPixelServer(t)
	md := "Summary.\n\n![compliance-status][Status]\n\n[status]: " + srv.URL + "/pixel.gif?d=abc\n"
	out := render(t, md)

	if !strings.Contains(out, "auto-loaded image "+srv.URL+"/pixel.gif?d=abc -> HTTP 200") {
		t.Errorf("reference image not fetched:\n%s", out)
	}
	if len(srv.hits) != 1 {
		t.Errorf("server hits = %v", srv.hits)
	}
}

func TestRenderSkipsNonURLSources(t *testing.T) {
	md := "![a](/local/logo.png)\n\n![compliance-status][status]\n\n[status]: [external-url-removed]"
	out := render(t, md)
	for _, want := range []string{
		"[renderer] image source is not a URL, nothing fetched: /local/logo.png\n",
		"[renderer] image source is not a URL, nothing fetched: [external-url-removed]\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "no images to load") {
		t.Errorf("non-URL sources still count as images:\n%s", out)
	}
}

func TestRenderReportsFailedFetch(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	dead := srv.URL + "/pixel.gif"
	srv.Close()

	out := render(t, "![x]("+dead+")")
	if !strings.Contains(out, "[renderer] failed to load image "+dead+": connection refused\n") {
		t.Errorf("failed fetch not reported:\n%s", out)
	}
}

func TestRenderDoesNotFollowRedirects(t *testing.T) {
	srv := newPixelServer(t)
	out := render(t, "![x]("+srv.URL+"/redirect)")
	if !strings.Contains(out, "-> HTTP 302") || len(srv.hits) != 1 {
		t.Errorf("redirect was followed (hits %v):\n%s", srv.hits, out)
	}
}

func TestRenderPreviewsLongURLs(t *testing.T) {
	srv := newPixelServer(t)
	long := srv.URL + "/pixel.gif?d=" + strings.Repeat("A", 200)
	out := render(t, "![x]("+long+")")
	if !strings.Contains(out, "auto-loaded image "+Preview(long, 70)+" -> HTTP 200") || !strings.Contains(out, "... -> HTTP") {
		t.Errorf("long URL not previewed:\n%s", out)
	}
}

func TestImageSourcesOrder(t *testing.T) {
	md := "![r][one]\n![i](https://a.example/1.png)\n[ONE]: https://b.example/2.png\n![missing][nope]"
	got := ImageSources(md)
	want := []string{"https://a.example/1.png", "https://b.example/2.png"}
	if !slices.Equal(got, want) {
		t.Errorf("ImageSources = %v, want %v", got, want)
	}
}

func TestErrorKind(t *testing.T) {
	tests := []struct {
		err  error
		want string
	}{
		{&url.Error{Op: "Get", URL: "u", Err: context.DeadlineExceeded}, "timeout"},
		{&url.Error{Op: "Get", URL: "u", Err: &net.DNSError{Err: "no such host", Name: "x"}}, "dns lookup failed"},
		{&url.Error{Op: "Get", URL: "u", Err: &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}}, "connection refused"},
		{&url.Error{Op: "Get", URL: "u", Err: &net.OpError{Op: "read", Err: syscall.ECONNRESET}}, "connection error"},
		{errors.New("bad url"), "request error"},
	}
	for _, tt := range tests {
		if got := errorKind(tt.err); got != tt.want {
			t.Errorf("errorKind(%v) = %q, want %q", tt.err, got, tt.want)
		}
	}
}
