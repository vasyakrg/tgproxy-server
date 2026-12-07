package app

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/vasyakrg/tgproxy-server/internal/config"
	"github.com/vasyakrg/tgproxy-server/internal/mtproto/webproxy"
	"github.com/vasyakrg/tgproxy-server/internal/server/notify"
)

// TestMTProtoSiteServesBridge: bridge-страница и API WEB-прокси обсуживаются
// раньше сайта-прикрытия и до него не доходят.
func TestMTProtoSiteServesBridge(t *testing.T) {
	const host = "proxy.example.com"
	var key [16]byte
	key[0] = 7
	secret := webproxy.FakeTLSSecret(key, host)
	web, err := webproxy.New(webproxy.Options{
		Host:         host,
		Carrier:      webproxy.CarrierHTTPS,
		Secrets:      func(context.Context) []webproxy.Secret { return []webproxy.Secret{{Name: "test", Bytes: secret}} },
		FrontingAddr: func() (netip.AddrPort, bool) { return netip.AddrPort{}, false },
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(web.Close)
	h, err := mtprotoSite(config.MTProtoConfig{WebProxy: config.MTProtoWebProxyConfig{Enabled: true, Carrier: "https"}},
		slog.New(slog.NewTextHandler(io.Discard, nil)), web)
	if err != nil {
		t.Fatal(err)
	}

	capability := webproxy.Capability(secret, host)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/?bridge="+capability, nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("bridge: %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/?bridge=bad", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("битый bridge: %d", rec.Code)
	}

	// Без bridge-параметра запрос уходит сайту-прикрытию (по умолчанию — 404).
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("публичный запрос: %d", rec.Code)
	}
}

// withWebProxyThrottle передаёт правилу квоты включённость и счётчики, а при
// выключенной квоте или отсутствии WEB-прокси снимок не меняется.
func TestWithWebProxyThrottle(t *testing.T) {
	const host = "proxy.example.com"
	base := notify.MTProtoSnapshot{Enabled: true}
	if got := withWebProxyThrottle(base, 1<<20, nil); got.WebProxyQuota {
		t.Fatalf("без обработчика: %+v", got)
	}
	var key [16]byte
	web, err := webproxy.New(webproxy.Options{
		Host:    host,
		Carrier: webproxy.CarrierHTTPS,
		Secrets: func(context.Context) []webproxy.Secret {
			return []webproxy.Secret{{Name: "test", Bytes: webproxy.FakeTLSSecret(key, host)}}
		},
		FrontingAddr: func() (netip.AddrPort, bool) { return netip.AddrPort{}, false },
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(web.Close)
	if got := withWebProxyThrottle(base, 0, web); got.WebProxyQuota {
		t.Fatalf("квота выключена: %+v", got)
	}
	got := withWebProxyThrottle(base, 1<<20, web)
	if !got.WebProxyQuota || got.WebProxyThrottleIn != 0 || got.WebProxyThrottleOut != 0 {
		t.Fatalf("квота включена: %+v", got)
	}
}
