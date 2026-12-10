package app

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vasyakrg/tgproxy-server/internal/config"
	"github.com/vasyakrg/tgproxy-server/internal/pki"
	"github.com/vasyakrg/tgproxy-server/internal/server/notify"
)

func TestSanMatches(t *testing.T) {
	cases := []struct {
		sans []string
		host string
		want bool
	}{
		{[]string{"tg.example.com"}, "tg.example.com", true},
		{[]string{"TG.example.com"}, "tg.Example.com.", true},
		{[]string{"*.example.com"}, "tg.example.com", true},
		{[]string{"*.example.com"}, "a.b.example.com", false},
		{[]string{"*.example.com"}, "example.com", false},
		{[]string{"other.test"}, "tg.example.com", false},
		{nil, "tg.example.com", false},
	}
	for _, c := range cases {
		if got := sanMatches(c.sans, c.host); got != c.want {
			t.Errorf("sanMatches(%v, %q) = %v, want %v", c.sans, c.host, got, c.want)
		}
	}
}

// mtprotoServerConfig — конфиг с TLS files (SAN ing.test) и включённым MTProto.
func mtprotoServerConfig(t *testing.T, domain, listen string) *config.ServerConfig {
	t.Helper()
	dir := t.TempDir()
	cf, kf := writeIngressPair(t, dir, 1)
	pkiDir := t.TempDir()
	if err := pki.DevInit(pkiDir, []string{"local"}); err != nil {
		t.Fatal(err)
	}
	kek := filepath.Join(dir, "kek")
	if err := pki.GenerateKEK(kek); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultServer()
	cfg.TLS = config.IngressTLS{Mode: config.TLSModeFiles, CertFile: cf, KeyFile: kf}
	cfg.AgentTLS = config.TLSFiles{
		CertFile: filepath.Join(pkiDir, pki.FileServerCert),
		KeyFile:  filepath.Join(pkiDir, pki.FileServerKey),
		CAFile:   filepath.Join(pkiDir, pki.FileCACert),
	}
	cfg.PKI.KEKFile = kek
	cfg.Store.SQLitePath = filepath.Join(dir, "tgproxy.db")
	cfg.Buffer.TmpDir = t.TempDir()
	cfg.Listen.Metrics = ""
	cfg.Auth.UsersFile = "" // веб-UI не нужен
	cfg.MTProto.Enabled = true
	cfg.MTProto.Listen = listen
	cfg.MTProto.FrontingDomain = domain
	return cfg
}

func TestMTProtoFrontingDomainNotInSAN(t *testing.T) {
	cfg := mtprotoServerConfig(t, "tg.other.test", config.MTProtoListenShared)
	s, err := NewServer(context.Background(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err == nil {
		s.Close()
		t.Fatal("fronting_domain вне SAN должен отвергаться при старте")
	}
	if !errors.Is(err, errFrontingDomain) {
		t.Fatalf("неожиданная ошибка: %v", err)
	}
}

func TestMTProtoDisabledNotWrapped(t *testing.T) {
	cfg := mtprotoServerConfig(t, "ing.test", config.MTProtoListenShared)
	cfg.MTProto.Enabled = false
	s, err := NewServer(context.Background(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.mt != nil {
		t.Fatal("при enabled=false MTProto-обвязка не создаётся")
	}
}

func tlsGet(t *testing.T, addr string) (string, int) {
	t.Helper()
	cl := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "ing.test"}}, //nolint:gosec // тестовый самоподписанный сертификат
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://"+addr+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := cl.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", addr, err)
	}
	defer func() { _ = resp.Body.Close() }()
	return resp.TLS.PeerCertificates[0].Subject.CommonName, resp.StatusCode
}

// tlsGetBody — GET https://addr+path с проверкой сертификата ing.test; тело и код.
func tlsGetBody(t *testing.T, addr, path string) (string, int) {
	t.Helper()
	cl := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "ing.test"}}, //nolint:gosec // тестовый самоподписанный сертификат
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://"+addr+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := cl.Do(req)
	if err != nil {
		t.Fatalf("GET %s%s: %v", addr, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(body), resp.StatusCode
}

func runMTProtoServer(t *testing.T, mode string) (proxyAddr, dedAddr string) {
	t.Helper()
	return runMTProtoServerWith(t, mtprotoServerConfig(t, "ing.test", mode))
}

func runMTProtoServerWith(t *testing.T, cfg *config.ServerConfig) (proxyAddr, dedAddr string) {
	t.Helper()
	proxyLn, adminLn := listen(t), listen(t)
	opts := ServerOptions{ProxyListener: proxyLn}
	if !cfg.MTProto.Shared() {
		dl := listen(t)
		opts.MTProtoListener = dl
		dedAddr = dl.Addr().String()
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	s, err := NewServer(context.Background(), cfg, logger, opts)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = s.Serve(ctx, proxyLn, adminLn); close(done) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Error("Serve не завершился")
		}
	})
	return proxyLn.Addr().String(), dedAddr
}

func TestMTProtoSharedServesTLS(t *testing.T) {
	proxy, _ := runMTProtoServer(t, config.MTProtoListenShared)
	cn, _ := tlsGet(t, proxy)
	if cn != "ing.test" {
		t.Fatalf("cn = %q", cn)
	}
}

func TestMTProtoDedicatedServesTLSStub(t *testing.T) {
	proxy, ded := runMTProtoServer(t, "127.0.0.1:0")
	cn, code := tlsGet(t, ded)
	if cn != "ing.test" || code != http.StatusNotFound {
		t.Fatalf("dedicated: cn=%q code=%d", cn, code)
	}
	// основной листенер прокси не обёрнут: обычный TLS
	if cn, _ := tlsGet(t, proxy); cn != "ing.test" {
		t.Fatalf("proxy cn = %q", cn)
	}
}

// Дополнительный порт MTProto (extra_listen): тот же сертификат входа и тот же
// fallthrough-сайт, что у dedicated-листенера; основной листенер не задет.
func TestMTProtoExtraListenServesSameCertificateAndSite(t *testing.T) {
	cfg := mtprotoServerConfig(t, "ing.test", config.MTProtoListenShared)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<h1>cover</h1>"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg.MTProto.SiteDir = dir
	proxyLn, adminLn, extraLn := listen(t), listen(t), listen(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	s, err := NewServer(context.Background(), cfg, logger, ServerOptions{
		ProxyListener:         proxyLn,
		MTProtoExtraListeners: []net.Listener{extraLn},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = s.Serve(ctx, proxyLn, adminLn); close(done) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Error("Serve не завершился")
		}
	})
	body, code := tlsGetBody(t, extraLn.Addr().String(), "/")
	if code != http.StatusOK || !strings.Contains(body, "cover") {
		t.Fatalf("extra: code=%d body=%q", code, body)
	}
	if cn, _ := tlsGet(t, proxyLn.Addr().String()); cn != "ing.test" {
		t.Fatalf("proxy cn = %q", cn)
	}
}

// dedicated + mtproto.site_dir: fallthrough отдаёт статический сайт, а не 404.
func TestMTProtoDedicatedServesSite(t *testing.T) {
	cfg := mtprotoServerConfig(t, "ing.test", "127.0.0.1:0")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<h1>cover</h1>"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg.MTProto.SiteDir = dir
	_, ded := runMTProtoServerWith(t, cfg)
	body, code := tlsGetBody(t, ded, "/")
	if code != http.StatusOK || !strings.Contains(body, "cover") {
		t.Fatalf("сайт: code=%d body=%q", code, body)
	}
	if _, code := tlsGetBody(t, ded, "/missing.html"); code != http.StatusNotFound {
		t.Fatalf("отсутствующий файл: code=%d", code)
	}
}

// shared + mtproto.site_dir: fronting-домен в браузере отдаёт сайт-прикрытие, а
// пути Bot API на том же листенере по-прежнему уходят в обработчик Bot API.
func TestMTProtoSharedServesSite(t *testing.T) {
	cfg := mtprotoServerConfig(t, "ing.test", config.MTProtoListenShared)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<h1>cover</h1>"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg.MTProto.SiteDir = dir
	proxy, _ := runMTProtoServerWith(t, cfg)
	body, code := tlsGetBody(t, proxy, "/")
	if code != http.StatusOK || !strings.Contains(body, "cover") {
		t.Fatalf("сайт на shared-листенере: code=%d body=%q", code, body)
	}
	body, code = tlsGetBody(t, proxy, "/bot123456:abc/getMe")
	if strings.Contains(body, "cover") {
		t.Fatalf("путь Bot API ушёл в сайт (code=%d): %q", code, body)
	}
}

// Каталог сайта проверяется при старте: сервер не поднимается с «сайтом»,
// который отдаёт 404 на главной.
func TestMTProtoSiteDirInvalid(t *testing.T) {
	cfg := mtprotoServerConfig(t, "ing.test", "127.0.0.1:0")
	cfg.MTProto.SiteDir = filepath.Join(t.TempDir(), "absent")
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	s, err := NewServer(context.Background(), cfg, logger)
	if err == nil {
		s.Close()
		t.Fatal("несуществующий site_dir должен отвергаться при старте")
	}
}

type fakeAlerter struct {
	mu    sync.Mutex
	fired []notify.Alert
}

func (f *fakeAlerter) Fire(_ context.Context, a notify.Alert) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fired = append(f.fired, a)
	return nil
}
func (f *fakeAlerter) Resolve(context.Context, string) error { return nil }
func (f *fakeAlerter) Flush(context.Context) error           { return nil }

func (f *fakeAlerter) types() []notify.AlertType {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]notify.AlertType, 0, len(f.fired))
	for _, a := range f.fired {
		out = append(out, a.Type)
	}
	return out
}

// MTProto включён, capable-агентов нет → observeMTProto поднимает mtproto_no_capable_agents.
func TestObserveMTProtoNoCapableAgents(t *testing.T) {
	cfg := mtprotoServerConfig(t, "ing.test", config.MTProtoListenShared)
	s, err := NewServer(context.Background(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	al := &fakeAlerter{}
	s.obs.eval = notify.NewEvaluator(notify.EvalOptions{Registry: s.reg, Alerter: al})
	s.observeMTProto(context.Background())
	if got := al.types(); !slices.Equal(got, []notify.AlertType{notify.MTProtoNoCapableAgents}) {
		t.Fatalf("alerts = %v", got)
	}
}

func TestObserveMTProtoWithoutNotifyIsNoop(t *testing.T) {
	cfg := mtprotoServerConfig(t, "ing.test", config.MTProtoListenShared)
	s, err := NewServer(context.Background(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.observeMTProto(context.Background()) // eval == nil: не паникует
}
