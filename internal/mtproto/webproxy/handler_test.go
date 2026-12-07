package webproxy

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
)

const testHost = "proxy.example.com"

type fixture struct {
	t      *testing.T
	h      *Handler
	secret []byte
	dials  chan net.Conn
	// remote — RemoteAddr запросов; пусто — адрес по умолчанию.
	remote string
}

const testRemote = "203.0.113.7:5555"

func newFixture(t *testing.T, carrier string) *fixture {
	t.Helper()
	return newFixtureOpts(t, carrier, nil)
}

// newFixtureOpts собирает стенд с дополнительной настройкой Options (лимиты,
// метрики, часы).
func newFixtureOpts(t *testing.T, carrier string, mut func(*Options)) *fixture {
	t.Helper()
	f := &fixture{t: t, secret: FakeTLSSecret([16]byte{1, 2, 3, 4}, "front.example.com"), dials: make(chan net.Conn, 4)}
	opt := Options{
		Host:    testHost,
		Carrier: carrier,
		Secrets: func(context.Context) []Secret { return []Secret{{Name: "test", Bytes: f.secret}} },
		Dial: func(ctx context.Context, _ netip.AddrPort) (net.Conn, error) {
			var lc net.ListenConfig
			l, err := lc.Listen(ctx, "tcp4", "127.0.0.1:0")
			if err != nil {
				return nil, err
			}
			defer func() { _ = l.Close() }()
			var d net.Dialer
			client, err := d.DialContext(ctx, "tcp4", l.Addr().String())
			if err != nil {
				return nil, err
			}
			server, err := l.Accept()
			if err != nil {
				_ = client.Close()
				return nil, err
			}
			f.dials <- server
			return client, nil
		},
		Logger: slogDiscard(),
	}
	if mut != nil {
		mut(&opt)
	}
	h, err := New(opt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	f.h = h
	return f
}

func (f *fixture) do(method, target string, body []byte, headers map[string]string) *httptest.ResponseRecorder {
	f.t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), method, target, bytes.NewReader(body))
	req.RemoteAddr = f.remote
	if req.RemoteAddr == "" {
		req.RemoteAddr = testRemote
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	f.h.Serve(rec, req)
	return rec
}

func (f *fixture) createSession() string {
	f.t.Helper()
	hello := Encode(TypeHello, 0, []byte{1})
	boot, err := f.h.tokens.Issue("test")
	if err != nil {
		f.t.Fatal(err)
	}
	rec := f.do(http.MethodPost, "/api/v1/session", hello, map[string]string{"Authorization": "Bearer " + boot})
	if rec.Code != http.StatusOK {
		f.t.Fatalf("session: %d %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("X-Carrier-Mode"); got != f.h.opt.Carrier {
		f.t.Fatalf("carrier=%q", got)
	}
	welcome, err := ParseAll(rec.Body.Bytes(), MaxPayload)
	if err != nil || len(welcome) != 1 || welcome[0].Type != TypeWelcome {
		f.t.Fatalf("WELCOME: %v %v", welcome, err)
	}
	return rec.Header().Get("X-Session-Token")
}

func (f *fixture) up(token string, seq uint64, frames []Frame, extra map[string]string) *httptest.ResponseRecorder {
	f.t.Helper()
	var body []byte
	for _, fr := range frames {
		body = append(body, Encode(fr.Type, fr.StreamID, fr.Payload)...)
	}
	h := map[string]string{"Authorization": "Bearer " + token, "X-Up-Seq": formatUint(seq)}
	for k, v := range extra {
		h[k] = v
	}
	return f.do(http.MethodPost, "/api/v1/up", body, h)
}

func (f *fixture) down(token string, cursor uint64, extra map[string]string) *httptest.ResponseRecorder {
	f.t.Helper()
	h := map[string]string{"Authorization": "Bearer " + token, "X-Down-Cursor": formatUint(cursor)}
	for k, v := range extra {
		h[k] = v
	}
	return f.do(http.MethodPost, "/api/v1/down", nil, h)
}

func formatUint(v uint64) string {
	if v == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

func parseBatch(t *testing.T, rec *httptest.ResponseRecorder) []Frame {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("down: %d %s", rec.Code, rec.Body.String())
	}
	frames, err := ParseAll(rec.Body.Bytes(), MaxPayload)
	if err != nil {
		t.Fatalf("кадры: %v", err)
	}
	return frames
}

func findFrame(frames []Frame, typ Type, id uint32) *Frame {
	for i := range frames {
		if frames[i].Type == typ && frames[i].StreamID == id {
			return &frames[i]
		}
	}
	return nil
}

func (f *fixture) backend(timeout time.Duration) net.Conn {
	f.t.Helper()
	select {
	case c := <-f.dials:
		return c
	case <-time.After(timeout):
		f.t.Fatal("бэкенд не подключился")
		return nil
	}
}

func TestBridgePage(t *testing.T) {
	f := newFixture(t, CarrierHTTPS)
	capability := Capability(f.secret, testHost)
	rec := f.do(http.MethodGet, "/?bridge="+capability, nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("bridge: %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("заголовки bridge: %v", rec.Header())
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "script-src 'nonce-") {
		t.Fatalf("CSP: %q", csp)
	}
	body := rec.Body.String()
	if !strings.Contains(body, testHost) || !strings.Contains(body, CarrierHTTPS) {
		t.Fatal("страница без домена или режима переноса")
	}
	if strings.Contains(body, "__BOOTSTRAP__") || strings.Contains(body, "__NONCE__") {
		t.Fatal("в странице остались подстановки")
	}
}

func TestBridgeRejectsWrongCapability(t *testing.T) {
	f := newFixture(t, CarrierHTTPS)
	good := Capability(f.secret, testHost)
	other := Capability([]byte("чужой"), testHost)
	for name, target := range map[string]string{
		"чужой capability": "/?bridge=" + other,
		"битый":            "/?bridge=short",
		"два параметра":    "/?bridge=" + good + "&bridge=" + good,
		"лишний параметр":  "/?bridge=" + good + "&x=1",
	} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
			rec := httptest.NewRecorder()
			if !f.h.Serve(rec, req) {
				t.Fatal("bridge-запрос не обработан")
			}
			if rec.Code != http.StatusNotFound || rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("%s: %d %v", target, rec.Code, rec.Header())
			}
		})
	}
	// Не тот путь: запрос уходит публичному сайту.
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/foo?bridge="+good, nil)
	if f.h.Serve(httptest.NewRecorder(), req) {
		t.Fatal("bridge вне корня обработан")
	}
}

func TestServePassesPublicRequests(t *testing.T) {
	f := newFixture(t, CarrierHTTPS)
	for _, target := range []string{"/", "/index.html", "/api/v1/other"} {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
		if f.h.Serve(httptest.NewRecorder(), req) {
			t.Fatalf("%s обработан как WEB-прокси", target)
		}
	}
}

func TestSessionEcho(t *testing.T) {
	f := newFixture(t, CarrierHTTPS)
	token := f.createSession()

	if rec := f.up(token, 1, []Frame{{Type: TypeOpen, StreamID: 7}}, nil); rec.Code != http.StatusNoContent || rec.Header().Get("X-Up-Ack") != "1" {
		t.Fatalf("OPEN: %d %q", rec.Code, rec.Header().Get("X-Up-Ack"))
	}
	backend := f.backend(time.Second)

	if rec := f.up(token, 2, []Frame{{Type: TypeData, StreamID: 7, Payload: []byte("ping")}}, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("DATA: %d", rec.Code)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(backend, got); err != nil || string(got) != "ping" {
		t.Fatalf("бэкенд получил %q (%v)", got, err)
	}

	if _, err := backend.Write([]byte("pong")); err != nil {
		t.Fatal(err)
	}
	// Пакетов вниз может быть несколько (WINDOW за принятые байты + DATA):
	// дочитываем, пока не увидим DATA.
	cursor := uint64(0)
	var frames []Frame
	for range 5 {
		rec := f.down(token, cursor, nil)
		frames = parseBatch(t, rec)
		cursor, _ = strconv.ParseUint(rec.Header().Get("X-Down-Cursor"), 10, 64)
		if findFrame(frames, TypeData, 7) != nil {
			break
		}
	}
	data := findFrame(frames, TypeData, 7)
	if data == nil || string(data.Payload) != "pong" {
		t.Fatalf("DATA вниз: %v", frames)
	}

	if rec := f.up(token, 3, []Frame{{Type: TypeClose, StreamID: 7}}, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("CLOSE: %d", rec.Code)
	}
	_ = backend.Close()
}

func TestUpSequenceRetry(t *testing.T) {
	f := newFixture(t, CarrierHTTPS)
	token := f.createSession()
	open := []Frame{{Type: TypeOpen, StreamID: 1}}
	if rec := f.up(token, 1, open, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("OPEN: %d", rec.Code)
	}
	if rec := f.up(token, 1, open, nil); rec.Code != http.StatusNoContent || rec.Header().Get("X-Up-Ack") != "1" {
		t.Fatalf("повтор: %d", rec.Code)
	}
	if rec := f.up(token, 1, []Frame{{Type: TypeClose, StreamID: 1}}, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("иное тело на том же seq: %d", rec.Code)
	}
	if rec := f.up(token, 3, []Frame{{Type: TypeClose, StreamID: 1}}, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("пропуск seq: %d", rec.Code)
	}
}

func TestUpRejectsInvalidShapes(t *testing.T) {
	f := newFixture(t, CarrierHTTPS)
	token := f.createSession()
	if open := f.up(token, 1, []Frame{{Type: TypeOpen, StreamID: 1}}, nil); open.Code != http.StatusNoContent {
		t.Fatalf("OPEN: %d", open.Code)
	}
	cases := map[string][]Frame{
		"WELCOME от клиента": {{Type: TypeWelcome, StreamID: 0}},
		"PING на потоке":     {{Type: TypePing, StreamID: 1}},
		"пустой DATA":        {{Type: TypeData, StreamID: 1}},
		"OPEN с payload":     {{Type: TypeOpen, StreamID: 2, Payload: []byte{1}}},
	}
	seq := uint64(2)
	for name, frames := range cases {
		t.Run(name, func(t *testing.T) {
			if rec := f.up(token, seq, frames, nil); rec.Code != http.StatusNotFound {
				t.Fatalf("%s: %d", name, rec.Code)
			}
			seq++
		})
	}
}

func TestSessionAuthRejected(t *testing.T) {
	f := newFixture(t, CarrierHTTPS)
	for _, token := range []string{"", "short", strings.Repeat("A", 43)} {
		h := map[string]string{"X-Up-Seq": "1"}
		if token != "" {
			h["Authorization"] = "Bearer " + token
		}
		if rec := f.do(http.MethodPost, "/api/v1/up", []byte("x"), h); rec.Code != http.StatusNotFound {
			t.Fatalf("токен %q: %d", token, rec.Code)
		}
	}
}

func TestDeleteSessionClosesBackend(t *testing.T) {
	f := newFixture(t, CarrierHTTPS)
	token := f.createSession()
	f.up(token, 1, []Frame{{Type: TypeOpen, StreamID: 1}}, nil)
	backend := f.backend(time.Second)
	rec := f.do(http.MethodDelete, "/api/v1/session", nil, map[string]string{"Authorization": "Bearer " + token})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE: %d", rec.Code)
	}
	_ = backend.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := backend.Read(make([]byte, 1)); err == nil {
		t.Fatal("бэкенд не закрыт после DELETE")
	}
	if rec := f.up(token, 2, []Frame{{Type: TypeOpen, StreamID: 2}}, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("мёртвая сессия приняла up: %d", rec.Code)
	}
}

func TestHTTPSLanes(t *testing.T) {
	f := newFixture(t, CarrierHTTPSLanes)
	token := f.createSession()
	if rec := f.up(token, 1, []Frame{{Type: TypeOpen, StreamID: 5}}, map[string]string{"X-Lane-ID": "5"}); rec.Code != http.StatusNoContent {
		t.Fatalf("OPEN lane: %d", rec.Code)
	}
	backend := f.backend(time.Second)
	if rec := f.up(token, 2, []Frame{{Type: TypeData, StreamID: 6, Payload: []byte("x")}}, map[string]string{"X-Lane-ID": "5"}); rec.Code != http.StatusNotFound {
		t.Fatalf("чужой lane: %d", rec.Code)
	}
	plain := newFixture(t, CarrierHTTPS)
	plainToken := plain.createSession()
	if rec := plain.up(plainToken, 1, []Frame{{Type: TypeOpen, StreamID: 1}}, map[string]string{"X-Lane-ID": "1"}); rec.Code != http.StatusNotFound {
		t.Fatalf("X-Lane-ID в https: %d", rec.Code)
	}
	_ = backend.Close()
}

func TestDownRejectsUnknownCursor(t *testing.T) {
	f := newFixture(t, CarrierHTTPS)
	token := f.createSession()
	if rec := f.down(token, 5, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("курсор: %d", rec.Code)
	}
}

func TestDownPollTakeover(t *testing.T) {
	f := newFixture(t, CarrierHTTPS)
	token := f.createSession()
	if rec := f.up(token, 1, []Frame{{Type: TypeOpen, StreamID: 7}}, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("OPEN: %d", rec.Code)
	}
	backend := f.backend(time.Second)

	firstCh := make(chan *httptest.ResponseRecorder, 1)
	secondCh := make(chan *httptest.ResponseRecorder, 1)
	go func() { firstCh <- f.down(token, 0, nil) }()
	time.Sleep(150 * time.Millisecond) // первый опрос уже ждёт
	go func() { secondCh <- f.down(token, 0, nil) }()

	var first *httptest.ResponseRecorder
	select {
	case first = <-firstCh:
	case <-time.After(5 * time.Second):
		t.Fatal("старый опрос не вытеснен")
	}
	if first.Code != http.StatusNoContent {
		t.Fatalf("старый опрос вернул %d", first.Code)
	}
	if _, err := backend.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	select {
	case second := <-secondCh:
		if second.Code != http.StatusOK {
			t.Fatalf("новый опрос: %d", second.Code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("новый опрос не получил данные")
	}
}

func TestPageRenderNonceUnique(t *testing.T) {
	f := newFixture(t, CarrierHTTPS)
	capability := Capability(f.secret, testHost)
	first := f.do(http.MethodGet, "/?bridge="+capability, nil, nil)
	second := f.do(http.MethodGet, "/?bridge="+capability, nil, nil)
	if first.Body.String() == second.Body.String() {
		t.Fatal("страницы совпали: nonce и bootstrap должны быть разными")
	}
}

func TestPageHasNoExternalResources(t *testing.T) {
	f := newFixture(t, CarrierHTTPS)
	capability := Capability(f.secret, testHost)
	body := f.do(http.MethodGet, "/?bridge="+capability, nil, nil).Body.String()
	for _, bad := range []string{"http://", "wss:", "WebSocket"} {
		if strings.Contains(body, bad) {
			t.Fatalf("страница содержит %q", bad)
		}
	}
}
