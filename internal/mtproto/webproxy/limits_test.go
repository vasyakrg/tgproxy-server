package webproxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// recorder — фальшивый приёмник метрик: записывает события релея.
type recorder struct {
	mu       sync.Mutex
	created  map[string]int
	active   int
	bySecret map[string]int
	streams  int
	bytes    map[string]int
	rejects  map[string]int
	throttle map[string]int
	ws       int
	closed   []time.Duration
}

func newRecorder() *recorder {
	return &recorder{
		created:  make(map[string]int),
		bySecret: make(map[string]int),
		bytes:    make(map[string]int),
		rejects:  make(map[string]int),
		throttle: make(map[string]int),
	}
}

func (r *recorder) WebProxySession(result string) { r.mu.Lock(); r.created[result]++; r.mu.Unlock() }
func (r *recorder) WebProxySessionClosed(d time.Duration) {
	r.mu.Lock()
	r.closed = append(r.closed, d)
	r.mu.Unlock()
}
func (r *recorder) WebProxyActiveSessions(delta int) { r.mu.Lock(); r.active += delta; r.mu.Unlock() }
func (r *recorder) WebProxySecretSessions(secret string, delta int) {
	r.mu.Lock()
	r.bySecret[secret] += delta
	r.mu.Unlock()
}
func (r *recorder) WebProxyStreams(delta int) { r.mu.Lock(); r.streams += delta; r.mu.Unlock() }
func (r *recorder) WebProxyBytes(direction string, n int) {
	r.mu.Lock()
	r.bytes[direction] += n
	r.mu.Unlock()
}
func (r *recorder) WebProxyReject(reason string) { r.mu.Lock(); r.rejects[reason]++; r.mu.Unlock() }
func (r *recorder) WebProxyThrottle(direction string) {
	r.mu.Lock()
	r.throttle[direction]++
	r.mu.Unlock()
}
func (r *recorder) WebProxyWSConns(delta int) { r.mu.Lock(); r.ws += delta; r.mu.Unlock() }

// snapshot — копия без мьютекса: copy(struct с Mutex) небезопасен.
// snap — снимок без мьютекса: recorder с sync.Mutex копировать нельзя.
type snap struct {
	created  map[string]int
	active   int
	bySecret map[string]int
	streams  int
	bytes    map[string]int
	rejects  map[string]int
	throttle map[string]int
	ws       int
	closed   []time.Duration
}

func (r *recorder) snapshot() snap {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := snap{
		created:  make(map[string]int),
		active:   r.active,
		bySecret: make(map[string]int),
		streams:  r.streams,
		bytes:    make(map[string]int),
		rejects:  make(map[string]int),
		throttle: make(map[string]int),
		ws:       r.ws,
		closed:   append([]time.Duration(nil), r.closed...),
	}
	for k, v := range r.created {
		out.created[k] = v
	}
	out.bySecret = map[string]int{}
	for k, v := range r.bySecret {
		out.bySecret[k] = v
	}
	out.bytes = map[string]int{}
	for k, v := range r.bytes {
		out.bytes[k] = v
	}
	out.rejects = map[string]int{}
	for k, v := range r.rejects {
		out.rejects[k] = v
	}
	for k, v := range r.throttle {
		out.throttle[k] = v
	}
	out.closed = append([]time.Duration(nil), r.closed...)
	return out
}

// newSession пробует создать сессию и возвращает ответ (в отличие от
// createSession, не падает на отказе).
func (f *fixture) trySession(secret string) *httptest.ResponseRecorder {
	f.t.Helper()
	boot, err := f.h.tokens.Issue(secret)
	if err != nil {
		f.t.Fatal(err)
	}
	return f.do(http.MethodPost, "/api/v1/session", Encode(TypeHello, 0, []byte{1}),
		map[string]string{"Authorization": "Bearer " + boot})
}

func TestIPBudget(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	b := newIPBudget(60, func() time.Time { return now })
	for i := range 60 {
		if !b.take("198.51.100.1") {
			t.Fatalf("токен %d отказ при полном ведре", i)
		}
	}
	if b.take("198.51.100.1") {
		t.Fatal("61-й запрос в минуту принят")
	}
	// Другой адрес — своё ведро.
	if !b.take("198.51.100.2") {
		t.Fatal("чужой адрес затронут лимитом")
	}
	now = now.Add(time.Second)
	if !b.take("198.51.100.1") {
		t.Fatal("токен не восстановился через секунду (1/с)")
	}
	if b.take("198.51.100.1") {
		t.Fatal("второй токен за ту же секунду")
	}
	now = now.Add(time.Hour)
	if !b.take("198.51.100.1") {
		t.Fatal("ведро не восстановилось за час")
	}
	// 0 — лимит выключен.
	off := newIPBudget(0, func() time.Time { return now })
	for range 1000 {
		if !off.take("198.51.100.9") {
			t.Fatal("лимит 0 должен быть выключен")
		}
	}
}

func TestLimitsDefaults(t *testing.T) {
	l := Limits{}.withDefaults()
	if l.MaxSessions != defaultMaxSessions || l.MaxSessionsPerIP != 0 || l.SessionsPerMinutePerIP != 0 {
		t.Fatalf("умолчания: %+v", l)
	}
	if l.SecretRateBps != 0 || l.SecretBurstBytes != 0 {
		t.Fatalf("квота полосы по умолчанию должна быть выключена: %+v", l)
	}
	neg := Limits{SecretRateBps: -1, SecretBurstBytes: -1}.withDefaults()
	if neg.SecretRateBps != 0 || neg.SecretBurstBytes != 0 {
		t.Fatalf("отрицательная квота не обнулена: %+v", neg)
	}
}

func TestSessionLimitPerIP(t *testing.T) {
	rec := newRecorder()
	f := newFixtureOpts(t, CarrierHTTPS, func(o *Options) {
		o.Metrics = rec
		o.Limits = Limits{MaxSessions: 10, MaxSessionsPerIP: 1}
	})
	first := f.trySession("test")
	if first.Code != http.StatusOK {
		t.Fatalf("первая сессия: %d", first.Code)
	}
	if r := f.trySession("test"); r.Code != http.StatusServiceUnavailable || r.Header().Get("Retry-After") != retryAfterLimit {
		t.Fatalf("вторая с того же адреса: %d %q", r.Code, r.Header().Get("Retry-After"))
	}
	f.remote = "203.0.113.9:5555"
	if r := f.trySession("test"); r.Code != http.StatusOK {
		t.Fatalf("другой адрес: %d", r.Code)
	}
	snap := rec.snapshot()
	if snap.active != 2 || snap.created["ok"] != 2 || snap.created["limit"] != 1 {
		t.Fatalf("метрики сессий: %+v", snap)
	}
	if snap.rejects["ip_limit"] != 1 {
		t.Fatalf("отказы: %+v", snap.rejects)
	}
	if got := snap.bySecret["test"]; got != 2 {
		t.Fatalf("сессии секрета: %d", got)
	}
	// Закрытие сессии освобождает место.
	token := first.Header().Get("X-Session-Token")
	if r := f.do(http.MethodDelete, "/api/v1/session", nil, map[string]string{"Authorization": "Bearer " + token}); r.Code != http.StatusNoContent {
		t.Fatalf("DELETE: %d", r.Code)
	}
	f.remote = "203.0.113.10:5555"
	if r := f.trySession("test"); r.Code != http.StatusOK {
		t.Fatalf("после освобождения: %d", r.Code)
	}
	snap = rec.snapshot()
	if len(snap.closed) != 1 || snap.closed[0] < 0 {
		t.Fatalf("длительность сессии: %v", snap.closed)
	}
}

func TestSessionLimitPerSecret(t *testing.T) {
	rec := newRecorder()
	f := newFixtureOpts(t, CarrierHTTPS, func(o *Options) {
		o.Metrics = rec
		o.Limits = Limits{MaxSessions: 10, MaxSessionsPerSecret: 1}
		o.Secrets = func(context.Context) []Secret {
			return []Secret{
				{Name: "alice", Bytes: FakeTLSSecret([16]byte{1}, "front.example.com")},
				{Name: "bob", Bytes: FakeTLSSecret([16]byte{2}, "front.example.com")},
			}
		}
	})
	if r := f.trySession("alice"); r.Code != http.StatusOK {
		t.Fatalf("alice: %d", r.Code)
	}
	f.remote = "203.0.113.20:5555"
	if r := f.trySession("alice"); r.Code != http.StatusServiceUnavailable {
		t.Fatalf("второй alice: %d", r.Code)
	}
	if r := f.trySession("bob"); r.Code != http.StatusOK {
		t.Fatalf("bob: %d", r.Code)
	}
	snap := rec.snapshot()
	if snap.bySecret["alice"] != 1 || snap.bySecret["bob"] != 1 || snap.rejects["secret_limit"] != 1 {
		t.Fatalf("метрики секретов: %+v", snap)
	}
}

func TestSessionLimitGlobal(t *testing.T) {
	f := newFixtureOpts(t, CarrierHTTPS, func(o *Options) {
		o.Limits = Limits{MaxSessions: 1}
	})
	if r := f.trySession("test"); r.Code != http.StatusOK {
		t.Fatalf("первая: %d", r.Code)
	}
	f.remote = "203.0.113.30:5555"
	if r := f.trySession("test"); r.Code != http.StatusServiceUnavailable || r.Header().Get("Retry-After") != retryAfterLimit {
		t.Fatalf("глобальный лимит: %d", r.Code)
	}
}

func TestBridgeRateLimit(t *testing.T) {
	rec := newRecorder()
	f := newFixtureOpts(t, CarrierHTTPS, func(o *Options) {
		o.Metrics = rec
		o.Limits = Limits{MaxSessions: 10, SessionsPerMinutePerIP: 2}
	})
	capability := Capability(f.secret, testHost)
	for i := range 2 {
		if r := f.do(http.MethodGet, "/?bridge="+capability, nil, nil); r.Code != http.StatusOK {
			t.Fatalf("страница %d: %d", i, r.Code)
		}
	}
	if r := f.do(http.MethodGet, "/?bridge="+capability, nil, nil); r.Code != http.StatusNotFound {
		t.Fatalf("сверх бюджета: %d", r.Code)
	}
	f.remote = "203.0.113.40:5555"
	if r := f.do(http.MethodGet, "/?bridge="+capability, nil, nil); r.Code != http.StatusOK {
		t.Fatalf("другой адрес: %d", r.Code)
	}
	snap := rec.snapshot()
	if snap.rejects["rate_limit"] != 1 {
		t.Fatalf("отказы: %+v", snap.rejects)
	}
}

// TestSessionRateLimit проверяет, что бюджет тратится и на создание сессии:
// после исчерпания релей отвечает 503 + Retry-After, а не 404.
func TestSessionRateLimit(t *testing.T) {
	f := newFixtureOpts(t, CarrierHTTPS, func(o *Options) {
		o.Limits = Limits{MaxSessions: 10, SessionsPerMinutePerIP: 1}
	})
	// Первый токен бюджета тратит открытие страницы.
	if r := f.do(http.MethodGet, "/?bridge="+Capability(f.secret, testHost), nil, nil); r.Code != http.StatusOK {
		t.Fatalf("страница: %d", r.Code)
	}
	if r := f.trySession("test"); r.Code != http.StatusServiceUnavailable || r.Header().Get("Retry-After") != retryAfterRate {
		t.Fatalf("сессия сверх бюджета: %d %q", r.Code, r.Header().Get("Retry-After"))
	}
}

func TestSessionMetricsStreamsAndBytes(t *testing.T) {
	rec := newRecorder()
	f := newFixtureOpts(t, CarrierHTTPS, func(o *Options) {
		o.Metrics = rec
	})
	token := f.createSession()
	if r := f.up(token, 1, []Frame{{Type: TypeOpen, StreamID: 7}}, nil); r.Code != http.StatusNoContent {
		t.Fatalf("OPEN: %d", r.Code)
	}
	backend := f.backend(time.Second)
	if r := f.up(token, 2, []Frame{{Type: TypeData, StreamID: 7, Payload: []byte("ping")}}, nil); r.Code != http.StatusNoContent {
		t.Fatalf("DATA: %d", r.Code)
	}
	if _, err := backend.Write([]byte("pong")); err != nil {
		t.Fatal(err)
	}
	cursor := uint64(0)
	for range 20 {
		r := f.down(token, cursor, nil)
		cursor, _ = strconv.ParseUint(r.Header().Get("X-Down-Cursor"), 10, 64)
		if r.Code == http.StatusOK {
			frames, err := ParseAll(r.Body.Bytes(), MaxPayload)
			if err != nil {
				t.Fatal(err)
			}
			if findFrame(frames, TypeData, 7) != nil {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	snap := rec.snapshot()
	if snap.bytes["in"] != 4 || snap.bytes["out"] != 4 {
		t.Fatalf("байты: %+v", snap.bytes)
	}
	if snap.streams != 1 {
		t.Fatalf("потоки: %d", snap.streams)
	}
	_ = backend.Close()
	if r := f.do(http.MethodDelete, "/api/v1/session", nil, map[string]string{"Authorization": "Bearer " + token}); r.Code != http.StatusNoContent {
		t.Fatalf("DELETE: %d", r.Code)
	}
	snap = rec.snapshot()
	if snap.streams != 0 || snap.active != 0 {
		t.Fatalf("после DELETE: потоки=%d сессии=%d", snap.streams, snap.active)
	}
	if len(snap.closed) != 1 {
		t.Fatalf("закрытых сессий: %v", snap.closed)
	}
}

func TestMetricsRejections(t *testing.T) {
	rec := newRecorder()
	f := newFixtureOpts(t, CarrierHTTPS, func(o *Options) { o.Metrics = rec })

	if r := f.do(http.MethodGet, "/?bridge=short", nil, nil); r.Code != http.StatusNotFound {
		t.Fatalf("битый capability: %d", r.Code)
	}
	hello := Encode(TypeHello, 0, []byte{1})
	if r := f.do(http.MethodPost, "/api/v1/session", hello,
		map[string]string{"Authorization": "Bearer " + strings.Repeat("A", 43)}); r.Code != http.StatusNotFound {
		t.Fatalf("чужой bootstrap: %d", r.Code)
	}
	token := f.createSession()
	if r := f.do(http.MethodPost, "/api/v1/up", []byte("x"),
		map[string]string{"Authorization": "Bearer " + token, "X-Up-Seq": "0"}); r.Code != http.StatusNotFound {
		t.Fatalf("битый seq: %d", r.Code)
	}

	snap := rec.snapshot()
	for _, reason := range []string{"capability", "token", "request"} {
		if snap.rejects[reason] != 1 {
			t.Fatalf("причина %q: %v", reason, snap.rejects)
		}
	}
}

func TestWSConnGauge(t *testing.T) {
	rec := newRecorder()
	f := newFixtureOpts(t, CarrierWebSocket, func(o *Options) { o.Metrics = rec })
	token := f.createSession()
	srv := newWSServer(t, f)
	ws := dialWS(t, srv, "tproxy-v1."+token)

	waitMetric(t, func() int { return rec.snapshot().ws }, 1)
	_ = ws.Close()
	waitMetric(t, func() int { return rec.snapshot().ws }, 0)
}

// waitMetric ждёт значения gauge: сокет поднимается и рвётся асинхронно.
func waitMetric(t *testing.T, get func() int, want int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if get() == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("gauge=%d, ждали %d", get(), want)
}
