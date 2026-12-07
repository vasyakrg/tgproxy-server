package webproxy

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// fakeQuotaClock — управляемые часы и паузы квоты: тесты шейпинга не спят по-настоящему.
type fakeQuotaClock struct {
	now    time.Time
	sleeps []time.Duration
}

func (c *fakeQuotaClock) sleep(_ context.Context, _ <-chan struct{}, d time.Duration) error {
	c.sleeps = append(c.sleeps, d)
	c.now = c.now.Add(d)
	return nil
}

func (c *fakeQuotaClock) quota(t *testing.T, rate, burst int) *quota {
	t.Helper()
	q := newSecretQuota(rate, burst, c.nowFn())
	if q == nil {
		t.Fatalf("квота rate=%d выключена", rate)
	}
	q.sleep = c.sleep
	return q
}

func (c *fakeQuotaClock) nowFn() func() time.Time { return func() time.Time { return c.now } }

func TestSecretQuotaDisabled(t *testing.T) {
	if q := newSecretQuota(0, 1<<20, time.Now); q != nil {
		t.Fatalf("rate=0 должна выключать квоту: %+v", q)
	}
	var q *quota
	if throttled, err := q.take(context.Background(), nil, "alice", 1, nil); throttled || err != nil {
		t.Fatalf("nil-квота: throttled=%v err=%v", throttled, err)
	}
	// Нулевой чанк ничего не резервирует даже у включённой квоты.
	on := newSecretQuota(1000, 0, time.Now)
	if throttled, err := on.take(context.Background(), nil, "alice", 0, nil); throttled || err != nil {
		t.Fatalf("n=0: throttled=%v err=%v", throttled, err)
	}
}

func TestSecretQuotaBurst(t *testing.T) {
	now := time.Now
	cases := []struct {
		name        string
		rate, burst int
		want        float64
	}{
		{"секунда полосы", 1000, 0, float64(1000)},
		{"полоса больше кадра", 1 << 21, 0, float64(1 << 21)},
		// Меньше MaxPayload нельзя: одиночный DATA такого размера не прошёл бы
		// никогда, ведро обязано вмещать хотя бы один кадр.
		{"явный burst меньше кадра", 1000, 1024, MaxPayload},
		{"явный burst больше", 1000, 1 << 20, 1 << 20},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			q := newSecretQuota(c.rate, c.burst, now)
			if q == nil {
				t.Fatal("квота выключена")
			}
			if q.burst != max(c.want, MaxPayload) {
				t.Fatalf("burst=%v, ждали %v", q.burst, max(c.want, MaxPayload))
			}
		})
	}
}

func TestSecretQuotaShaping(t *testing.T) {
	c := &fakeQuotaClock{now: time.Unix(1_700_000_000, 0)}
	// Полоса — 1 MiB/с, ведро по умолчанию равно секунде полосы.
	q := c.quota(t, MaxPayload, 0)

	if throttled, err := q.take(context.Background(), nil, "alice", MaxPayload, nil); throttled || err != nil {
		t.Fatalf("полное ведро: throttled=%v err=%v", throttled, err)
	}
	if throttled, err := q.take(context.Background(), nil, "alice", MaxPayload/2, nil); !throttled || err != nil {
		t.Fatalf("дефицит: throttled=%v err=%v", throttled, err)
	}
	// Половина кадра при 1 MiB/с — ровно полсекунды ожидания одной паузой.
	if len(c.sleeps) != 1 || c.sleeps[0] != 500*time.Millisecond {
		t.Fatalf("паузы: %v", c.sleeps)
	}
	// Ведро пусто: следующий байт снова ждёт.
	if throttled, err := q.take(context.Background(), nil, "alice", 1, nil); !throttled || err != nil {
		t.Fatalf("пустое ведро: throttled=%v err=%v", throttled, err)
	}
}

func TestSecretQuotaRefillCap(t *testing.T) {
	c := &fakeQuotaClock{now: time.Unix(1_700_000_000, 0)}
	q := c.quota(t, MaxPayload, 0)
	if _, err := q.take(context.Background(), nil, "alice", MaxPayload, nil); err != nil {
		t.Fatal(err)
	}
	// Час простоя не копит больше burst: иначе после паузы прошёл бы
	// неограниченный всплеск.
	c.now = c.now.Add(time.Hour)
	if throttled, err := q.take(context.Background(), nil, "alice", MaxPayload, nil); throttled || err != nil {
		t.Fatalf("полное восстановление: throttled=%v err=%v", throttled, err)
	}
	if throttled, _ := q.take(context.Background(), nil, "alice", 1, nil); !throttled {
		t.Fatal("burst накопил больше ёмкости")
	}
}

func TestSecretQuotaPerSecret(t *testing.T) {
	c := &fakeQuotaClock{now: time.Unix(1_700_000_000, 0)}
	q := c.quota(t, MaxPayload, 0)
	if _, err := q.take(context.Background(), nil, "alice", MaxPayload, nil); err != nil {
		t.Fatal(err)
	}
	// Полоса alice исчерпана, но bob — отдельное ведро.
	if throttled, err := q.take(context.Background(), nil, "bob", MaxPayload, nil); throttled || err != nil {
		t.Fatalf("bob: throttled=%v err=%v", throttled, err)
	}
}

func TestSecretQuotaCancel(t *testing.T) {
	q := newSecretQuota(1, 0, time.Now)
	secret := "alice"
	if _, err := q.take(context.Background(), nil, secret, MaxPayload, nil); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	throttled, err := q.take(ctx, nil, secret, MaxPayload, nil)
	if !throttled || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("отмена ctx: throttled=%v err=%v", throttled, err)
	}

	done := make(chan struct{})
	close(done)
	throttled, err = q.take(context.Background(), done, secret, MaxPayload, nil)
	if !throttled || !errors.Is(err, errNoSession) {
		t.Fatalf("закрытие сессии: throttled=%v err=%v", throttled, err)
	}
}

// TestSessionQuotaWaitCancelledByDelete: поставленный на квоту uplink не висит
// до таймаута, а снимается закрытием сессии — и это видно в метрике троттлинга.
func TestSessionQuotaWaitCancelledByDelete(t *testing.T) {
	rec := newRecorder()
	f := newFixtureOpts(t, CarrierHTTPS, func(o *Options) {
		o.Metrics = rec
		o.Limits = Limits{MaxSessions: 10, SecretRateBps: 1}
	})
	token := f.createSession()
	if r := f.up(token, 1, []Frame{{Type: TypeOpen, StreamID: 5}}, nil); r.Code != http.StatusNoContent {
		t.Fatalf("OPEN: %d", r.Code)
	}
	payload := make([]byte, MaxPayload)
	// Первый кадр — за счёт burst; второй должен встать на квоту (1 Б/с).
	if r := f.up(token, 2, []Frame{{Type: TypeData, StreamID: 5, Payload: payload}}, nil); r.Code != http.StatusNoContent {
		t.Fatalf("DATA в burst: %d", r.Code)
	}
	waiter := make(chan *httptest.ResponseRecorder, 1)
	go func() { waiter <- f.up(token, 3, []Frame{{Type: TypeData, StreamID: 5, Payload: payload}}, nil) }()
	waitMetric(t, func() int { return rec.snapshot().throttle["in"] }, 1)

	if r := f.do(http.MethodDelete, "/api/v1/session", nil, map[string]string{"Authorization": "Bearer " + token}); r.Code != http.StatusNoContent {
		t.Fatalf("DELETE: %d", r.Code)
	}
	select {
	case r := <-waiter:
		if r.Code != http.StatusNotFound {
			t.Fatalf("uplink после DELETE: %d", r.Code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ожидание квоты не снято закрытием сессии")
	}
	// Ожидание одно и уже снято: повторные паузы не должны накручивать счётчик.
	if got := rec.snapshot().throttle["in"]; got != 1 {
		t.Fatalf("метрика троттлинга: %d", got)
	}
	// Тот же учёт — монотонный счётчик для правила алерта.
	if in, out := f.h.ThrottleSnapshot(); in != 1 || out != 0 {
		t.Fatalf("счётчики троттлинга: in=%d out=%d", in, out)
	}
}
