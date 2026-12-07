package webproxy

import (
	"context"
	"math"
	"sync"
	"time"
)

// defaultMaxSessions — потолок живых сессий процесса, если конфиг не задал
// свой (limits.max_sessions = 0).
const defaultMaxSessions = 1024

// maxBudgetEntries — потолок ведёр rate-limit (защита от роста памяти при
// сканировании с множества адресов).
const maxBudgetEntries = 8192

// Limits — лимиты WEB-прокси. Ноль в любом поле означает «без ограничения».
type Limits struct {
	// MaxSessions — живых сессий процесса.
	MaxSessions int
	// MaxSessionsPerIP — сессий с одного клиентского адреса.
	MaxSessionsPerIP int
	// MaxSessionsPerSecret — сессий на одном секрете MTProxy (bridge-capability).
	MaxSessionsPerSecret int
	// SessionsPerMinutePerIP — бюджет открытий bridge-страницы и создания
	// сессий с одного адреса (token bucket, burst = минутный лимит).
	SessionsPerMinutePerIP int
	// SecretRateBps — квота полосы секрета, байт в секунду: сумма payload
	// in+out по всем сессиям секрета (0 — без квоты).
	SecretRateBps int
	// SecretBurstBytes — запас квоты на секрет, байт (0 — секунда полосы).
	SecretBurstBytes int
}

// withDefaults подставляет умолчание глобального потолка сессий.
func (l Limits) withDefaults() Limits {
	if l.MaxSessions <= 0 {
		l.MaxSessions = defaultMaxSessions
	}
	if l.MaxSessionsPerIP < 0 {
		l.MaxSessionsPerIP = 0
	}
	if l.MaxSessionsPerSecret < 0 {
		l.MaxSessionsPerSecret = 0
	}
	if l.SessionsPerMinutePerIP < 0 {
		l.SessionsPerMinutePerIP = 0
	}
	if l.SecretRateBps < 0 {
		l.SecretRateBps = 0
	}
	if l.SecretBurstBytes < 0 {
		l.SecretBurstBytes = 0
	}
	return l
}

// ipBudget — token bucket на клиентский IP: сколько открытий bridge-страницы и
// сессий можно сделать в минуту. Пустое ведро живёт до полного восстановления,
// затем удаляется при переполнении карты: состояние полного ведра эквивалентно
// новому, поэтому карта не растёт от сканирования.
type ipBudget struct {
	rate  float64 // токенов в секунду
	burst float64
	now   func() time.Time

	mu  sync.Mutex
	ips map[string]*budgetBucket
}

type budgetBucket struct {
	tokens float64
	last   time.Time
}

func newIPBudget(perMinute int, now func() time.Time) *ipBudget {
	b := &ipBudget{rate: float64(perMinute) / 60, burst: float64(perMinute), now: now, ips: make(map[string]*budgetBucket)}
	if perMinute <= 0 {
		b.rate, b.burst = 0, 0
	}
	return b
}

// take забирает один токен у адреса; false — бюджет исчерпан.
func (b *ipBudget) take(ip string) bool {
	if b.rate <= 0 {
		return true
	}
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	st := b.ips[ip]
	if st == nil {
		if len(b.ips) >= maxBudgetEntries {
			b.sweepLocked(now)
		}
		st = &budgetBucket{tokens: b.burst, last: now}
		b.ips[ip] = st
	} else {
		st.tokens = min(st.tokens+now.Sub(st.last).Seconds()*b.rate, b.burst)
		st.last = now
	}
	if st.tokens < 1 {
		return false
	}
	st.tokens--
	return true
}

// sweepLocked освобождает ведра, успевшие восстановиться до полного burst.
func (b *ipBudget) sweepLocked(now time.Time) {
	for ip, st := range b.ips {
		if st.tokens+now.Sub(st.last).Seconds()*b.rate >= b.burst {
			delete(b.ips, ip)
		}
	}
	if len(b.ips) >= maxBudgetEntries {
		// Под sustained-нагрузкой карта не должна расти бесконечно: сброс
		// даёт каждому адресу полный burst, но лимит остаётся лимитом.
		clear(b.ips)
	}
}

// minQuotaSleep — минимальная пауза ожидающего квоту: дефицит в доли байта не
// должен превращаться в busy-loop.
const minQuotaSleep = time.Millisecond

// maxQuotaSleep — потолок одной паузы: пока поток ждёт квоту, сессия отмечается
// активной, а read deadline WebSocket продлевается; отмена запроса и закрытие
// сессии замечаются не реже этого интервала.
const maxQuotaSleep = 5 * time.Second

// quota — квота полосы секрета: token bucket на байты payload, общий для всех
// сессий секрета. take ждёт освобождения (шейпинг), а не рвёт сессию.
//
// Потолок ведра — не меньше MaxPayload: одиночный DATA-кадр больше ведра не
// набрал бы токенов никогда, и поток завис бы навсегда.
type quota struct {
	rate  float64 // байт в секунду
	burst float64 // ёмкость ведра, байт
	now   func() time.Time
	sleep func(ctx context.Context, done <-chan struct{}, d time.Duration) error

	mu      sync.Mutex
	buckets map[string]*quotaBucket
}

type quotaBucket struct {
	tokens float64
	last   time.Time
}

// newSecretQuota создаёт квоту; nil, если rate <= 0 (квота выключена).
// burst <= 0 — секунда полосы; меньше MaxPayload — поднимается до него.
func newSecretQuota(rate, burst int, now func() time.Time) *quota {
	if rate <= 0 {
		return nil
	}
	b := float64(burst)
	if b <= 0 {
		b = float64(rate)
	}
	if b < MaxPayload {
		b = MaxPayload
	}
	return &quota{
		rate: float64(rate), burst: b, now: now, sleep: sleepQuota,
		buckets: make(map[string]*quotaBucket),
	}
}

// sleepQuota ждёт d или снимается по отмене ctx / закрытию сессии.
func sleepQuota(ctx context.Context, done <-chan struct{}, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-done:
		return errNoSession
	case <-t.C:
		return nil
	}
}

// take резервирует n байт квоты секрета secret. throttled=true означает, что
// пришлось ждать (повод для метрики). onWait вызывается перед каждой паузой:
// ожидание квоты — не простой сессии. Ошибка — отмена ctx или закрытие сессии.
//
// Карта ведёр ограничена числом имён секретов, виденных процессом (сотни
// записей); ведро полной ёмкости эквивалентно новому, поэтому вытеснять их не
// нужно.
func (q *quota) take(ctx context.Context, done <-chan struct{}, secret string, n int, onWait func()) (bool, error) {
	if q == nil || n <= 0 {
		return false, nil
	}
	throttled := false
	for {
		q.mu.Lock()
		b := q.buckets[secret]
		now := q.now()
		if b == nil {
			b = &quotaBucket{tokens: q.burst, last: now}
			q.buckets[secret] = b
		}
		if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
			b.tokens = math.Min(b.tokens+elapsed*q.rate, q.burst)
		}
		b.last = now
		if b.tokens >= float64(n) {
			b.tokens -= float64(n)
			q.mu.Unlock()
			return throttled, nil
		}
		need := float64(n) - b.tokens
		q.mu.Unlock()

		throttled = true
		if onWait != nil {
			onWait()
		}
		// #nosec G115 -- need ≤ MaxPayload (n ≤ MaxPayload), rate ≥ 1: ≤ ~12 суток.
		wait := time.Duration(need / q.rate * float64(time.Second))
		wait = max(min(wait, maxQuotaSleep), minQuotaSleep)
		if err := q.sleep(ctx, done, wait); err != nil {
			return throttled, err
		}
	}
}
