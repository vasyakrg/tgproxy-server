package agent

import (
	"context"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vasyakrg/tgproxy-server/internal/config"
	"github.com/vasyakrg/tgproxy-server/internal/tgapi"
	"github.com/vasyakrg/tgproxy-server/internal/transport"
)

// probeJitter — доля интервала, на которую случайно сдвигается следующая проба
// (±), чтобы агенты флота не били в DC синхронно.
const probeJitter = 0.2

// dcProber — периодическая TCP-проба DC (docs/mtproto.md §5): connect к одному
// адресу каждого DC без отправки данных, тем же dialer'ом и dial-control, что и
// релей. Одна неудача -> up=false, одна удача -> up=true.
type dcProber struct {
	a        *Agent
	interval atomic.Int64 // time.Duration; меняется через PUT /_agent/config
	wake     chan struct{}
	jitter   func(d time.Duration) time.Duration // тесты подменяют

	mu      sync.Mutex
	state   map[int]transport.DCStatus
	best    map[int]netip.AddrPort // ближайший (минимальный RTT) адрес DC
	running bool
}

func newDCProber(a *Agent) *dcProber {
	p := &dcProber{
		a:      a,
		wake:   make(chan struct{}, 1),
		state:  make(map[int]transport.DCStatus),
		best:   make(map[int]netip.AddrPort),
		jitter: randJitter,
	}
	p.interval.Store(int64(a.cfg.MTProto.DCProbeInterval))
	return p
}

func randJitter(d time.Duration) time.Duration {
	f := rand.Float64() // #nosec G404 -- джиттер расписания, не криптография
	return time.Duration((f*2 - 1) * probeJitter * float64(d))
}

// SetDCProbeInterval меняет период проб на лету (PUT /_agent/config);
// значение вне config.MinDCProbeInterval..MaxDCProbeInterval отклоняется.
func (a *Agent) SetDCProbeInterval(d time.Duration) bool {
	if d < config.MinDCProbeInterval || d > config.MaxDCProbeInterval {
		return false
	}
	a.dcp.interval.Store(int64(d))
	select {
	case a.dcp.wake <- struct{}{}:
	default:
	}
	return true
}

// StartMTProtoProbe запускает фоновые пробы DC; no-op при mtproto.enabled=false
// или повторном вызове. Возвращаемая stop отменяет пробу и дожидается горутины;
// пробы также останавливаются по отмене ctx.
func (a *Agent) StartMTProtoProbe(ctx context.Context) (stop func()) {
	p := a.dcp
	p.mu.Lock()
	if !a.MTProtoEnabled() || p.running {
		p.mu.Unlock()
		return func() {}
	}
	p.running = true
	p.mu.Unlock()

	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.loop(ctx)
	}()
	return func() {
		cancel()
		<-done
		p.mu.Lock()
		p.running = false
		p.mu.Unlock()
	}
}

func (p *dcProber) loop(ctx context.Context) {
	p.probeAll(ctx)
	for {
		d := time.Duration(p.interval.Load())
		d += p.jitter(d)
		t := time.NewTimer(d)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-p.wake:
			t.Stop() // интервал сменили — планируем заново
			continue
		case <-t.C:
		}
		p.probeAll(ctx)
	}
}

// dcs возвращает номера DC для проб: таблица-оверрайд либо вшитая.
func (p *dcProber) dcs() []int {
	r := p.a.mtp
	var out []int
	if r.override != nil {
		for dc := range r.override {
			if dc > 0 {
				out = append(out, dc)
			}
		}
		slices.Sort(out)
		return out
	}
	return tgapi.KnownDCs()
}

// probeAll пробует все адреса каждого DC параллельно и дожидается результатов.
// Побеждает ближайший (минимальный RTT) доступный адрес — релей открывает
// соединение с него первым, поэтому клиент получает наименьший путь до DC,
// а не адрес, который вшит в таблицу первым.
func (p *dcProber) probeAll(ctx context.Context) {
	var wg sync.WaitGroup
	for _, dc := range p.dcs() {
		addrs := p.a.mtp.addrs(dc)
		if len(addrs) == 0 {
			continue
		}
		wg.Go(func() { p.probeDC(ctx, dc, addrs) })
	}
	wg.Wait()
}

type probeResult struct {
	ap  netip.AddrPort
	rtt time.Duration
	up  bool
}

// probeDC опрашивает все адреса одного DC и запоминает лучший из доступных.
// Если ни один не ответил — DC down; прошлый выбор забывается.
func (p *dcProber) probeDC(ctx context.Context, dc int, addrs []netip.AddrPort) {
	results := make([]probeResult, len(addrs))
	var wg sync.WaitGroup
	for i, ap := range addrs {
		wg.Go(func() { results[i] = p.probeAddr(ctx, ap) })
	}
	wg.Wait()
	if ctx.Err() != nil {
		return // остановка пробы, а не недоступность DC
	}

	prev, hadPrev := p.preferred(dc)
	best, ok := pickNearest(results, prev, hadPrev)
	st := transport.DCStatus{}
	if ok {
		st.Up = true
		st.RTTMs = max(float64(best.rtt)/float64(time.Millisecond), 0.001)
		st.Addr = best.ap.String()
	}
	p.mu.Lock()
	p.state[dc] = st
	if ok {
		p.best[dc] = best.ap
	} else {
		delete(p.best, dc)
	}
	p.mu.Unlock()
}

// pickNearest выбирает адрес с минимальным RTT. Гистерезис: прошлый выбор
// сохраняется, если он не намного медленнее лучшего (в пределах 20% + 15 мс) —
// иначе соседние пробы заставляли бы релей прыгать между почти равными адресами.
func pickNearest(results []probeResult, prev netip.AddrPort, hadPrev bool) (probeResult, bool) {
	var best probeResult
	ok := false
	for _, r := range results {
		if !r.up {
			continue
		}
		if !ok || r.rtt < best.rtt {
			best, ok = r, true
		}
	}
	if !ok || !hadPrev {
		return best, ok
	}
	for _, r := range results {
		if r.up && r.ap == prev && float64(r.rtt) <= float64(best.rtt)*1.2+float64(15*time.Millisecond) {
			return r, true
		}
	}
	return best, true
}

// probeAddr — одна TCP-проба адреса (без отправки данных) тем же dialer'ом и
// dial-control, что и релей.
func (p *dcProber) probeAddr(ctx context.Context, ap netip.AddrPort) probeResult {
	res := probeResult{ap: ap}
	if ctx.Err() != nil {
		return res
	}
	pctx, cancel := context.WithTimeout(ctx, p.a.mtp.cfg().DialTimeout)
	defer cancel()
	start := time.Now()
	conn, err := p.a.mtp.dialFn(pctx, []netip.AddrPort{ap})
	res.rtt = time.Since(start)
	if err != nil || ctx.Err() != nil {
		return res
	}
	_ = conn.Close()
	res.up = true
	return res
}

// preferred отдаёт выбранный адрес DC (ближайший из последней пробы).
func (p *dcProber) preferred(dc int) (netip.AddrPort, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	ap, ok := p.best[dc]
	return ap, ok
}

// snapshot возвращает копию состояния DC для /_agent/status.
func (p *dcProber) snapshot() map[string]transport.DCStatus {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make(map[string]transport.DCStatus, len(p.state))
	for dc, st := range p.state {
		out[strconv.Itoa(dc)] = st
	}
	return out
}
