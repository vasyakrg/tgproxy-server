package agent

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vasyakrg/tgproxy-server/internal/config"
	"github.com/vasyakrg/tgproxy-server/internal/redact"
	"github.com/vasyakrg/tgproxy-server/internal/tgapi"
)

// headerDC дублирует {dc} из пути (docs/mtproto.md §5); расхождение — 400.
const headerDC = "X-TGP-DC"

const relayBufSize = 32 << 10

// idleBufSize — буфер простаивающего направления: большой буфер из пула
// берётся, только когда данные пошли (память на тысячи idle-соединений).
const idleBufSize = 1 << 10

var relayBufs = sync.Pool{New: func() any { b := make([]byte, relayBufSize); return &b }}

// relayBuf — буфер одного направления релея: пока читаемые порции малы, это
// небольшой собственный буфер; заполнившая его порция переключает на 32 КиБ из
// пула, малая порция возвращает буфер в пул.
type relayBuf struct {
	small [idleBufSize]byte
	bp    *[]byte
}

// bytes возвращает буфер для следующего Read.
func (b *relayBuf) bytes() []byte {
	if b.bp != nil {
		return *b.bp
	}
	return b.small[:]
}

// used сообщает, сколько байт вернул Read, и подбирает размер буфера.
func (b *relayBuf) used(n int) {
	switch {
	case b.bp == nil && n == len(b.small):
		b.bp = relayBufs.Get().(*[]byte)
	case b.bp != nil && n < len(b.small):
		relayBufs.Put(b.bp)
		b.bp = nil
	}
}

func (b *relayBuf) release() {
	if b.bp != nil {
		relayBufs.Put(b.bp)
		b.bp = nil
	}
}

// mtprotoRelay — TCP-релей к дата-центрам Telegram для MTProto-стримов сервера
// (POST /_agent/mtproto/dc/{dc}, docs/mtproto.md §5). Адрес берётся только из
// вшитой таблицы tgapi (или тестового оверрайда конфига), DNS и адреса от
// сервера не используются.
type mtprotoRelay struct {
	a        *Agent
	lim      atomic.Pointer[config.AgentMTProtoConfig] // лимиты; меняются через SetMTProtoLimits
	override map[int][]netip.AddrPort                  // тест-оверрайд таблицы DC; nil — вшитая
	dialer   *dcDialer
	dialFn   func(ctx context.Context, addrs []netip.AddrPort) (net.Conn, error)
	streams  atomic.Int64
}

func newMTProtoRelay(a *Agent) *mtprotoRelay {
	r := &mtprotoRelay{a: a, override: a.cfg.MTProtoDCOverride()}
	c := a.cfg.MTProto
	r.lim.Store(&c)
	r.dialer = newDCDialer(r.override != nil)
	r.dialFn = r.dialer.dial
	return r
}

// cfg возвращает текущие лимиты релея.
func (r *mtprotoRelay) cfg() config.AgentMTProtoConfig { return *r.lim.Load() }

// SetMTProtoLimits применяет max_streams, dial/idle/max_duration, ipv6 и
// dc_probe_interval на лету (SIGHUP) без разрыва живых стримов: новые лимиты
// действуют на новые стримы. enabled не меняется (только рестарт).
func (a *Agent) SetMTProtoLimits(next config.AgentMTProtoConfig) {
	next.Enabled = a.mtp.cfg().Enabled
	a.mtp.lim.Store(&next)
	a.SetDCProbeInterval(next.DCProbeInterval)
}

// MTProtoEnabled сообщает, включён ли релей MTProto (mtproto.enabled).
func (a *Agent) MTProtoEnabled() bool { return a.mtp.cfg().Enabled }

// MTProtoStreams возвращает число активных MTProto-стримов (для /_agent/status).
func (a *Agent) MTProtoStreams() int { return int(a.mtp.streams.Load()) }

func (r *mtprotoRelay) acquire() bool {
	for {
		n := r.streams.Load()
		if n >= int64(r.cfg().MaxStreams) {
			return false
		}
		if r.streams.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

func (r *mtprotoRelay) release() { r.streams.Add(-1) }

// orderedAddrs возвращает адреса DC для dial, начиная с ближайшего по RTT
// (результат проб), затем остальные как fallback. Это единственный способ
// уменьшить путь agent → DC: номер DC выбирает клиент, а адрес внутри DC — мы.
func (r *mtprotoRelay) orderedAddrs(dc int) []netip.AddrPort {
	addrs := r.addrs(dc)
	pref, ok := r.a.dcp.preferred(dc)
	if !ok || len(addrs) < 2 {
		return addrs
	}
	out := make([]netip.AddrPort, 0, len(addrs))
	found := false
	for _, ap := range addrs {
		if ap == pref {
			found = true
			continue
		}
		out = append(out, ap)
	}
	if !found {
		return addrs // предпочтение устарело (таблицу/оверрайд сменили) — порядок как есть
	}
	return append([]netip.AddrPort{pref}, out...)
}

// addrs возвращает адреса DC для dial: при ipv6 — сначала IPv6, затем IPv4.
func (r *mtprotoRelay) addrs(dc int) []netip.AddrPort {
	if r.override != nil {
		return r.override[dc]
	}
	if r.cfg().IPv6 {
		return append(tgapi.DCAddrs(dc, true), tgapi.DCAddrs(dc, false)...)
	}
	return tgapi.DCAddrs(dc, false)
}

func (a *Agent) handleMTProto(w http.ResponseWriter, req *http.Request) {
	a.mtp.serve(w, req)
}

func (r *mtprotoRelay) serve(w http.ResponseWriter, req *http.Request) {
	if !r.cfg().Enabled {
		writeAgentError(w, http.StatusNotFound, "", "tgproxy: not found")
		return
	}
	// Отрицательные номера (media) сервер не присылает: upstream.Network
	// сопоставляет адрес DC с абсолютным номером, а знак media-DC mtg сохраняет
	// в рукопожатии к Telegram (сам агент его не видит). Принимать отрицательные
	// агенту незачем — fail-closed, как и 0/мусор.
	dc, err := strconv.Atoi(req.PathValue("dc"))
	if err != nil || dc <= 0 {
		writeAgentError(w, http.StatusBadRequest, "", "tgproxy: mtproto: bad dc")
		return
	}
	if h := req.Header.Get(headerDC); h != "" && h != strconv.Itoa(dc) {
		writeAgentError(w, http.StatusBadRequest, "", "tgproxy: mtproto: dc mismatch")
		return
	}
	addrs := r.orderedAddrs(dc)
	if len(addrs) == 0 {
		writeAgentError(w, http.StatusForbidden, "", "tgproxy: mtproto: dc not allowed")
		return
	}
	if r.a.Draining() {
		writeAgentError(w, http.StatusServiceUnavailable, tgapi.PhasePreSend, "tgproxy: mtproto: agent draining")
		return
	}
	if !r.acquire() {
		writeAgentError(w, http.StatusServiceUnavailable, tgapi.PhasePreSend, "tgproxy: mtproto: stream limit")
		return
	}
	defer r.release()
	rec := r.a.mtprotoRec()
	rec.MTProtoStreams(dc, 1)
	defer rec.MTProtoStreams(dc, -1)

	conn, ok := r.connect(w, req, dc, addrs)
	if !ok {
		return
	}
	r.relay(w, req, dc, conn) //nolint:contextcheck // ctx запроса берётся из req внутри relay
}

// connect устанавливает TCP к DC; при ошибке сам отвечает клиенту.
func (r *mtprotoRelay) connect(w http.ResponseWriter, req *http.Request, dc int, addrs []netip.AddrPort) (net.Conn, bool) {
	ctx, cancel := context.WithTimeout(req.Context(), r.cfg().DialTimeout)
	defer cancel()
	conn, err := r.dialFn(ctx, addrs)
	if err == nil {
		return conn, true
	}
	switch {
	case errors.Is(err, errDCDenied):
		writeAgentError(w, http.StatusForbidden, "", "tgproxy: mtproto: dc not allowed")
	case errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) || isTimeout(err):
		r.a.rec.DialError(DialTimeout)
		r.a.mtprotoRec().MTProtoDialError(dc, DialTimeout)
		r.a.logger.Warn("mtproto dial timeout", "dc", dc)
		writeAgentError(w, http.StatusBadGateway, tgapi.PhaseTimeout, "tgproxy: mtproto: dc dial timeout")
	default:
		kind := dialErrorKind(err, tgapi.PhaseDial)
		r.a.rec.DialError(kind)
		r.a.mtprotoRec().MTProtoDialError(dc, kind)
		r.a.logger.Warn("mtproto dial failed", "dc", dc, "err", redact.String(err.Error()))
		writeAgentError(w, http.StatusBadGateway, tgapi.PhaseDial, "tgproxy: mtproto: dc unavailable")
	}
	return nil, false
}

// relay шлёт 200 сразу после connect и гоняет байты r.Body <-> TCP <-> w до
// EOF DC, ошибки, idle_timeout, dc_idle_timeout, max_duration или отмены запроса.
func (r *mtprotoRelay) relay(w http.ResponseWriter, req *http.Request, dc int, conn net.Conn) {
	defer func() { _ = conn.Close() }()
	rc := http.NewResponseController(w)
	_ = rc.EnableFullDuplex() // h2 — всегда full-duplex; для h1 ошибка допустима

	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	if err := rc.Flush(); err != nil {
		return
	}

	start := r.a.now()
	var last, lastIn, lastOut atomic.Int64
	now := func() int64 { return time.Now().UnixNano() }
	// lastIn/lastOut стартуют с момента открытия стрима: watchdog считает
	// «от DC нет данных» от начала, а не от эпохи, и не закрывает стрим,
	// в котором клиент ещё ничего не отправил.
	last.Store(now())
	lastIn.Store(start.UnixNano())
	lastOut.Store(start.UnixNano())
	touch := func() { last.Store(now()) }
	touchIn := func() { lastIn.Store(now()); touch() }
	touchOut := func() { lastOut.Store(now()); touch() }

	stopWatch := r.watch(req.Context(), conn, dc, &last, &lastIn, &lastOut)
	var wg sync.WaitGroup
	wg.Go(func() { r.upstream(req.Body, conn, touchIn) })

	r.downstream(w, rc, conn, touchOut)

	// DC закрыл поток/ошибка: рвём оба направления и дожидаемся горутин.
	_ = conn.Close()
	_ = rc.SetReadDeadline(time.Unix(1, 0)) // разблокирует чтение r.Body
	stopWatch()
	wg.Wait()
	r.a.logger.Debug("mtproto stream closed", "dc", dc, "duration", r.a.now().Sub(start))
}

// upstream: тело запроса -> DC. EOF клиента — half-close (DC ещё может отвечать);
// иная ошибка закрывает соединение целиком.
func (r *mtprotoRelay) upstream(body io.Reader, conn net.Conn, touch func()) {
	var rb relayBuf
	defer rb.release()
	for {
		buf := rb.bytes()
		n, rerr := body.Read(buf)
		rb.used(n)
		if n > 0 {
			touch()
			wn, werr := conn.Write(buf[:n])
			r.a.mtprotoRec().MTProtoBytes("in", wn)
			if werr != nil {
				_ = conn.Close()
				return
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				if cw, ok := conn.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
			} else {
				_ = conn.Close()
			}
			return
		}
	}
}

// downstream: DC -> тело ответа, Flush после каждой записи.
func (r *mtprotoRelay) downstream(w http.ResponseWriter, rc *http.ResponseController, conn net.Conn, touch func()) {
	var rb relayBuf
	defer rb.release()
	for {
		buf := rb.bytes()
		n, rerr := conn.Read(buf)
		rb.used(n)
		if n > 0 {
			touch()
			wn, werr := w.Write(buf[:n])
			r.a.mtprotoRec().MTProtoBytes("out", wn)
			if werr != nil {
				return
			}
			if ferr := rc.Flush(); ferr != nil {
				return
			}
		}
		if rerr != nil {
			return
		}
	}
}

// watch закрывает conn по idle_timeout, dc_idle_timeout, max_duration или отмене
// запроса. idle_timeout — пауза в обе стороны; dc_idle_timeout — клиент шлёт,
// а от DC нет ни байта (мёртвый путь до DC, при котором обычный idle не
// срабатывает из-за пингов клиента).
func (r *mtprotoRelay) watch(ctx context.Context, conn net.Conn, dc int, last, lastIn, lastOut *atomic.Int64) (stop func()) {
	cfg := r.cfg()
	idle := cfg.IdleTimeout
	closeConn := func() { _ = conn.Close() }
	maxT := time.AfterFunc(cfg.MaxDuration, closeConn)
	var idleT atomic.Pointer[time.Timer]
	idleT.Store(time.AfterFunc(idle, func() {
		since := time.Since(time.Unix(0, last.Load()))
		if since < idle {
			if t := idleT.Load(); t != nil {
				t.Reset(idle - since)
			}
			return
		}
		closeConn()
	}))

	dcIdle := cfg.DCIdleTimeout
	stopStall := func() {}
	if dcIdle > 0 {
		interval := min(dcIdle/4, 15*time.Second)
		if interval < time.Second {
			interval = time.Second
		}
		done := make(chan struct{})
		halt := make(chan struct{})
		go func() {
			defer close(done)
			t := time.NewTicker(interval)
			defer t.Stop()
			for {
				select {
				case <-halt:
					return
				case <-t.C:
				}
				in, out := lastIn.Load(), lastOut.Load()
				// Клиент что-то отправлял (в т.ч. пинги) после последнего ответа DC,
				// и ответа нет дольше dc_idle_timeout — путь до DC мёртв.
				if in <= out || time.Since(time.Unix(0, out)) < dcIdle {
					continue
				}
				r.a.mtprotoRec().MTProtoStalled(dc)
				r.a.logger.Warn("mtproto stream stalled: no data from dc while client is active", "dc", dc)
				closeConn()
				return
			}
		}()
		stopStall = func() {
			close(halt)
			<-done
		}
	}

	stopCtx := context.AfterFunc(ctx, closeConn)
	return func() {
		stopCtx()
		maxT.Stop()
		if t := idleT.Load(); t != nil {
			t.Stop()
		}
		stopStall()
	}
}
