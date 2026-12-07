package webproxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pires/go-proxyproto"
)

// Лимиты релея. Значения соответствуют PROTOCOL.md там, где протокол их
// фиксирует; остальное — запас прочности одного сервера tgproxy.
const (
	// downQueueLimit — потолок неотданного клиенту (по всем потокам сессии).
	downQueueLimit = 8 << 20
	// maxStreamsPerSession — одновременно открытых логических потоков.
	maxStreamsPerSession = 512
	// maxTombstones — недавно закрытых id, чтобы гонка CLOSE/DATA не ломала сессию.
	maxTombstones = 4096
	// maxPollWait — сколько downlink-опрос ждёт данных, прежде чем вернуть 204.
	maxPollWait = 20 * time.Second
	// dialTimeout — установка соединения к локальному fronting-листенеру.
	dialTimeout = 10 * time.Second
	// writeTimeout — запись DATA в локальное соединение.
	writeTimeout = 30 * time.Second
	// sessionIdle — сессия без активности закрывается.
	sessionIdle = 10 * time.Minute
	// secretNameUnknown — метка секрета, если wiring не передал имя.
	secretNameUnknown = "unknown"
)

var (
	errNoSession    = errors.New("webproxy: сессия не найдена")
	errSeq          = errors.New("webproxy: нарушена последовательность uplink")
	errCursor       = errors.New("webproxy: неизвестный downlink-курсор")
	errLane         = errors.New("webproxy: кадр вне своего lane")
	errStreamLimit  = errors.New("webproxy: достигнут лимит потоков сессии")
	errStreamExists = errors.New("webproxy: поток уже открыт")
	errStreamGone   = errors.New("webproxy: поток закрыт")
	errBadStream    = errors.New("webproxy: некорректный id потока")
	errCredit       = errors.New("webproxy: превышено окно потока")
	errSessionLimit = errors.New("webproxy: достигнут лимит сессий")
	errIPLimit      = errors.New("webproxy: достигнут лимит сессий с адреса")
	errSecretLimit  = errors.New("webproxy: достигнут лимит сессий секрета")
	errWSAttached   = errors.New("webproxy: к сессии уже подключён WebSocket")
)

// Options — параметры релея.
type Options struct {
	// Host — домен bridge-страницы (fronting_domain), он же origin API.
	Host string
	// Port — порт входного листенера: 443 в адресах страницы опускается,
	// любой другой попадает в origin API и CSP wss://.
	Port int
	// Carrier — режим переноса: CarrierHTTPS или CarrierHTTPSLanes.
	Carrier string
	// FrontingAddr — адрес локального fronting-листенера mux.
	FrontingAddr func() (netip.AddrPort, bool)
	// Secrets — действующие секреты MTProxy (ee || ключ || домен): имя для
	// метрик и лимитов по секрету, байты — для capability.
	Secrets func(context.Context) []Secret
	// Logger — журнал; nil — slog.Default().
	Logger *slog.Logger
	// Now — часы (тесты).
	Now func() time.Time
	// Dial — установка соединения к бэкенду; nil — fronting с PROXY v2.
	Dial func(ctx context.Context, source netip.AddrPort) (net.Conn, error)
	// Limits — лимиты сессий и rate-limit; нули — умолчания/без лимита.
	Limits Limits
	// Metrics — приёмник метрик; nil — без метрик.
	Metrics Metrics
}

// Carrier — режим переноса (PROTOCOL.md, «Carrier modes»).
const (
	CarrierHTTPS          = "https"
	CarrierHTTPSLanes     = "https-lanes"
	CarrierWebSocket      = "websocket"
	CarrierWebSocketLanes = "websocket-lanes"
)

// ValidCarrier сообщает, что режим поддерживается.
func ValidCarrier(s string) bool {
	switch s {
	case CarrierHTTPS, CarrierHTTPSLanes, CarrierWebSocket, CarrierWebSocketLanes:
		return true
	}
	return false
}

// WSCarrier сообщает, что режим переносит кадры через WebSocket.
func WSCarrier(s string) bool { return s == CarrierWebSocket || s == CarrierWebSocketLanes }

// lanesCarrier сообщает, что режим даёт каждому потоку независимый канал.
func lanesCarrier(s string) bool { return s == CarrierHTTPSLanes || s == CarrierWebSocketLanes }

// manager хранит живые сессии.
type manager struct {
	opt      Options
	log      *slog.Logger
	now      func() time.Time
	mu       sync.Mutex
	sessions map[string]*session
	// byIP и bySecret — счётчики живых сессий для лимитов по адресу и секрету.
	byIP     map[string]int
	bySecret map[string]int
	// quota — квота полосы на секрет (nil — без квоты).
	quota *quota
	// throttleIn/Out — сколько DATA-фрагментов отложено квотой полосы с начала
	// процесса; монотонный источник правила алерта mtproto_webproxy_throttle.
	throttleIn  atomic.Uint64
	throttleOut atomic.Uint64
}

func newManager(opt Options) *manager {
	m := &manager{
		opt: opt, sessions: make(map[string]*session), now: opt.Now,
		byIP: make(map[string]int), bySecret: make(map[string]int),
	}
	if m.now == nil {
		m.now = time.Now
	}
	m.opt.Limits = m.opt.Limits.withDefaults()
	m.quota = newSecretQuota(m.opt.Limits.SecretRateBps, m.opt.Limits.SecretBurstBytes, m.now)
	if m.opt.Metrics == nil {
		m.opt.Metrics = noMetrics{}
	}
	m.log = opt.Logger
	if m.log == nil {
		m.log = slog.Default()
	}
	return m
}

// create заводит сессию, проверяя глобальный лимит, лимиты по адресу и
// секрету. secret — имя секрета, capability которого открыл bridge-страницу;
// ctx — контекст запроса, от которого наследуется (без отмены) контекст
// сессии: он должен пережить запрос, создавший сессию.
func (m *manager) create(ctx context.Context, remote netip.AddrPort, secret string) (*session, string, error) {
	token, err := newSessionToken()
	if err != nil {
		return nil, "", err
	}
	ip := remote.Addr().String()
	m.mu.Lock()
	defer m.mu.Unlock()
	l := m.opt.Limits
	if len(m.sessions) >= l.MaxSessions {
		m.opt.Metrics.WebProxySession("limit")
		return nil, "", errSessionLimit
	}
	if l.MaxSessionsPerIP > 0 && m.byIP[ip] >= l.MaxSessionsPerIP {
		m.opt.Metrics.WebProxySession("limit")
		return nil, "", errIPLimit
	}
	if l.MaxSessionsPerSecret > 0 && m.bySecret[secret] >= l.MaxSessionsPerSecret {
		m.opt.Metrics.WebProxySession("limit")
		return nil, "", errSecretLimit
	}
	now := m.now()
	s := &session{
		m: m, token: token, remote: remote, secret: secret, created: now,
		streams: make(map[uint32]*stream), tombs: make(map[uint32]time.Time),
		lanes: make(map[uint32]*lane), wsLanes: make(map[uint32]*wsConn),
		lastSeen: now, done: make(chan struct{}),
	}
	s.cond = sync.NewCond(&s.mu)
	s.ctx, s.cancel = context.WithCancel(context.WithoutCancel(ctx))
	// https и websocket: единственный канал сессии, кадры всех потоков идут в нём.
	if !lanesCarrier(m.opt.Carrier) {
		s.laneLocked(0)
	}
	m.sessions[token] = s
	m.byIP[ip]++
	m.bySecret[secret]++
	m.opt.Metrics.WebProxySession("ok")
	m.opt.Metrics.WebProxyActiveSessions(1)
	m.opt.Metrics.WebProxySecretSessions(secret, 1)
	return s, token, nil
}

func (m *manager) get(token string) *session {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sessions[token]
}

func (m *manager) drop(s *session) {
	m.mu.Lock()
	if m.sessions[s.token] == s {
		delete(m.sessions, s.token)
		m.releaseLocked(s)
	}
	m.mu.Unlock()
	s.shutdown()
}

// releaseLocked снимает сессию со счётчиков лимитов и метрик; повторный вызов
// для той же сессии ничего не делает.
func (m *manager) releaseLocked(s *session) {
	if s.released {
		return
	}
	s.released = true
	ip := s.remote.Addr().String()
	if n := m.byIP[ip]; n > 1 {
		m.byIP[ip] = n - 1
	} else {
		delete(m.byIP, ip)
	}
	if n := m.bySecret[s.secret]; n > 1 {
		m.bySecret[s.secret] = n - 1
	} else {
		delete(m.bySecret, s.secret)
	}
	m.opt.Metrics.WebProxyActiveSessions(-1)
	m.opt.Metrics.WebProxySecretSessions(s.secret, -1)
	m.opt.Metrics.WebProxySessionClosed(m.now().Sub(s.created))
}

// lane — состояние одного канала переноса: очередь вниз, курсоры и seq вверх.
type lane struct {
	id        uint32
	pending   []byte
	pendingN  int
	delivered uint64
	acked     uint64
	batch     []byte
	upSeq     uint64
	upLast    []byte
	pollGen   uint64
	draining  bool
	closed    bool
}

// stream — логический поток: одно TCP-соединение к локальному mux.
type stream struct {
	id      uint32
	conn    net.Conn
	sendWin int64 // сколько ещё можно отдать клиенту
	recvWin int64 // сколько клиент ещё может прислать
	window  uint32
	wmu     sync.Mutex
	closed  bool
}

// session — одна bridge-сессия.
type session struct {
	m      *manager
	token  string
	remote netip.AddrPort
	// secret — имя секрета, открывшего сессию (лимит по секрету и метка метрик).
	secret  string
	created time.Time
	// released — сессия уже снята со счётчиков лимитов и метрик.
	released bool
	mu       sync.Mutex
	cond     *sync.Cond
	closed   bool
	streams  map[uint32]*stream
	tombs    map[uint32]time.Time
	lanes    map[uint32]*lane
	pendingN int
	lastSeen time.Time
	// muxWS — единственный мультиплексирующий сокет режима websocket.
	muxWS *wsConn
	// wsLanes — сокеты режима websocket-lanes: по одному на поток.
	wsLanes map[uint32]*wsConn
	// done закрывается при shutdown: ожидание квоты полосы снимается вместе с
	// сессией, не дожидаясь таймаута.
	done chan struct{}
	// ctx отменяется при shutdown: фоновые читатели потоков переживают запрос,
	// открывший поток, и не должны тянуть его контекст.
	ctx    context.Context
	cancel context.CancelFunc
}

func (s *session) laneLocked(id uint32) *lane {
	l := s.lanes[id]
	if l == nil {
		l = &lane{id: id}
		s.lanes[id] = l
	}
	return l
}

// laneFor — lane кадра: в lanes-режиме это id потока, в https — общий нулевой.
func (s *session) laneFor(streamID uint32) *lane {
	if lanesCarrier(s.m.opt.Carrier) {
		return s.laneLocked(streamID)
	}
	return s.laneLocked(0)
}

func (s *session) appendLocked(l *lane, data []byte) {
	l.pending = append(l.pending, data...)
	l.pendingN += len(data)
	s.pendingN += len(data)
	l.draining = false
	s.lastSeen = s.m.now()
	s.cond.Broadcast()
}

// enqueueData отдаёт прочитанные из бэкенда байты вниз, соблюдая окно.
func (s *session) enqueueData(ctx context.Context, st *stream, p []byte) bool {
	// Квота полосы — до захвата s.mu: ожидание шейпинга не должно держать
	// блокировку сессии и останавливать остальные её потоки.
	if err := s.quotaTake(ctx, len(p), "out"); err != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for !s.closed && !st.closed && (st.sendWin < int64(len(p)) || s.pendingN > downQueueLimit) {
		s.cond.Wait()
	}
	if s.closed || st.closed {
		return false
	}
	st.sendWin -= int64(len(p))
	s.appendLocked(s.laneFor(st.id), Encode(TypeData, st.id, p))
	s.m.opt.Metrics.WebProxyBytes("out", len(p))
	return true
}

// openStream открывает логический поток и соединение к локальному mux.
func (s *session) openStream(ctx context.Context, id uint32) error {
	if id == 0 || id > MaxStreamID {
		return errBadStream
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return errNoSession
	}
	if _, ok := s.streams[id]; ok {
		s.mu.Unlock()
		return errStreamExists
	}
	if _, ok := s.tombs[id]; ok {
		s.mu.Unlock()
		return errStreamGone
	}
	if len(s.streams) >= maxStreamsPerSession {
		s.mu.Unlock()
		return errStreamLimit
	}
	st := &stream{id: id, sendWin: InitialStreamWindow, recvWin: InitialStreamWindow}
	s.streams[id] = st
	s.m.opt.Metrics.WebProxyStreams(1)
	// openStream вызывается под захваченным s.mu, но dial — блокирующий:
	// отпускаем мьютекс, помечая поток «открывается» через наличие в карте.
	s.mu.Unlock()

	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	conn, err := s.dial(dialCtx)
	if err != nil {
		s.mu.Lock()
		delete(s.streams, id)
		s.m.opt.Metrics.WebProxyStreams(-1)
		s.tomb(id)
		s.appendLocked(s.laneFor(id), Encode(TypeClose, id, nil))
		s.mu.Unlock()
		s.m.log.Debug("webproxy: открытие потока не удалось", "stream_id", id, "err", err)
		return nil
	}
	st.conn = conn
	// ctx сессии переживает запрос, открывший поток (contextcheck этого не
	// выводит из поля структуры).
	go s.readStream(s.ctx, st) //nolint:contextcheck // ctx живёт дольше запроса, OPEN-запрос его не владелец
	return nil
}

func (s *session) tomb(id uint32) {
	s.tombs[id] = s.m.now()
	if len(s.tombs) > maxTombstones {
		oldestID, oldest := uint32(0), s.m.now()
		for k, v := range s.tombs {
			if v.Before(oldest) {
				oldestID, oldest = k, v
			}
		}
		delete(s.tombs, oldestID)
	}
}

func (s *session) dial(ctx context.Context) (net.Conn, error) {
	if s.m.opt.Dial != nil {
		return s.m.opt.Dial(ctx, s.remote)
	}
	if s.m.opt.FrontingAddr == nil {
		return nil, errors.New("webproxy: fronting-адрес не задан")
	}
	addr, ok := s.m.opt.FrontingAddr()
	if !ok {
		return nil, errors.New("webproxy: fronting-листенер mux не запущен")
	}
	d := net.Dialer{Timeout: dialTimeout}
	conn, err := d.DialContext(ctx, "tcp", addr.String())
	if err != nil {
		return nil, err
	}
	src := &net.TCPAddr{IP: s.remote.Addr().AsSlice(), Port: int(s.remote.Port())}
	dst := &net.TCPAddr{IP: addr.Addr().AsSlice(), Port: int(addr.Port())}
	h := proxyproto.HeaderProxyFromAddrs(2, src, dst)
	if _, err := h.WriteTo(conn); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("webproxy: PROXY v2: %w", err)
	}
	return conn, nil
}

// readStream читает бэкенд и складывает DATA вниз; ctx — контекст сессии.
func (s *session) readStream(ctx context.Context, st *stream) {
	buf := make([]byte, DataChunk)
	for {
		n, err := st.conn.Read(buf)
		if n > 0 && !s.enqueueData(ctx, st, buf[:n]) {
			return
		}
		if err != nil {
			s.closeStream(st.id, true)
			return
		}
	}
}

// writeStream принимает DATA клиента и пишет в бэкенд.
func (s *session) writeStream(ctx context.Context, id uint32, p []byte) error {
	// Квота полосы — до проверки окна: отказ по квоте не списывает кредит,
	// и повтор того же seq не спишет его дважды.
	if err := s.quotaTake(ctx, len(p), "in"); err != nil {
		return err
	}
	s.mu.Lock()
	st := s.streams[id]
	if st == nil || st.closed || s.closed {
		s.mu.Unlock()
		return errStreamGone
	}
	if st.recvWin < int64(len(p)) {
		s.mu.Unlock()
		return errCredit
	}
	st.recvWin -= int64(len(p))
	s.mu.Unlock()

	st.wmu.Lock()
	_ = st.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	n, err := st.conn.Write(p)
	st.wmu.Unlock()
	if n > 0 {
		s.m.opt.Metrics.WebProxyBytes("in", n)
		s.mu.Lock()
		st.window += uint32(n) // #nosec G115 -- n ≤ len(p) ≤ MaxPayload
		s.mu.Unlock()
	}
	if err != nil {
		s.closeStream(id, true)
		return nil
	}
	return nil
}

// notifyClose отвечает CLOSE только этому потоку: id уже занят или закрыт.
// В канальных режимах канал при этом закрывается, в https — живёт дальше.
func (s *session) notifyClose(id uint32) {
	s.mu.Lock()
	l := s.laneFor(id)
	s.appendLocked(l, Encode(TypeClose, id, nil))
	if lanesCarrier(s.m.opt.Carrier) {
		l.draining = true
	}
	s.mu.Unlock()
}

// quotaTake резервирует n байт полосы секрета; ждёт, пока квота освободится
// (шейпинг), и снимается по закрытию сессии или отмене ctx. direction — метка
// метрики: in — клиент → Telegram, out — Telegram → клиент.
func (s *session) quotaTake(ctx context.Context, n int, direction string) error {
	if s.m.quota == nil || n <= 0 {
		return nil
	}
	counted := false
	_, err := s.m.quota.take(ctx, s.done, s.secret, n, func() {
		// Учёт — на первом ожидании, а не после него: иначе всплеск троттлинга
		// был бы не виден, пока запрос ещё стоит в очереди квоты.
		if !counted {
			counted = true
			s.m.recordThrottle(direction)
		}
		s.onQuotaWait()
	})
	return err
}

// recordThrottle считает отложенный квотой фрагмент: метрика и монотонный
// счётчик процесса для правила алерта.
func (m *manager) recordThrottle(direction string) {
	if direction == "in" {
		m.throttleIn.Add(1)
	} else {
		m.throttleOut.Add(1)
	}
	m.opt.Metrics.WebProxyThrottle(direction)
}

// onQuotaWait обновляет активность сессии и продлевает read deadline её
// WebSocket-каналов: пока поток ждёт квоту, сокет не должен считаться мёртвым.
func (s *session) onQuotaWait() {
	s.touch()
	s.mu.Lock()
	deadline := s.m.now().Add(wsIdleTimeout)
	if s.muxWS != nil {
		_ = s.muxWS.conn.SetReadDeadline(deadline)
	}
	for _, c := range s.wsLanes {
		_ = c.conn.SetReadDeadline(deadline)
	}
	s.mu.Unlock()
}

// touch отмечает активность сессии для sweep.
func (s *session) touch() {
	s.mu.Lock()
	s.lastSeen = s.m.now()
	s.mu.Unlock()
}

// grantStream учитывает WINDOW клиента.
func (s *session) grantStream(id uint32, n uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.streams[id]
	if st == nil {
		return nil // закрытый поток: кредит уже не нужен
	}
	st.sendWin += int64(n)
	if st.sendWin > InitialStreamWindow*4 {
		return errCredit
	}
	s.cond.Broadcast()
	return nil
}

// flushWindows отдаёт накопленный кредит клиенту кадрами WINDOW.
func (s *session) flushWindows() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, st := range s.streams {
		if st.window == 0 || st.closed {
			continue
		}
		n := st.window
		st.window = 0
		s.appendLocked(s.laneFor(st.id), Encode(TypeWindow, st.id, WindowPayload(n)))
	}
}

func (s *session) closeStream(id uint32, notify bool) {
	s.mu.Lock()
	st := s.streams[id]
	if st == nil || st.closed {
		s.mu.Unlock()
		return
	}
	st.closed = true
	_ = st.conn.Close()
	delete(s.streams, id)
	s.m.opt.Metrics.WebProxyStreams(-1)
	s.tomb(id)
	l := s.laneFor(id)
	if notify && !s.closed {
		s.appendLocked(l, Encode(TypeClose, id, nil))
		if lanesCarrier(s.m.opt.Carrier) {
			l.draining = true
		}
	} else if lanesCarrier(s.m.opt.Carrier) {
		// CLOSE клиента — аборт: недоставленная очередь канала отбрасывается,
		// канал закрывается. В https канал общий для сессии и остаётся живым.
		s.pendingN -= l.pendingN
		l.pending = nil
		l.pendingN = 0
		l.draining = true
	}
	s.mu.Unlock()
	s.cond.Broadcast()
}

// apply применяет один кадр клиента.
func (s *session) apply(ctx context.Context, f Frame, laneID uint32) error {
	if err := ValidateClientShape(f); err != nil {
		return err
	}
	switch f.Type {
	case TypePong:
		return nil
	case TypeOpen:
		if lanesCarrier(s.m.opt.Carrier) && f.StreamID != laneID {
			return errLane
		}
		err := s.openStream(ctx, f.StreamID)
		if errors.Is(err, errStreamGone) {
			// id уже использован в этой сессии: CLOSE только этому потоку,
			// сессия и остальные потоки живут (PROTOCOL.md).
			s.notifyClose(f.StreamID)
			return nil
		}
		return err
	case TypeData:
		if lanesCarrier(s.m.opt.Carrier) && f.StreamID != laneID {
			return errLane
		}
		if err := s.writeStream(ctx, f.StreamID, f.Payload); err != nil {
			if errors.Is(err, errStreamGone) {
				// Опоздавший DATA закрытого потока игнорируется, а не рвёт сессию.
				return nil
			}
			return err
		}
		return nil
	case TypeWindow:
		if lanesCarrier(s.m.opt.Carrier) && f.StreamID != laneID {
			return errLane
		}
		n, err := WindowAmount(f.Payload)
		if err != nil {
			return err
		}
		return s.grantStream(f.StreamID, n)
	case TypeClose:
		if lanesCarrier(s.m.opt.Carrier) && f.StreamID != laneID {
			return errLane
		}
		s.closeStream(f.StreamID, false)
		return nil
	}
	return fmt.Errorf("webproxy: неожиданный тип кадра %#x", f.Type)
}

// consumeUp применяет uplink-пакет и подтверждает sequence.
func (s *session) consumeUp(ctx context.Context, laneID uint32, seq uint64, body []byte) (uint64, error) {
	if seq == 0 {
		return 0, errSeq
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return 0, errNoSession
	}
	l := s.laneFor(laneID)
	if l.closed {
		s.mu.Unlock()
		return seq, nil
	}
	if seq == l.upSeq {
		same := bytes.Equal(body, l.upLast)
		s.mu.Unlock()
		if !same {
			return 0, errSeq
		}
		return seq, nil
	}
	if seq != l.upSeq+1 {
		s.mu.Unlock()
		return 0, errSeq
	}
	s.mu.Unlock()

	frames, err := ParseAll(body, MaxPayload)
	if err != nil {
		return 0, err
	}
	for _, f := range frames {
		if err := s.apply(ctx, f, laneID); err != nil {
			return 0, err
		}
	}
	s.flushWindows()

	s.mu.Lock()
	l.upSeq = seq
	l.upLast = bytes.Clone(body)
	s.mu.Unlock()
	return seq, nil
}

// poll отдаёт очередной пакет вниз.
func (s *session) poll(ctx context.Context, laneID uint32, cursor uint64) ([]byte, uint64, bool, error) {
	deadline := time.Now().Add(maxPollWait)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	// Отмена контекста будит ожидающего: писатель WebSocket закрывает сокет
	// раньше, чем истечёт период простоя.
	wake := context.AfterFunc(ctx, func() {
		s.mu.Lock()
		s.cond.Broadcast()
		s.mu.Unlock()
	})
	defer wake()
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.lanes[laneID]
	if l == nil || l.closed {
		if l != nil && l.closed {
			return nil, 0, true, nil
		}
		return nil, 0, false, errCursor
	}
	// cursor — подтверждение ранее выданного пакета: он равен либо уже
	// подтверждённому (повтор), либо последнему выданному (подтверждение).
	if cursor != l.acked && cursor != l.delivered {
		return nil, 0, false, errCursor
	}
	if len(l.batch) > 0 && cursor == l.acked && cursor < l.delivered {
		return l.batch, l.delivered, false, nil
	}
	l.acked = cursor
	l.batch = nil
	gen := l.pollGen + 1
	l.pollGen = gen
	for {
		if err := ctx.Err(); err != nil {
			return nil, cursor, false, err
		}
		if s.closed {
			return nil, 0, false, errNoSession
		}
		if l.closed {
			return nil, 0, true, nil
		}
		if l.pollGen != gen {
			// Пришёл более новый опрос: этот отпускаем пустым.
			return nil, cursor, false, nil
		}
		if len(l.pending) > 0 {
			l.batch = l.pending
			l.pending = nil
			s.pendingN -= l.pendingN
			l.pendingN = 0
			l.delivered++
			return l.batch, l.delivered, false, nil
		}
		if l.draining {
			l.closed = true
			return nil, cursor, true, nil
		}
		if !time.Now().Before(deadline) {
			return nil, cursor, false, nil
		}
		wait := time.Until(deadline)
		if wait > 250*time.Millisecond {
			wait = 250 * time.Millisecond
		}
		timer := time.AfterFunc(wait, func() {
			s.mu.Lock()
			s.cond.Broadcast()
			s.mu.Unlock()
		})
		s.cond.Wait()
		timer.Stop()
	}
}

// shutdown рвёт все потоки и оповещает ожидающих.
func (s *session) shutdown() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.cancel()
	close(s.done)
	conns := make([]net.Conn, 0, len(s.streams))
	for _, st := range s.streams {
		st.closed = true
		if st.conn != nil {
			conns = append(conns, st.conn)
		}
	}
	s.m.opt.Metrics.WebProxyStreams(-len(s.streams))
	s.streams = make(map[uint32]*stream)
	ws := make([]*wsConn, 0, len(s.wsLanes)+1)
	if s.muxWS != nil {
		ws = append(ws, s.muxWS)
		s.muxWS = nil
	}
	for _, c := range s.wsLanes {
		ws = append(ws, c)
	}
	if len(ws) > 0 {
		s.m.opt.Metrics.WebProxyWSConns(-len(ws))
	}
	s.wsLanes = make(map[uint32]*wsConn)
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	for _, c := range ws {
		_ = c.Close()
	}
	s.cond.Broadcast()
}

// closeAll закрывает все сессии (остановка процесса и тесты).
func (m *manager) closeAll() {
	m.mu.Lock()
	victims := make([]*session, 0, len(m.sessions))
	for _, s := range m.sessions {
		victims = append(victims, s)
	}
	m.sessions = make(map[string]*session)
	for _, s := range victims {
		m.releaseLocked(s)
	}
	m.mu.Unlock()
	for _, s := range victims {
		s.shutdown()
	}
}

// sweep закрывает простаивающие сессии; вызывается раз в минуту.
func (m *manager) sweep() {
	cutoff := m.now().Add(-sessionIdle)
	m.mu.Lock()
	victims := make([]*session, 0, 4)
	for _, s := range m.sessions {
		s.mu.Lock()
		idle := s.lastSeen.Before(cutoff)
		s.mu.Unlock()
		if idle {
			victims = append(victims, s)
		}
	}
	m.mu.Unlock()
	for _, s := range victims {
		m.drop(s)
	}
}
