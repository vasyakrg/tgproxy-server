package webproxy

import (
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Retry-After отказов создания сессии: лимит — короткая пауза, исчерпанный
// бюджет попыток — длиннее (клиент перезагрузит bridge-страницу).
const (
	retryAfterLimit = "1"
	retryAfterRate  = "20"
)

// Handler обслуживает bridge-страницу и API WEB-прокси на домене
// fronting_domain (dedicated-листенер MTProto).
type Handler struct {
	opt    Options
	mgr    *manager
	tokens *tokenIssuer
	// budget — rate-limit открытий bridge-страницы и сессий по адресу.
	budget *ipBudget
	stop   chan struct{}
	now    func() time.Time
}

// New собирает обработчик. Host — домен bridge-страницы; Carrier —
// CarrierHTTPS или CarrierHTTPSLanes.
func New(opt Options) (*Handler, error) {
	if opt.Host == "" {
		return nil, errors.New("webproxy: не задан домен bridge-страницы")
	}
	if !ValidCarrier(opt.Carrier) {
		return nil, errors.New("webproxy: неизвестный режим переноса " + opt.Carrier)
	}
	if opt.Secrets == nil {
		return nil, errors.New("webproxy: не задан источник секретов")
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	opt.Limits = opt.Limits.withDefaults()
	if opt.Metrics == nil {
		opt.Metrics = noMetrics{}
	}
	tokens, err := newTokenIssuer(opt.Now)
	if err != nil {
		return nil, err
	}
	h := &Handler{
		opt: opt, mgr: newManager(opt), tokens: tokens,
		budget: newIPBudget(opt.Limits.SessionsPerMinutePerIP, opt.Now),
		stop:   make(chan struct{}), now: opt.Now,
	}
	go h.sweepLoop()
	return h, nil
}

func (h *Handler) sweepLoop() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-h.stop:
			return
		case <-t.C:
			h.mgr.sweep()
		}
	}
}

// ThrottleSnapshot — монотонные счётчики DATA-фрагментов, отложенных квотой
// полосы секрета с начала процесса: in — клиент → Telegram, out — обратно.
// Источник правила алерта; в метки и тексты счётчики не попадают.
func (h *Handler) ThrottleSnapshot() (in, out uint64) {
	return h.mgr.throttleIn.Load(), h.mgr.throttleOut.Load()
}

// Close останавливает фоновые задачи и рвёт живые сессии.
func (h *Handler) Close() {
	select {
	case <-h.stop:
	default:
		close(h.stop)
	}
	h.mgr.closeAll()
}

// Serve обрабатывает запрос, если он относится к WEB-прокси. Возвращает false,
// если запрос должен уйти обычному сайту-прикрытию.
func (h *Handler) Serve(w http.ResponseWriter, r *http.Request) bool {
	if strings.HasPrefix(r.URL.Path, "/api/v1/") {
		switch r.URL.Path {
		case "/api/v1/session":
			if r.Method == http.MethodDelete {
				h.deleteSession(w, r)
			} else {
				h.createSession(w, r)
			}
			return true
		case "/api/v1/ws":
			// Эндпоинт существует только в WebSocket-режимах: в https-режимах
			// аутентичный запрос получает локальный 404.
			if !WSCarrier(h.opt.Carrier) {
				h.reject("endpoint")
				h.notFound(w)
				return true
			}
			h.serveWS(w, r)
			return true
		case "/api/v1/up", "/api/v1/down":
			// В WebSocket-режимах кадры идут сокетом, HTTP-канал не используется.
			if WSCarrier(h.opt.Carrier) {
				h.reject("endpoint")
				h.notFound(w)
				return true
			}
			if r.URL.Path == "/api/v1/up" {
				h.up(w, r)
			} else {
				h.down(w, r)
			}
			return true
		}
		return false
	}
	if r.Method == http.MethodGet && r.URL.Path == "/" && len(r.URL.Query()["bridge"]) > 0 {
		h.serveBridge(w, r)
		return true
	}
	return false
}

// capabilityOK — capability подходит хотя бы к одному действующему секрету;
// возвращает имя этого секрета (привязка сессии к секрету для лимита и метрик).
// Сравнение постоянного времени по каждому секрету, чтобы не утекал порядок.
func (h *Handler) capabilityOK(ctx context.Context, got string) (string, bool) {
	if !ValidCapability(got) {
		return "", false
	}
	for _, secret := range h.opt.Secrets(ctx) {
		want := Capability(secret.Bytes, h.opt.Host)
		if subtle.ConstantTimeCompare([]byte(want), []byte(got)) != 1 {
			continue
		}
		if secret.Name != "" {
			return secret.Name, true
		}
		return secretNameUnknown, true
	}
	return "", false
}

// secretNames — имена действующих секретов для проверки bootstrap-токена.
func (h *Handler) secretNames(ctx context.Context) []string {
	secrets := h.opt.Secrets(ctx)
	names := make([]string, 0, len(secrets))
	for _, s := range secrets {
		if s.Name != "" {
			names = append(names, s.Name)
		}
	}
	return names
}

// reject отмечает отказ метрикой. Журнала нет намеренно: сканирование не
// должно заливать лог, а счётчик виден в алертах.
func (h *Handler) reject(reason string) { h.opt.Metrics.WebProxyReject(reason) }

// serveBridge отдаёт страницу транспорта. Любой bridge-параметр, не
// прошедший проверку, получает локальный 404: публичный сайт его не видит.
func (h *Handler) serveBridge(w http.ResponseWriter, r *http.Request) {
	// Rate-limit — до проверки capability: перебор стоит HMAC на каждый секрет.
	remote, err := remoteAddr(r)
	if err != nil {
		h.reject("request")
		h.notFound(w)
		return
	}
	if !h.budget.take(remote.Addr().String()) {
		h.reject("rate_limit")
		h.notFound(w)
		return
	}
	q := r.URL.Query()
	caps := q["bridge"]
	if len(caps) != 1 || len(q) != 1 {
		h.reject("request")
		h.notFound(w)
		return
	}
	secret, ok := h.capabilityOK(r.Context(), caps[0])
	if !ok {
		h.reject("capability")
		h.notFound(w)
		return
	}
	bootstrap, err := h.tokens.Issue(secret)
	if err != nil {
		h.reject("request")
		h.notFound(w)
		return
	}
	page, err := renderPage(pageConfig{
		Host:       hostPort(h.opt.Host, h.opt.Port),
		Carrier:    h.opt.Carrier,
		Bootstrap:  bootstrap,
		BatchBytes: CarrierBatchBytes,
	})
	if err != nil {
		h.notFound(w)
		return
	}
	hdr := w.Header()
	hdr.Set("Content-Type", "text/html; charset=utf-8")
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("Referrer-Policy", "no-referrer")
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("X-DNS-Prefetch-Control", "off")
	hdr.Set("Permissions-Policy", permissionsPolicy)
	hdr.Set("Content-Security-Policy", page.CSP)
	_, _ = w.Write(page.Body)
}

// serveWS поднимает WebSocket-канал переноса: мультиплексирующий или
// поканальный, в зависимости от подпротокола.
func (h *Handler) serveWS(w http.ResponseWriter, r *http.Request) {
	proto, carrier, token, lane, err := parseWSProtocol(r)
	if err != nil || carrier != h.opt.Carrier {
		h.reject("endpoint")
		h.notFound(w)
		return
	}
	s := h.mgr.get(token)
	if s == nil {
		h.reject("token")
		h.notFound(w)
		return
	}
	// Второй сокет на ту же сессию (или на тот же поток) отвергается до
	// upgrade: клиент видит локальный 404, а не разорванный канал.
	if carrier == CarrierWebSocketLanes {
		if !s.laneFree(lane) {
			h.reject("ws_busy")
			h.notFound(w)
			return
		}
	} else if !s.muxFree() {
		h.reject("ws_busy")
		h.notFound(w)
		return
	}
	if _, err := checkUpgrade(r); err != nil {
		h.reject("request")
		h.notFound(w)
		return
	}
	c, err := upgradeWS(w, r, proto)
	if err != nil {
		return
	}
	if carrier == CarrierWebSocketLanes {
		s.runLaneWS(r.Context(), c, lane)
		return
	}
	s.runMuxWS(r.Context(), c)
}

func (h *Handler) notFound(w http.ResponseWriter) {
	hdr := w.Header()
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("X-Content-Type-Options", "nosniff")
	http.Error(w, "Not Found", http.StatusNotFound)
}

func (h *Handler) createSession(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.reject("request")
		h.notFound(w)
		return
	}
	remote, err := remoteAddr(r)
	if err != nil {
		h.reject("request")
		h.notFound(w)
		return
	}
	// Бюджет попыток — до проверки токена и чтения тела.
	if !h.budget.take(remote.Addr().String()) {
		h.reject("rate_limit")
		w.Header().Set("Retry-After", retryAfterRate)
		http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
		return
	}
	bearer, ok := bearerToken(r)
	if !ok {
		h.reject("token")
		h.notFound(w)
		return
	}
	secret, err := h.tokens.Verify(bearer, h.secretNames(r.Context()))
	if err != nil {
		h.reject("token")
		h.notFound(w)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 65))
	if err != nil || len(body) > 64 || ParseHello(body) != nil {
		h.reject("request")
		h.notFound(w)
		return
	}
	_, token, err := h.mgr.create(r.Context(), remote, secret)
	if err != nil {
		switch {
		case errors.Is(err, errSessionLimit):
			h.reject("session_limit")
			w.Header().Set("Retry-After", retryAfterLimit)
			http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
			return
		case errors.Is(err, errIPLimit):
			h.reject("ip_limit")
			w.Header().Set("Retry-After", retryAfterLimit)
			http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
			return
		case errors.Is(err, errSecretLimit):
			h.reject("secret_limit")
			w.Header().Set("Retry-After", retryAfterLimit)
			http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
			return
		}
		h.reject("request")
		h.notFound(w)
		return
	}
	hdr := w.Header()
	hdr.Set("X-Session-Token", token)
	hdr.Set("X-Down-Cursor", "0")
	hdr.Set("X-Carrier-Mode", h.opt.Carrier)
	hdr.Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(Encode(TypeWelcome, 0, nil))
}

func (h *Handler) deleteSession(w http.ResponseWriter, r *http.Request) {
	s := h.authenticate(r)
	if s == nil {
		h.reject("token")
		h.notFound(w)
		return
	}
	h.mgr.drop(s)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) up(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.notFound(w)
		return
	}
	s := h.authenticate(r)
	if s == nil {
		h.reject("token")
		h.notFound(w)
		return
	}
	laneID, ok := laneHeader(r, h.opt.Carrier)
	if !ok {
		h.reject("request")
		h.notFound(w)
		return
	}
	seq, err := strconv.ParseUint(r.Header.Get("X-Up-Seq"), 10, 64)
	if err != nil || seq == 0 {
		h.reject("request")
		h.notFound(w)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, CarrierBatchBytes+1))
	if err != nil || len(body) == 0 || len(body) > CarrierBatchBytes {
		h.reject("request")
		h.notFound(w)
		return
	}
	ack, err := s.consumeUp(r.Context(), laneID, seq, body)
	if err != nil {
		h.reject("request")
		h.notFound(w)
		return
	}
	w.Header().Set("X-Up-Ack", strconv.FormatUint(ack, 10))
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) down(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.notFound(w)
		return
	}
	s := h.authenticate(r)
	if s == nil {
		h.reject("token")
		h.notFound(w)
		return
	}
	laneID, ok := laneHeader(r, h.opt.Carrier)
	if !ok {
		h.reject("request")
		h.notFound(w)
		return
	}
	cursor, err := strconv.ParseUint(r.Header.Get("X-Down-Cursor"), 10, 64)
	if err != nil {
		h.reject("request")
		h.notFound(w)
		return
	}
	if _, err := io.Copy(io.Discard, io.LimitReader(r.Body, 1)); err != nil {
		h.reject("request")
		h.notFound(w)
		return
	}
	data, next, laneClosed, err := s.poll(r.Context(), laneID, cursor)
	if err != nil {
		h.reject("request")
		h.notFound(w)
		return
	}
	hdr := w.Header()
	hdr.Set("X-Down-Cursor", strconv.FormatUint(next, 10))
	if len(data) == 0 {
		if laneClosed {
			hdr.Set("X-Lane-Closed", "1")
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	hdr.Set("Content-Type", "application/octet-stream")
	hdr.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data) // #nosec G705 -- двоичные кадры релея, Content-Type application/octet-stream
}

func (h *Handler) authenticate(r *http.Request) *session {
	bearer, ok := bearerToken(r)
	if !ok {
		return nil
	}
	return h.mgr.get(bearer)
}

func bearerToken(r *http.Request) (string, bool) {
	const prefix = "Bearer "
	v := r.Header.Get("Authorization")
	if !strings.HasPrefix(v, prefix) {
		return "", false
	}
	tok := strings.TrimSpace(strings.TrimPrefix(v, prefix))
	if len(tok) != 43 {
		return "", false
	}
	return tok, true
}

// laneHeader читает X-Lane-ID: в https обязателен ноль, в lanes — любой.
func laneHeader(r *http.Request, carrier string) (uint32, bool) {
	raw := r.Header.Get("X-Lane-ID")
	if raw == "" {
		return 0, carrier == CarrierHTTPS
	}
	n, err := strconv.ParseUint(raw, 10, 32)
	if err != nil || n > MaxStreamID {
		return 0, false
	}
	if carrier == CarrierHTTPS && n != 0 {
		return 0, false
	}
	return uint32(n), true
}

func remoteAddr(r *http.Request) (netip.AddrPort, error) {
	host, port, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return netip.AddrPort{}, err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.AddrPort{}, err
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(p)), nil
}
