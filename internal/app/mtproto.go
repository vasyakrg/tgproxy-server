package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vasyakrg/tgproxy-server/internal/config"
	"github.com/vasyakrg/tgproxy-server/internal/metrics"
	"github.com/vasyakrg/tgproxy-server/internal/mtproto"
	"github.com/vasyakrg/tgproxy-server/internal/mtproto/mux"
	"github.com/vasyakrg/tgproxy-server/internal/mtproto/trace"
	"github.com/vasyakrg/tgproxy-server/internal/mtproto/upstream"
	"github.com/vasyakrg/tgproxy-server/internal/mtproto/webproxy"
	"github.com/vasyakrg/tgproxy-server/internal/pki"
	"github.com/vasyakrg/tgproxy-server/internal/redact"
	"github.com/vasyakrg/tgproxy-server/internal/server/access"
	"github.com/vasyakrg/tgproxy-server/internal/server/agents"
	"github.com/vasyakrg/tgproxy-server/internal/server/balancer"
	"github.com/vasyakrg/tgproxy-server/internal/server/notify"
	"github.com/vasyakrg/tgproxy-server/internal/server/site"
	"github.com/vasyakrg/tgproxy-server/internal/server/web/api"
	"github.com/vasyakrg/tgproxy-server/internal/store"
	"github.com/vasyakrg/tgproxy-server/internal/tgapi"
)

const mtprotoResyncInterval = 5 * time.Second

// mtprotoState — зависимости MTProto, собираемые в NewServer при mtproto.enabled.
// Manager и mux создаются в Serve: им нужен адрес fronting-листенера mux.
type mtprotoState struct {
	kek       *pki.KEK
	keyed     *balancer.Keyed
	network   *upstream.Network
	available atomic.Bool
	mgr       atomic.Pointer[mtproto.Manager]
	mux       atomic.Pointer[mux.Listener] // основной mux (fronting WEB-прокси)
	// muxes — все mux-листенеры (основной и дополнительные порты) для SetOptions по SIGHUP.
	muxes atomic.Pointer[[]*mux.Listener]
	// limiter — общий лимит соединений всех портов MTProto (max_conns не умножается на число портов).
	limiter *mux.Limiter

	metrics  *metrics.Server
	names    *secretNames
	mobs     *mtproto.MetricsObserver
	journal  *mtproto.Journal
	trace    *trace.Registry   // агент и причина закрытия для журнала
	dcs      *dcCounters       // стримы/ошибки по (agent, dc) для матрицы UI
	listener string            // метка tgp_mtproto_client_conns: shared|dedicated
	site     http.Handler      // fallthrough dedicated-листенера: сайт-прикрытие или заглушка 404
	web      *webproxy.Handler // WEB-прокси: bridge-страница и API переноса
	// sharedSite — shared-листенер тоже отдаёт сайт-прикрытие и bridge-страницу:
	// запросы не по путям Bot API уходят в site, а не в 404 обработчика Bot API.
	sharedSite bool
}

// Route реализует mux.Router: до создания Manager MTProto недоступен (fallthrough).
func (m *mtprotoState) Route() mux.Route { return m.routeWithLabel(m.listener) }

// routeWithLabel — Route с меткой листенера для метрики: основной mux получает
// shared|dedicated, дополнительные порты — dedicated (см. docs/mtproto.md §13).
func (m *mtprotoState) routeWithLabel(label string) mux.Route {
	mgr := m.mgr.Load()
	if mgr == nil {
		return nil
	}
	r := mgr.Route()
	if r == nil {
		return nil // typed-nil в интерфейсе не пропускаем
	}
	return countedRoute{Route: r, m: m.metrics, listener: label}
}

// labeledRouter — mux.Router дополнительного порта: та же разводка и секреты,
// но своя метка листенера в метрике.
type labeledRouter struct {
	m     *mtprotoState
	label string
}

func (r labeledRouter) Route() mux.Route { return r.m.routeWithLabel(r.label) }

// countedRoute считает активные клиентские соединения (tgp_mtproto_client_conns).
type countedRoute struct {
	mux.Route
	m        *metrics.Server
	listener string
}

func (r countedRoute) Serve(idx int, conn net.Conn) {
	r.m.MTProtoClientConns(r.listener, 1)
	defer r.m.MTProtoClientConns(r.listener, -1)
	r.Route.Serve(idx, conn)
}

// secretNames — кэш id секрета -> имя для метки secret (в метки идёт имя, не ключ и не префикс).
// Промах (новый секрет) обновляет кэш из БД не чаще раза в секунду.
type secretNames struct {
	repo store.MTProtoSecretRepo
	m    atomic.Pointer[map[int64]string]
	last atomic.Int64 // unix-nano последнего обновления
}

const secretNamesMinGap = time.Second

func (n *secretNames) refresh() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	list, err := n.repo.List(ctx)
	n.last.Store(time.Now().UnixNano())
	if err != nil {
		return
	}
	m := make(map[int64]string, len(list))
	for _, sec := range list {
		m[sec.ID] = sec.Name
	}
	n.m.Store(&m)
}

// SecretName реализует mtproto.SecretNamer.
func (n *secretNames) SecretName(id int64) (string, bool) {
	if mp := n.m.Load(); mp != nil {
		if name, ok := (*mp)[id]; ok {
			return name, true
		}
	}
	if time.Since(time.Unix(0, n.last.Load())) < secretNamesMinGap {
		return "", false
	}
	n.refresh()
	if mp := n.m.Load(); mp != nil {
		name, ok := (*mp)[id]
		return name, ok
	}
	return "", false
}

// errFrontingDomain — fronting_domain отсутствует в SAN сертификата входа.
var errFrontingDomain = errors.New("app: mtproto.fronting_domain is not in the ingress certificate SAN")

// sanMatches сообщает, покрывает ли хотя бы одно SAN имя host (wildcard — одна метка).
func sanMatches(sans []string, host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, san := range sans {
		san = strings.ToLower(strings.TrimSuffix(san, "."))
		if san == host {
			return true
		}
		if rest, ok := strings.CutPrefix(san, "*."); ok {
			if label, tail, found := strings.Cut(host, "."); found && label != "" && tail == rest {
				return true
			}
		}
	}
	return false
}

// checkFrontingDomain проверяет fronting_domain по SAN действующего сертификата
// входа. Для acme до первого выпуска SAN берутся из tls.domains.
func (s *Server) checkFrontingDomain(cfg *config.ServerConfig) error {
	sans := s.ingress.Info().SANs
	if len(sans) == 0 && cfg.TLS.Mode == config.TLSModeACME {
		sans = cfg.TLS.Domains
	}
	if !sanMatches(sans, cfg.MTProto.FrontingDomain) {
		return fmt.Errorf("%w: %q not in %v (the FakeTLS domain must match the ingress certificate)",
			errFrontingDomain, cfg.MTProto.FrontingDomain, sans)
	}
	return nil
}

// recheckFronting — повторная проверка после перезагрузки сертификата: Warn,
// работа не прерывается (клиенты с несовпадающим доменом получат fallthrough).
func (s *Server) recheckFronting() {
	snap := s.cur.Load()
	if s.mt == nil || snap == nil {
		return
	}
	if err := s.checkFrontingDomain(snap.cfg); err != nil {
		s.logger.Warn("mtproto: ingress certificate no longer covers fronting_domain", "error", err)
	}
}

// wireMTProto собирает зависимости MTProto (только при enabled): проверка
// fronting_domain, KEK, keyed-балансировщик, Network через агентов.
func (s *Server) wireMTProto(cfg *config.ServerConfig) error {
	if !cfg.MTProto.Enabled {
		return nil
	}
	if s.ingTLS == nil {
		return errors.New("app: mtproto requires ingress tls (tls.mode files|acme)")
	}
	if err := s.checkFrontingDomain(cfg); err != nil {
		return err
	}
	kek, err := pki.LoadKEK(cfg.PKI.KEKFile)
	if err != nil {
		return fmt.Errorf("app: mtproto: load kek: %w", redact.Error(err))
	}
	m := &mtprotoState{kek: kek, keyed: balancer.NewKeyed(), metrics: s.obs.m, listener: "shared"}
	if !cfg.MTProto.Shared() {
		m.listener = "dedicated"
	}
	m.limiter = mux.NewLimiter(cfg.MTProto.MaxConns, cfg.MTProto.MaxConnsPerIP, cfg.MTProto.MaxPendingHandshakes)
	if cfg.MTProto.WebProxy.Enabled {
		ep := api.ResolveMTProtoEndpoint(cfg.MTProto, cfg.Server.PublicBaseURL, cfg.Listen.Proxy)
		web, werr := webproxy.New(webproxy.Options{
			Host:    cfg.MTProto.FrontingDomain,
			Port:    ep.Port,
			Carrier: cfg.MTProto.WebProxy.EffectiveCarrier(),
			FrontingAddr: func() (netip.AddrPort, bool) {
				ml := m.mux.Load()
				if ml == nil {
					return netip.AddrPort{}, false
				}
				return ml.FrontingAddr().AddrPort(), true
			},
			Secrets: s.bridgeSecrets(kek, cfg.MTProto.FrontingDomain),
			Logger:  s.logger,
			Metrics: s.obs.m,
			Limits: webproxy.Limits{
				MaxSessions:            cfg.MTProto.WebProxy.MaxSessions,
				MaxSessionsPerIP:       cfg.MTProto.WebProxy.MaxSessionsPerIP,
				MaxSessionsPerSecret:   cfg.MTProto.WebProxy.MaxSessionsPerSecret,
				SessionsPerMinutePerIP: cfg.MTProto.WebProxy.SessionsPerMinutePerIP,
				SecretRateBps:          cfg.MTProto.WebProxy.SecretRateBps,
				SecretBurstBytes:       cfg.MTProto.WebProxy.SecretBurstBytes,
			},
		})
		if werr != nil {
			return fmt.Errorf("app: mtproto web_proxy: %w", werr)
		}
		m.web = web
	}
	siteH, err := mtprotoSite(cfg.MTProto, s.logger, m.web)
	if err != nil {
		return err
	}
	m.site = siteH
	m.sharedSite = cfg.MTProto.Shared() && (cfg.MTProto.SiteDir != "" || m.web != nil)
	if m.sharedSite {
		s.logger.Info("mtproto: shared-листенер отдаёт сайт-прикрытие на fronting-домене",
			"site_dir", cfg.MTProto.SiteDir, "web_proxy", m.web != nil)
	}
	m.names = &secretNames{repo: s.st.MTProtoSecrets()}
	m.mobs = mtproto.NewMetricsObserver(s.obs.m, m.names)
	m.journal = mtproto.NewJournal(s.st.MTProtoSessions(), s.logger)
	s.obs.coll.SetMTProto(m.journal)
	m.dcs = newDCCounters(s.obs.m)
	m.trace = &trace.Registry{}
	m.network, err = upstream.New(upstream.Options{
		Picker:      upstream.KeyedPicker{K: m.keyed},
		Streams:     s.tr,
		Resolve:     s.reg.Ref,
		DialTimeout: cfg.MTProto.AgentPool.DialTimeout,
		Metrics:     m.dcs,
		Trace:       m.trace,
	})
	if err != nil {
		return fmt.Errorf("app: mtproto network: %w", err)
	}
	s.mt = m
	s.syncMTProtoAgents()
	// NTP: общего источника времени в процессе нет; окно time_skew защищает от
	// малых расхождений, большие дают handshake-отказы. Требование — в логе.
	s.logger.Warn("mtproto enabled: server and clients must be time-synchronized (NTP), FakeTLS timestamp window is time_skew",
		"time_skew", cfg.MTProto.TimeSkew)
	return nil
}

// syncMTProtoAgents обновляет keyed-балансировщик и признак доступности по реестру агентов.
func (s *Server) syncMTProtoAgents() {
	list := s.reg.List()
	cands := make([]balancer.KeyedCandidate, 0, len(list))
	avail := false
	for _, st := range list {
		c := st.KeyedCandidate()
		cands = append(cands, c)
		avail = avail || (c.Capable && c.Healthy)
	}
	s.mt.keyed.Update(cands)
	s.mt.available.Store(avail)
	s.syncMTProtoDCMetrics(list)
}

// mtprotoSnapshot собирает снимок для алертов: только capable-агенты (up и с capability).
func mtprotoSnapshot(list []agents.State, active int64, maxConns int) notify.MTProtoSnapshot {
	snap := notify.MTProtoSnapshot{Enabled: true, ActiveConns: int(active), MaxConns: maxConns}
	for _, st := range list {
		capable, dc := st.MTProtoView()
		if !capable || !st.Up {
			continue
		}
		a := notify.MTProtoAgent{ID: st.Agent.ID, DCUp: make(map[int]bool, len(dc))}
		for n, d := range dc {
			a.DCUp[n] = d.Up
		}
		snap.Agents = append(snap.Agents, a)
	}
	return snap
}

// observeMTProto передаёт состояние MTProto правилам алертов (dc_unreachable,
// no_capable_agents, overload). Без уведомлений (eval == nil) — no-op.
func (s *Server) observeMTProto(ctx context.Context) {
	if s.mt == nil || s.obs == nil || s.obs.eval == nil {
		return
	}
	var maxConns, quotaBps int
	if snap := s.cur.Load(); snap != nil {
		maxConns = snap.cfg.MTProto.MaxConns
		quotaBps = snap.cfg.MTProto.WebProxy.SecretRateBps
	}
	snap := mtprotoSnapshot(s.reg.List(), s.mt.journal.ActiveConns(), maxConns)
	s.obs.eval.ObserveMTProto(ctx, withWebProxyThrottle(snap, quotaBps, s.mt.web))
}

// withWebProxyThrottle дополняет снимок MTProto состоянием квоты полосы
// WEB-прокси: правилу нужны включённость квоты и монотонные счётчики того,
// сколько DATA-фрагментов она отложила.
func withWebProxyThrottle(snap notify.MTProtoSnapshot, rateBps int, h *webproxy.Handler) notify.MTProtoSnapshot {
	if h == nil || rateBps <= 0 {
		return snap
	}
	snap.WebProxyQuota = true
	snap.WebProxyThrottleIn, snap.WebProxyThrottleOut = h.ThrottleSnapshot()
	return snap
}

// syncMTProtoDCMetrics зеркалит состояние DC из статусов агентов в dc_up / dc_rtt_seconds.
func (s *Server) syncMTProtoDCMetrics(list []agents.State) {
	for _, st := range list {
		capable, dc := st.MTProtoView()
		if !capable || dc == nil {
			continue
		}
		out := make(map[int]metrics.DCState, len(dc))
		for n, d := range dc {
			out[n] = metrics.DCState{Up: d.Up, RTT: d.RTT}
		}
		s.obs.m.SetMTProtoDCs(st.Agent.ID, out)
	}
}

// mtprotoDenied фиксирует отказ MTProto-клиента: запись в «Ошибках» (фаза mtproto,
// без секрета) и учёт для автобана (считаются только причины с CountsForBan).
func (s *Server) mtprotoDenied(ip netip.Addr, reason access.Reason) {
	if s.obs != nil && s.obs.errlog != nil {
		s.obs.errlog.Record(context.Background(), access.MTProtoErrorEvent(time.Now(), ip, reason))
	}
	if s.bans != nil {
		s.bans.Record(ip, reason)
	}
}

// onMTProtoReplay — повтор ClientHello (Manager.OnReplay): автобан по порогу ban.
func (s *Server) onMTProtoReplay(ip netip.Addr) {
	s.logger.Warn("mtproto: replayed ClientHello", "ip", ip.String())
	s.mt.mobs.Reject("replay")
	s.obs.m.MTProtoConnection("unknown", "replay")
	s.mtprotoDenied(ip, access.ReasonMTProtoReplay)
}

// onMTProtoReject — отказ на входе mux (лимиты, таймаут, битая запись).
func (s *Server) onMTProtoReject(ip netip.Addr, r mux.Reason) {
	s.logger.Debug("mtproto: connection rejected", "reason", string(r), "ip", ip.String())
	mtproto.RejectHook[mux.Reason](s.mt.mobs)(ip, r)
	if r == mux.ReasonConnLimit {
		s.obs.m.MTProtoConnection("unknown", "conn_limit")
		s.mtprotoDenied(ip, access.ReasonMTProtoConnLimit)
	}
}

// muxOptions собирает лимиты mux из конфига (старт и SIGHUP).
func (s *Server) muxOptions(mc config.MTProtoConfig) mux.Options {
	return mux.Options{
		MaxConns: mc.MaxConns, MaxConnsPerIP: mc.MaxConnsPerIP, MaxPendingHandshakes: mc.MaxPendingHandshakes,
		Limiter: s.mt.limiter, HandshakeTimeout: mc.HandshakeTimeout, Logger: s.logger,
	}
}

// reloadMTProtoLimits применяет лимиты mux по SIGHUP без разрыва живых соединений.
func (s *Server) reloadMTProtoLimits(mc config.MTProtoConfig) {
	if s.mt == nil {
		return
	}
	opts := s.muxOptions(mc)
	if ptr := s.mt.muxes.Load(); ptr != nil {
		for _, ml := range *ptr {
			ml.SetOptions(opts)
		}
	} else if ml := s.mt.mux.Load(); ml != nil {
		ml.SetOptions(opts)
	}
	s.warnFDBudget(mc)
}

func (s *Server) warnFDBudget(mc config.MTProtoConfig) {
	if w := mtproto.CheckFDBudget(mc.MaxConns); w != "" {
		s.logger.Warn(w, "max_conns", mc.MaxConns)
	}
}

// runMTProtoAgents следит за событиями реестра (и периодически пересинхронизируется:
// события для медленного подписчика отбрасываются).
func (s *Server) runMTProtoAgents(ctx context.Context, wg *sync.WaitGroup) {
	events, unsub := s.reg.Subscribe()
	wg.Go(func() {
		defer unsub()
		t := time.NewTicker(mtprotoResyncInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case ev, ok := <-events:
				if !ok {
					return
				}
				if ev.Type == agents.AgentMTProto || ev.Type == agents.AgentUp || ev.Type == agents.AgentDown ||
					ev.Type == agents.AgentAdded || ev.Type == agents.AgentRemoved || ev.Type == agents.AgentDraining {
					s.syncMTProtoAgents()
				}
			case <-t.C:
				s.syncMTProtoAgents()
				s.observeMTProto(ctx)
			}
		}
	})
}

// mtRuntime — запущенные в Serve части MTProto.
type mtRuntime struct {
	muxes   []*mux.Listener // основные и дополнительные mux-листенеры
	mgr     *mtproto.Manager
	web     *webproxy.Handler // WEB-прокси (nil — выключен)
	extras  []*http.Server    // TLS-серверы fallthrough поверх dedicated-листенеров
	extraLn []net.Listener    // mux-листенеры для extras (индексы совпадают)
}

// notFoundHandler — заглушка fallthrough на dedicated-листенере: обычный сайт-404.
func notFoundHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})
}

// mtprotoSite — обработчик fallthrough dedicated-листенера: статический сайт из
// mtproto.site_dir либо заглушка 404. Каталог проверяется при старте (сайт без
// index.html — ошибка старта), поэтому обработчик собирается один раз.
// web (WEB-прокси) получает свои запросы раньше сайта.
func mtprotoSite(mc config.MTProtoConfig, logger *slog.Logger, web *webproxy.Handler) (http.Handler, error) {
	fallback := notFoundHandler()
	if mc.SiteDir != "" {
		st, err := site.New(mc.SiteDir)
		if err != nil {
			return nil, fmt.Errorf("app: mtproto site: %w", err)
		}
		logger.Info("mtproto: включён сайт-прикрытие", "dir", mc.SiteDir)
		fallback = st
	}
	if web == nil {
		return fallback, nil
	}
	logger.Info("mtproto: WEB-прокси включён", "carrier", mc.WebProxy.EffectiveCarrier())
	return siteWithBridge{web: web, fallback: fallback}, nil
}

// sharedSiteFallthrough — shared-листенер: запрос по пути Bot API уходит в
// обработчик Bot API, всё остальное — сайту-прикрытию и bridge-странице WEB-прокси.
// Так fronting-домен в браузере показывает сайт, а не 404, и при этом боты на том
// же домене продолжают работать: их пути разбирает tgapi.ParsePath.
type sharedSiteFallthrough struct {
	botapi http.Handler
	site   http.Handler
}

func (h sharedSiteFallthrough) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if _, err := tgapi.ParsePath(r.URL.EscapedPath()); err == nil {
		h.botapi.ServeHTTP(w, r)
		return
	}
	h.site.ServeHTTP(w, r)
}

// proxyWithMTProtoSite оборачивает обработчик Bot API сайтом-прикрытием, когда
// mtproto работает на shared-листенере и включены site_dir или web_proxy.
func (s *Server) proxyWithMTProtoSite(h http.Handler) http.Handler {
	if s.mt == nil || !s.mt.sharedSite {
		return h
	}
	return sharedSiteFallthrough{botapi: h, site: s.mt.site}
}

// siteWithBridge отдаёт bridge-страницу и API WEB-прокси, а прочее — сайту.
type siteWithBridge struct {
	web      *webproxy.Handler
	fallback http.Handler
}

func (h siteWithBridge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.web.Serve(w, r) {
		return
	}
	h.fallback.ServeHTTP(w, r)
}

// bridgeSecrets отдаёт действующие секреты FakeTLS (ee || ключ || домен): имя
// (метка метрик и лимит по секрету) и байты, по которым проверяется capability
// bridge-страницы.
func (s *Server) bridgeSecrets(kek *pki.KEK, domain string) func(context.Context) []webproxy.Secret {
	return func(ctx context.Context) []webproxy.Secret {
		rows, _, err := s.st.MTProtoSecrets().ListActive(ctx, time.Now())
		if err != nil {
			s.logger.Warn("mtproto: список секретов для bridge-страницы", "err", redact.Error(err))
			return nil
		}
		out := make([]webproxy.Secret, 0, len(rows))
		for _, row := range rows {
			aad := "mtproto/" + strconv.FormatInt(row.ID, 10)
			raw, err := kek.Open(row.SecretEnc, []byte(aad))
			if err != nil || len(raw) != 16 {
				continue
			}
			var key [16]byte
			copy(key[:], raw)
			clear(raw)
			out = append(out, webproxy.Secret{Name: row.Name, Bytes: webproxy.FakeTLSSecret(key, domain)})
		}
		return out
	}
}

// startMTProto оборачивает листенеры в mux и создаёт Manager. shared: оборачивается
// proxyLn (его же и возвращает вызывающему); dedicated: оборачивается
// s.opts.MTProtoListener. Каждый dedicated-листенер (основной и дополнительные
// порты) получает свой TLS-сервер заглушки в rt.extras.
func (s *Server) startMTProto(cfg *config.ServerConfig, proxyLn net.Listener) (net.Listener, *mtRuntime, error) {
	mc := cfg.MTProto
	inner := proxyLn
	if !mc.Shared() {
		inner = s.opts.MTProtoListener
		if inner == nil {
			return nil, nil, errors.New("app: mtproto dedicated listener is not provided")
		}
	}
	hooks := mux.Hooks{
		Banned:        func(ip netip.Addr) bool { return s.bans != nil && s.bans.Banned(ip) },
		OnReject:      s.onMTProtoReject,
		OnFallthrough: s.mt.mobs.Fallthrough,
	}
	opts := s.muxOptions(mc)
	ml, err := mux.New(inner, s.mt, hooks, opts)
	if err != nil {
		return nil, nil, fmt.Errorf("app: mtproto mux: %w", err)
	}
	s.mt.mux.Store(ml)
	s.warnFDBudget(mc)
	rt := &mtRuntime{muxes: []*mux.Listener{ml}, web: s.mt.web}
	if !mc.Shared() {
		rt.extras = append(rt.extras, newHTTPServer(s.mt.site, s.ingTLS, s.logger))
		rt.extraLn = append(rt.extraLn, ml)
	}
	// Дополнительные порты работают как dedicated: те же секреты и сертификат
	// входа, fallthrough — сайт-прикрытие (site_dir) или 404.
	for i, ln := range s.opts.MTProtoExtraListeners {
		if ln == nil {
			continue
		}
		xl, xerr := mux.New(ln, labeledRouter{m: s.mt, label: "dedicated"}, hooks, opts)
		if xerr != nil {
			_ = ln.Close()
			for _, m := range rt.muxes {
				_ = m.Close()
			}
			return nil, nil, fmt.Errorf("app: mtproto extra listener %d: %w", i, xerr)
		}
		rt.muxes = append(rt.muxes, xl)
		rt.extras = append(rt.extras, newHTTPServer(s.mt.site, s.ingTLS, s.logger))
		rt.extraLn = append(rt.extraLn, xl)
	}
	kek := s.mt.kek
	mgr, err := mtproto.New(mtproto.Options{
		Secrets: s.st.MTProtoSecrets(),
		Open:    func(sealed []byte, aad string) ([]byte, error) { return kek.Open(sealed, []byte(aad)) },
		Network: s.mt.network, FrontingAddr: ml.FrontingAddr(),
		Available: s.mt.available.Load,
		OnReplay:  s.onMTProtoReplay,
		Observer:  mtproto.MultiObserver(s.mt.mobs, s.mt.journal),
		Trace:     s.mt.trace,
		Logger:    s.logger, Config: mc,
	})
	if err != nil {
		for _, m := range rt.muxes {
			_ = m.Close()
		}
		return nil, nil, fmt.Errorf("app: mtproto manager: %w", err)
	}
	s.mt.mgr.Store(mgr)
	rt.mgr = mgr
	all := append([]*mux.Listener(nil), rt.muxes...)
	s.mt.muxes.Store(&all)
	if mc.Shared() {
		return ml, rt, nil
	}
	return proxyLn, rt, nil
}

// stop останавливает Manager (рвёт MTProto-соединения) не дольше ctx. Вызывается
// до Shutdown HTTP-серверов: mux.Close ждёт обработчики MTProto-соединений.
// После вызова Route() == nil, новые клиенты уходят в fallthrough.
func (rt *mtRuntime) stop(ctx context.Context, logger *slog.Logger) {
	if rt.web != nil {
		rt.web.Close()
	}
	done := make(chan struct{})
	go func() { _ = rt.mgr.Close(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		logger.Warn("mtproto: manager close incomplete")
	}
}
