package metrics

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// webproxyMetrics — серверные метрики WEB-прокси Telegram (docs/mtproto.md §13).
// В метки не попадают IP и байты секретов: только имя секрета (secret) и
// направление.
type webproxyMetrics struct {
	sessions    prometheus.Gauge
	created     *prometheus.CounterVec
	secretConns *prometheus.GaugeVec
	streams     prometheus.Gauge
	bytes       *prometheus.CounterVec
	rejects     *prometheus.CounterVec
	throttle    *prometheus.CounterVec
	wsConns     prometheus.Gauge
	sessionDur  prometheus.Histogram
}

var webProxySessionBuckets = []float64{5, 15, 60, 300, 900, 1800, 3600, 14400}

func newWebProxyMetrics(reg prometheus.Registerer) webproxyMetrics {
	c := func(name, help string, labels ...string) *prometheus.CounterVec {
		return prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: namespace, Name: name, Help: help}, labels)
	}
	m := webproxyMetrics{
		sessions: prometheus.NewGauge(prometheus.GaugeOpts{Namespace: namespace, Name: "webproxy_sessions",
			Help: "Active WEB-proxy bridge sessions."}),
		created: c("webproxy_sessions_total", "WEB-proxy session creations by result (ok|limit).", "result"),
		secretConns: prometheus.NewGaugeVec(prometheus.GaugeOpts{Namespace: namespace, Name: "webproxy_secret_sessions",
			Help: "Active WEB-proxy sessions per MTProto secret."}, []string{"secret"}),
		streams: prometheus.NewGauge(prometheus.GaugeOpts{Namespace: namespace, Name: "webproxy_streams",
			Help: "Active WEB-proxy logical streams (TCP connections to the local mux)."}),
		bytes: c("webproxy_bytes_total",
			"WEB-proxy relay payload bytes (direction: in = client to Telegram, out = Telegram to client).", "direction"),
		rejects: c("webproxy_rejections_total",
			"Rejected WEB-proxy requests by reason (capability|token|session_limit|ip_limit|secret_limit|rate_limit|ws_busy|endpoint|request).",
			"reason"),
		throttle: c("webproxy_throttle_total",
			"WEB-proxy DATA chunks delayed by the per-secret bandwidth quota (direction: in|out).", "direction"),
		wsConns: prometheus.NewGauge(prometheus.GaugeOpts{Namespace: namespace, Name: "webproxy_ws_conns",
			Help: "Active WEB-proxy WebSocket carriers (gateway and per-stream lanes)."}),
		sessionDur: prometheus.NewHistogram(prometheus.HistogramOpts{Namespace: namespace, Name: "webproxy_session_duration_seconds",
			Help: "Duration of finished WEB-proxy sessions.", Buckets: webProxySessionBuckets}),
	}
	reg.MustRegister(m.sessions, m.created, m.secretConns, m.streams, m.bytes, m.rejects, m.throttle, m.wsConns, m.sessionDur)
	return m
}

// WebProxySession — попытка создать сессию: result ok|limit.
func (s *Server) WebProxySession(result string) {
	if result != "ok" {
		result = "limit"
	}
	s.web.created.WithLabelValues(result).Inc()
}

// WebProxySessionClosed — длительность закрытой сессии.
func (s *Server) WebProxySessionClosed(d time.Duration) {
	if d < 0 {
		return
	}
	s.web.sessionDur.Observe(d.Seconds())
}

// WebProxyActiveSessions меняет число живых сессий на delta (+1/-1).
func (s *Server) WebProxyActiveSessions(delta int) {
	s.web.sessions.Add(float64(delta))
}

// WebProxySecretSessions меняет число сессий секрета secret на delta.
func (s *Server) WebProxySecretSessions(secret string, delta int) {
	s.web.secretConns.WithLabelValues(secret).Add(float64(delta))
}

// WebProxyStreams меняет число открытых логических потоков на delta.
func (s *Server) WebProxyStreams(delta int) { s.web.streams.Add(float64(delta)) }

// WebProxyBytes — байты payload релея; direction: in|out, n<=0 игнорируется.
func (s *Server) WebProxyBytes(direction string, n int) {
	if n <= 0 || (direction != "in" && direction != "out") {
		return
	}
	s.web.bytes.WithLabelValues(direction).Add(float64(n))
}

// WebProxyReject — отказ запроса с причиной reason; неизвестная причина
// схлопывается в "request", чтобы кардинальность не росла.
func (s *Server) WebProxyReject(reason string) {
	switch reason {
	case "capability", "token", "session_limit", "ip_limit", "secret_limit", "rate_limit", "ws_busy", "endpoint":
	default:
		reason = "request"
	}
	s.web.rejects.WithLabelValues(reason).Inc()
}

// WebProxyThrottle — DATA отложен квотой полосы секрета; direction: in|out,
// неизвестное направление игнорируется, чтобы кардинальность не росла.
func (s *Server) WebProxyThrottle(direction string) {
	if direction != "in" && direction != "out" {
		return
	}
	s.web.throttle.WithLabelValues(direction).Inc()
}

// WebProxyWSConns меняет число живых WebSocket-каналов на delta.
func (s *Server) WebProxyWSConns(delta int) { s.web.wsConns.Add(float64(delta)) }
