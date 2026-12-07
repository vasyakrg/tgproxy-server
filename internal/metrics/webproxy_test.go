package metrics

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestServerWebProxyMetrics(t *testing.T) {
	_, s := NewServerRegistry()
	m := s.web

	s.WebProxySession("ok")
	s.WebProxySession("limit")
	s.WebProxySession("weird")
	cmp(t, m.created, `
# HELP tgp_webproxy_sessions_total WEB-proxy session creations by result (ok|limit).
# TYPE tgp_webproxy_sessions_total counter
tgp_webproxy_sessions_total{result="limit"} 2
tgp_webproxy_sessions_total{result="ok"} 1
`, "tgp_webproxy_sessions_total")

	s.WebProxyActiveSessions(1)
	s.WebProxyActiveSessions(1)
	s.WebProxyActiveSessions(-1)
	cmp(t, m.sessions, `
# HELP tgp_webproxy_sessions Active WEB-proxy bridge sessions.
# TYPE tgp_webproxy_sessions gauge
tgp_webproxy_sessions 1
`, "tgp_webproxy_sessions")

	s.WebProxySecretSessions("alice", 2)
	s.WebProxySecretSessions("alice", -1)
	cmp(t, m.secretConns, `
# HELP tgp_webproxy_secret_sessions Active WEB-proxy sessions per MTProto secret.
# TYPE tgp_webproxy_secret_sessions gauge
tgp_webproxy_secret_sessions{secret="alice"} 1
`, "tgp_webproxy_secret_sessions")

	s.WebProxyStreams(2)
	s.WebProxyStreams(-1)
	cmp(t, m.streams, `
# HELP tgp_webproxy_streams Active WEB-proxy logical streams (TCP connections to the local mux).
# TYPE tgp_webproxy_streams gauge
tgp_webproxy_streams 1
`, "tgp_webproxy_streams")

	s.WebProxyBytes("in", 10)
	s.WebProxyBytes("out", 4)
	s.WebProxyBytes("out", 0)
	s.WebProxyBytes("sideways", 100)
	cmp(t, m.bytes, `
# HELP tgp_webproxy_bytes_total WEB-proxy relay payload bytes (direction: in = client to Telegram, out = Telegram to client).
# TYPE tgp_webproxy_bytes_total counter
tgp_webproxy_bytes_total{direction="in"} 10
tgp_webproxy_bytes_total{direction="out"} 4
`, "tgp_webproxy_bytes_total")

	s.WebProxyReject("capability")
	s.WebProxyReject("session_limit")
	s.WebProxyReject("weird")
	cmp(t, m.rejects, `
# HELP tgp_webproxy_rejections_total Rejected WEB-proxy requests by reason (capability|token|session_limit|ip_limit|secret_limit|rate_limit|ws_busy|endpoint|request).
# TYPE tgp_webproxy_rejections_total counter
tgp_webproxy_rejections_total{reason="capability"} 1
tgp_webproxy_rejections_total{reason="request"} 1
tgp_webproxy_rejections_total{reason="session_limit"} 1
`, "tgp_webproxy_rejections_total")

	s.WebProxyThrottle("in")
	s.WebProxyThrottle("out")
	s.WebProxyThrottle("out")
	s.WebProxyThrottle("sideways")
	cmp(t, m.throttle, `
# HELP tgp_webproxy_throttle_total WEB-proxy DATA chunks delayed by the per-secret bandwidth quota (direction: in|out).
# TYPE tgp_webproxy_throttle_total counter
tgp_webproxy_throttle_total{direction="in"} 1
tgp_webproxy_throttle_total{direction="out"} 2
`, "tgp_webproxy_throttle_total")

	s.WebProxyWSConns(2)
	s.WebProxyWSConns(-1)
	cmp(t, m.wsConns, `
# HELP tgp_webproxy_ws_conns Active WEB-proxy WebSocket carriers (gateway and per-stream lanes).
# TYPE tgp_webproxy_ws_conns gauge
tgp_webproxy_ws_conns 1
`, "tgp_webproxy_ws_conns")

	s.WebProxySessionClosed(90 * time.Second)
	s.WebProxySessionClosed(-time.Second)
	cmp(t, m.sessionDur, `
# HELP tgp_webproxy_session_duration_seconds Duration of finished WEB-proxy sessions.
# TYPE tgp_webproxy_session_duration_seconds histogram
tgp_webproxy_session_duration_seconds_bucket{le="5"} 0
tgp_webproxy_session_duration_seconds_bucket{le="15"} 0
tgp_webproxy_session_duration_seconds_bucket{le="60"} 0
tgp_webproxy_session_duration_seconds_bucket{le="300"} 1
tgp_webproxy_session_duration_seconds_bucket{le="900"} 1
tgp_webproxy_session_duration_seconds_bucket{le="1800"} 1
tgp_webproxy_session_duration_seconds_bucket{le="3600"} 1
tgp_webproxy_session_duration_seconds_bucket{le="14400"} 1
tgp_webproxy_session_duration_seconds_bucket{le="+Inf"} 1
tgp_webproxy_session_duration_seconds_sum 90
tgp_webproxy_session_duration_seconds_count 1
`, "tgp_webproxy_session_duration_seconds")
}

// TestWebProxyNoSecretsInExposition: в метках серий только имена секретов, без
// IP и без байтов ключей (docs/mtproto.md §13).
func TestWebProxyNoSecretsInExposition(t *testing.T) {
	reg, s := NewServerRegistry()
	s.WebProxySession("ok")
	s.WebProxySecretSessions("alice", 1)
	s.WebProxyReject("capability")
	s.WebProxyStreams(1)
	s.WebProxyBytes("in", 1)
	s.WebProxyThrottle("out")

	ipRe := regexp.MustCompile(`\b\d{1,3}(\.\d{1,3}){3}\b|[0-9a-fA-F:]{2,}::[0-9a-fA-F:]*`)
	keyRe := regexp.MustCompile(`(?i)\bee[0-9a-f]{32,}|[0-9a-f]{32,}`)
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if !strings.Contains(mf.GetName(), "webproxy") {
			continue
		}
		for _, m := range mf.GetMetric() {
			for _, lp := range m.GetLabel() {
				if ipRe.MatchString(lp.GetValue()) || keyRe.MatchString(lp.GetValue()) {
					t.Errorf("%s{%s=%q}: IP или ключ в метке", mf.GetName(), lp.GetName(), lp.GetValue())
				}
			}
		}
	}
	if p, err := testutil.GatherAndLint(reg); err != nil || len(p) != 0 {
		t.Errorf("lint: err=%v problems=%v", err, p)
	}
}
