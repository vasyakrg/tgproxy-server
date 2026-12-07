package config

import (
	"strings"
	"testing"
)

const webProxyBase = `
listen:
  proxy: "127.0.0.1:8080"
  metrics: "127.0.0.1:9090"
tls:
  mode: files
  cert_file: /etc/tgproxy/tls/cert.pem
  key_file: /etc/tgproxy/tls/key.pem
pki:
  kek_file: /etc/tgproxy/kek
mtproto:
  enabled: true
  listen: "203.0.113.10:443"
  fronting_domain: tgproxy.example.com
`

func TestWebProxyValidation(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		ok   bool
		msg  string
	}{
		{"выключен", webProxyBase, true, ""},
		{"включён https", webProxyBase + "  web_proxy:\n    enabled: true\n", true, ""},
		{"включён lanes", webProxyBase + "  web_proxy:\n    enabled: true\n    carrier: https-lanes\n", true, ""},
		{"включён websocket", webProxyBase + "  web_proxy:\n    enabled: true\n    carrier: websocket\n", true, ""},
		{"включён websocket-lanes", webProxyBase + "  web_proxy:\n    enabled: true\n    carrier: websocket-lanes\n", true, ""},
		{"carrier по умолчанию", webProxyBase + "  web_proxy:\n    carrier: ''\n", true, ""},
		{"лимиты по умолчанию", webProxyBase + "  web_proxy:\n    enabled: true\n", true, ""},
		{"лимиты заданы", webProxyBase + "  web_proxy:\n    enabled: true\n    max_sessions: 64\n    max_sessions_per_ip: 4\n    max_sessions_per_secret: 16\n    session_rate_per_min: 5\n", true, ""},
		{"квота полосы задана", webProxyBase + "  web_proxy:\n    enabled: true\n    secret_rate_bps: 1048576\n    secret_burst_bytes: 2097152\n", true, ""},
		{"отрицательная квота", webProxyBase + "  web_proxy:\n    secret_rate_bps: -1\n", false, "web_proxy.secret_rate_bps"},
		{"квота сверх потолка", webProxyBase + "  web_proxy:\n    secret_burst_bytes: 2000000000\n", false, "web_proxy.secret_burst_bytes"},
		{"отрицательный лимит", webProxyBase + "  web_proxy:\n    max_sessions_per_ip: -1\n", false, "web_proxy.max_sessions_per_ip"},
		{"лимит сверх потолка", webProxyBase + "  web_proxy:\n    session_rate_per_min: 2000000\n", false, "web_proxy.session_rate_per_min"},
		{"выключенный mtproto", `
listen:
  proxy: "127.0.0.1:8080"
  metrics: "127.0.0.1:9090"
mtproto:
  listen: "203.0.113.10:443"
  web_proxy:
    enabled: true
`, false, "web_proxy.enabled"},
		{"неизвестный carrier", webProxyBase + "  web_proxy:\n    carrier: quic\n", false, "web_proxy.carrier"},
		{"shared", `
listen:
  proxy: "127.0.0.1:8080"
  metrics: "127.0.0.1:9090"
tls:
  mode: files
  cert_file: /etc/tgproxy/tls/cert.pem
  key_file: /etc/tgproxy/tls/key.pem
pki:
  kek_file: /etc/tgproxy/kek
mtproto:
  enabled: true
  listen: shared
  fronting_domain: tgproxy.example.com
  web_proxy:
    enabled: true
`, false, "web_proxy.enabled"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := parseServer(t, c.yaml)
			if c.ok {
				if err != nil {
					t.Fatalf("ожидали успех: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("ожидали ошибку")
			}
			if c.msg != "" && !strings.Contains(err.Error(), c.msg) {
				t.Fatalf("ошибка без %q: %v", c.msg, err)
			}
		})
	}
}
