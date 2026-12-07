package webproxy

import (
	"strings"
	"testing"
)

// Порт листенера попадает в origin bridge-страницы и в CSP: с портом 443
// адреса остаются прежними, иначе страница ушла бы на порт прокси Bot API.
func TestRenderPagePort(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		carrier string
		port    int
		host    string
		csp     string
	}{
		{"443 опускается", CarrierHTTPS, 443, "var HOST = 'proxy.example.com';", ""},
		{"нестандартный порт в origin", CarrierHTTPS, 8443, "var HOST = 'proxy.example.com:8443';", ""},
		{"websocket с портом в CSP", CarrierWebSocket, 8443, "var HOST = 'proxy.example.com:8443';", "wss://proxy.example.com:8443"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			page, err := renderPage(pageConfig{
				Host:       hostPort("proxy.example.com", c.port),
				Carrier:    c.carrier,
				Bootstrap:  "boot",
				BatchBytes: CarrierBatchBytes,
			})
			if err != nil {
				t.Fatalf("renderPage: %v", err)
			}
			if !strings.Contains(string(page.Body), c.host) {
				t.Fatalf("в странице нет %q", c.host)
			}
			if c.csp != "" && !strings.Contains(page.CSP, c.csp) {
				t.Fatalf("в CSP нет %q: %s", c.csp, page.CSP)
			}
			if c.port == 443 && strings.Contains(page.CSP, "wss://") {
				t.Fatalf("CSP https-режима ссылается на wss://: %s", page.CSP)
			}
		})
	}
}
