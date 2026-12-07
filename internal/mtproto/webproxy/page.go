package webproxy

import (
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
)

// pageConfig — параметры рендера bridge-страницы.
type pageConfig struct {
	Host       string
	Carrier    string
	Bootstrap  string
	BatchBytes int
}

// Page — готовая страница и её CSP.
type Page struct {
	Body []byte
	CSP  string
}

//go:embed bridge.js
var bridgeScript string

// bridgeWSScript подключается только в WebSocket-режимах: в https-режимах
// страница не должна содержать ни wss://, ни конструктора WebSocket.
//
//go:embed bridge_ws.js
var bridgeWSScript string

// bridgeDocument — HTML-обёртка страницы. Скрипт инлайновый: CSP запрещает
// любые внешние загрузки.
const bridgeDocument = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Connection</title>
</head>
<body>
<script nonce="__NONCE__">
__SCRIPT__
</script>
</body>
</html>
`

// permissionsPolicy — запрет всех браузерных возможностей, кроме нужных
// странице (PROTOCOL.md, «Hardened WebView execution profile»).
const permissionsPolicy = "accelerometer=(), autoplay=(), camera=(), clipboard-read=(), clipboard-write=(), display-capture=(), encrypted-media=(), fullscreen=(), geolocation=(), gyroscope=(), hid=(), idle-detection=(), magnetometer=(), microphone=(), midi=(), payment=(), picture-in-picture=(), publickey-credentials-create=(), publickey-credentials-get=(), screen-wake-lock=(), serial=(), usb=(), web-share=(), xr-spatial-tracking=()"

// renderPage собирает страницу: подставляет одноразовый nonce, bootstrap-токен,
// домен и режим переноса.
func renderPage(cfg pageConfig) (Page, error) {
	if cfg.Host == "" || cfg.Bootstrap == "" || !ValidCarrier(cfg.Carrier) {
		return Page{}, errors.New("webproxy: некорректные параметры bridge-страницы")
	}
	if cfg.BatchBytes <= 0 || cfg.BatchBytes > CarrierBatchBytes {
		return Page{}, errors.New("webproxy: размер пакета переноса вне диапазона")
	}
	var raw [18]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return Page{}, err
	}
	nonce := base64.RawURLEncoding.EncodeToString(raw[:])

	extension := ""
	if WSCarrier(cfg.Carrier) {
		extension = bridgeWSScript
	}
	script := strings.ReplaceAll(bridgeScript, "__WS_EXTENSION__", extension)
	for _, repl := range []struct{ key, value string }{
		{"__HOST__", cfg.Host},
		{"__BOOTSTRAP__", cfg.Bootstrap},
		{"__CARRIER__", cfg.Carrier},
		{"__BATCH__", strconv.Itoa(cfg.BatchBytes)},
	} {
		if strings.Contains(repl.value, "'") {
			return Page{}, errors.New("webproxy: подстановка с кавычкой")
		}
		script = strings.ReplaceAll(script, repl.key, repl.value)
	}
	if strings.Contains(script, "__HOST__") || strings.Contains(script, "__BOOTSTRAP__") ||
		strings.Contains(script, "__CARRIER__") || strings.Contains(script, "__BATCH__") ||
		strings.Contains(script, "__WS_EXTENSION__") {
		return Page{}, errors.New("webproxy: подстановка в bridge-страницу не удалась")
	}
	body := strings.ReplaceAll(bridgeDocument, "__NONCE__", nonce)
	body = strings.ReplaceAll(body, "__SCRIPT__", script)
	// WebSocket-режимы требуют отдельного источника: wss:// — другой scheme,
	// чем https://, и 'self' его не покрывает (PROTOCOL.md, «Hardened WebView
	// execution profile»).
	connect := "connect-src 'self'"
	if WSCarrier(cfg.Carrier) {
		connect = "connect-src 'self' wss://" + cfg.Host
	}
	csp := strings.Join([]string{
		"default-src 'none'",
		"base-uri 'none'",
		"child-src 'none'",
		connect,
		"font-src 'none'",
		"form-action 'none'",
		"frame-ancestors http://127.0.0.1:*",
		"frame-src 'none'",
		"img-src 'none'",
		"manifest-src 'none'",
		"media-src 'none'",
		"object-src 'none'",
		"script-src 'nonce-" + nonce + "'",
		"style-src 'none'",
		"worker-src 'none'",
		"sandbox allow-same-origin allow-scripts",
	}, "; ")
	return Page{Body: []byte(body), CSP: csp}, nil
}
