package webproxy

import "time"

// Metrics — необязательный приёмник метрик WEB-прокси (реализуется
// *metrics.Server). В метки не попадают IP и байты секретов: только имя секрета
// (label secret) и направление.
type Metrics interface {
	// WebProxySession — попытка создать сессию: result ok|limit.
	WebProxySession(result string)
	// WebProxySessionClosed — длительность закрытой сессии.
	WebProxySessionClosed(d time.Duration)
	// WebProxyActiveSessions — изменение числа живых сессий (+1/-1).
	WebProxyActiveSessions(delta int)
	// WebProxySecretSessions — изменение числа сессий секрета secret.
	WebProxySecretSessions(secret string, delta int)
	// WebProxyStreams — изменение числа открытых логических потоков.
	WebProxyStreams(delta int)
	// WebProxyBytes — байты payload релея: in — клиент → Telegram, out — Telegram → клиент.
	WebProxyBytes(direction string, n int)
	// WebProxyReject — отказ запроса с причиной reason.
	WebProxyReject(reason string)
	// WebProxyThrottle — DATA отложен квотой полосы секрета (direction in|out).
	WebProxyThrottle(direction string)
	// WebProxyWSConns — изменение числа живых WebSocket-каналов.
	WebProxyWSConns(delta int)
}

// noMetrics — приёмник-заглушка, когда метрики не подключены.
type noMetrics struct{}

func (noMetrics) WebProxySession(string)              {}
func (noMetrics) WebProxySessionClosed(time.Duration) {}
func (noMetrics) WebProxyActiveSessions(int)          {}
func (noMetrics) WebProxySecretSessions(string, int)  {}
func (noMetrics) WebProxyStreams(int)                 {}
func (noMetrics) WebProxyBytes(string, int)           {}
func (noMetrics) WebProxyReject(string)               {}
func (noMetrics) WebProxyThrottle(string)             {}
func (noMetrics) WebProxyWSConns(int)                 {}
