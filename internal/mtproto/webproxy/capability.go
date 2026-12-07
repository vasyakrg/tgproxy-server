package webproxy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"strconv"
)

// bridgeContext — замороженная метка разделения домена v1 (PROTOCOL.md).
const bridgeContext = "tdesktop-web-proxy-bridge-v1\n"

// Capability вычисляет значение параметра bridge для секрета MTProxy и хоста.
// secret — байты секрета в том виде, в каком их видит клиент (для FakeTLS это
// 0xee || 16 байт ключа || домен фронта). Возвращает 43 символа base64url без
// padding.
func Capability(secret []byte, host string) string {
	if len(secret) == 0 || host == "" {
		return ""
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(bridgeContext + host))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// BridgeURL собирает адрес bridge-страницы. port — порт входного
// dedicated-листенера MTProto: 443 опускается, любой другой попадает в адрес,
// иначе bridge-страница ушла бы на порт прокси Bot API.
func BridgeURL(host string, port int, capability string) string {
	return "https://" + hostPort(host, port) + "/?bridge=" + capability
}

// hostPort — домен с портом, если порт задан и не 443.
func hostPort(host string, port int) string {
	if port > 0 && port != 443 {
		return host + ":" + strconv.Itoa(port)
	}
	return host
}

// ValidCapability сообщает, что строка — канонический capability (43 символа
// base64url без padding).
func ValidCapability(s string) bool {
	if len(s) != 43 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil && len(raw) == sha256.Size
}

// Secret — действующий секрет MTProxy в контексте bridge-страницы: имя (метка
// метрик и ключ лимита по секрету) и байты, по которым выводится capability.
type Secret struct {
	Name  string
	Bytes []byte
}

// FakeTLSSecret собирает байты секрета FakeTLS так же, как их кодирует
// tg://proxy (ee || ключ || домен): именно эти байты видит клиент.
func FakeTLSSecret(key [16]byte, domain string) []byte {
	out := make([]byte, 0, 1+len(key)+len(domain))
	out = append(out, 0xee)
	out = append(out, key[:]...)
	out = append(out, domain...)
	return out
}

// encodeToken — 43-символьный токен из 32 байт.
func encodeToken(raw []byte) string {
	return base64.RawURLEncoding.EncodeToString(raw)
}
