package webproxy

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"time"
)

// bootstrapTTL — время жизни bootstrap-токена bridge-страницы.
const bootstrapTTL = 2 * time.Minute

var (
	// ErrToken — токен не разобран, подпись не сошлась или сессия принадлежит
	// секрету, которого больше нет.
	ErrToken = errors.New("webproxy: некорректный токен")
	// ErrTokenExpired — bootstrap-токен просрочен.
	ErrTokenExpired = errors.New("webproxy: токен просрочен")
)

// tokenIssuer выпускает и проверяет недолговечные bootstrap-токены. Ключ живёт
// в памяти процесса: после рестарта страницу надо перезагрузить, живые сессии
// всё равно теряются.
//
// Токен привязан к имени секрета, открывшего bridge-страницу: без этого
// создание сессии не знало бы, какому секрету её считать (лимит по секрету и
// метка метрик). Имя секрета — не секрет, в подписи оно нужно лишь для связки.
type tokenIssuer struct {
	key [32]byte
	now func() time.Time
}

func newTokenIssuer(now func() time.Time) (*tokenIssuer, error) {
	t := &tokenIssuer{now: now}
	if _, err := rand.Read(t.key[:]); err != nil {
		return nil, err
	}
	return t, nil
}

// Issue выпускает bootstrap-токен для секрета secret.
func (t *tokenIssuer) Issue(secret string) (string, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	exp := uint32(t.now().Add(bootstrapTTL).Unix()) // #nosec G115 -- время в пределах 2106 года
	raw := make([]byte, 32)
	copy(raw[:16], nonce[:])
	binary.BigEndian.PutUint32(raw[16:20], exp)
	mac := t.mac(secret, raw[:20])
	copy(raw[20:], mac[:12])
	return encodeToken(raw), nil
}

// Verify проверяет подпись и срок bootstrap-токена и возвращает имя секрета,
// к которому он привязан. names — действующие секреты: перебор дешёвый и
// constant-time, отозванный секрет перестаёт приниматься сразу.
func (t *tokenIssuer) Verify(token string, names []string) (string, error) {
	raw, err := decodeToken(token)
	if err != nil || len(raw) != 32 {
		return "", ErrToken
	}
	exp := time.Unix(int64(binary.BigEndian.Uint32(raw[16:20])), 0)
	if !t.now().Before(exp) {
		return "", ErrTokenExpired
	}
	found := ""
	for _, name := range names {
		mac := t.mac(name, raw[:20])
		if subtle.ConstantTimeCompare(mac[:12], raw[20:]) == 1 {
			found = name
		}
	}
	if found == "" {
		return "", ErrToken
	}
	return found, nil
}

func (t *tokenIssuer) mac(secret string, data []byte) [32]byte {
	m := hmac.New(sha256.New, t.key[:])
	m.Write([]byte("tgproxy-web-bootstrap-v1\x00bootstrap\x00" + secret))
	m.Write(data)
	var out [32]byte
	copy(out[:], m.Sum(nil))
	return out
}

func decodeToken(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(s)
}

func newSessionToken() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return encodeToken(raw[:]), nil
}
