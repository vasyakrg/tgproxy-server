package webproxy

import (
	"bufio"
	// #nosec G505 -- RFC 6455 фиксирует SHA-1 в Sec-WebSocket-Accept; это не криптография.
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// wsGUID — константа RFC 6455 для Sec-WebSocket-Accept.
const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// Коды операций WebSocket (RFC 6455).
const (
	wsContinuation byte = 0x0
	wsText         byte = 0x1
	wsBinary       byte = 0x2
	wsClose        byte = 0x8
	wsPing         byte = 0x9
	wsPong         byte = 0xA
)

// Коды закрытия, которые релею разрешено отправлять.
const (
	wsCloseNormal      = 1000
	wsCloseGoingAway   = 1001
	wsCloseProtocol    = 1002
	wsCloseUnsupported = 1003
	wsClosePolicy      = 1008
	wsCloseTooBig      = 1009
)

// wsIdleTimeout — предел молчания сокета: два периода простоя long-poll
// (PROTOCOL.md, «Multiplexed WebSocket»).
const wsIdleTimeout = 2 * maxPollWait

// wsWriteTimeout — запись одного сообщения WebSocket.
const wsWriteTimeout = 30 * time.Second

var (
	errWSHandshake = errors.New("webproxy: некорректный WebSocket handshake")
	errWSFrame     = errors.New("webproxy: некорректный кадр WebSocket")
	errWSMask      = errors.New("webproxy: кадр клиента обязан быть маскированным")
	errWSControl   = errors.New("webproxy: некорректный управляющий кадр WebSocket")
	errWSTooBig    = errors.New("webproxy: сообщение WebSocket больше лимита")
	errWSText      = errors.New("webproxy: текстовые сообщения WebSocket не поддерживаются")
	errWSClosed    = errors.New("webproxy: соединение WebSocket закрыто")
)

// wsAcceptKey вычисляет значение Sec-WebSocket-Accept.
func wsAcceptKey(key string) string {
	h := sha1.New() // #nosec G401 -- RFC 6455 требует SHA-1 в handshake, не для секретов
	h.Write([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// headerHasToken сообщает, что в заголовке есть нужный токен (без учёта регистра).
func headerHasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

// checkUpgrade проверяет обязательные заголовки handshake и возвращает ключ.
func checkUpgrade(r *http.Request) (string, error) {
	if r.Method != http.MethodGet || r.ProtoMajor != 1 {
		return "", errWSHandshake
	}
	if !headerHasToken(r.Header, "Connection", "upgrade") ||
		!headerHasToken(r.Header, "Upgrade", "websocket") {
		return "", errWSHandshake
	}
	if v := r.Header.Get("Sec-WebSocket-Version"); v != "13" {
		return "", errWSHandshake
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(raw) != 16 {
		return "", errWSHandshake
	}
	return key, nil
}

// wsConn — серверная сторона соединения WebSocket: один читатель, записи
// сериализуются мьютексом.
type wsConn struct {
	conn net.Conn
	r    *bufio.Reader
	mu   sync.Mutex
	once sync.Once
}

// upgradeWS переводит HTTP-запрос в WebSocket и возвращает соединение.
// protocol эхом уходит в Sec-WebSocket-Protocol (PROTOCOL.md требует точного
// совпадения с предложенным клиентом).
func upgradeWS(w http.ResponseWriter, r *http.Request, protocol string) (*wsConn, error) {
	key, err := checkUpgrade(r)
	if err != nil {
		return nil, err
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, errWSHandshake
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	_ = conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + wsAcceptKey(key) + "\r\n" +
		"Sec-WebSocket-Protocol: " + protocol + "\r\n\r\n"
	if _, err := rw.WriteString(resp); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := rw.Flush(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetReadDeadline(time.Now().Add(wsIdleTimeout))
	return &wsConn{conn: conn, r: rw.Reader}, nil
}

// Close закрывает соединение без прощального кадра.
func (c *wsConn) Close() error {
	var err error
	c.once.Do(func() { err = c.conn.Close() })
	return err
}

// closeWith отправляет кадр закрытия и закрывает соединение.
func (c *wsConn) closeWith(code uint16) {
	c.once.Do(func() {
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], code)
		_ = c.conn.SetWriteDeadline(time.Now().Add(time.Second))
		c.mu.Lock()
		_ = c.writeFrameLocked(wsClose, b[:])
		c.mu.Unlock()
		_ = c.conn.Close()
	})
}

// writeFrame отправляет одно сообщение (FIN) без фрагментации.
func (c *wsConn) writeFrame(op byte, payload []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.writeFrameLocked(op, payload)
}

func (c *wsConn) writeFrameLocked(op byte, payload []byte) error {
	head := make([]byte, 0, 10)
	head = append(head, 0x80|op)
	switch n := len(payload); {
	case n < 126:
		head = append(head, byte(n)) // #nosec G115 -- n < 126
	case n <= 0xffff:
		head = append(head, 126, byte(n>>8), byte(n)) // #nosec G115 -- n ≤ 0xffff
	default:
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(n))
		head = append(head, 127)
		head = append(head, b[:]...)
	}
	_ = c.conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
	bufs := net.Buffers{head, payload}
	if _, err := bufs.WriteTo(c.conn); err != nil {
		return err
	}
	return nil
}

// readMessage читает одно сообщение целиком, отвечая на ping и пропуская pong.
// Возвращает opcode сообщения (только binary/text) и его payload.
func (c *wsConn) readMessage(limit int) (byte, []byte, error) {
	var (
		msgOp byte
		msg   []byte
		frag  bool
	)
	for {
		fin, op, payload, err := c.readFrame(limit)
		if err != nil {
			return 0, nil, err
		}
		switch op {
		case wsPing:
			if err := c.writeFrame(wsPong, payload); err != nil {
				return 0, nil, err
			}
		case wsPong:
			continue
		case wsClose:
			c.closeWith(wsCloseNormal)
			return 0, nil, errWSClosed
		case wsText:
			return 0, nil, errWSText
		case wsBinary:
			if frag {
				return 0, nil, errWSFrame
			}
			if fin {
				return wsBinary, payload, nil
			}
			msgOp, msg, frag = wsBinary, payload, true
		case wsContinuation:
			if !frag {
				return 0, nil, errWSFrame
			}
			if len(msg)+len(payload) > limit {
				return 0, nil, errWSTooBig
			}
			msg = append(msg, payload...)
			if fin {
				return msgOp, msg, nil
			}
		default:
			return 0, nil, errWSFrame
		}
	}
}

// readFrame разбирает один кадр RFC 6455 и снимает маску.
func (c *wsConn) readFrame(limit int) (bool, byte, []byte, error) {
	var head [2]byte
	if _, err := io.ReadFull(c.r, head[:]); err != nil {
		return false, 0, nil, err
	}
	fin := head[0]&0x80 != 0
	if head[0]&0x70 != 0 {
		return false, 0, nil, errWSFrame
	}
	op := head[0] & 0x0f
	if head[1]&0x80 == 0 {
		return false, 0, nil, errWSMask
	}
	length := uint64(head[1] & 0x7f)
	switch length {
	case 126:
		var b [2]byte
		if _, err := io.ReadFull(c.r, b[:]); err != nil {
			return false, 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err := io.ReadFull(c.r, b[:]); err != nil {
			return false, 0, nil, err
		}
		length = binary.BigEndian.Uint64(b[:])
		if length>>63 != 0 {
			return false, 0, nil, errWSFrame
		}
	}
	if op >= wsClose && (!fin || length > 125) {
		return false, 0, nil, errWSControl
	}
	if limit <= 0 || limit > MaxPayload {
		limit = MaxPayload
	}
	if length > uint64(limit) { // #nosec G115 -- limit проверен на положительность выше
		return false, 0, nil, errWSTooBig
	}
	var mask [4]byte
	if _, err := io.ReadFull(c.r, mask[:]); err != nil {
		return false, 0, nil, err
	}
	payload := make([]byte, int(length)) // #nosec G115 -- length ≤ limit проверено выше
	if _, err := io.ReadFull(c.r, payload); err != nil {
		return false, 0, nil, err
	}
	for i := range payload {
		payload[i] ^= mask[i&3]
	}
	_ = c.conn.SetReadDeadline(time.Now().Add(wsIdleTimeout))
	return fin, op, payload, nil
}

// Подпротоколы переноса (PROTOCOL.md, «Multiplexed WebSocket» и
// «Stream-aware WebSocket lanes»).
const (
	wsProtoMux  = "tproxy-v1."
	wsProtoLane = "tproxy-lane-v1."
)

// parseWSProtocol выбирает подпротокол из предложенных клиентом: ровно один
// известный вариант, он же уходит обратно в ответе.
func parseWSProtocol(r *http.Request) (proto, carrier, token string, lane uint32, err error) {
	for _, raw := range r.Header.Values("Sec-WebSocket-Protocol") {
		for _, part := range strings.Split(raw, ",") {
			p := strings.TrimSpace(part)
			if rest, ok := strings.CutPrefix(p, wsProtoMux); ok && validTokenShape(rest) {
				return p, CarrierWebSocket, rest, 0, nil
			}
			rest, ok := strings.CutPrefix(p, wsProtoLane)
			if !ok {
				continue
			}
			tok, idRaw, ok := strings.Cut(rest, ".")
			if !ok || !validTokenShape(tok) {
				continue
			}
			n, perr := strconv.ParseUint(idRaw, 10, 32)
			if perr != nil || n == 0 || n > MaxStreamID || strconv.FormatUint(n, 10) != idRaw {
				continue
			}
			return p, CarrierWebSocketLanes, tok, uint32(n), nil // #nosec G115 -- n ≤ MaxStreamID
		}
	}
	return "", "", "", 0, errWSHandshake
}

// validTokenShape проверяет форму токена: 43 символа канонического base64url.
func validTokenShape(s string) bool {
	if len(s) != 43 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil && len(raw) == 32
}
