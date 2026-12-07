package webproxy

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/websocket"
)

func TestWSAcceptKey(t *testing.T) {
	// Вектор из RFC 6455, §1.3.
	if got := wsAcceptKey("dGhlIHNhbXBsZSBub25jZQ=="); got != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Fatalf("accept=%q", got)
	}
}

// clientFrame собирает кадр так, как его шлёт браузер (с маской).
func clientFrame(fin bool, op byte, payload []byte, masked bool) []byte {
	var head []byte
	b0 := op
	if fin {
		b0 |= 0x80
	}
	head = append(head, b0)
	var maskBit byte
	if masked {
		maskBit = 0x80
	}
	switch n := len(payload); {
	case n < 126:
		head = append(head, maskBit|byte(n))
	case n <= 0xffff:
		head = append(head, maskBit|126, byte(n>>8), byte(n))
	default:
		head = append(head, maskBit|127, 0, 0, 0, 0, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	if !masked {
		return append(head, payload...)
	}
	mask := [4]byte{0x11, 0x22, 0x33, 0x44}
	head = append(head, mask[:]...)
	out := make([]byte, len(payload))
	for i := range payload {
		out[i] = payload[i] ^ mask[i&3]
	}
	return append(head, out...)
}

func TestWSFrameRead(t *testing.T) {
	cases := []struct {
		name    string
		frame   []byte
		payload string
		err     error
	}{
		{"binary с маской", clientFrame(true, wsBinary, []byte("ping"), true), "ping", nil},
		{"длинный payload", clientFrame(true, wsBinary, bytes.Repeat([]byte("x"), 300), true), strings.Repeat("x", 300), nil},
		{"без маски", clientFrame(true, wsBinary, []byte("x"), false), "", errWSMask},
		{"текст", clientFrame(true, wsText, []byte("x"), true), "", errWSText},
		{"фрагмент без начала", clientFrame(true, wsContinuation, []byte("x"), true), "", errWSFrame},
		{"RSV", []byte{0xC2, 0x80, 0, 0, 0, 0}, "", errWSFrame},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			server, client := net.Pipe()
			defer func() { _ = server.Close(); _ = client.Close() }()
			conn := &wsConn{conn: server, r: bufio.NewReader(server)}
			go func() {
				_, _ = client.Write(c.frame)
			}()
			op, payload, err := conn.readMessage(CarrierBatchBytes)
			if c.err != nil {
				if err == nil {
					t.Fatalf("ожидали %v, получили %q", c.err, payload)
				}
				return
			}
			if err != nil {
				t.Fatalf("readMessage: %v", err)
			}
			if op != wsBinary || string(payload) != c.payload {
				t.Fatalf("op=%#x payload=%q", op, payload)
			}
		})
	}
}

func TestWSFragmentReassembly(t *testing.T) {
	server, client := net.Pipe()
	defer func() { _ = server.Close(); _ = client.Close() }()
	conn := &wsConn{conn: server, r: bufio.NewReader(server)}
	go func() {
		_, _ = client.Write(clientFrame(false, wsBinary, []byte("ab"), true))
		_, _ = client.Write(clientFrame(true, wsContinuation, []byte("cd"), true))
	}()
	op, payload, err := conn.readMessage(CarrierBatchBytes)
	if err != nil || op != wsBinary || string(payload) != "abcd" {
		t.Fatalf("op=%#x payload=%q err=%v", op, payload, err)
	}
}

func TestWSMessageTooBig(t *testing.T) {
	server, client := net.Pipe()
	defer func() { _ = server.Close(); _ = client.Close() }()
	conn := &wsConn{conn: server, r: bufio.NewReader(server)}
	go func() {
		_, _ = client.Write(clientFrame(true, wsBinary, make([]byte, 64), true))
	}()
	if _, _, err := conn.readMessage(16); err != errWSTooBig {
		t.Fatalf("err=%v", err)
	}
}

func TestWSPingAnsweredWithPong(t *testing.T) {
	server, client := net.Pipe()
	defer func() { _ = server.Close(); _ = client.Close() }()
	conn := &wsConn{conn: server, r: bufio.NewReader(server)}
	type result struct {
		op      byte
		payload []byte
		err     error
	}
	done := make(chan result, 1)
	go func() {
		op, payload, err := conn.readMessage(CarrierBatchBytes)
		done <- result{op, payload, err}
	}()
	go func() { _, _ = client.Write(clientFrame(true, wsPing, []byte("p"), true)) }()

	// net.Pipe не буферизует: pong дочитываем, пока читатель ждёт следующий кадр.
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	head := make([]byte, 2)
	if _, err := io.ReadFull(client, head); err != nil {
		t.Fatalf("pong не пришёл: %v", err)
	}
	echo := make([]byte, 1)
	if _, err := io.ReadFull(client, echo); err != nil {
		t.Fatal(err)
	}
	if head[0] != 0x80|wsPong || head[1] != 1 || string(echo) != "p" {
		t.Fatalf("кадр %#x %#x %q", head[0], head[1], echo)
	}

	go func() { _, _ = client.Write(clientFrame(true, wsBinary, []byte("x"), true)) }()
	select {
	case r := <-done:
		if r.err != nil || r.op != wsBinary || string(r.payload) != "x" {
			t.Fatalf("op=%#x payload=%q err=%v", r.op, r.payload, r.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("сообщение не прочитано")
	}
}

func TestParseWSProtocol(t *testing.T) {
	token := strings.Repeat("A", 43)
	cases := []struct {
		name    string
		header  []string
		carrier string
		lane    uint32
		ok      bool
	}{
		{"мультиплекс", []string{"tproxy-v1." + token}, CarrierWebSocket, 0, true},
		{"lane", []string{"tproxy-lane-v1." + token + ".7"}, CarrierWebSocketLanes, 7, true},
		{"lane с нулём", []string{"tproxy-lane-v1." + token + ".0"}, "", 0, false},
		{"lane с ведущим нулём", []string{"tproxy-lane-v1." + token + ".07"}, "", 0, false},
		{"чужой протокол", []string{"chat"}, "", 0, false},
		{"короткий токен", []string{"tproxy-v1.abc"}, "", 0, false},
		{"второй вариант в списке", []string{"chat, tproxy-v1." + token}, CarrierWebSocket, 0, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/ws", nil)
			for _, v := range c.header {
				r.Header.Add("Sec-WebSocket-Protocol", v)
			}
			proto, carrier, _, lane, err := parseWSProtocol(r)
			if !c.ok {
				if err == nil {
					t.Fatalf("ожидали отказ, получили %q", proto)
				}
				return
			}
			if err != nil || carrier != c.carrier || lane != c.lane {
				t.Fatalf("proto=%q carrier=%q lane=%d err=%v", proto, carrier, lane, err)
			}
		})
	}
}

// ---- интеграционные тесты поверх настоящего TCP ----

func newWSServer(t *testing.T, f *fixture) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !f.h.Serve(w, r) {
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(func() {
		f.h.Close()
		srv.Close()
	})
	return srv
}

func dialWS(t *testing.T, srv *httptest.Server, proto string) *websocket.Conn {
	t.Helper()
	u := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v1/ws"
	c, err := websocket.Dial(u, proto, "https://"+testHost)
	if err != nil {
		t.Fatalf("dial %q: %v", proto, err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func writeBatch(t *testing.T, c *websocket.Conn, frames ...[]byte) {
	t.Helper()
	var body []byte
	for _, f := range frames {
		body = append(body, f...)
	}
	if err := websocket.Message.Send(c, body); err != nil {
		t.Fatalf("ws send: %v", err)
	}
}

func readBatch(t *testing.T, c *websocket.Conn) []Frame {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var msg []byte
	if err := websocket.Message.Receive(c, &msg); err != nil {
		t.Fatalf("ws recv: %v", err)
	}
	frames, err := ParseAll(msg, MaxPayload)
	if err != nil {
		t.Fatalf("кадры: %v", err)
	}
	return frames
}

func TestWebSocketMuxEcho(t *testing.T) {
	f := newFixture(t, CarrierWebSocket)
	srv := newWSServer(t, f)
	token := f.createSession()
	ws := dialWS(t, srv, "tproxy-v1."+token)

	writeBatch(t, ws, Encode(TypeOpen, 7, nil))
	backend := f.backend(time.Second)

	writeBatch(t, ws, Encode(TypeData, 7, []byte("ping")))
	got := make([]byte, 4)
	if _, err := io.ReadFull(backend, got); err != nil || string(got) != "ping" {
		t.Fatalf("бэкенд получил %q (%v)", got, err)
	}

	if _, err := backend.Write([]byte("pong")); err != nil {
		t.Fatal(err)
	}
	var data *Frame
	for range 5 {
		frames := readBatch(t, ws)
		if fr := findFrame(frames, TypeData, 7); fr != nil {
			data = fr
			break
		}
	}
	if data == nil || string(data.Payload) != "pong" {
		t.Fatal("DATA вниз не пришёл")
	}
	_ = backend.Close()
}

func TestWebSocketReusedStreamID(t *testing.T) {
	f := newFixture(t, CarrierWebSocket)
	srv := newWSServer(t, f)
	token := f.createSession()
	ws := dialWS(t, srv, "tproxy-v1."+token)

	writeBatch(t, ws, Encode(TypeOpen, 7, nil))
	backend := f.backend(time.Second)
	writeBatch(t, ws, Encode(TypeClose, 7, nil))
	_ = backend.Close()

	// Опоздавший DATA закрытого потока игнорируется, сессия жива.
	writeBatch(t, ws, Encode(TypeData, 7, []byte("late")))
	// Повторное OPEN того же id — CLOSE только этому потоку.
	writeBatch(t, ws, Encode(TypeOpen, 7, nil))

	closedSeen := false
	for range 6 {
		if findFrame(readBatch(t, ws), TypeClose, 7) != nil {
			closedSeen = true
			break
		}
	}
	if !closedSeen {
		t.Fatal("нет CLOSE для повторно использованного id")
	}

	writeBatch(t, ws, Encode(TypeOpen, 8, nil))
	second := f.backend(time.Second)
	writeBatch(t, ws, Encode(TypeData, 8, []byte("ok")))
	got := make([]byte, 2)
	if _, err := io.ReadFull(second, got); err != nil || string(got) != "ok" {
		t.Fatalf("новый поток не работает: %q %v", got, err)
	}
	_ = second.Close()
}

func TestWebSocketRejectsWrongSubprotocol(t *testing.T) {
	f := newFixture(t, CarrierWebSocket)
	srv := newWSServer(t, f)
	token := f.createSession()
	u := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v1/ws"
	for name, proto := range map[string]string{
		"чужой":        "tproxy-v1." + strings.Repeat("B", 43),
		"не тот режим": "tproxy-lane-v1." + token + ".1",
		"неизвестный":  "chat",
	} {
		t.Run(name, func(t *testing.T) {
			if c, err := websocket.Dial(u, proto, "https://"+testHost); err == nil {
				_ = c.Close()
				t.Fatal("соединение принято")
			}
		})
	}
}

func TestWebSocketSingleMuxSocket(t *testing.T) {
	f := newFixture(t, CarrierWebSocket)
	srv := newWSServer(t, f)
	token := f.createSession()
	dialWS(t, srv, "tproxy-v1."+token)
	u := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v1/ws"
	if c, err := websocket.Dial(u, "tproxy-v1."+token, "https://"+testHost); err == nil {
		_ = c.Close()
		t.Fatal("второй мультиплексирующий сокет принят")
	}
}

func TestWebSocketTextRejected(t *testing.T) {
	f := newFixture(t, CarrierWebSocket)
	srv := newWSServer(t, f)
	token := f.createSession()
	ws := dialWS(t, srv, "tproxy-v1."+token)
	if err := websocket.Message.Send(ws, "текст"); err != nil {
		t.Fatal(err)
	}
	_ = ws.SetReadDeadline(time.Now().Add(5 * time.Second))
	var msg []byte
	if err := websocket.Message.Receive(ws, &msg); err == nil {
		t.Fatal("текстовое сообщение принято")
	}
}

func TestWebSocketLanes(t *testing.T) {
	f := newFixture(t, CarrierWebSocketLanes)
	srv := newWSServer(t, f)
	token := f.createSession()
	ws := dialWS(t, srv, "tproxy-lane-v1."+token+".5")

	writeBatch(t, ws, Encode(TypeOpen, 5, nil))
	backend := f.backend(time.Second)

	writeBatch(t, ws, Encode(TypeData, 5, []byte("hi")))
	got := make([]byte, 2)
	if _, err := io.ReadFull(backend, got); err != nil || string(got) != "hi" {
		t.Fatalf("бэкенд получил %q (%v)", got, err)
	}
	if _, err := backend.Write([]byte("yo")); err != nil {
		t.Fatal(err)
	}
	var data *Frame
	for range 5 {
		frames := readBatch(t, ws)
		if fr := findFrame(frames, TypeData, 5); fr != nil {
			data = fr
			break
		}
	}
	if data == nil || string(data.Payload) != "yo" {
		t.Fatal("DATA вниз не пришёл")
	}

	// Второй сокет на тот же поток отвергается до upgrade.
	u := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v1/ws"
	if c, err := websocket.Dial(u, "tproxy-lane-v1."+token+".5", "https://"+testHost); err == nil {
		_ = c.Close()
		t.Fatal("второй сокет потока принят")
	}
	_ = backend.Close()
}

func TestWebSocketLanesRejectsCrossLane(t *testing.T) {
	f := newFixture(t, CarrierWebSocketLanes)
	srv := newWSServer(t, f)
	token := f.createSession()
	ws := dialWS(t, srv, "tproxy-lane-v1."+token+".5")
	writeBatch(t, ws, Encode(TypeOpen, 5, nil))
	_ = f.backend(time.Second)

	writeBatch(t, ws, Encode(TypeData, 6, []byte("x")))
	_ = ws.SetReadDeadline(time.Now().Add(5 * time.Second))
	var msg []byte
	if err := websocket.Message.Receive(ws, &msg); err == nil {
		t.Fatal("кадр чужого потока принят")
	}
}

func TestWebSocketLanesFirstMessageMustOpen(t *testing.T) {
	f := newFixture(t, CarrierWebSocketLanes)
	srv := newWSServer(t, f)
	token := f.createSession()
	ws := dialWS(t, srv, "tproxy-lane-v1."+token+".5")
	writeBatch(t, ws, Encode(TypeData, 5, []byte("x")))
	_ = ws.SetReadDeadline(time.Now().Add(5 * time.Second))
	var msg []byte
	if err := websocket.Message.Receive(ws, &msg); err == nil {
		t.Fatal("DATA до OPEN принят")
	}
}

func TestWebSocketRejectsHTTPEndpoints(t *testing.T) {
	for _, carrier := range []string{CarrierWebSocket, CarrierWebSocketLanes} {
		t.Run(carrier, func(t *testing.T) {
			f := newFixture(t, carrier)
			token := f.createSession()
			if rec := f.up(token, 1, []Frame{{Type: TypeOpen, StreamID: 1}}, nil); rec.Code != http.StatusNotFound {
				t.Fatalf("up: %d", rec.Code)
			}
			if rec := f.down(token, 0, nil); rec.Code != http.StatusNotFound {
				t.Fatalf("down: %d", rec.Code)
			}
		})
	}
}

func TestWSRejectedInHTTPSCarrier(t *testing.T) {
	f := newFixture(t, CarrierHTTPS)
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/ws", nil)
	req.Header.Set("Sec-WebSocket-Protocol", "tproxy-v1."+strings.Repeat("A", 43))
	rec := httptest.NewRecorder()
	if !f.h.Serve(rec, req) {
		t.Fatal("запрос ушёл публичному сайту")
	}
	if rec.Code != http.StatusNotFound {
		t.Fatalf("%d", rec.Code)
	}
}

func TestBridgePageWS(t *testing.T) {
	f := newFixture(t, CarrierWebSocket)
	body := f.do(http.MethodGet, "/?bridge="+Capability(f.secret, testHost), nil, nil)
	if !strings.Contains(body.Body.String(), "wss://' + HOST") || !strings.Contains(body.Body.String(), "new WebSocket") {
		t.Fatal("страница без WebSocket-переноса")
	}
	if !strings.Contains(body.Header().Get("Content-Security-Policy"), "wss://"+testHost) {
		t.Fatalf("CSP: %q", body.Header().Get("Content-Security-Policy"))
	}
}
