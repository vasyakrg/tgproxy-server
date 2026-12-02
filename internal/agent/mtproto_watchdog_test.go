package agent

import (
	"net/http"
	"testing"
	"time"

	"github.com/vasyakrg/tgproxy-server/internal/config"
)

// Клиент шлёт пинги, DC молчит: обычный idle_timeout не срабатывает (трафик
// есть), но dc_idle_timeout обязан закрыть стрим — иначе клиент «залипает».
func TestRelayClosesStalledDC(t *testing.T) {
	dc := newFakeDC(t, holdDC)
	e := newMTEnv(t, dc.addr, func(c *config.AgentConfig) {
		c.MTProto.DCIdleTimeout = 100 * time.Millisecond
	})
	rec := newFakeMTRec()
	e.agent.rec = rec
	s, code := openStream(t, e, "/_agent/mtproto/dc/2", nil)
	if code != http.StatusOK {
		t.Fatalf("code=%d", code)
	}
	if _, err := s.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 1)
		_, err := s.resp.Body.Read(buf)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("стрим не закрыт")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("watchdog не закрыл стрим")
	}
	waitStreams(t, e.agent, 0)
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if rec.stalled[2] != 1 {
		t.Fatalf("stalled[2] = %d, want 1", rec.stalled[2])
	}
}

// Без данных от клиента watchdog молчит: тихое соединение закрывает только
// общий idle_timeout.
func TestRelayStallWatchdogIgnoresQuietStream(t *testing.T) {
	dc := newFakeDC(t, holdDC)
	e := newMTEnv(t, dc.addr, func(c *config.AgentConfig) {
		c.MTProto.DCIdleTimeout = 100 * time.Millisecond
	})
	_, code := openStream(t, e, "/_agent/mtproto/dc/2", nil)
	if code != http.StatusOK {
		t.Fatalf("code=%d", code)
	}
	time.Sleep(500 * time.Millisecond)
	if n := e.agent.MTProtoStreams(); n != 1 {
		t.Fatalf("стрим закрыт без активности клиента: streams=%d", n)
	}
}
