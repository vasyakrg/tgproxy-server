package webproxy

import (
	"context"
	"sync"
)

// runMuxWS обслуживает единственный мультиплексирующий сокет режима websocket.
// Потеря сокета закрывает сессию и все логические потоки (PROTOCOL.md).
func (s *session) runMuxWS(ctx context.Context, c *wsConn) {
	if err := s.attachMux(c); err != nil {
		c.closeWith(wsClosePolicy)
		return
	}
	wctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	var once sync.Once
	stop := func() { once.Do(func() { close(done) }) }
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); s.wsRead(wctx, c, 0); stop() }()
	go func() { defer wg.Done(); s.wsWrite(wctx, c, 0, stop) }()
	<-done
	cancel()
	_ = c.Close()
	wg.Wait()
	s.detachMux(c)
	s.m.drop(s)
}

// runLaneWS обслуживает сокет одного потока режима websocket-lanes: потеря
// сокета закрывает только этот поток, родительская сессия живёт дальше.
func (s *session) runLaneWS(ctx context.Context, c *wsConn, id uint32) {
	if err := s.attachLane(id, c); err != nil {
		c.closeWith(wsClosePolicy)
		return
	}
	wctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	var once sync.Once
	stop := func() { once.Do(func() { close(done) }) }
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); s.wsRead(wctx, c, id); stop() }()
	go func() { defer wg.Done(); s.wsWrite(wctx, c, id, stop) }()
	<-done
	cancel()
	_ = c.Close()
	wg.Wait()
	s.detachLane(id, c)
	s.closeStream(id, false)
}

// wsRead применяет сообщения клиента. Каждое сообщение — пакет полных кадров
// релея; в lanes-режиме все кадры обязаны принадлежать своему потоку, а первое
// сообщение — начинаться с OPEN.
func (s *session) wsRead(ctx context.Context, c *wsConn, laneID uint32) {
	first := laneID != 0
	for {
		op, payload, err := c.readMessage(CarrierBatchBytes)
		if err != nil {
			return
		}
		if op != wsBinary {
			c.closeWith(wsCloseUnsupported)
			return
		}
		frames, err := ParseAll(payload, MaxPayload)
		if err != nil {
			c.closeWith(wsCloseProtocol)
			return
		}
		closing := false
		for _, f := range frames {
			if laneID != 0 && f.StreamID != laneID {
				c.closeWith(wsCloseProtocol)
				return
			}
			if first && f.Type != TypeOpen {
				c.closeWith(wsCloseProtocol)
				return
			}
			first = false
			if err := s.apply(ctx, f, laneID); err != nil {
				c.closeWith(wsCloseProtocol)
				return
			}
			if f.Type == TypeClose {
				closing = true
			}
		}
		s.flushWindows()
		s.touch()
		if closing && laneID != 0 {
			// CLOSE клиента завершает работу канала: очередь вниз отбрасывается,
			// писатель отдаёт кадр закрытия и отпускает сокет. В мультиплексном
			// режиме закрывается только поток, сокет сессии живёт дальше.
			s.markLaneDraining(laneID)
			return
		}
	}
}

// wsWrite отдаёт клиенту кадры релея и держит соединение живым: простой
// long-poll означает ping, тишина в ответ — закрытие.
func (s *session) wsWrite(ctx context.Context, c *wsConn, laneID uint32, stop func()) {
	defer stop()
	cursor := uint64(0)
	for {
		data, next, laneClosed, err := s.poll(ctx, laneID, cursor)
		if err != nil {
			return
		}
		if len(data) > 0 {
			if err := c.writeFrame(wsBinary, data); err != nil {
				return
			}
			cursor = next
			continue
		}
		if laneClosed {
			c.closeWith(wsCloseNormal)
			return
		}
		if err := c.writeFrame(wsPing, nil); err != nil {
			return
		}
	}
}

// muxFree сообщает, что сессия ещё не занята мультиплексирующим сокетом.
func (s *session) muxFree() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.closed && s.muxWS == nil
}

// laneFree сообщает, что поток ещё не занят своим сокетом.
func (s *session) laneFree(id uint32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.closed && s.wsLanes[id] == nil
}

// attachMux занимает сессию мультиплексирующим сокетом.
func (s *session) attachMux(c *wsConn) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errNoSession
	}
	if s.muxWS != nil {
		return errWSAttached
	}
	s.muxWS = c
	s.lastSeen = s.m.now()
	s.m.opt.Metrics.WebProxyWSConns(1)
	return nil
}

func (s *session) detachMux(c *wsConn) {
	s.mu.Lock()
	if s.muxWS == c {
		s.muxWS = nil
		s.m.opt.Metrics.WebProxyWSConns(-1)
	}
	s.mu.Unlock()
}

// attachLane занимает поток его сокетом и заводит канал переноса заранее:
// писатель опрашивает его ещё до прихода OPEN.
func (s *session) attachLane(id uint32, c *wsConn) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errNoSession
	}
	if s.wsLanes[id] != nil {
		return errWSAttached
	}
	s.wsLanes[id] = c
	s.laneLocked(id)
	s.lastSeen = s.m.now()
	s.m.opt.Metrics.WebProxyWSConns(1)
	return nil
}

func (s *session) detachLane(id uint32, c *wsConn) {
	s.mu.Lock()
	if s.wsLanes[id] == c {
		delete(s.wsLanes, id)
		s.m.opt.Metrics.WebProxyWSConns(-1)
	}
	s.mu.Unlock()
}

// markLaneDraining просит писателя завершить канал после выдачи очереди.
func (s *session) markLaneDraining(id uint32) {
	s.mu.Lock()
	if l := s.lanes[id]; l != nil {
		l.draining = true
	}
	s.mu.Unlock()
	s.cond.Broadcast()
}
