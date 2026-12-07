// Package webproxy — транспорт WEB-прокси Telegram (протокол v1,
// telegramdesktop/tproxy-server): bridge-страница, сессии, общие кадры и
// релей логических потоков в локальный mux.
package webproxy

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Размеры и лимиты общего кадра (PROTOCOL.md, «Shared frames»).
const (
	HeaderSize          = 8
	MaxPayload          = 1 << 20
	InitialStreamWindow = 4 << 20
	DataChunk           = 64 << 10
	MaxStreamID         = 0xFFFFFF
	MaxBatchFrames      = 4096
	CarrierBatchBytes   = 2 << 20
)

// Type — тип общего кадра.
type Type byte

// Типы кадров протокола v1.
const (
	TypeOpen    Type = 0x01
	TypeData    Type = 0x02
	TypeClose   Type = 0x03
	TypeWindow  Type = 0x04
	TypePing    Type = 0x05
	TypePong    Type = 0x06
	TypeHello   Type = 0x10
	TypeWelcome Type = 0x11
	TypeBye     Type = 0x1F
)

// Frame — разобранный общий кадр.
type Frame struct {
	Type     Type
	StreamID uint32
	Payload  []byte
}

var (
	// ErrIncomplete — кадр обрезан.
	ErrIncomplete = errors.New("webproxy: неполный кадр")
	// ErrPayload — payload больше MaxPayload.
	ErrPayload = errors.New("webproxy: payload кадра больше лимита")
	// ErrBatch — пакет кадров пуст или слишком велик.
	ErrBatch = errors.New("webproxy: некорректный пакет кадров")
)

// Encode собирает кадр в байты.
func Encode(t Type, streamID uint32, payload []byte) []byte {
	if streamID > MaxStreamID || len(payload) > MaxPayload {
		panic("webproxy: кадр за пределами лимитов")
	}
	out := make([]byte, HeaderSize+len(payload))
	out[0] = byte(t)
	out[1] = byte(streamID >> 16)
	out[2] = byte(streamID >> 8)                               // #nosec G115 -- streamID ≤ MaxStreamID проверен выше
	out[3] = byte(streamID)                                    // #nosec G115 -- streamID ≤ MaxStreamID проверен выше
	binary.BigEndian.PutUint32(out[4:8], uint32(len(payload))) // #nosec G115 -- len(payload) ≤ MaxPayload проверен выше
	copy(out[HeaderSize:], payload)
	return out
}

// ParseAll разбирает один или несколько полных кадров; хвост не допускается.
func ParseAll(input []byte, maxPayload int) ([]Frame, error) {
	if maxPayload <= 0 || maxPayload > MaxPayload {
		maxPayload = MaxPayload
	}
	frames := make([]Frame, 0, 4)
	for len(input) != 0 {
		if len(frames) == MaxBatchFrames {
			return nil, ErrBatch
		}
		if len(input) < HeaderSize {
			return nil, ErrIncomplete
		}
		length := uint64(binary.BigEndian.Uint32(input[4:8]))
		if length > uint64(maxPayload) {
			return nil, ErrPayload
		}
		full := uint64(HeaderSize) + length
		if full > uint64(len(input)) {
			return nil, ErrIncomplete
		}
		streamID := uint32(input[1])<<16 | uint32(input[2])<<8 | uint32(input[3])
		// full ≤ len(input) проверено выше, поэтому int(full) в пределах среза.
		frames = append(frames, Frame{Type: Type(input[0]), StreamID: streamID, Payload: input[HeaderSize:int(full)]}) // #nosec G115
		input = input[int(full):]                                                                                      // #nosec G115
	}
	if len(frames) == 0 {
		return nil, ErrBatch
	}
	return frames, nil
}

// ParseHello проверяет, что тело создания сессии — ровно один HELLO.
func ParseHello(input []byte) error {
	frames, err := ParseAll(input, MaxPayload)
	if err != nil {
		return err
	}
	if len(frames) != 1 {
		return errors.New("webproxy: HELLO обязан быть единственным кадром")
	}
	f := frames[0]
	if f.Type != TypeHello || f.StreamID != 0 || len(f.Payload) != 1 || f.Payload[0] != 1 {
		return errors.New("webproxy: некорректный HELLO")
	}
	return nil
}

// WindowAmount разбирает payload WINDOW.
func WindowAmount(payload []byte) (uint32, error) {
	if len(payload) != 4 {
		return 0, errors.New("webproxy: WINDOW обязан быть четырёхбайтовым")
	}
	n := binary.BigEndian.Uint32(payload)
	if n == 0 {
		return 0, errors.New("webproxy: приращение WINDOW обязано быть ненулевым")
	}
	return n, nil
}

// WindowPayload кодирует приращение WINDOW.
func WindowPayload(n uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], n)
	return b[:]
}

// ValidateClientShape проверяет структуру кадра, пришедшего от клиента.
func ValidateClientShape(f Frame) error {
	if f.StreamID == 0 {
		if f.Type != TypePong || len(f.Payload) > 64 {
			return fmt.Errorf("webproxy: кадр %#x недопустим на потоке ноль", f.Type)
		}
		return nil
	}
	switch f.Type {
	case TypeOpen, TypeClose:
		if len(f.Payload) != 0 {
			return fmt.Errorf("webproxy: кадр %#x требует пустого payload", f.Type)
		}
	case TypeData:
		if len(f.Payload) == 0 {
			return errors.New("webproxy: DATA обязан быть непустым")
		}
	case TypeWindow:
		if _, err := WindowAmount(f.Payload); err != nil {
			return err
		}
	default:
		return fmt.Errorf("webproxy: кадр %#x недопустим в направлении клиент → релей", f.Type)
	}
	return nil
}
