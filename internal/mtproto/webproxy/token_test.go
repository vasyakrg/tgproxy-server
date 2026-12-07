package webproxy

import (
	"errors"
	"testing"
	"time"
)

var tokenNames = []string{"alice", "bob"}

func TestBootstrapTokenRoundTrip(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	iss, err := newTokenIssuer(func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	tok, err := iss.Issue("bob")
	if err != nil {
		t.Fatal(err)
	}
	if len(tok) != 43 || !ValidCapability(tok) {
		t.Fatalf("токен не 43 символа base64url: %q", tok)
	}
	secret, err := iss.Verify(tok, tokenNames)
	if err != nil || secret != "bob" {
		t.Fatalf("свежий токен: %q %v", secret, err)
	}
	now = now.Add(bootstrapTTL + time.Second)
	if _, err := iss.Verify(tok, tokenNames); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("просроченный токен: %v", err)
	}
}

func TestBootstrapTokenRejectsTamper(t *testing.T) {
	iss, _ := newTokenIssuer(time.Now)
	tok, _ := iss.Issue("alice")
	flip := func(s string, i int) string {
		b := []byte(s)
		if b[i] == 'A' {
			b[i] = 'B'
		} else {
			b[i] = 'A'
		}
		return string(b)
	}
	// 43-й символ кодирует 2 значащих бита, поэтому его замена может дать те же
	// байты; подделываем payload и MAC.
	for _, bad := range []string{"", "x", flip(tok, 0), flip(tok, 20), flip(tok, 35), tok[:42]} {
		if _, err := iss.Verify(bad, tokenNames); err == nil {
			t.Fatalf("подделка %q принята", bad)
		}
	}
	// Другой ключ — чужая подпись.
	other, _ := newTokenIssuer(time.Now)
	if _, err := other.Verify(tok, tokenNames); !errors.Is(err, ErrToken) {
		t.Fatalf("чужой ключ: %v", err)
	}
	// Отозванный секрет (его имени больше нет в списке) токен не принимает.
	if _, err := iss.Verify(tok, []string{"bob"}); !errors.Is(err, ErrToken) {
		t.Fatalf("токен принят без своего секрета: %v", err)
	}
}

func TestSessionTokenShape(t *testing.T) {
	for range 5 {
		tok, err := newSessionToken()
		if err != nil || len(tok) != 43 || !ValidCapability(tok) {
			t.Fatalf("session token: %q %v", tok, err)
		}
	}
}
