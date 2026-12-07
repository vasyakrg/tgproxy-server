package webproxy

import (
	"encoding/hex"
	"testing"
)

// Векторы из PROTOCOL.md: значения capability заморожены протоколом.
func TestCapabilityVectors(t *testing.T) {
	cases := []struct {
		name   string
		secret string
		want   string
	}{
		{"ключ без префикса", "000102030405060708090a0b0c0d0e0f", "MHLEY5PmW1GWqJkSrlmJpvJUiLhBH_QKy6yKg8a0JPk"},
		{"dd-секрет", "dd000102030405060708090a0b0c0d0e0f", "IpJrt3e7sKtzPyoXy6w-Zj6GGEvsvclN66JzQEfPYLA"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			secret, err := hex.DecodeString(c.secret)
			if err != nil {
				t.Fatal(err)
			}
			if got := Capability(secret, "proxy.example.com"); got != c.want {
				t.Fatalf("capability=%q, ожидали %q", got, c.want)
			}
		})
	}
}

func TestCapabilityRejectsEmpty(t *testing.T) {
	if Capability(nil, "proxy.example.com") != "" || Capability([]byte{1}, "") != "" {
		t.Fatal("пустой секрет или хост должны давать пустой capability")
	}
}

func TestFakeTLSSecretMatchesLink(t *testing.T) {
	// Формат совпадает с link.Build: ee || ключ || домен.
	key := [16]byte{1, 2, 3}
	got := FakeTLSSecret(key, "front.example.com")
	if len(got) != 1+16+len("front.example.com") || got[0] != 0xee {
		t.Fatalf("секрет: %x", got)
	}
	if string(got[17:]) != "front.example.com" {
		t.Fatalf("домен: %q", got[17:])
	}
}

func TestCapabilityShape(t *testing.T) {
	c := Capability([]byte("secret"), "proxy.example.com")
	if !ValidCapability(c) {
		t.Fatalf("capability %q не проходит проверку формы", c)
	}
	for _, bad := range []string{"", c + "A", c[:42], c[:20] + "!" + c[21:]} {
		if ValidCapability(bad) {
			t.Fatalf("некорректный capability %q принят", bad)
		}
	}
}

func TestBridgeURL(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		port int
		want string
	}{
		{"порт 443 опускается", 443, "https://proxy.example.com/?bridge=abc"},
		{"порт не задан", 0, "https://proxy.example.com/?bridge=abc"},
		{"нестандартный порт в адресе", 8443, "https://proxy.example.com:8443/?bridge=abc"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			if got := BridgeURL("proxy.example.com", c.port, "abc"); got != c.want {
				t.Fatalf("BridgeURL=%q, want %q", got, c.want)
			}
		})
	}
}
