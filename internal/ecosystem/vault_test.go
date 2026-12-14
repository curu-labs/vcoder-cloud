package ecosystem

import (
	"strings"
	"testing"
)

func TestVaultFailClosedAndRoundTrip(t *testing.T) {
	empty := NewVault("")
	if empty.Enabled() {
		t.Fatal("empty vault must not report Enabled")
	}
	if _, err := empty.Encrypt("secret-token"); err == nil {
		t.Fatal("empty vault must fail closed on Encrypt")
	}
	if _, err := empty.Decrypt("enc:v1:AAAA"); err == nil {
		t.Fatal("empty vault must fail closed on Decrypt")
	}

	v1 := NewVault(strings.Repeat("a", 32))
	if !v1.Enabled() {
		t.Fatal("initialized vault must report Enabled")
	}
	ct, err := v1.Encrypt("ghp_example_secret")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if !strings.HasPrefix(ct, vaultCipherPrefix) || strings.Contains(ct, "ghp_example_secret") {
		t.Fatalf("unexpected ciphertext: %q", ct)
	}
	pt, err := v1.Decrypt(ct)
	if err != nil || pt != "ghp_example_secret" {
		t.Fatalf("Decrypt = %q, %v", pt, err)
	}

	v2 := NewVault(strings.Repeat("b", 32))
	if _, err := v2.Decrypt(ct); err == nil {
		t.Fatal("expected decrypt with wrong key to fail")
	}
}
