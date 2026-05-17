package factory

import (
	"bytes"
	"testing"
)

func TestKEK_Derive_DeterministicForSameLabel(t *testing.T) {
	master, err := NewKEK()
	if err != nil {
		t.Fatalf("NewKEK: %v", err)
	}
	a, err := master.Derive("factory:logs")
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	b, err := master.Derive("factory:logs")
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	if !bytes.Equal(a.bytes, b.bytes) {
		t.Errorf("same label produced different subkeys; HKDF must be deterministic")
	}
}

func TestKEK_Derive_DifferentLabelsDiverge(t *testing.T) {
	master, err := NewKEK()
	if err != nil {
		t.Fatalf("NewKEK: %v", err)
	}
	a, _ := master.Derive("factory:logs")
	b, _ := master.Derive("factory:audit")
	if bytes.Equal(a.bytes, b.bytes) {
		t.Errorf("different labels collided; HKDF info bytes are decorative if they collide")
	}
	// And neither should equal the master key.
	if bytes.Equal(a.bytes, master.bytes) {
		t.Errorf("derived subkey equals master KEK")
	}
}

func TestKEK_Derive_RejectsEmptyLabel(t *testing.T) {
	master, _ := NewKEK()
	if _, err := master.Derive(""); err == nil {
		t.Errorf("Derive(\"\") should error — almost certainly a bug at the call site")
	}
}

func TestKEK_Derive_NilReceiverErrors(t *testing.T) {
	var k *KEK
	if _, err := k.Derive("foo"); err == nil {
		t.Errorf("Derive on nil KEK should error")
	}
}

// Round-trip: a subkey is itself a fully-functional KEK; using it
// to WrapAndEncrypt + DecryptWrapped should round-trip just like
// the master.
func TestKEK_Derive_SubkeyEncryptsAndDecrypts(t *testing.T) {
	master, _ := NewKEK()
	sub, err := master.Derive("factory:logs")
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	plaintext := []byte("the cake is a lie")
	wrapped, payload, err := sub.WrapAndEncrypt(plaintext)
	if err != nil {
		t.Fatalf("WrapAndEncrypt: %v", err)
	}
	out, err := sub.DecryptWrapped(wrapped, payload)
	if err != nil {
		t.Fatalf("DecryptWrapped: %v", err)
	}
	if !bytes.Equal(out, plaintext) {
		t.Errorf("round-trip mismatch: got %q want %q", out, plaintext)
	}
}

// Cross-subkey isolation: data wrapped under one subkey must not
// be decryptable under another. Otherwise the whole point of
// derivation collapses.
func TestKEK_Derive_CrossSubkeyDoesNotDecrypt(t *testing.T) {
	master, _ := NewKEK()
	logs, _ := master.Derive("factory:logs")
	audit, _ := master.Derive("factory:audit")

	wrapped, payload, err := logs.WrapAndEncrypt([]byte("secret"))
	if err != nil {
		t.Fatalf("WrapAndEncrypt: %v", err)
	}
	if _, err := audit.DecryptWrapped(wrapped, payload); err == nil {
		t.Errorf("audit subkey decrypted logs payload; subkey isolation is broken")
	}
}
