package groups

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"testing"
)

// Pure unit test — no condor needed. Locks down the glideclient ad
// wire format against an in-test RSA keypair so we'd catch a
// crypto-level regression even without a real factory available.
func TestGlideClientAd_RoundTrip(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("gen rsa: %v", err)
	}
	pubPEM := encodeRSAPublicKeyPKIX(t, &priv.PublicKey)

	fpk, err := ParseFactoryPubKey("factory_key_v1", pubPEM)
	if err != nil {
		t.Fatalf("ParseFactoryPubKey: %v", err)
	}

	const (
		idtokenSentinel  = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.idtoken.payload"
		scitokenSentinel = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.scitoken.payload"
	)
	req := GlideClientAd{
		FactoryName:     "test-factory",
		GlideinName:     "gfactory_instance",
		EntryName:       "TEST_ENTRY",
		FrontendName:    "htgoose-test",
		GroupName:       "main",
		AuthenticatedID: "htgoose@test.example.org",
		IdleGlideins:    5,
		MaxGlideins:    25,
		RemoveExcess:    true,
		IDToken:         idtokenSentinel,
		SciToken:        scitokenSentinel,
		PlainParams:     map[string]string{"DEBUG": "1"},
	}

	ad, err := BuildGlideClientAd(req, fpk)
	if err != nil {
		t.Fatalf("BuildGlideClientAd: %v", err)
	}

	// Top-level fields the factory looks at unencrypted.
	want := map[string]string{
		"MyType":          "glideclient",
		"GlideinMyType":   "glideclient",
		"ReqName":         "TEST_ENTRY@gfactory_instance@test-factory",
		"ReqGlidein":      "TEST_ENTRY@gfactory_instance@test-factory",
		"FrontendName":    "htgoose-test",
		"GroupName":       "main",
		"ReqPubKeyID":     "factory_key_v1",
		"ReqRemoveExcess": "True",
		"GlideinParamDEBUG": "1",
	}
	for attr, expect := range want {
		got, ok := ad.EvaluateAttrString(attr)
		if !ok {
			t.Errorf("attr %s missing", attr)
			continue
		}
		if got != expect {
			t.Errorf("attr %s = %q, want %q", attr, got, expect)
		}
	}
	if v, _ := ad.EvaluateAttrInt("ReqIdleGlideins"); v != 5 {
		t.Errorf("ReqIdleGlideins = %d, want 5", v)
	}

	// Encrypted params must round-trip via the factory's private key.
	decrypted, err := DecodeGlideClientAd(ad, priv)
	if err != nil {
		t.Fatalf("DecodeGlideClientAd: %v", err)
	}
	if got := decrypted["TEST_ENTRY.idtoken"]; got != idtokenSentinel {
		t.Errorf("IDTOKEN round-trip mismatch:\n  got:  %q\n  want: %q", got, idtokenSentinel)
	}
	if got := decrypted["frontend_scitoken"]; got != scitokenSentinel {
		t.Errorf("SciToken round-trip mismatch:\n  got:  %q\n  want: %q", got, scitokenSentinel)
	}
}

func TestGlideClientAd_PKCS1PubKey(t *testing.T) {
	// Stock GlideinWMS publishes the key as PKCS#1 RSAPublicKey;
	// confirm we accept that envelope too.
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pubBytes := x509.MarshalPKCS1PublicKey(&priv.PublicKey)
	pkcs1PEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: pubBytes}))
	fpk, err := ParseFactoryPubKey("pkcs1-key", pkcs1PEM)
	if err != nil {
		t.Fatalf("ParseFactoryPubKey PKCS1: %v", err)
	}
	if fpk.Key.N.Cmp(priv.PublicKey.N) != 0 {
		t.Fatal("pubkey modulus mismatch")
	}
}

func encodeRSAPublicKeyPKIX(t *testing.T, pub *rsa.PublicKey) string {
	t.Helper()
	b, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: b}))
}
