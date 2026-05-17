package groups

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/PelicanPlatform/classad/classad"
	htcondor "github.com/bbockelm/golang-htcondor"
)

// GlideClientAd is the wire-format `glideclient` ClassAd that htgoose
// advertises to a GlideinWMS factory's collector to request glidein
// glideins. The on-wire format mirrors what
// `frontend/glideinFrontendInterface.py` produces (lines 1687–1742 in
// the reference checkout) so a stock factory daemon can consume it.
//
// Encryption layering:
//
//	frontend → factory (request ad)
//	┌──────────────────────────────────────────────────┐
//	│ ReqEncKeyCode = hex( RSA-OAEP(                   │
//	│      factory_pub_key,                            │
//	│      "cypher:aes_256_cbc,key:<hex32>,iv:<hex16>" │
//	│   ))                                             │
//	│ ReqEncIdentity = hex( AES-256-CBC(sym, identity))│
//	│ GlideinEncParamX = hex( AES-256-CBC(sym, param)) │
//	│ GlideinParamX    = plaintext (non-secret)        │
//	└──────────────────────────────────────────────────┘
//
// The IDTOKEN and SciToken travel in two specific GlideinEncParam*
// attributes the factory looks up by name (see
// `factory/glideFactoryEntry.py:1160-1214` in the reference checkout):
//
//   - GlideinEncParam<entry_name>.idtoken    — IDTOKEN htgoose mints
//     for the future glidein's startd to advertise into our pool.
//   - GlideinEncParamfrontend_scitoken       — SciToken the factory's
//     grid-universe job uses to authenticate to the remote CE.
type GlideClientAd struct {
	// Identity fields the factory matches against frontend.descript.
	FactoryName       string
	GlideinName       string
	EntryName         string
	FrontendName      string // e.g. "htgoose-test"
	GroupName         string // e.g. "main"
	AuthenticatedID   string // expected ClassAd Owner / authenticated identity

	// Request quantities.
	IdleGlideins int
	MaxGlideins  int
	RemoveExcess bool

	// SecurityName is the encrypted "SecurityName" attr the factory
	// reads as `decrypted_params["SecurityName"]` and passes to
	// `frontendDescript.get_identity()` — i.e. it has to match a key
	// in the factory's `frontend.descript` file or the request is
	// silently dropped with "did not provide the security name". For
	// htgoose this defaults to FrontendName when empty, since our
	// create_factory.py templates frontend.descript with the
	// frontend's name as the security key.
	SecurityName string

	// SecurityClass is the encrypted "SecurityClass" attr —
	// glideFactoryEntry.unit_work_v3 reads it as
	// `decrypted_params["SecurityClass"]` and bails on the request
	// with "did not provide a security class" if it's empty. The
	// value must match a key in the factory's frontend.descript
	// usermap (e.g. our create_factory.py templates a single
	// security_class named "frontend" with username == frontend
	// user). Defaults to "frontend" when empty.
	SecurityClass string

	// The two credentials we need to hand the factory.
	IDToken  string // dropped into GlideinEncParam<entry>.idtoken
	SciToken string // dropped into GlideinEncParamfrontend_scitoken

	// Web staging attrs. The factory's findGroupWork filters with
	// `stringListMember(WebSignType, "sha1,sha256")`, then
	// glideFactoryEntry.unitWork reads all seven Web* attrs to
	// construct a ClientWeb — missing any => "Malformed classad ...
	// skipping request." So we always set all of them. Defaults
	// applied in BuildGlideClientAd when fields are empty: SignType
	// "sha1", URL/GroupURL "http://localhost/htgoose", file/sign
	// attrs the literal "none" (matches the convention in stock
	// glideinwms when staging is bypassed).
	WebSignType         string
	WebURL              string
	WebDescriptFile     string
	WebDescriptSign     string
	WebGroupURL         string
	WebGroupDescriptFile string
	WebGroupDescriptSign string

	// Extra plain-text params (rendered as GlideinParamX). Caller can
	// stash anything operator-visible (entry-set names, debug flags).
	PlainParams map[string]string
}

// FactoryPublicKey carries the parsed RSA public key from a
// glidefactory classad's PubKeyValue attribute (PEM-encoded
// SubjectPublicKeyInfo). PubKeyID matches the ad's PubKeyID attribute;
// htgoose echoes both fields back to the factory in ReqPubKeyID +
// ReqEncKeyCode so the factory can pick the right private key when
// it has multiple in rotation.
type FactoryPublicKey struct {
	ID  string
	Key *rsa.PublicKey
}

// ParseFactoryPubKey decodes a PEM-encoded RSA public key advertised
// by a glidefactory ad (PubKeyValue attribute). GlideinWMS publishes
// the key as PKCS#1 RSAPublicKey; we accept either that or the more
// modern SubjectPublicKeyInfo wrapper.
func ParseFactoryPubKey(id, pemBytes string) (*FactoryPublicKey, error) {
	pemBytes = strings.TrimSpace(pemBytes)
	if pemBytes == "" {
		return nil, errors.New("factory pub key: empty PEM")
	}
	block, _ := pem.Decode([]byte(pemBytes))
	if block == nil {
		return nil, errors.New("factory pub key: PEM block not found")
	}
	if pub, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return nil, errors.New("factory pub key: PKIX key is not RSA")
		}
		return &FactoryPublicKey{ID: id, Key: rsaPub}, nil
	}
	if pub, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
		return &FactoryPublicKey{ID: id, Key: pub}, nil
	}
	return nil, errors.New("factory pub key: not parseable as PKIX or PKCS#1 RSA")
}

// BuildGlideClientAd produces the `glideclient` ClassAd ready to
// advertise. The returned ad has every attribute the factory expects;
// the caller is responsible for handing it to the factory's collector
// (cedar advertise or condor_advertise-shaped HTTP, depending on
// deployment).
func BuildGlideClientAd(req GlideClientAd, fpk *FactoryPublicKey) (*classad.ClassAd, error) {
	if fpk == nil || fpk.Key == nil {
		return nil, errors.New("BuildGlideClientAd: factory pub key required")
	}
	if req.EntryName == "" || req.FactoryName == "" || req.GlideinName == "" {
		return nil, errors.New("BuildGlideClientAd: factory/glidein/entry names all required")
	}

	// 1. Fresh AES-256-CBC symkey + IV. We mirror the
	// `cypher:KEY,key:HEX,iv:HEX` envelope GlideinWMS expects.
	keyBytes := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, keyBytes); err != nil {
		return nil, fmt.Errorf("symkey rand: %w", err)
	}
	ivBytes := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, ivBytes); err != nil {
		return nil, fmt.Errorf("iv rand: %w", err)
	}
	keyIVCode := fmt.Sprintf("cypher:aes_256_cbc,key:%s,iv:%s",
		hex.EncodeToString(keyBytes), hex.EncodeToString(ivBytes))

	// 2. RSA-OAEP encrypt the key_iv_code with the factory's pub key.
	// SHA-1 is M2Crypto's default for OAEP; using SHA-256 here would
	// produce ciphertext the stock factory can't decode.
	encKeyCode, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, fpk.Key, []byte(keyIVCode), nil)
	if err != nil {
		return nil, fmt.Errorf("rsa-oaep symkey: %w", err)
	}

	// 3. AES-encrypt each sensitive value with the symkey.
	enc := func(plain string) (string, error) {
		out, err := aesCBCEncryptHex(keyBytes, ivBytes, []byte(plain))
		if err != nil {
			return "", err
		}
		return out, nil
	}

	encIdentity, err := enc(req.AuthenticatedID)
	if err != nil {
		return nil, fmt.Errorf("enc identity: %w", err)
	}

	securityName := req.SecurityName
	if securityName == "" {
		securityName = req.FrontendName
	}
	securityClass := req.SecurityClass
	if securityClass == "" {
		securityClass = "frontend"
	}
	encParams := map[string]string{
		// Factory's glideFactoryEntry.py reads
		// frontend_condortoken under the "<entry_name>.idtoken" key.
		req.EntryName + ".idtoken": req.IDToken,
		"frontend_scitoken":        req.SciToken,
		// SecurityName must be present or the factory drops the
		// request with "did not provide the security name."
		"SecurityName": securityName,
		// SecurityClass must be present or the factory drops the
		// request with "did not provide a security class."
		"SecurityClass": securityClass,
	}
	for k, v := range encParams {
		if v == "" {
			delete(encParams, k)
		}
	}

	// 4. Build the ad. Attribute order doesn't matter for cedar but
	// stable output makes goldens nicer; we'll sort below.
	ad := classad.New()
	ad.InsertAttrString("MyType", "glideclient")
	ad.InsertAttrString("GlideinMyType", "glideclient")
	ad.InsertAttrString("TargetType", "")
	ad.InsertAttrString("Name", fmt.Sprintf("%s@%s@%s.%s@%s",
		req.EntryName, req.GlideinName, req.FactoryName, req.FrontendName, req.GroupName))
	ad.InsertAttrString("ClientName", fmt.Sprintf("%s.%s", req.FrontendName, req.GroupName))
	ad.InsertAttrString("FrontendName", req.FrontendName)
	ad.InsertAttrString("GroupName", req.GroupName)
	ad.InsertAttrString("ReqName",
		fmt.Sprintf("%s@%s@%s", req.EntryName, req.GlideinName, req.FactoryName))
	ad.InsertAttrString("ReqGlidein",
		fmt.Sprintf("%s@%s@%s", req.EntryName, req.GlideinName, req.FactoryName))
	ad.InsertAttr("ReqIdleGlideins", int64(req.IdleGlideins))
	ad.InsertAttr("ReqMaxGlideins", int64(req.MaxGlideins))
	if req.RemoveExcess {
		ad.InsertAttrString("ReqRemoveExcess", "True")
	} else {
		ad.InsertAttrString("ReqRemoveExcess", "False")
	}

	// Encryption envelope.
	ad.InsertAttrString("ReqPubKeyID", fpk.ID)
	ad.InsertAttrString("ReqEncKeyCode", hex.EncodeToString(encKeyCode))
	ad.InsertAttrString("ReqEncIdentity", encIdentity)

	// Web staging attrs. All seven must be present or the factory
	// drops the request with "Malformed classad ... missing web
	// parameters." SignType in particular feeds the collector-side
	// filter in findGroupWork.
	webDefault := func(v, def string) string {
		if v == "" {
			return def
		}
		return v
	}
	signType := webDefault(req.WebSignType, "sha1")
	webURL := webDefault(req.WebURL, "http://localhost/htgoose")
	groupURL := webDefault(req.WebGroupURL, webURL+"/group_"+req.GroupName)
	ad.InsertAttrString("WebSignType", signType)
	ad.InsertAttrString("WebURL", webURL)
	ad.InsertAttrString("WebDescriptFile", webDefault(req.WebDescriptFile, "description.cfg"))
	ad.InsertAttrString("WebDescriptSign", webDefault(req.WebDescriptSign, "0000000000000000000000000000000000000000"))
	ad.InsertAttrString("WebGroupURL", groupURL)
	ad.InsertAttrString("WebGroupDescriptFile", webDefault(req.WebGroupDescriptFile, "description.group.cfg"))
	ad.InsertAttrString("WebGroupDescriptSign", webDefault(req.WebGroupDescriptSign, "0000000000000000000000000000000000000000"))

	// Encrypted params, deterministic order.
	encParamNames := make([]string, 0, len(encParams))
	for k := range encParams {
		encParamNames = append(encParamNames, k)
	}
	sort.Strings(encParamNames)
	for _, name := range encParamNames {
		ct, err := enc(encParams[name])
		if err != nil {
			return nil, fmt.Errorf("enc param %s: %w", name, err)
		}
		ad.InsertAttrString("GlideinEncParam"+name, ct)
	}

	// Plain params.
	plainNames := make([]string, 0, len(req.PlainParams))
	for k := range req.PlainParams {
		plainNames = append(plainNames, k)
	}
	sort.Strings(plainNames)
	for _, name := range plainNames {
		ad.InsertAttrString("GlideinParam"+name, req.PlainParams[name])
	}

	return ad, nil
}

// AdvertiseGlideClientOptions configures the cedar advertise call.
// Token is the IDTOKEN htgoose presents to the factory's collector for
// authentication — when set, cedar prepends TOKEN to its negotiated
// auth-method list and the bytes are passed in-memory (no disk write).
// Token=="" falls back to whatever the cedar default is for the
// caller's env (FS in the test rig, GSI/SSL in production deployments
// that haven't migrated yet) — supported only so existing call sites
// can opt in incrementally.
type AdvertiseGlideClientOptions struct {
	UseTCP  bool
	WithAck bool
	Token   string
}

// AdvertiseGlideClient pushes a glideclient ad to the factory's
// collector via the cedar UPDATE_MASTER_AD command — the wire command
// stock glideinwms frontends use (see
// `frontend/glideinFrontendInterface.py:advertizeWorkFromFile`).
// Don't be misled by the name: the frontend repurposes UPDATE_MASTER_AD
// for glideclient ads specifically because the factory's findGroupWork
// uses `htcondor.AdTypes.Any`, which returns ads from the master
// hashtable but NOT from the generic ad hashtable that
// UPDATE_AD_GENERIC writes into. Sending via UPDATE_AD_GENERIC puts
// the ad on the collector where `condor_status -any -generic` can see
// it but findGroupWork cannot — silent black hole.
//
// collectorAddr accepts either a sinful string or `host[:port]`; the
// matcher's normalizePoolAddress is reused so a bare hostname picks up
// the default port 9618.
//
// UseTCP=true matches what real OSG frontends do (advertise_with_tcp).
// WithAck on top of that synchronously waits for the collector's
// reply — useful in tests where we want immediate signal that the
// collector accepted, but production fire-and-forget is the norm.
//
// Token, when non-empty, drives TOKEN auth (IDTOKEN). The factory's
// findGroupWork compares the ad's encrypted ReqEncIdentity against
// condor's AuthenticatedIdentity, which under TOKEN auth comes from
// the JWT's `sub` claim verbatim (condor_auth_passwd.cpp:231-238 +
// :2532-2542). So the token's `sub` MUST equal the value passed to
// BuildGlideClientAd as AuthenticatedID, AND match the identity the
// factory's frontend.descript has registered for this frontend.
func AdvertiseGlideClient(ctx context.Context, collectorAddr string, ad *classad.ClassAd, opts AdvertiseGlideClientOptions) error {
	if ad == nil {
		return errors.New("AdvertiseGlideClient: nil ad")
	}
	addr := normalizePoolAddress(collectorAddr)
	if addr == "" {
		return errors.New("AdvertiseGlideClient: empty collector address")
	}
	cmd, ok := htcondor.ParseAdvertiseCommand("UPDATE_MASTER_AD")
	if !ok {
		return errors.New("AdvertiseGlideClient: UPDATE_MASTER_AD not registered in cedar bindings")
	}
	if opts.Token != "" {
		secConfig, err := htcondor.NewClientSecurityConfig(ctx, opts.Token, addr, int(cmd), "CLIENT", nil)
		if err != nil {
			return fmt.Errorf("AdvertiseGlideClient: security config: %w", err)
		}
		ctx = htcondor.WithSecurityConfig(ctx, secConfig)
	}
	col := htcondor.NewCollector(addr)
	return col.Advertise(ctx, ad, &htcondor.AdvertiseOptions{
		Command: cmd,
		UseTCP:  opts.UseTCP,
		WithAck: opts.WithAck,
	})
}

// DecodeGlideClientAd is the inverse of BuildGlideClientAd. It's
// here for our integration test's "factory shim" — production htgoose
// never decrypts these ads itself. The factory's private key
// recovers the symkey from ReqEncKeyCode and then strips off the
// GlideinEncParam prefix to surface the decrypted params.
//
// Returns the recovered params keyed by the suffix (e.g.
// "frontend_scitoken", "<entry>.idtoken").
func DecodeGlideClientAd(ad *classad.ClassAd, factoryPriv *rsa.PrivateKey) (map[string]string, error) {
	encKeyCodeHex, _ := ad.EvaluateAttrString("ReqEncKeyCode")
	if encKeyCodeHex == "" {
		return nil, errors.New("ReqEncKeyCode missing")
	}
	encKeyCode, err := hex.DecodeString(encKeyCodeHex)
	if err != nil {
		return nil, fmt.Errorf("ReqEncKeyCode hex: %w", err)
	}
	keyIVCode, err := rsa.DecryptOAEP(sha1.New(), rand.Reader, factoryPriv, encKeyCode, nil)
	if err != nil {
		return nil, fmt.Errorf("rsa-oaep decrypt: %w", err)
	}
	key, iv, err := parseKeyIVCode(string(keyIVCode))
	if err != nil {
		return nil, err
	}

	out := map[string]string{}
	for _, attr := range ad.GetAttributes() {
		if !strings.HasPrefix(attr, "GlideinEncParam") {
			continue
		}
		ct, _ := ad.EvaluateAttrString(attr)
		if ct == "" {
			continue
		}
		plain, err := aesCBCDecryptHex(key, iv, ct)
		if err != nil {
			return nil, fmt.Errorf("decrypt %s: %w", attr, err)
		}
		out[strings.TrimPrefix(attr, "GlideinEncParam")] = string(plain)
	}
	return out, nil
}

func parseKeyIVCode(s string) (key, iv []byte, err error) {
	// "cypher:aes_256_cbc,key:<hex32>,iv:<hex16>"
	parts := strings.Split(s, ",")
	if len(parts) != 3 {
		return nil, nil, fmt.Errorf("key_iv_code: expected 3 parts, got %d", len(parts))
	}
	if parts[0] != "cypher:aes_256_cbc" {
		return nil, nil, fmt.Errorf("key_iv_code: unsupported cypher %q", parts[0])
	}
	if !strings.HasPrefix(parts[1], "key:") || !strings.HasPrefix(parts[2], "iv:") {
		return nil, nil, fmt.Errorf("key_iv_code: malformed key/iv parts")
	}
	key, err = hex.DecodeString(strings.TrimPrefix(parts[1], "key:"))
	if err != nil {
		return nil, nil, fmt.Errorf("key hex: %w", err)
	}
	iv, err = hex.DecodeString(strings.TrimPrefix(parts[2], "iv:"))
	if err != nil {
		return nil, nil, fmt.Errorf("iv hex: %w", err)
	}
	return key, iv, nil
}

// aesCBCEncryptHex encrypts plaintext with AES-256-CBC + PKCS#7
// padding, returning hex-encoded ciphertext. Mirrors M2Crypto's
// `SymAES256Key.encrypt_hex` exactly: same cipher, same padding,
// same hex encoding. No IV prepended — the IV comes from the
// key_iv_code envelope, not the ciphertext stream.
func aesCBCEncryptHex(key, iv, plain []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("aes cipher: %w", err)
	}
	padded := pkcs7Pad(plain, block.BlockSize())
	out := make([]byte, len(padded))
	mode := cipher.NewCBCEncrypter(block, iv)
	mode.CryptBlocks(out, padded)
	return hex.EncodeToString(out), nil
}

func aesCBCDecryptHex(key, iv []byte, ctHex string) ([]byte, error) {
	ct, err := hex.DecodeString(ctHex)
	if err != nil {
		return nil, fmt.Errorf("ct hex: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes cipher: %w", err)
	}
	if len(ct)%block.BlockSize() != 0 {
		return nil, errors.New("ct len not multiple of block size")
	}
	out := make([]byte, len(ct))
	mode := cipher.NewCBCDecrypter(block, iv)
	mode.CryptBlocks(out, ct)
	return pkcs7Unpad(out, block.BlockSize())
}

func pkcs7Pad(b []byte, blockSize int) []byte {
	n := blockSize - len(b)%blockSize
	pad := make([]byte, n)
	for i := range pad {
		pad[i] = byte(n)
	}
	return append(b, pad...)
}

func pkcs7Unpad(b []byte, blockSize int) ([]byte, error) {
	if len(b) == 0 || len(b)%blockSize != 0 {
		return nil, errors.New("pkcs7: bad length")
	}
	n := int(b[len(b)-1])
	if n == 0 || n > blockSize || n > len(b) {
		return nil, errors.New("pkcs7: bad padding")
	}
	for _, c := range b[len(b)-n:] {
		if int(c) != n {
			return nil, errors.New("pkcs7: corrupt padding")
		}
	}
	return b[:len(b)-n], nil
}
