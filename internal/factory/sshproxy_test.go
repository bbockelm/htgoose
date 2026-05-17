package factory

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"golang.org/x/crypto/ssh"
)

// TestParseProxyJumpSpec covers the simple cases pelican supports.
func TestParseProxyJumpSpec(t *testing.T) {
	cases := []struct {
		in, defUser string
		want        []proxyHop
	}{
		{"", "alice", nil},
		{"bastion.example.org", "alice",
			[]proxyHop{{user: "alice", host: "bastion.example.org", port: 22}}},
		{"bob@bastion.example.org:2222", "alice",
			[]proxyHop{{user: "bob", host: "bastion.example.org", port: 2222}}},
		{"h1,bob@h2:2200, h3", "alice", []proxyHop{
			{user: "alice", host: "h1", port: 22},
			{user: "bob", host: "h2", port: 2200},
			{user: "alice", host: "h3", port: 22},
		}},
		{" , , ", "alice", nil}, // all-empty
	}
	for _, c := range cases {
		got := parseProxyJumpSpec(c.in, c.defUser)
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("parseProxyJumpSpec(%q, %q) = %+v; want %+v", c.in, c.defUser, got, c.want)
		}
	}
}

// TestSSHBackend_ProxyJump_Inproc proves the proxy-chain path works
// end-to-end: a Go SSH bastion accepts a public-key login and forwards
// direct-tcpip channels; a second Go SSH server is the final target.
// SSHBackend.Dial with target.ProxyJump set must tunnel through the
// bastion, complete the handshake with the target, and exec.
func TestSSHBackend_ProxyJump_Inproc(t *testing.T) {
	// Final target SSH server.
	targetPub, targetServer, targetAddr := startSSHServerKeyOnly(t)
	defer targetServer.Close()

	// Bastion SSH server — accepts the same key and forwards direct-tcpip.
	_, bastionServer, bastionAddr := startSSHJumpServer(t, targetPub)
	defer bastionServer.Close()

	// Both servers accept the test's RSA key. Build a Creds from it.
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("genkey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	keyPEM := marshalRSAPrivateKey(t, key)

	// Re-key both servers to accept *this* key.
	targetServer.allowedKey = signer.PublicKey()
	bastionServer.allowedKey = signer.PublicKey()

	target := &Target{
		ID:        "tgt-proxy",
		Name:      "tgt-proxy",
		Mode:      TargetModeSSH,
		SSHHost:   "127.0.0.1",
		SSHPort:   targetAddr.Port,
		SSHUser:   "alice",
		ProxyJump: "127.0.0.1:" + itoa(bastionAddr.Port),
	}
	b := &SSHBackend{
		Target:          target,
		Creds:           SSHCredentials{PrivateKey: keyPEM},
		Logger:          zerolog.New(zerolog.NewTestWriter(t)),
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		ConnectTimeout:  5 * time.Second,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := b.Dial(ctx); err != nil {
		t.Fatalf("Dial via proxy: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })

	// Quick sanity: a session through the tunnel works.
	got := ""
	as, err := b.RunAgent(ctx, "/bin/echo", []string{"VIA_PROXY"},
		func(stream, line string) {
			if stream == "stdout" {
				got += line
			}
		})
	if err != nil {
		t.Fatalf("RunAgent: %v", err)
	}
	_ = as.Wait()
	if !strings.Contains(got, "VIA_PROXY") {
		t.Errorf("stdout = %q, want to contain VIA_PROXY", got)
	}

	// Closing the backend must shut down the bastion client too.
	_ = b.Close()
	if b.client != nil || len(b.proxyClients) != 0 {
		t.Errorf("Close left state behind: client=%v proxyClients=%d",
			b.client, len(b.proxyClients))
	}
}

// ---- in-process SSH servers (mini) -------------------------------------

type miniSSHServer struct {
	ln         net.Listener
	hostSigner ssh.Signer
	allowedKey ssh.PublicKey
	forward    bool // when true, accept and forward direct-tcpip channels
}

func (s *miniSSHServer) Close() { _ = s.ln.Close() }

// startSSHServerKeyOnly: minimal exec-only SSH server that accepts one
// pubkey. /bin/echo X Y → "X Y\n".
func startSSHServerKeyOnly(t *testing.T) (ssh.PublicKey, *miniSSHServer, *net.TCPAddr) {
	t.Helper()
	srv := newMiniSSHServer(t, false)
	go srv.accept(t)
	return srv.allowedKey, srv, srv.ln.Addr().(*net.TCPAddr)
}

// startSSHJumpServer: SSH server that accepts pubkey AND forwards
// direct-tcpip channels. Used as the bastion in proxy-jump tests.
// `acceptedDownstream` is left in the signature for symmetry but not
// used; the bastion forwards to *any* host the client requests.
func startSSHJumpServer(t *testing.T, _ ssh.PublicKey) (ssh.PublicKey, *miniSSHServer, *net.TCPAddr) {
	t.Helper()
	srv := newMiniSSHServer(t, true)
	go srv.accept(t)
	return srv.allowedKey, srv, srv.ln.Addr().(*net.TCPAddr)
}

func newMiniSSHServer(t *testing.T, forward bool) *miniSSHServer {
	t.Helper()
	hostKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("hostkey: %v", err)
	}
	hsigner, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatalf("hsigner: %v", err)
	}
	// Placeholder allowedKey; the test re-assigns once it has its own
	// client key.
	pkey, _ := rsa.GenerateKey(rand.Reader, 2048)
	psigner, _ := ssh.NewSignerFromKey(pkey)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	return &miniSSHServer{
		ln:         ln,
		hostSigner: hsigner,
		allowedKey: psigner.PublicKey(),
		forward:    forward,
	}
}

func (s *miniSSHServer) accept(t *testing.T) {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handleConn(t, c)
	}
}

func (s *miniSSHServer) handleConn(t *testing.T, c net.Conn) {
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if string(key.Marshal()) != string(s.allowedKey.Marshal()) {
				return nil, errors.New("unauthorized key")
			}
			return &ssh.Permissions{}, nil
		},
	}
	cfg.AddHostKey(s.hostSigner)

	sconn, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		_ = c.Close()
		return
	}
	defer func() { _ = sconn.Close() }()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		switch nc.ChannelType() {
		case "session":
			ch, creqs, err := nc.Accept()
			if err != nil {
				continue
			}
			go handleSession(ch, creqs)
		case "direct-tcpip":
			if !s.forward {
				_ = nc.Reject(ssh.UnknownChannelType, "")
				continue
			}
			go handleDirectTCPIP(t, nc)
		default:
			_ = nc.Reject(ssh.UnknownChannelType, "")
		}
	}
}

func handleSession(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer func() { _ = ch.Close() }()
	for req := range reqs {
		if req.Type == "exec" && len(req.Payload) >= 4 {
			cmd := string(req.Payload[4:])
			_ = req.Reply(true, nil)
			rest := strings.TrimSpace(strings.TrimPrefix(cmd, "/bin/echo"))
			_, _ = io.WriteString(ch, rest+"\n")
			_, _ = ch.SendRequest("exit-status", false, exitStatusBytes(0))
			return
		}
		_ = req.Reply(false, nil)
	}
}

// directTCPIPPayload is the SSH direct-tcpip request payload.
type directTCPIPPayload struct {
	DestHost   string
	DestPort   uint32
	OriginHost string
	OriginPort uint32
}

func handleDirectTCPIP(t *testing.T, nc ssh.NewChannel) {
	var p directTCPIPPayload
	if err := ssh.Unmarshal(nc.ExtraData(), &p); err != nil {
		_ = nc.Reject(ssh.Prohibited, "bad direct-tcpip payload")
		return
	}
	dial := net.JoinHostPort(p.DestHost, itoa(int(p.DestPort)))
	upstream, err := net.DialTimeout("tcp", dial, 5*time.Second)
	if err != nil {
		_ = nc.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	ch, reqs, err := nc.Accept()
	if err != nil {
		_ = upstream.Close()
		return
	}
	go ssh.DiscardRequests(reqs)
	go func() {
		_, _ = io.Copy(upstream, ch)
		_ = upstream.Close()
	}()
	go func() {
		_, _ = io.Copy(ch, upstream)
		_ = ch.Close()
	}()
}

func exitStatusBytes(code uint32) []byte {
	return []byte{byte(code >> 24), byte(code >> 16), byte(code >> 8), byte(code)}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	neg := false
	if i < 0 {
		neg = true
		i = -i
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	if neg {
		return "-" + string(b)
	}
	return string(b)
}

// marshalRSAPrivateKey emits an OpenSSH-compatible PEM block.
func marshalRSAPrivateKey(t *testing.T, key *rsa.PrivateKey) []byte {
	t.Helper()
	pemBlock, err := ssh.MarshalPrivateKey(key, "factory-proxy-test")
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return pemEncode(pemBlock.Type, pemBlock.Bytes)
}

// pemEncode is a tiny PEM encoder so we don't import "encoding/pem" at
// the top — keeps the test file self-contained.
func pemEncode(typ string, body []byte) []byte {
	const cols = 64
	out := []byte("-----BEGIN " + typ + "-----\n")
	enc := base64StdEnc(body)
	for len(enc) > cols {
		out = append(out, enc[:cols]...)
		out = append(out, '\n')
		enc = enc[cols:]
	}
	if len(enc) > 0 {
		out = append(out, enc...)
		out = append(out, '\n')
	}
	return append(out, []byte("-----END "+typ+"-----\n")...)
}

func base64StdEnc(b []byte) []byte {
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	out := make([]byte, 0, ((len(b)+2)/3)*4)
	for i := 0; i < len(b); i += 3 {
		n := len(b) - i
		if n > 3 {
			n = 3
		}
		var v uint32
		for j := 0; j < n; j++ {
			v = v<<8 | uint32(b[i+j])
		}
		v <<= uint32(8 * (3 - n))
		for j := 0; j < 4; j++ {
			if j > n {
				out = append(out, '=')
				continue
			}
			out = append(out, alpha[(v>>(18-6*j))&0x3f])
		}
	}
	return out
}
