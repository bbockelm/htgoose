package factory_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"golang.org/x/crypto/ssh"

	"github.com/bbockelm/htgoose/internal/factory"
)

// TestSSHBackend_KeyboardInteractive_Inproc spins up a Go SSH server
// that requires keyboard-interactive authentication with a known set
// of prompts. It then drives the SSH backend's PromptChannel,
// verifying that:
//
//   1. The challenge fires (we see the AuthPrompt with our prompts).
//   2. Answering via the PromptChannel completes auth.
//   3. The factory's RunAgent over the resulting session works.
//
// This is the authoritative kbd-interactive test — the openssh-based
// test in sshbackend_test.go covers the wire format but depends on
// the local sshd build supporting kbd-interactive (PAM etc.) which we
// can't assume in CI.
func TestSSHBackend_KeyboardInteractive_Inproc(t *testing.T) {
	want := "letmein-" + randTokenStr(t)
	srv, addr := startInprocSSHServer(t, want)
	defer srv.Close()

	pc := factory.NewPromptChannel()
	target := &factory.Target{
		ID:      "tgt-kbd-inproc",
		Name:    "tgt-kbd-inproc",
		Mode:    factory.TargetModeSSH,
		SSHHost: addr.IP.String(),
		SSHPort: addr.Port,
		SSHUser: "alice",
		Enabled: true,
	}
	b := &factory.SSHBackend{
		Target:           target,
		Prompts:          pc,
		Logger:           zerolog.New(zerolog.NewTestWriter(t)),
		HostKeyCallback:  ssh.InsecureIgnoreHostKey(),
		ConnectTimeout:   5 * time.Second,
		ChallengeTimeout: 5 * time.Second,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Drive prompt answers.
	seen := make(chan factory.AuthPrompt, 4)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case p := <-pc.Prompts:
				seen <- p
				// Answer each question with our expected token (the
				// server checks for exact match).
				answers := make([]string, len(p.Questions))
				for i := range answers {
					answers[i] = want
				}
				select {
				case pc.Answers <- factory.AuthResponse{SessionID: p.SessionID, Answers: answers}:
				case <-ctx.Done():
					return
				}
			}
		}
	}()

	if err := b.Dial(ctx); err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = b.Close() }()

	select {
	case p := <-seen:
		if p.User != "alice" {
			t.Errorf("prompt user = %q, want alice", p.User)
		}
		if len(p.Questions) == 0 {
			t.Errorf("prompt had no questions")
		}
		if p.SessionID == "" {
			t.Errorf("prompt missing session id")
		}
		t.Logf("got prompt: instruction=%q questions=%v", p.Instruction, p.Questions)
	case <-time.After(2 * time.Second):
		t.Fatalf("never saw a kbd-interactive prompt")
	}

	// Now run a command via the established session.
	gotOut := ""
	as, err := b.RunAgent(ctx, "/bin/echo", []string{"OK_FROM_INPROC"},
		func(stream, line string) {
			if stream == "stdout" {
				gotOut += line
			}
		})
	if err != nil {
		t.Fatalf("RunAgent: %v", err)
	}
	_ = as.Wait()
	if !strings.Contains(gotOut, "OK_FROM_INPROC") {
		t.Errorf("expected OK_FROM_INPROC in stdout, got %q", gotOut)
	}
}

// startInprocSSHServer spins up a one-connection Go SSH server that
// requires kbd-interactive auth: it issues one challenge with one
// "Password:" question and accepts only `want` as the answer. After
// auth, exec/shell sessions are accepted and reply on stdout.
func startInprocSSHServer(t *testing.T, want string) (*inprocSSHServer, *net.TCPAddr) {
	t.Helper()
	hostKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("hostkey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	cfg := &ssh.ServerConfig{
		KeyboardInteractiveCallback: func(meta ssh.ConnMetadata, ch ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			answers, err := ch(meta.User(), "MFA required", []string{"Password: "}, []bool{false})
			if err != nil {
				return nil, err
			}
			if len(answers) != 1 || answers[0] != want {
				return nil, errors.New("bad password")
			}
			return &ssh.Permissions{}, nil
		},
	}
	cfg.AddHostKey(signer)

	srv := &inprocSSHServer{ln: ln}
	go srv.accept(t, cfg)
	return srv, ln.Addr().(*net.TCPAddr)
}

type inprocSSHServer struct {
	ln net.Listener
}

func (s *inprocSSHServer) Close() { _ = s.ln.Close() }

func (s *inprocSSHServer) accept(t *testing.T, cfg *ssh.ServerConfig) {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go func() {
			sconn, chans, reqs, err := ssh.NewServerConn(c, cfg)
			if err != nil {
				_ = c.Close()
				return
			}
			defer func() { _ = sconn.Close() }()
			go ssh.DiscardRequests(reqs)
			for nc := range chans {
				if nc.ChannelType() != "session" {
					_ = nc.Reject(ssh.UnknownChannelType, "")
					continue
				}
				ch, creqs, err := nc.Accept()
				if err != nil {
					continue
				}
				go func() {
					defer func() { _ = ch.Close() }()
					var cmd string
					for req := range creqs {
						switch req.Type {
						case "exec":
							// payload = 4-byte length + command
							if len(req.Payload) >= 4 {
								cmd = string(req.Payload[4:])
							}
							_ = req.Reply(true, nil)
							// Trivial parser: "/bin/echo X Y" → write "X Y\n".
							rest := strings.TrimSpace(strings.TrimPrefix(cmd, "/bin/echo"))
							_, _ = io.WriteString(ch, rest+"\n")
							_, _ = ch.SendRequest("exit-status", false, exitStatus(0))
							return
						case "shell":
							_ = req.Reply(true, nil)
							_, _ = io.WriteString(ch, "no-shell\n")
							return
						default:
							_ = req.Reply(false, nil)
						}
					}
				}()
			}
		}()
	}
}

func exitStatus(code uint32) []byte {
	return []byte{
		byte(code >> 24), byte(code >> 16), byte(code >> 8), byte(code),
	}
}

func randTokenStr(t *testing.T) string {
	t.Helper()
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	const alpha = "abcdefghijklmnopqrstuvwxyz0123456789"
	out := make([]byte, len(b))
	for i, v := range b {
		out[i] = alpha[int(v)%len(alpha)]
	}
	return string(out)
}
