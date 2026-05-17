// ProxyJump support for the SSH backend.
//
// We port the minimum needed from pelican's
// reference/pelican/ssh_posixv2/auth.go: parseProxyJumpSpec and
// dialViaProxy. The shape:
//
//   1. Split target.ProxyJump on "," → ordered list of hops.
//   2. Dial hop[0] directly (TCP + SSH handshake) with the same auth
//      methods as the final target.
//   3. For each subsequent hop[i], open a TCP channel from hop[i-1]'s
//      SSH client to hop[i] (via ssh.Client.Dial), then run an SSH
//      handshake over that channel.
//   4. From the last hop, open a TCP channel to the final target and
//      run the SSH handshake there.
//
// Each intermediate ssh.Client is stashed on SSHBackend.proxyClients
// so Close() can shut them down in reverse order.
//
// Auth: every hop uses the same []ssh.AuthMethod as the final target.
// That works when the operator's SSH agent (or stored credentials)
// authorizes on all hops — the common pyglidein deployment shape.
// Per-hop credentials would need new schema and is left for later.
package factory

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// proxyHop describes one parsed [user@]host[:port] hop.
type proxyHop struct {
	user string
	host string
	port int
}

// parseProxyJumpSpec splits "h1,user@h2:2222,h3" into hops. Defaults:
// user = defaultUser, port = 22. Empty input returns nil.
func parseProxyJumpSpec(spec, defaultUser string) []proxyHop {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil
	}
	var out []proxyHop
	for _, raw := range strings.Split(spec, ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		h := proxyHop{user: defaultUser, port: 22}
		if at := strings.Index(raw, "@"); at != -1 {
			h.user = raw[:at]
			raw = raw[at+1:]
		}
		if colon := strings.LastIndex(raw, ":"); colon != -1 {
			h.host = raw[:colon]
			if p, err := strconv.Atoi(raw[colon+1:]); err == nil {
				h.port = p
			}
		} else {
			h.host = raw
		}
		out = append(out, h)
	}
	return out
}

// addr returns "host:port" for dialing.
func (h proxyHop) addr() string {
	return net.JoinHostPort(h.host, strconv.Itoa(h.port))
}

// dialViaProxy walks the proxy chain and returns an ssh.Client
// connected to the final targetAddr. The intermediate clients are
// returned as a slice so the caller can stash them and close them on
// shutdown.
//
// targetAddr is the host:port of the *final* target (after all proxy
// hops). targetConfig is the ssh.ClientConfig that should be used for
// the final handshake; its Auth slice is reused for every hop.
//
// Cancellation: every step honors ctx — if ctx is cancelled mid-dial,
// already-opened proxy clients are closed and the error is returned.
func dialViaProxy(ctx context.Context, hops []proxyHop, targetAddr string, targetConfig *ssh.ClientConfig) (*ssh.Client, []*ssh.Client, error) {
	if len(hops) == 0 {
		return nil, nil, errors.New("factory: dialViaProxy with empty hops")
	}
	var proxyClients []*ssh.Client
	success := false
	defer func() {
		if !success {
			for _, pc := range proxyClients {
				_ = pc.Close()
			}
		}
	}()

	for i, hop := range hops {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		hopCfg := &ssh.ClientConfig{
			User:            hop.user,
			Auth:            targetConfig.Auth,
			HostKeyCallback: targetConfig.HostKeyCallback,
			Timeout:         targetConfig.Timeout,
		}
		if hopCfg.Timeout == 0 {
			hopCfg.Timeout = 30 * time.Second
		}

		var client *ssh.Client
		var err error
		if i == 0 {
			client, err = sshDialContext(ctx, "tcp", hop.addr(), hopCfg)
		} else {
			prev := proxyClients[i-1]
			conn, derr := dialViaProxyConn(ctx, prev, "tcp", hop.addr())
			if derr != nil {
				return nil, nil, fmt.Errorf("factory: dial hop %d (%s) through proxy: %w", i+1, hop.addr(), derr)
			}
			sshConn, chans, reqs, herr := sshNewClientConnWithContext(ctx, conn, hop.addr(), hopCfg)
			if herr != nil {
				_ = conn.Close()
				return nil, nil, fmt.Errorf("factory: ssh handshake to hop %d (%s): %w", i+1, hop.addr(), herr)
			}
			client = ssh.NewClient(sshConn, chans, reqs)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("factory: dial hop %d (%s): %w", i+1, hop.addr(), err)
		}
		proxyClients = append(proxyClients, client)
	}

	// Final hop: tunnel to the target through the last proxy.
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	last := proxyClients[len(proxyClients)-1]
	conn, err := dialViaProxyConn(ctx, last, "tcp", targetAddr)
	if err != nil {
		return nil, nil, fmt.Errorf("factory: dial target %s through proxy: %w", targetAddr, err)
	}
	sshConn, chans, reqs, err := sshNewClientConnWithContext(ctx, conn, targetAddr, targetConfig)
	if err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("factory: ssh handshake to target %s: %w", targetAddr, err)
	}
	success = true
	return ssh.NewClient(sshConn, chans, reqs), proxyClients, nil
}

// dialViaProxyConn opens a TCP channel through an existing ssh.Client
// with context cancellation. The Go ssh package's Client.Dial doesn't
// take a context, so we run it in a goroutine.
func dialViaProxyConn(ctx context.Context, client *ssh.Client, network, addr string) (net.Conn, error) {
	type res struct {
		c net.Conn
		e error
	}
	done := make(chan res, 1)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		c, e := client.Dial(network, addr)
		done <- res{c, e}
	}()
	select {
	case <-ctx.Done():
		// Wait for the goroutine, then close any conn it produced.
		go func() {
			wg.Wait()
			select {
			case r := <-done:
				if r.c != nil {
					_ = r.c.Close()
				}
			default:
			}
		}()
		return nil, ctx.Err()
	case r := <-done:
		return r.c, r.e
	}
}

// sshNewClientConnWithContext wraps ssh.NewClientConn with context support.
// (Copied from pelican's auth.go pattern — needed because ssh.NewClientConn
// blocks on the handshake without honoring a context.)
func sshNewClientConnWithContext(ctx context.Context, conn net.Conn, addr string, config *ssh.ClientConfig) (ssh.Conn, <-chan ssh.NewChannel, <-chan *ssh.Request, error) {
	type res struct {
		sc    ssh.Conn
		chans <-chan ssh.NewChannel
		reqs  <-chan *ssh.Request
		err   error
	}
	done := make(chan res, 1)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		sc, chans, reqs, err := ssh.NewClientConn(conn, addr, config)
		done <- res{sc, chans, reqs, err}
	}()
	select {
	case <-ctx.Done():
		_ = conn.Close()
		wg.Wait()
		return nil, nil, nil, ctx.Err()
	case r := <-done:
		return r.sc, r.chans, r.reqs, r.err
	}
}
