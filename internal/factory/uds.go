// Unix-domain-socket listener for local admin access.
//
// We mount the same chi router that backs the HTTP API on a UDS at a
// path derived from the HTCondor config (HTGOOSE_FACTORY_UDS_PATH).
// All requests are pre-attached an admin user identified by the
// kernel-reported peer UID. Two cases:
//
//   - Peer UID == htgoose process UID → treated as the "local admin".
//     A synthetic user with RoleAdmin is stashed on r.Context() so
//     downstream handlers see them.
//   - Peer UID != htgoose process UID → 403. We do not currently map
//     other local UIDs to htgoose users.
//
// This file is Linux-only because SO_PEERCRED + ucred is Linux-specific.
// On non-Linux we fall back to "no-op listener" which always returns
// closed.
package factory

import (
	"context"
	"net"
	"net/http"

	"github.com/bbockelm/htgoose/internal/auth"
)

// LocalAdminUser is the synthetic user that UDS callers see attached
// to their request context. Its DisplayName/email are derived from
// the resolved peer UID at request time (best-effort).
//
// The role list is always {RoleAdmin}.
var localAdminBaseUser = auth.User{
	ID:          "local-admin",
	DisplayName: "Local admin (UDS)",
	Status:      "active",
}

// UDSConfig configures the UDS listener.
type UDSConfig struct {
	// Path is the absolute filesystem path the listener binds to. The
	// caller is responsible for unlinking a stale path first.
	Path string

	// Mode is the filesystem mode to chmod the socket to (default 0600).
	Mode uint32

	// Handler is the HTTP handler to serve over the socket. The
	// listener attaches an authenticated admin user to ctx before
	// dispatching.
	Handler http.Handler
}

// ServeUDS runs the UDS server until the context is cancelled.
// Returns nil on graceful shutdown.
func ServeUDS(ctx context.Context, cfg UDSConfig) error {
	ln, err := bindUDS(cfg.Path, cfg.Mode)
	if err != nil {
		return err
	}
	defer func() { _ = ln.Close() }()

	srv := &http.Server{
		Handler: wrapWithLocalAdmin(cfg.Handler),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if uc, ok := c.(*uidConn); ok {
				return withPeerUID(ctx, uc.uid)
			}
			return ctx
		},
	}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	err = srv.Serve(ln)
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

func wrapWithLocalAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uid, ok := peerUID(r)
		if !ok {
			http.Error(w, "UDS peer credential unavailable", http.StatusForbidden)
			return
		}
		if !uidIsLocalAdmin(uid) {
			http.Error(w, "UDS peer is not the htgoose UID", http.StatusForbidden)
			return
		}
		u := localAdminBaseUser
		ctx := auth.WithUser(r.Context(), &u, []string{auth.RoleAdmin})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// peerUID is filled in by the OS-specific files. r.RemoteAddr alone
// doesn't carry the UID for AF_UNIX, so we stash the resolved UID on
// the http.Request via context in the listener.
func peerUID(r *http.Request) (uint32, bool) {
	v, ok := r.Context().Value(udsCtxKey{}).(uint32)
	return v, ok
}

type udsCtxKey struct{}

// withPeerUID attaches a resolved peer UID to a context.
func withPeerUID(ctx context.Context, uid uint32) context.Context {
	return context.WithValue(ctx, udsCtxKey{}, uid)
}

// uidConnListener wraps a net.Listener so that every Accepted conn
// carries the kernel-reported peer UID. http.Server then exposes it
// to handlers via a connection-context callback.
type uidConnListener struct {
	net.Listener
}

// uidConn is one accepted UDS connection plus its resolved peer UID.
type uidConn struct {
	net.Conn
	uid uint32
}

func (l *uidConnListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	uc, ok := c.(*net.UnixConn)
	if !ok {
		_ = c.Close()
		return nil, errNotUnixConn
	}
	uid, err := resolvePeerUID(uc)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	return &uidConn{Conn: c, uid: uid}, nil
}
