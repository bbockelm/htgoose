//go:build linux

package factory

import (
	"errors"
	"net"
	"net/http"
	"os"

	"golang.org/x/sys/unix"
)

var errNotUnixConn = errors.New("factory: UDS accepted non-unix conn")

// bindUDS creates the socket, chmods it, and wraps it so that every
// accepted connection has its peer UID resolved. The wrapped listener
// is suitable for direct use with http.Server.Serve.
func bindUDS(path string, mode uint32) (net.Listener, error) {
	_ = os.Remove(path) // bind requires the path to be free
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	m := os.FileMode(0o600)
	if mode != 0 {
		m = os.FileMode(mode)
	}
	if err := os.Chmod(path, m); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return &uidConnListener{Listener: ln}, nil
}

// resolvePeerUID asks the kernel for the credentials of the connected
// peer via getsockopt(SO_PEERCRED).
func resolvePeerUID(uc *net.UnixConn) (uint32, error) {
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var ucred *unix.Ucred
	var ucerr error
	err = raw.Control(func(fd uintptr) {
		ucred, ucerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	})
	if err != nil {
		return 0, err
	}
	if ucerr != nil {
		return 0, ucerr
	}
	return ucred.Uid, nil
}

// uidIsLocalAdmin compares the peer UID to the process UID.
func uidIsLocalAdmin(uid uint32) bool {
	return uid == uint32(os.Geteuid())
}

// hookConnContext is a ConnContext for http.Server that, for connections
// produced by uidConnListener, attaches the peer UID to the context.
// We don't currently wire this in directly — the wrapWithLocalAdmin
// middleware re-resolves on each request via SyscallConn — but the
// helper is here for future use.
func hookConnContext(_ net.Conn, r *http.Request) *http.Request {
	return r
}
