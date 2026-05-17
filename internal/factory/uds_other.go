//go:build !linux

package factory

import (
	"errors"
	"net"
	"net/http"
)

var errNotUnixConn = errors.New("factory: UDS accepted non-unix conn")

// bindUDS on non-Linux platforms returns a "not implemented" error.
// The daemon's caller skips UDS bring-up when this fires.
func bindUDS(path string, mode uint32) (net.Listener, error) {
	return nil, errors.New("factory: UDS listener not supported on this OS")
}

func resolvePeerUID(_ *net.UnixConn) (uint32, error) {
	return 0, errors.New("factory: SO_PEERCRED not supported on this OS")
}

func uidIsLocalAdmin(_ uint32) bool { return false }

func hookConnContext(_ net.Conn, r *http.Request) *http.Request { return r }
