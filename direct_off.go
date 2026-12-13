//go:build linux && !cgo

package main

import (
	"errors"
	"net"
)

func listenDirect(string) (net.Listener, error) {
	return nil, errors.New("this build has no SMB Direct (build with cgo, libibverbs-dev and librdmacm-dev)")
}

func directCapable(net.IP) bool { return false }