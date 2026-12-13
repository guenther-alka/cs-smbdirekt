//go:build linux && cgo

package main

// direct.go: SMB Direct listener (rdma + smbd) for the SMB server. Needs cgo, see direct_off.go.

import (
	"log"
	"net"
	"sync"

	"cs-smbdirekt/rdma"
	"cs-smbdirekt/smbd"
)

// directListener: a net.Listener whose connections speak SMB Direct
type directListener struct {
	r     *rdma.Listener
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func listenDirect(addr string) (net.Listener, error) {
	r, err := rdma.Listen(addr, smbd.RecvCredits, smbd.PacketSize)
	if err != nil {
		return nil, err
	}
	l := &directListener{r: r, conns: make(chan net.Conn), done: make(chan struct{})}
	go func() {
		for {
			link, err := r.Accept()
			if err != nil {
				select {
				case <-l.done:
				default:
					log.Printf("smb direct: %v", err)
					l.Close()
				}
				return
			}
			go func() { // negotiation must not block the accept loop
				c, err := smbd.Accept(link)
				if err != nil {
					log.Printf("smb direct %s: %v", link.RemoteAddr(), err)
					return
				}
				select {
				case l.conns <- c:
					log.Printf("smb direct %s: connected", link.RemoteAddr())
				case <-l.done:
					c.Close()
				}
			}()
		}
	}()
	return l, nil
}

func (l *directListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *directListener) Close() error {
	l.once.Do(func() {
		close(l.done)
		l.r.Close()
	})
	return nil
}

func (l *directListener) Addr() net.Addr { return &net.TCPAddr{} }

// directCapable: for FSCTL_QUERY_NETWORK_INTERFACE_INFO
func directCapable(ip net.IP) bool { return rdma.Capable(ip.String()) }