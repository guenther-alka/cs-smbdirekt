package smbd

import (
	"bytes"
	"encoding/binary"
	"io"
	"math/rand"
	"net"
	"testing"
)

// fake: a link that behaves like the peer side of the protocol
type fake struct {
	in, out chan []byte
	done    chan struct{}
	mem     []byte // client memory, address = index
}

func (f *fake) Recv() ([]byte, error) {
	select {
	case m := <-f.in:
		return m, nil
	case <-f.done:
		return nil, io.EOF
	}
}
func (f *fake) Send(b []byte, _ uint32) error {
	select {
	case f.out <- append([]byte(nil), b...):
		return nil
	case <-f.done:
		return io.ErrClosedPipe
	}
}
func (f *fake) ReadRemote(d []byte, a uint64, _ uint32) error  { copy(d, f.mem[a:]); return nil }
func (f *fake) WriteRemote(s []byte, a uint64, _ uint32) error { copy(f.mem[a:], s); return nil }
func (f *fake) RemoteAddr() net.Addr                           { return &net.TCPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 1} }
func (f *fake) LocalAddr() net.Addr                            { return &net.TCPAddr{} }
func (f *fake) Close() error {
	select {
	case <-f.done:
	default:
		close(f.done)
	}
	return nil
}

func data(credits, granted int, payload []byte, remaining int) []byte {
	m := make([]byte, 24+len(payload))
	le := binary.LittleEndian
	le.PutUint16(m[0:], uint16(credits))
	le.PutUint16(m[2:], uint16(granted))
	le.PutUint32(m[8:], uint32(remaining))
	le.PutUint32(m[12:], 24)
	le.PutUint32(m[16:], uint32(len(payload)))
	copy(m[24:], payload)
	return m
}

func open(t *testing.T) (*Conn, *fake) {
	f := &fake{in: make(chan []byte, 2000), out: make(chan []byte, 2000), done: make(chan struct{}), mem: make([]byte, 4<<20)}
	r := make([]byte, 20)
	le := binary.LittleEndian
	le.PutUint16(r[0:], Version)
	le.PutUint16(r[2:], Version)
	le.PutUint16(r[6:], 255)
	le.PutUint32(r[8:], 1364)
	le.PutUint32(r[12:], 1364) // peer receive size
	le.PutUint32(r[16:], 1<<20)
	f.in <- r
	c, err := Accept(f)
	if err != nil {
		t.Fatal(err)
	}
	resp := <-f.out
	if len(resp) != 32 || le.Uint32(resp[20:]) != 1364 || le.Uint16(resp[10:]) != 255 {
		t.Fatalf("negotiate response % x", resp)
	}
	return c, f
}

func TestFragmentsAndCredits(t *testing.T) {
	c, f := open(t)
	defer c.Close()
	msg := make([]byte, 100000)
	rand.Read(msg)
	// receive: fragmented, the first one grants us few credits
	for i := 0; i < len(msg); i += 1000 {
		n := min(1000, len(msg)-i)
		g := 0
		if i == 0 {
			g = 3
		}
		f.in <- data(255, g, msg[i:i+n], len(msg)-i-n)
	}
	got := make([]byte, 4+len(msg))
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got[4:], msg) || binary.BigEndian.Uint32(got) != uint32(len(msg)) {
		t.Fatal("reassembly", err)
	}
	// send: blocks until the peer grants more
	res := make(chan error, 1)
	go func() {
		_, err := c.Write(got)
		res <- err
	}()
	var back []byte
	for len(back) < len(msg) {
		m := <-f.out
		if len(m) > 1364 {
			t.Fatal("too long")
		}
		if len(m) > 24 {
			back = append(back, m[24:]...)
		}
		f.in <- data(255, 1, nil, 0)
	}
	if err := <-res; err != nil || !bytes.Equal(back, msg) {
		t.Fatal("send", err)
	}
}

func TestDescriptors(t *testing.T) {
	c, f := open(t)
	defer c.Close()
	src := make([]byte, 3<<20)
	rand.Read(src)
	desc := make([]byte, 32)
	le := binary.LittleEndian
	le.PutUint64(desc[0:], 100)
	le.PutUint32(desc[12:], 2<<20)
	le.PutUint64(desc[16:], 100+2<<20)
	le.PutUint32(desc[28:], 1<<20)
	if err := c.RDMAWrite(src, desc); err != nil || !bytes.Equal(f.mem[100:100+len(src)], src) {
		t.Fatal("write", err)
	}
	dst := make([]byte, len(src))
	if err := c.RDMARead(dst, desc); err != nil || !bytes.Equal(dst, src) {
		t.Fatal("read", err)
	}
	if c.RDMAWrite(make([]byte, 4<<20), desc) == nil || c.RDMAWrite(src, desc[:5]) == nil {
		t.Fatal("bad descriptors accepted")
	}
}
