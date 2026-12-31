package srtpwrap

import (
	"bytes"
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// pair: a client of this package over a loopback socket and the session the
// package's own listener accepts for it.
func pair(t *testing.T) (client, server net.Conn, srv *Server, uc *net.UDPConn) {
	t.Helper()
	srv, err := Listen(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	uc, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = uc.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), HandshakeTimeout)
	defer cancel()
	client, err = Client(ctx, uc, srv.Addr(), &atomic.Int64{})
	if err != nil {
		t.Fatalf("the client's handshake: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	server, err = srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return client, server, srv, uc
}

// bothWays: a packet still passes each way.
func bothWays(t *testing.T, when string, client, server net.Conn) {
	t.Helper()
	buf := make([]byte, 1600)
	if _, err := client.Write([]byte("up")); err != nil {
		t.Fatalf("%s: the client cannot write: %v", when, err)
	}
	_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := server.Read(buf); err != nil || string(buf[:n]) != "up" {
		t.Fatalf("%s: nothing comes from the client (%v)", when, err)
	}
	if _, err := server.Write([]byte("dn")); err != nil {
		t.Fatalf("%s: the server cannot write: %v", when, err)
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := client.Read(buf); err != nil || string(buf[:n]) != "dn" {
		t.Fatalf("%s: the client's session is over (%v)", when, err)
	}
}

// rec: one DTLS 1.2 record.
func rec(typ byte, epoch uint16, seq uint64, body ...byte) []byte {
	b := []byte{typ, 0xfe, 0xfd, byte(epoch >> 8), byte(epoch), byte(seq >> 40), byte(seq >> 32), byte(seq >> 24), byte(seq >> 16), byte(seq >> 8), byte(seq),
		byte(len(body) >> 8), byte(len(body))}
	return append(b, body...)
}

func cat(rs ...[]byte) []byte {
	var b []byte
	for _, r := range rs {
		b = append(b, r...)
	}
	return b
}

var (
	fatalAlert = []byte{2, 40}
	closeAlert = []byte{1, 0}
	helloPiece = []byte{1, 0, 0, 1, 0, 9, 0, 0, 0, 0, 0, 1, 7} // one byte of a ClientHello, message 9
)

// The peer's goodbye ends the session at once: a Read parked on it returns
// net.ErrClosed, where it used to wait for echoes two minutes stale.
func TestThePeersGoodbyeIsHeard(t *testing.T) {
	client, server, _, _ := pair(t)
	bothWays(t, "before the goodbye", client, server)
	_ = server.Close()
	_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := client.Read(make([]byte, 1600)); err != net.ErrClosed {
		t.Fatalf("behind the server's goodbye the client's Read ended with %v", err)
	}
}

// A session nobody says goodbye to stands, and the watcher leaves with a
// client that is closed by its own side.
func TestNoGoodbyeNoEnd(t *testing.T) {
	client, server, _, _ := pair(t)
	time.Sleep(300 * time.Millisecond)
	bothWays(t, "with nothing said", client, server)
	w := client.(*wrappedConn)
	_ = client.Close()
	select {
	case <-w.closed:
	default:
		t.Fatal("a closed client is not closed")
	}
}

// Of a datagram that comes behind the handshake the plain records that are no
// handshake message are cut out, wherever they stand, and the rest is heard as
// it was sent; a datagram pion would not take apart is not heard at all.
func TestWhatIsHeardBehindTheHandshake(t *testing.T) {
	hs0 := rec(22, 0, 7, helloPiece...)
	hs1 := rec(22, 1, 8, 9, 9, 9, 9)        // an encrypted handshake message
	bye1 := rec(21, 1, 9, 5, 5, 5, 5, 5, 5) // an encrypted alert: the peer's goodbye
	app1 := rec(23, 1, 10, 1, 2, 3)
	for _, c := range []struct {
		name     string
		in, want []byte
	}{
		{"a plain fatal alert alone", rec(21, 0, 1, fatalAlert...), nil},
		{"a plain close_notify alone", rec(21, 0, 1, closeAlert...), nil},
		{"a plain alert behind a handshake message", cat(hs0, rec(21, 0, 2, fatalAlert...)), hs0},
		{"a plain alert before a handshake message", cat(rec(21, 0, 2, fatalAlert...), hs0), hs0},
		{"a plain alert between two", cat(hs0, rec(21, 0, 2, closeAlert...), hs1), cat(hs0, hs1)},
		{"plain application data", cat(hs0, rec(23, 0, 3, 'x')), hs0},
		{"a plain change-cipher-spec, right or wrong", cat(rec(20, 0, 4, 1), rec(20, 0, 5, 2), hs1), hs1},
		{"a plain record of an unknown type", cat(rec(30, 0, 6, 'x'), bye1), bye1},
		{"the encrypted goodbye", bye1, bye1},
		{"encrypted records of every kind", cat(hs1, app1, bye1, rec(20, 1, 11, 1)), cat(hs1, app1, bye1, rec(20, 1, 11, 1))},
		{"a plain handshake message alone", hs0, hs0},
		{"a record cut short", hs0[:len(hs0)-1], nil},
		{"a record and a piece of a header", cat(hs0, bye1[:9]), nil},
		{"a header with nothing behind it", rec(21, 0, 1), nil},
	} {
		in := append([]byte(nil), c.in...)
		if got := afterHandshake(in); !bytes.Equal(got, c.want) {
			t.Errorf("%s: %d bytes are heard of %d, %d should be", c.name, len(got), len(c.in), len(c.want))
		}
	}
}

// Now that the end of the DTLS leg ends the session, a plain record sent to
// the client from the server's address must end nothing — neither by what pion
// would do on it here nor by the fatal alert it would send the server.
func TestNoPlainRecordEndsTheSession(t *testing.T) {
	client, server, srv, uc := pair(t)
	for _, d := range [][]byte{
		rec(21, 0, 1000, fatalAlert...),
		rec(21, 0, 1001, closeAlert...),
		cat(rec(22, 0, 1002, helloPiece...), rec(21, 0, 1003, fatalAlert...)),
		cat(rec(20, 0, 1004, 1), rec(21, 0, 1005, closeAlert...)),
		rec(23, 0, 1006, 'x'),
		cat(rec(22, 0, 1007, helloPiece...), rec(23, 0, 1008, 'x')),
		rec(20, 0, 1009, 2),
		rec(30, 0, 1010, 'x'),
		rec(21, 0, 1011, 2),
	} {
		if _, err := srv.raw.WriteTo(d, uc.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(200 * time.Millisecond) // what pion does with a record it hears, it does in its own time
	bothWays(t, "plain records sent to the client", client, server)
}
