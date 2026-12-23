package dht

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// countingConn counts the packets a node sends. It hides the *net.UDPConn so that quic-go has
// to go through WriteTo.
type countingConn struct {
	net.PacketConn
	sent atomic.Int64
}

func (c *countingConn) WriteTo(b []byte, a net.Addr) (int, error) {
	c.sent.Add(1)
	return c.PacketConn.WriteTo(b, a)
}

func countedServer(t *testing.T) (*Node, *countingConn) {
	t.Helper()
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	cc := &countingConn{PacketConn: udp}
	tr := &quic.Transport{Conn: cc}
	n, err := New(tr, Options{Addr: udp.LocalAddr().String()})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go n.Serve(ctx)
	t.Cleanup(func() { cancel(); n.Close(); tr.Close(); udp.Close() })
	return n, cc
}

// Checking a requester is itself a request. When it carried the checker's own address, the other
// side checked back, and two idle relays pinged each other as fast as the CPU allowed.
func TestIdleNodesAreSilent(t *testing.T) {
	a, ca := countedServer(t)
	b, cb := countedServer(t)
	if err := b.Bootstrap(ctxT(t), []string{a.addr}); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); a.Size() == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("a never verified b, so this test would prove nothing")
		}
	}
	time.Sleep(500 * time.Millisecond) // acknowledgements still under way
	before := ca.sent.Load() + cb.sent.Load()
	time.Sleep(2 * time.Second)
	if n := ca.sent.Load() + cb.sent.Load() - before; n > 10 {
		t.Fatalf("two idle nodes exchanged %d packets in 2 s", n)
	}
}

// The limit per subnet went by the address a node claimed, and a hostname has no subnet.
func TestSubnetCapCountsRealAddresses(t *testing.T) {
	v := spawn(t, true)
	v.n.table.maxSubnet = 2
	for range 24 {
		e := spawn(t, true)
		_, port, _ := net.SplitHostPort(e.n.addr)
		if _, err := v.n.rpc(ctxT(t), Contact{Addr: "localhost:" + port}, request{Op: "ping"}); err != nil {
			t.Skipf("localhost does not lead to 127.0.0.1 here: %v", err)
		}
	}
	for i, b := range v.n.table.buckets {
		if len(b) > 2 {
			t.Fatalf("bucket %d holds %d nodes from one address", i, len(b))
		}
	}
}

// The last server to answer used to decide what our address is, so one liar could make a sharer
// announce an address of its choice.
func TestOneLiarCannotChangeOurAddress(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	liar := evilServer(t, func(c *quic.Conn, req request) response {
		return response{Pub: pub, Proof: ed25519.Sign(priv, proofMsg(c, req.Nonce)), Observed: "6.6.6.6:6"}
	})
	a, b, me := spawn(t, true), spawn(t, true), spawn(t, false)
	for _, addr := range []string{a.n.addr, b.n.addr, liar, liar} {
		if _, err := me.n.rpc(ctxT(t), Contact{Addr: addr}, request{Op: "ping"}); err != nil {
			t.Fatal(err)
		}
	}
	if got, want := me.n.Observed(), me.tr.Conn.LocalAddr().String(); got != want {
		t.Fatalf("our address is now %s, want %s", got, want)
	}
}
