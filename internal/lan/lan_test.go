package lan

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/direct"
)

func endpoint(t *testing.T) *direct.Endpoint {
	t.Helper()
	ep, err := direct.NewEndpoint(ALPN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ep.Close() })
	return ep
}

func announce(t *testing.T) *Pending {
	t.Helper()
	p, err := Announce(endpoint(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

func TestFindReachesTheRightSender(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	a, b := announce(t), announce(t) // two senders share the port; each answers only for itself
	if a.Nameplate == b.Nameplate {
		t.Skip("both picked the same number")
	}
	got := make(chan error, 1)
	go func() {
		st, err := b.Wait(ctx)
		if err == nil {
			_, err = st.Write([]byte("b"))
		}
		got <- err
	}()
	st, err := Find(ctx, endpoint(t), b.Nameplate)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	buf := make([]byte, 1)
	if _, err := st.Read(buf); err != nil || buf[0] != 'b' {
		t.Fatalf("read %q, %v", buf, err)
	}
	if err := <-got; err != nil {
		t.Fatal(err)
	}
}

func TestFindGivesUp(t *testing.T) {
	announce(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := Find(ctx, endpoint(t), "0"); !errors.Is(err, ErrNotFound) { // 0 is never handed out
		t.Fatalf("got %v", err)
	}
}

// A forged source address must not turn a sender into an amplifier: a question shorter than the
// answer gets none.
func TestAnswerIsNeverLongerThanTheQuestion(t *testing.T) {
	p := announce(t)
	c, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ask := func(q []byte) int {
		// Straight to the socket: multicast is not what is being tested.
		if _, err := c.WriteToUDP(q, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: group.Port}); err != nil {
			t.Fatal(err)
		}
		c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, _, _ := c.ReadFromUDP(make([]byte, 512))
		return n
	}
	full := append(tag(askTag, p.Nameplate), 0, 0)
	if n := ask(full); n > len(full) {
		t.Fatalf("%d bytes in, %d bytes out", len(full), n)
	}
	if n := ask(full[:len(full)-2]); n != 0 {
		t.Fatalf("a question of %d bytes got an answer of %d", len(full)-2, n)
	}
}
