package direct_test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/direct"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/manifest"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/qtls"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/relay"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/session"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/transfer"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/wordcode"
)

type peers struct {
	sSess, rSess *session.Session
	sEp, rEp     *direct.Endpoint
	sObs, rObs   string
}

// connect pairs a sender and receiver through a real relay, each with its own endpoint, and
// runs the PAKE, exactly like the CLI does up to the point where the path is chosen.
func connect(t *testing.T) (*peers, context.Context) {
	t.Helper()
	srv, err := relay.Listen(relay.DefaultConfig("127.0.0.1:0"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	go srv.Serve(ctx)

	p := &peers{}
	if p.sEp, err = direct.NewEndpoint(); err != nil {
		t.Fatal(err)
	}
	if p.rEp, err = direct.NewEndpoint(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.sEp.Close(); p.rEp.Close() })

	words, _ := wordcode.New()
	pend, err := relay.Allocate(ctx, p.sEp.Tr, srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	p.sObs = pend.Observed
	type res struct {
		s   *session.Session
		err error
	}
	sc := make(chan res, 1)
	go func() {
		st, err := pend.Wait(ctx)
		if err != nil {
			sc <- res{nil, err}
			return
		}
		t.Cleanup(func() { st.Close() })
		s, err := session.Handshake(st, true, pend.Nameplate, words, nil)
		sc <- res{s, err}
	}()
	rst, err := relay.Claim(ctx, p.rEp.Tr, srv.Addr().String(), pend.Nameplate)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rst.Close() })
	p.rObs = rst.Observed
	if p.rSess, err = session.Handshake(rst, false, pend.Nameplate, words, nil); err != nil {
		t.Fatal(err)
	}
	r := <-sc
	if r.err != nil {
		t.Fatal(r.err)
	}
	p.sSess = r.s
	return p, ctx
}

func opts(obs string, loopback bool) direct.Options {
	return direct.Options{Observed: obs, AllowLoopback: loopback, Timeout: 4 * time.Second}
}

func TestUpgradeToDirectAndTransfer(t *testing.T) {
	p, ctx := connect(t)
	src := filepath.Join(t.TempDir(), "data.bin")
	payload := bytes.Repeat([]byte("direct path! "), 1<<18) // ~3.4 MB
	os.WriteFile(src, payload, 0o644)
	m, err := manifest.Scan(src)
	if err != nil {
		t.Fatal(err)
	}

	sCh := make(chan error, 1)
	go func() {
		c, info, err := direct.Upgrade(ctx, p.sEp, p.sSess, true, opts(p.sObs, true))
		if err != nil {
			sCh <- err
			return
		}
		defer info.Close()
		sCh <- transfer.Send(c, m, nil)
	}()
	c, info, err := direct.Upgrade(ctx, p.rEp, p.rSess, false, opts(p.rObs, true))
	if err != nil {
		t.Fatalf("receiver upgrade: %v", err)
	}
	defer info.Close()
	dest := t.TempDir()
	if _, err := transfer.Receive(c, transfer.Options{Dest: dest, Confirm: func(string, int, int64) bool { return true }}); err != nil {
		t.Fatalf("receive over direct path: %v", err)
	}
	if err := <-sCh; err != nil {
		t.Fatalf("send over direct path: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(dest, "data.bin")); !bytes.Equal(got, payload) {
		t.Fatal("file differs after the direct transfer")
	}
	if info.Remote == "" {
		t.Fatal("no path info")
	}
}

func TestNoUsableCandidatesFallsBackTogether(t *testing.T) {
	p, ctx := connect(t)
	sErr := make(chan error, 1)
	go func() {
		_, _, err := direct.Upgrade(ctx, p.sEp, p.sSess, true, directOpts(p.sObs))
		sErr <- err
	}()
	_, _, rerr := direct.Upgrade(ctx, p.rEp, p.rSess, false, directOpts(p.rObs))
	if !errors.Is(rerr, direct.ErrNoDirect) || !errors.Is(<-sErr, direct.ErrNoDirect) {
		t.Fatalf("both sides must report ErrNoDirect, got receiver %v", rerr)
	}
	// The relayed session is still usable afterwards.
	go p.sSess.Conn.WriteMsg(1, []byte("still relayed"))
	if typ, msg, err := p.rSess.Conn.ReadMsg(); err != nil || typ != 1 || string(msg) != "still relayed" {
		t.Fatalf("relayed path broke after a failed upgrade: %v", err)
	}
}

// A stranger who reaches the receiver's UDP port (for example a hostile relay that knows both
// addresses) completes QUIC but cannot produce the path MAC, so it never becomes the path.
func TestStrangerDialingInIsRejected(t *testing.T) {
	p, ctx := connect(t)
	stranger, err := direct.NewEndpoint()
	if err != nil {
		t.Fatal(err)
	}
	defer stranger.Close()
	go func() {
		ua, _ := net.ResolveUDPAddr("udp", p.rObs)
		qc, err := stranger.Tr.Dial(ctx, ua, qtls.Client(direct.ALPN), qtls.Config())
		if err != nil {
			return
		}
		st, err := qc.OpenStreamSync(ctx)
		if err != nil {
			return
		}
		st.Write(append([]byte{0, 0, 0, 32}, make([]byte, 32)...)) // a frame with a wrong MAC
		time.Sleep(time.Second)
		qc.CloseWithError(0, "")
	}()

	sCh := make(chan error, 1)
	go func() {
		c, info, err := direct.Upgrade(ctx, p.sEp, p.sSess, true, opts(p.sObs, true))
		if err == nil {
			defer info.Close()
			c.WriteMsg(1, []byte("hi"))
			c.End()
		}
		sCh <- err
	}()
	c, info, err := direct.Upgrade(ctx, p.rEp, p.rSess, false, opts(p.rObs, true))
	if err != nil {
		t.Fatalf("real peer failed to connect while a stranger was knocking: %v", err)
	}
	defer info.Close()
	if typ, msg, err := c.ReadMsg(); err != nil || typ != 1 || string(msg) != "hi" {
		t.Fatalf("got %d %q %v from the direct path", typ, msg, err)
	}
	if _, port, _ := net.SplitHostPort(info.Remote); port == strconv.Itoa(stranger.Port()) {
		t.Fatal("the stranger became the path")
	}
	if err := <-sCh; err != nil {
		t.Fatal(err)
	}
}

// Behind a symmetric NAT the receiver's packets leave through a port that is in no candidate
// list. If they reach the sender, the sender must dial the address they came from.
func TestSenderLearnsAddressFromPunchPackets(t *testing.T) {
	p, ctx := connect(t)
	sCh := make(chan error, 1)
	go func() {
		c, info, err := direct.Upgrade(ctx, p.sEp, p.sSess, true, opts(p.sObs, true))
		if err == nil {
			defer info.Close()
			c.WriteMsg(1, []byte("hi"))
			c.End()
		}
		sCh <- err
	}()
	o := opts(p.rObs, true)
	o.Local = []string{"192.0.2.1:9"} // the only address it advertises leads nowhere
	c, info, err := direct.Upgrade(ctx, p.rEp, p.rSess, false, o)
	if err != nil {
		t.Fatal(err)
	}
	defer info.Close()
	if typ, msg, err := c.ReadMsg(); err != nil || typ != 1 || string(msg) != "hi" {
		t.Fatalf("got %d %q %v from the direct path", typ, msg, err)
	}
	if err := <-sCh; err != nil {
		t.Fatal(err)
	}
}

// directOpts advertises only an unreachable address (TEST-NET-1), so the attempt must time
// out and both sides must fall back, whatever real network interfaces the machine has.
func directOpts(obs string) direct.Options {
	return direct.Options{Observed: obs, Local: []string{"192.0.2.1:9"}, Timeout: 2 * time.Second}
}
