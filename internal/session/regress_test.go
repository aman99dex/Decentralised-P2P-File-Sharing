package session_test

import (
	"errors"
	"testing"
	"time"

	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/relay"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/session"
)

// A stranger who claims the nameplate and then says nothing used to hang the sender for ever.
func TestSilentPeerDoesNotHangTheHandshake(t *testing.T) {
	addr := startRelay(t, nil)
	p, err := relay.Allocate(ctxT(t), nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	mute, err := relay.Claim(ctxT(t), nil, addr, p.Nameplate)
	if err != nil {
		t.Fatal(err)
	}
	defer mute.Close()
	st, err := p.Wait(ctxT(t))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := session.Handshake(st, true, p.Nameplate, "a-b-c", nil); done <- err }()
	select {
	case err := <-done:
		if err == nil || errors.Is(err, session.ErrBadCode) {
			t.Fatalf("got %v, want a timeout", err)
		}
	case <-time.After(25 * time.Second):
		t.Fatal("handshake with a silent peer never ended")
	}
}
