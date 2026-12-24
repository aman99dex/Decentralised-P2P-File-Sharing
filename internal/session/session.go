// Package session turns a raw stream to the peer (relayed, direct or LAN) into an
// authenticated, encrypted secure.Conn: SPAKE2 from the code's words, key confirmation,
// then the record layer (ADR-0003, ADR-0004). Nothing but the PAKE messages and the two
// confirmation MACs crosses the stream before both MACs verify.
package session

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/secure"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/spake2"
)

// ErrBadCode means key confirmation failed: the peer used a different code, or someone is
// in the middle. Both sides abort and the nameplate is already burned by the relay.
var ErrBadCode = errors.New("code check failed: the other side used a different code, or the connection was tampered with")

// Timeout bounds the handshake. Without it, a stranger who claims the nameplate and then
// says nothing would keep the sender waiting for ever.
const Timeout = 15 * time.Second

// Session is an authenticated channel plus what later steps (direct paths) need to prove
// they talk to the same peer.
type Session struct {
	Conn *secure.Conn // path 0, over whatever stream the handshake ran on
	Ke   []byte       // PAKE secret; feeds per-path keys
	TT   []byte       // PAKE transcript; bound into path confirmation
}

// Handshake runs the PAKE as the sender (role A) or receiver (role B) and returns the
// Session for path 0. nameplate and words come from wordcode.Parse. senderPub, when not nil
// (DHT mode), is bound into the sender's PAKE identity: a receiver that followed a forged
// rendezvous record runs the PAKE against the wrong identity and confirmation fails (ADR-0008).
func Handshake(stream io.ReadWriter, isSender bool, nameplate, words string, senderPub []byte) (*Session, error) {
	if d, ok := stream.(interface{ SetDeadline(time.Time) error }); ok {
		if err := d.SetDeadline(time.Now().Add(Timeout)); err != nil {
			return nil, err
		}
		defer func() { _ = d.SetDeadline(time.Time{}) }() // a dead stream fails on its next use
	}
	w := spake2.DeriveW(nameplate, words)
	ex, mine, err := spake2.Start(isSender, w, append(bytes.Clone(spake2.IDSender), senderPub...), spake2.IDReceiver, spake2.AAD)
	if err != nil {
		return nil, err
	}
	var keys *spake2.Keys
	if isSender {
		if err := secure.WriteFrame(stream, mine); err != nil {
			return nil, err
		}
		peer, err := readExact(stream, 65)
		if err != nil {
			return nil, fmt.Errorf("handshake: %w", err)
		}
		if keys, err = ex.Finish(peer); err != nil {
			return nil, err
		}
		if err := secure.WriteFrame(stream, keys.Confirm); err != nil {
			return nil, err
		}
		cB, err := readExact(stream, 32)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return nil, fmt.Errorf("handshake: %w", err)
		}
		if err != nil || !keys.Verify(cB) { // a receiver that sees a bad MAC hangs up without a word
			return nil, ErrBadCode
		}
	} else {
		peer, err := readExact(stream, 65)
		if err != nil {
			return nil, fmt.Errorf("handshake: %w", err)
		}
		if err := secure.WriteFrame(stream, mine); err != nil {
			return nil, err
		}
		if keys, err = ex.Finish(peer); err != nil {
			return nil, err
		}
		cA, err := readExact(stream, 32)
		if err != nil {
			return nil, fmt.Errorf("handshake: %w", err)
		}
		if !keys.Verify(cA) {
			return nil, ErrBadCode // abort without answering: no oracle for the guesser
		}
		if err := secure.WriteFrame(stream, keys.Confirm); err != nil {
			return nil, err
		}
	}
	c, err := secure.New(stream, keys.Ke, 0, isSender)
	if err != nil {
		return nil, err
	}
	return &Session{Conn: c, Ke: keys.Ke, TT: keys.TT}, nil
}

func readExact(r io.Reader, n int) ([]byte, error) {
	b, err := secure.ReadFrame(r)
	if err != nil {
		return nil, err
	}
	if len(b) != n {
		return nil, fmt.Errorf("unexpected message of %d bytes", len(b))
	}
	return bytes.Clone(b), nil
}
