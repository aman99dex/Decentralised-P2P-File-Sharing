package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	mrand "math/rand/v2"
	"os"
	"strings"
	"time"

	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/dht"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/direct"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/lan"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/qtls"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/relay"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/session"
)

// rendezvous is how two peers find each other: the local network (no flag), one fixed relay
// (--relay), or the DHT (--bootstrap), where the sender's relay is published under the code's
// nameplate and the receiver looks it up.
type rendezvous struct {
	relayAddr string
	bootstrap []string
}

func newRendezvous(relayFlag, bootstrapFlag string) *rendezvous {
	if relayFlag == "" && bootstrapFlag == "" { // an explicit flag beats the environment
		relayFlag, bootstrapFlag = os.Getenv("P2P_RELAY"), os.Getenv("P2P_BOOTSTRAP")
	}
	if bootstrapFlag != "" {
		return &rendezvous{bootstrap: strings.Split(bootstrapFlag, ",")}
	}
	return &rendezvous{relayAddr: relayFlag}
}

func (r *rendezvous) mode() string {
	switch {
	case r.bootstrap != nil:
		return "dht"
	case r.relayAddr != "":
		return "relay"
	}
	return "lan"
}

// waiting is a sender that has a nameplate and expects one receiver.
type waiting struct {
	nameplate string
	observed  string // our public address, if a relay told us
	senderPub []byte // bound into the PAKE in DHT mode
	wait      func(context.Context) (*qtls.Stream, error)
	close     func()
}

func viaRelay(p *relay.Pending, senderPub []byte) *waiting {
	return &waiting{nameplate: p.Nameplate, observed: p.Observed, senderPub: senderPub, wait: p.Wait, close: p.Close}
}

// allocate gets a nameplate for the sender. In DHT mode it picks a random 6-digit nameplate
// on a relay from the bootstrap list and publishes a signed record for it; the record's key is
// then bound into the PAKE.
func (r *rendezvous) allocate(ctx context.Context, ep *direct.Endpoint) (*waiting, error) {
	switch r.mode() {
	case "lan":
		p, err := lan.Announce(ep)
		if err != nil {
			return nil, err
		}
		return &waiting{nameplate: p.Nameplate, wait: p.Wait, close: p.Close}, nil
	case "relay":
		p, err := relay.Allocate(ctx, ep.Tr, r.relayAddr)
		if err != nil {
			return nil, err
		}
		return viaRelay(p, nil), nil
	}
	node, err := dht.New(ep.Tr, dht.Options{}) // client mode: looks up and publishes, never served
	if err != nil {
		return nil, err
	}
	defer node.Close()
	if err := node.Bootstrap(ctx, r.bootstrap); err != nil {
		return nil, err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		n, _ := rand.Int(rand.Reader, big.NewInt(900_000))
		nameplate := fmt.Sprint(100_000 + n.Int64())
		for _, relayAddr := range r.bootstrap {
			var p *relay.Pending
			p, lastErr = relay.AllocateNameplate(ctx, ep.Tr, relayAddr, nameplate)
			if lastErr != nil {
				continue
			}
			val, _ := json.Marshal(map[string]string{"relay": relayAddr})
			rec := dht.NewRecord(priv, dht.RendezvousKey(nameplate), val, 1, dht.MaxTTL)
			if _, err := node.Publish(ctx, rec); err != nil {
				p.Close()
				return nil, fmt.Errorf("could not publish the code to the DHT: %w", err)
			}
			return viaRelay(p, pub), nil
		}
	}
	return nil, fmt.Errorf("no relay would give us a nameplate: %w", lastErr)
}

// maxBadCodes is how many wrong guesses at the words a DHT receiver lets through per run. Each
// forged record gives its author one guess. Stopping at the first would let one forged record
// block an honest sender; three tolerates two forgers and keeps the total small (ADR-0008).
const maxBadCodes = 3

// claim connects the receiver to the sender and runs the PAKE. In DHT mode it tries the records
// found under the nameplate until one works or maxBadCodes have failed the code check.
func (r *rendezvous) claim(ctx context.Context, ep *direct.Endpoint, nameplate, words string) (*qtls.Stream, *session.Session, error) {
	shake := func(st *qtls.Stream, senderPub []byte) (*session.Session, error) {
		defer context.AfterFunc(ctx, st.Abort)()
		sess, err := session.Handshake(st, false, nameplate, words, senderPub)
		if err != nil {
			st.Abort() // nothing left to deliver, so do not wait for a peer that may be hostile
		}
		return sess, err
	}
	if r.bootstrap == nil {
		var st *qtls.Stream
		var err error
		if r.mode() == "lan" {
			st, err = lan.Find(ctx, ep, nameplate)
		} else {
			st, err = relay.Claim(ctx, ep.Tr, r.relayAddr, nameplate)
		}
		if err != nil {
			return nil, nil, err
		}
		sess, err := shake(st, nil)
		return st, sess, err
	}
	node, err := dht.New(ep.Tr, dht.Options{})
	if err != nil {
		return nil, nil, err
	}
	defer node.Close()
	if err := node.Bootstrap(ctx, r.bootstrap); err != nil {
		return nil, nil, err
	}
	lctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	recs, _, err := node.Lookup(lctx, dht.RendezvousKey(nameplate))
	if err != nil {
		return nil, nil, fmt.Errorf("no sender is publishing code %s (is it typed right, and has it expired?)", nameplate)
	}
	// In random order: records carry a sequence number their author chose, and going by it would
	// let forgers put themselves first.
	mrand.Shuffle(len(recs), func(i, j int) { recs[i], recs[j] = recs[j], recs[i] })
	last := errors.New("no usable record")
	bad := 0
	for _, rec := range recs {
		var v struct{ Relay string }
		if json.Unmarshal(rec.Value, &v) != nil || v.Relay == "" {
			continue
		}
		st, err := relay.Claim(ctx, ep.Tr, v.Relay, nameplate)
		if err != nil {
			last = err
			continue
		}
		sess, err := shake(st, rec.Pub)
		if errors.Is(err, session.ErrBadCode) {
			if bad++; bad == maxBadCodes {
				return nil, nil, fmt.Errorf("%w (%d senders tried; ask for a new code)", err, bad)
			}
		}
		if err != nil {
			last = err
			continue
		}
		return st, sess, nil
	}
	return nil, nil, last
}
