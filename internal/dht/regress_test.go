package dht

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/qtls"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/secure"
)

// Expired records used to be dropped only when someone asked for their key, so a node that had
// seen maxKeys codes refused every new one for ever.
func TestFullStoreMakesRoomFromExpiredRecords(t *testing.T) {
	s := newStore()
	_, p, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	for i := range maxKeys {
		var k [32]byte
		binary.BigEndian.PutUint64(k[:], uint64(i))
		s.recs[k] = map[string]Record{"x": {Expiry: now.Add(-time.Minute).Unix()}}
	}
	if err := s.put(NewRecord(p, RendezvousKey("1"), nil, 1, time.Minute), now); err != nil {
		t.Fatalf("a store full of expired records refused a new one: %v", err)
	}
}

// evilServer answers every RPC with whatever reply builds.
func evilServer(t *testing.T, reply func(c *quic.Conn, req request) response) string {
	t.Helper()
	tn := spawn(t, false)
	conf, _ := qtls.Server(ALPN)
	ln, err := tn.tr.Listen(conf, qtls.Config())
	if err != nil {
		t.Fatal(err)
	}
	serve := func(c *quic.Conn) {
		for {
			st, err := c.AcceptStream(context.Background())
			if err != nil {
				return
			}
			b, _ := secure.ReadFrame(st)
			var req request
			json.Unmarshal(b, &req)
			out, _ := json.Marshal(reply(c, req))
			secure.WriteFrame(st, out)
			st.Close()
		}
	}
	go func() {
		for {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	return tn.tr.Conn.LocalAddr().String()
}

// One response may carry about 1 MiB of made-up contacts. Sorting them hashed two keys per
// comparison in an insertion sort, so one hostile node could burn minutes of a victim's CPU.
func TestContactFloodIsBounded(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	flood := make([]Contact, 8000)
	for i := range flood {
		k := make([]byte, 32)
		rand.Read(k)
		flood[i] = Contact{Pub: k, Addr: fmt.Sprintf("127.0.0.1:%d", 1+i%9)}
	}
	addr := evilServer(t, func(c *quic.Conn, req request) response {
		return response{Pub: pub, Proof: ed25519.Sign(priv, proofMsg(c, req.Nonce)), Nodes: flood}
	})
	victim := spawn(t, false)
	if _, err := victim.n.rpc(ctxT(t), Contact{Addr: addr}, request{Op: "ping"}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	victim.n.FindNode(ctx, ID{})
	if el := time.Since(start); el > 5*time.Second {
		t.Fatalf("lookup overran its 2 s deadline by %v", el-2*time.Second)
	}
}

func ctxT(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// A record signed for another key must not be returned for the key we asked about.
func TestLookupIgnoresRecordsForOtherKeys(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	addr := evilServer(t, func(c *quic.Conn, req request) response {
		return response{Pub: pub, Proof: ed25519.Sign(priv, proofMsg(c, req.Nonce)),
			Records: []Record{NewRecord(priv, RendezvousKey("other"), []byte("x"), 1, time.Minute)}}
	})
	v := spawn(t, false)
	if err := v.n.Bootstrap(ctxT(t), []string{addr}); err != nil {
		t.Fatal(err)
	}
	if recs, _, err := v.n.Lookup(ctxT(t), RendezvousKey("mine")); err == nil {
		t.Fatalf("got %d records signed for a different key", len(recs))
	}
}

// Mallory owns no key of Bob's, but can forward the victim's nonce to Bob and hand back Bob's
// signature. Unless the proof is tied to the connection, the victim files Mallory's address
// under Bob's ID.
func TestProofCannotBeForwarded(t *testing.T) {
	bob, mallory := spawn(t, true), spawn(t, false)
	addr := evilServer(t, func(_ *quic.Conn, req request) response {
		_, st, err := mallory.n.openStream(ctxT(t), bob.n.addr)
		if err != nil {
			t.Error(err)
			return response{}
		}
		b, _ := json.Marshal(request{Op: "ping", Nonce: req.Nonce})
		secure.WriteFrame(st, b)
		rb, _ := secure.ReadFrame(st)
		var resp response
		json.Unmarshal(rb, &resp)
		return resp
	})
	v := spawn(t, false)
	if _, err := v.n.rpc(ctxT(t), Contact{Pub: bob.n.pub, Addr: addr}, request{Op: "ping"}); err == nil {
		t.Fatal("Mallory passed as Bob by forwarding the nonce")
	}
}
