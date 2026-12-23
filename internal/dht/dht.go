// Package dht is a small Kademlia (Maymounkov & Mazières 2002) for finding the relay that
// holds a code's nameplate, so no single relay has to be known in advance (SPEC phase 5).
//
// Design points, each from the research notes in docs/research/dht.md:
//   - Node ID = SHA-256 of an ed25519 public key; every response carries a signature proving
//     the responder holds that key, so contacts cannot lie about who they are.
//   - Client/server mode as in IPFS: only publicly reachable nodes (relays) serve and enter
//     routing tables. Clients (send/receive) look up and publish but are never contacted.
//   - A node enters a routing table only after it answered us directly (no hearsay).
//   - Records are signed by their publisher and bounded in size, count and lifetime.
//   - RPC runs over QUIC streams on the node's single UDP socket.
package dht

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/qtls"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/secure"
)

// ALPN names the DHT protocol on a QUIC connection.
const ALPN = "p2p/1-dht"

const (
	rpcTimeout = 3 * time.Second
	replicas   = 8   // how many of the closest nodes a record is stored on
	maxRounds  = 40  // a lookup over a million honest nodes needs about 20; hostile ones could go on for ever
	maxConns   = 256 // pooled outbound connections
)

type request struct {
	Op     string   `json:"op"` // ping | find_node | find_value | store
	Nonce  []byte   `json:"nonce"`
	From   *Contact `json:"from,omitempty"` // set only by server-mode nodes, and never on a ping
	Target []byte   `json:"target,omitempty"`
	Rec    *Record  `json:"rec,omitempty"`
}

type response struct {
	Pub     []byte    `json:"pub"`
	Proof   []byte    `json:"proof"` // ed25519 over proofMsg
	Nodes   []Contact `json:"nodes,omitempty"`
	Records []Record  `json:"records,omitempty"`
	Err     string    `json:"err,omitempty"`
	// Observed is the requester's address as we see it: free address echo for clients.
	Observed string `json:"observed,omitempty"`
}

// Node is one DHT participant.
type Node struct {
	tr    *quic.Transport
	priv  ed25519.PrivateKey
	pub   ed25519.PublicKey
	self  ID
	addr  string // our public host:port; empty for client-mode nodes
	table *table
	store *store

	mu     sync.Mutex
	echoes []echo // what each server says our public address is, in the order they first answered
	conns  map[string]*quic.Conn
	probe  chan struct{} // bounds concurrent "is this inbound requester real?" pings
}

// echo is one server's report of our public address.
type echo struct {
	from ID
	addr string
}

// maxEchoes is how many servers get a say in what our address is.
const maxEchoes = 32

// Options configure New.
type Options struct {
	Addr      string // our reachable host:port; empty means client mode
	Key       ed25519.PrivateKey
	MaxSubnet int // contacts per /24 per bucket (0 = unlimited; use 2 in production)
}

// New creates a node on an existing QUIC transport (shared with the relay, so one UDP
// socket serves everything). Server mode requires Options.Addr.
func New(tr *quic.Transport, o Options) (*Node, error) {
	if o.Key == nil {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		o.Key = k
	}
	pub := o.Key.Public().(ed25519.PublicKey)
	n := &Node{tr: tr, priv: o.Key, pub: pub, self: IDOf(pub), addr: o.Addr,
		table: newTable(IDOf(pub), o.MaxSubnet), store: newStore(),
		conns: map[string]*quic.Conn{}, probe: make(chan struct{}, 8)}
	return n, nil
}

// Observed is our public address as most DHT servers see it (empty until one has answered).
// One vote per server, so a single liar cannot redirect the addresses we announce. A tie goes
// to whoever answered first, which is a bootstrap node the user chose.
func (n *Node) Observed() (best string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	votes := map[string]int{}
	for _, e := range n.echoes {
		votes[e.addr]++
	}
	for _, e := range n.echoes {
		if votes[e.addr] > votes[best] {
			best = e.addr
		}
	}
	return best
}

func (n *Node) echoed(from ID, addr string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for i := range n.echoes {
		if n.echoes[i].from == from {
			n.echoes[i].addr = addr
			return
		}
	}
	if len(n.echoes) < maxEchoes {
		n.echoes = append(n.echoes, echo{from, addr})
	}
}

// ID is this node's position in the keyspace.
func (n *Node) ID() ID { return n.self }

// Contact is how others reach this node (server mode only).
func (n *Node) Contact() Contact { return Contact{Pub: n.pub, Addr: n.addr} }

// Size is the number of contacts in the routing table.
func (n *Node) Size() int { return n.table.size() }

// Serve listens for DHT connections on its own listener. A relay that already owns the
// transport's listener calls Handle for DHT-negotiated connections instead.
func (n *Node) Serve(ctx context.Context) error {
	tlsConf, err := qtls.Server(ALPN)
	if err != nil {
		return err
	}
	ln, err := n.tr.Listen(tlsConf, qtls.Config())
	if err != nil {
		return err
	}
	go func() { <-ctx.Done(); ln.Close() }()
	for {
		c, err := ln.Accept(ctx)
		if err != nil {
			return nil
		}
		go n.Handle(ctx, c)
	}
}

// Handle serves RPCs on one inbound connection until it closes.
func (n *Node) Handle(ctx context.Context, c *quic.Conn) {
	defer c.CloseWithError(0, "")
	for {
		st, err := c.AcceptStream(ctx)
		if err != nil {
			return
		}
		go n.serveStream(c, st)
	}
}

func (n *Node) serveStream(c *quic.Conn, st *quic.Stream) {
	defer st.Close()
	st.SetDeadline(time.Now().Add(rpcTimeout))
	b, err := secure.ReadFrame(st)
	if err != nil {
		return
	}
	var req request
	if json.Unmarshal(b, &req) != nil || len(req.Nonce) < 16 || len(req.Nonce) > 64 {
		return
	}
	resp := response{Pub: n.pub, Proof: ed25519.Sign(n.priv, proofMsg(c, req.Nonce)), Observed: c.RemoteAddr().String()}
	if n.addr == "" {
		resp.Err = "not a server" // client-mode nodes do not serve
	} else {
		n.handle(&req, &resp, c)
	}
	out, _ := json.Marshal(resp)
	_ = secure.WriteFrame(st, out) // the requester times out and asks another node
}

// proofMsg is what a responder signs: the requester's nonce and a value exported from this
// very TLS connection (RFC 5705). The nonce alone is not enough: a node in the middle could
// forward it to the real owner of a key, hand back that signature, and be filed under the
// owner's ID. The exported value differs on each connection, so a forwarded proof is useless.
func proofMsg(c *quic.Conn, nonce []byte) []byte {
	cs := c.ConnectionState().TLS
	ekm, err := cs.ExportKeyingMaterial("EXPORTER-p2p-dht-proof", nil, 32)
	if err != nil {
		ekm = nil // cannot happen on TLS 1.3, which QUIC requires; peers that disagree simply fail
	}
	return append(append([]byte("p2p/dht/1 resp"), ekm...), nonce...)
}

func (n *Node) handle(req *request, resp *response, c *quic.Conn) {
	if req.From != nil {
		n.verifyLater(*req.From, c)
	}
	switch req.Op {
	case "ping":
	case "find_node", "find_value":
		if len(req.Target) != 32 {
			resp.Err = "bad target"
			return
		}
		t := ID(req.Target)
		if req.Op == "find_value" {
			resp.Records = n.store.get(t, time.Now())
		}
		if len(resp.Records) == 0 {
			resp.Nodes = n.table.closest(t, K)
		}
	case "store":
		if req.Rec == nil {
			resp.Err = "no record"
			return
		}
		if err := n.store.put(*req.Rec, time.Now()); err != nil {
			resp.Err = err.Error()
		}
	default:
		resp.Err = "unknown op"
	}
}

// verifyLater admits an inbound requester to the routing table only after we have called it
// back at the address it claims and it proved it holds the key. Without this a peer could
// plant any contact it likes (poisoning). Bounded, so a flood of requests cannot make us a
// ping cannon.
func (n *Node) verifyLater(c Contact, from *quic.Conn) {
	select {
	case n.probe <- struct{}{}:
	default:
		return
	}
	go func() {
		defer func() { <-n.probe }()
		ctx, cancel := context.WithTimeout(context.Background(), rpcTimeout)
		defer cancel()
		if host, _, err := net.SplitHostPort(c.Addr); err != nil || host == "" {
			return
		}
		_, _ = n.rpc(ctx, c, request{Op: "ping"}) // success inserts it; failure changes nothing
	}()
}

// rpc sends one request and checks the responder's proof. A successful answer from a
// server-mode contact enters the routing table.
func (n *Node) rpc(ctx context.Context, to Contact, req request) (*response, error) {
	req.Nonce = make([]byte, 16)
	rand.Read(req.Nonce)
	// A request with From makes the other side ping us to check it. That ping must not carry From
	// itself, or the two nodes check each other for ever.
	if n.addr != "" && req.Op != "ping" {
		self := n.Contact()
		req.From = &self
	}
	ctx, cancel := context.WithTimeout(ctx, rpcTimeout)
	defer cancel()
	c, st, err := n.openStream(ctx, to.Addr)
	if err != nil {
		return nil, err
	}
	defer st.CancelRead(0)
	stop := context.AfterFunc(ctx, func() { st.SetDeadline(time.Now()) })
	defer stop()
	b, _ := json.Marshal(req)
	if err := secure.WriteFrame(st, b); err != nil {
		return nil, err
	}
	st.Close()
	rb, err := secure.ReadFrame(st)
	if err != nil {
		return nil, err
	}
	var resp response
	if err := json.Unmarshal(rb, &resp); err != nil {
		return nil, err
	}
	if len(resp.Pub) != ed25519.PublicKeySize || !ed25519.Verify(resp.Pub, proofMsg(c, req.Nonce), resp.Proof) {
		return nil, errors.New("responder failed to prove its identity")
	}
	if len(to.Pub) > 0 && IDOf(resp.Pub) != IDOf(to.Pub) {
		return nil, errors.New("responder is not the node we asked for")
	}
	if resp.Err != "" {
		return &resp, errors.New("dht: " + resp.Err)
	}
	if resp.Observed != "" {
		n.echoed(IDOf(resp.Pub), resp.Observed)
	}
	n.admit(Contact{Pub: resp.Pub, Addr: to.Addr, remote: c.RemoteAddr().String()})
	return &resp, nil
}

// admit adds a node that answered us, pinging the oldest entry if its bucket is full.
func (n *Node) admit(c Contact) {
	oldest := n.table.seen(c)
	if oldest == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), rpcTimeout)
		defer cancel()
		if _, err := n.rpc(ctx, *oldest, request{Op: "ping"}); err != nil {
			n.table.replace(*oldest, c)
		}
	}()
}

func (n *Node) openStream(ctx context.Context, addr string) (*quic.Conn, *quic.Stream, error) {
	for attempt := 0; ; attempt++ {
		c, err := n.conn(ctx, addr)
		if err != nil {
			return nil, nil, err
		}
		st, err := c.OpenStreamSync(ctx)
		if err == nil {
			return c, st, nil
		}
		n.drop(addr, c)
		if attempt == 1 {
			return nil, nil, err
		}
	}
}

func (n *Node) conn(ctx context.Context, addr string) (*quic.Conn, error) {
	n.mu.Lock()
	c := n.conns[addr]
	n.mu.Unlock()
	if c != nil && c.Context().Err() == nil {
		return c, nil
	}
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	c, err = n.tr.Dial(ctx, ua, qtls.Client(ALPN), qtls.Config())
	if err != nil {
		return nil, err
	}
	n.mu.Lock()
	if old := n.conns[addr]; old != nil && old.Context().Err() == nil {
		n.mu.Unlock() // lost a race with another goroutine: use theirs
		c.CloseWithError(0, "")
		return old, nil
	}
	// Anyone can make a server dial them (verifyLater), so the pool needs a bound. An evicted
	// connection that was still in use costs its RPC one retry.
	var evicted *quic.Conn
	if len(n.conns) >= maxConns {
		for a, old := range n.conns {
			evicted = old
			delete(n.conns, a)
			break
		}
	}
	n.conns[addr] = c
	n.mu.Unlock()
	if evicted != nil {
		evicted.CloseWithError(0, "")
	}
	return c, nil
}

func (n *Node) drop(addr string, c *quic.Conn) {
	n.mu.Lock()
	if n.conns[addr] == c {
		delete(n.conns, addr)
	}
	n.mu.Unlock()
	c.CloseWithError(0, "")
}

// Close releases pooled connections.
func (n *Node) Close() {
	n.mu.Lock()
	defer n.mu.Unlock()
	for a, c := range n.conns {
		c.CloseWithError(0, "")
		delete(n.conns, a)
	}
}

// Bootstrap contacts the given addresses (their keys are learned from their proofs), then
// looks up our own ID to fill the routing table.
func (n *Node) Bootstrap(ctx context.Context, addrs []string) error {
	ok := 0
	for _, a := range addrs {
		if _, err := n.rpc(ctx, Contact{Addr: a}, request{Op: "ping"}); err == nil {
			ok++
		}
	}
	if ok == 0 {
		return errors.New("no bootstrap node answered")
	}
	n.lookup(ctx, n.self, false)
	return nil
}

// Stats describe one lookup, for the Phase 7 benchmark: Rounds is the number of sequential
// query rounds (the "hops"), RPCs the total requests sent.
type Stats struct{ Rounds, RPCs int }

type cand struct {
	c       Contact
	id      ID
	queried bool
	failed  bool
}

// lookup is the iterative Kademlia lookup: repeatedly ask the Alpha closest not-yet-asked
// candidates for nodes closer to target, until the K closest known nodes have all answered.
// With wantValue it also collects records and stops at the first answer that has some.
func (n *Node) lookup(ctx context.Context, target ID, wantValue bool) ([]Contact, []Record, Stats) {
	var st Stats
	list := map[ID]*cand{}
	add := func(c Contact) {
		id := c.id()
		if id == n.self || len(c.Pub) != ed25519.PublicKeySize || c.Addr == "" {
			return
		}
		if _, ok := list[id]; !ok {
			list[id] = &cand{c: c, id: id}
		}
	}
	for _, c := range n.table.closest(target, K) {
		add(c)
	}
	op := "find_node"
	if wantValue {
		op = "find_value"
	}
	for ctx.Err() == nil && st.Rounds < maxRounds {
		// The K closest live candidates; ask any of them we have not yet asked.
		sorted := sortedCands(list, target)
		var batch []*cand
		live := 0
		for _, c := range sorted {
			if c.failed {
				continue
			}
			if live++; live > K {
				break
			}
			if !c.queried && len(batch) < Alpha {
				batch = append(batch, c)
			}
		}
		if len(batch) == 0 {
			break
		}
		st.Rounds++
		type result struct {
			c    *cand
			resp *response
			err  error
		}
		out := make(chan result, len(batch))
		for _, c := range batch {
			c.queried = true
			st.RPCs++
			go func() {
				resp, err := n.rpc(ctx, c.c, request{Op: op, Target: target[:]})
				out <- result{c, resp, err}
			}()
		}
		var found []Record
		for range batch {
			r := <-out
			if r.err != nil {
				r.c.failed = true
				n.table.remove(r.c.c)
				continue
			}
			// An honest answer has at most maxPerKey records and K nodes. A longer one is an
			// attempt to make us verify and sort junk.
			for _, rec := range r.resp.Records[:min(len(r.resp.Records), maxPerKey)] {
				if bytes.Equal(rec.Key, target[:]) && rec.Verify(time.Now()) == nil {
					found = append(found, rec)
				}
			}
			for _, nc := range r.resp.Nodes[:min(len(r.resp.Nodes), K)] {
				add(nc)
			}
		}
		if wantValue && len(found) > 0 {
			return nil, dedupe(found), st
		}
	}
	var closest []Contact
	for _, c := range sortedCands(list, target) {
		if !c.failed && c.queried {
			if closest = append(closest, c.c); len(closest) == K {
				break
			}
		}
	}
	return closest, nil, st
}

func sortedCands(m map[ID]*cand, target ID) []*cand {
	s := make([]*cand, 0, len(m))
	for _, c := range m {
		s = append(s, c)
	}
	sort.Slice(s, func(i, j int) bool { return closer(target, s[i].id, s[j].id) })
	return s
}

func dedupe(rs []Record) []Record {
	seen := map[string]bool{}
	var out []Record
	for _, r := range rs {
		if k := string(r.Pub) + fmt.Sprint(r.Seq); !seen[k] {
			seen[k] = true
			out = append(out, r)
		}
	}
	return out
}

// FindNode returns the K nodes closest to target that answered, plus lookup statistics.
func (n *Node) FindNode(ctx context.Context, target ID) ([]Contact, Stats) {
	c, _, st := n.lookup(ctx, target, false)
	return c, st
}

// Lookup finds records published under key. Every record it returns has a valid signature.
func (n *Node) Lookup(ctx context.Context, key [32]byte) ([]Record, Stats, error) {
	_, recs, st := n.lookup(ctx, ID(key), true)
	if len(recs) == 0 {
		if n.addr != "" { // a server may hold it itself
			recs = n.store.get(key, time.Now())
		}
		if len(recs) == 0 {
			return nil, st, errors.New("not found")
		}
	}
	return recs, st, nil
}

// Publish stores rec on the nodes closest to its key. It returns how many accepted it.
func (n *Node) Publish(ctx context.Context, rec Record) (int, error) {
	if err := rec.Verify(time.Now()); err != nil {
		return 0, err
	}
	closest, _, _ := n.lookup(ctx, ID(rec.Key), false)
	if len(closest) > replicas {
		closest = closest[:replicas]
	}
	stored := 0
	if n.addr != "" && n.store.put(rec, time.Now()) == nil {
		stored++
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, c := range closest {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := n.rpc(ctx, c, request{Op: "store", Rec: &rec}); err == nil {
				mu.Lock()
				stored++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if stored == 0 {
		return 0, errors.New("no node accepted the record")
	}
	return stored, nil
}
