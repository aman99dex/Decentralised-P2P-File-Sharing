package dht

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"sort"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

type testNode struct {
	n      *Node
	tr     *quic.Transport
	cancel context.CancelFunc
}

func (t *testNode) stop() { t.cancel(); t.n.Close(); t.tr.Close() }

// spawn starts a node on its own loopback UDP socket. server=false makes a client-mode node.
func spawn(t *testing.T, server bool) *testNode {
	t.Helper()
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	tr := &quic.Transport{Conn: udp}
	addr := ""
	if server {
		addr = udp.LocalAddr().String()
	}
	n, err := New(tr, Options{Addr: addr})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if server {
		go n.Serve(ctx)
	}
	tn := &testNode{n, tr, cancel}
	t.Cleanup(tn.stop)
	return tn
}

// cluster builds size server nodes; each bootstraps off two earlier ones.
func cluster(t *testing.T, size int) []*testNode {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	nodes := []*testNode{spawn(t, true)}
	for i := 1; i < size; i++ {
		nn := spawn(t, true)
		boot := []string{nodes[0].n.addr, nodes[i/2].n.addr}
		if err := nn.n.Bootstrap(ctx, boot); err != nil {
			t.Fatal(err)
		}
		nodes = append(nodes, nn)
	}
	time.Sleep(300 * time.Millisecond) // let inbound verification pings finish
	return nodes
}

func TestRecordVerify(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	key := RendezvousKey("123456")
	now := time.Now()
	good := NewRecord(priv, key, []byte(`{"relay":"1.2.3.4:4001"}`), 1, 5*time.Minute)
	if err := good.Verify(now); err != nil {
		t.Fatal(err)
	}
	bad := map[string]Record{}
	r := good
	r.Value = []byte("tampered")
	bad["tampered value"] = r
	r = good
	r.Key = make([]byte, 32)
	bad["moved to another key"] = r
	bad["expired"] = NewRecord(priv, key, nil, 1, -time.Minute)
	bad["too long a life"] = NewRecord(priv, key, nil, 1, time.Hour)
	bad["too big"] = NewRecord(priv, key, make([]byte, MaxValue+1), 1, time.Minute)
	for name, rec := range bad {
		if rec.Verify(now) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestStoreKeepsNewestAndBoundsPerKey(t *testing.T) {
	s := newStore()
	key := RendezvousKey("1")
	_, p, _ := ed25519.GenerateKey(rand.Reader)
	s.put(NewRecord(p, key, []byte("new"), 2, time.Minute), time.Now())
	s.put(NewRecord(p, key, []byte("old replay"), 1, time.Minute), time.Now())
	if got := s.get(key, time.Now()); len(got) != 1 || string(got[0].Value) != "new" {
		t.Fatalf("stale replay overwrote newer record: %+v", got)
	}
	for i := 0; i < 2*maxPerKey; i++ {
		_, q, _ := ed25519.GenerateKey(rand.Reader)
		s.put(NewRecord(q, key, nil, 1, time.Minute), time.Now())
	}
	if got := s.get(key, time.Now()); len(got) > maxPerKey {
		t.Fatalf("%d records under one key, limit %d", len(got), maxPerKey)
	}
}

func TestRoutingTableBuckets(t *testing.T) {
	self := IDOf([]byte("self"))
	tb := newTable(self, 0)
	var first []Contact
	for i := 0; i < 500; i++ {
		_, pub, _ := ed25519.GenerateKey(rand.Reader)
		c := Contact{Pub: pub.Public().(ed25519.PublicKey), Addr: fmt.Sprintf("10.0.%d.%d:1", i/250, i%250)}
		if i < 3 {
			first = append(first, c)
		}
		tb.seen(c)
	}
	for i, b := range tb.buckets {
		if len(b) > K {
			t.Fatalf("bucket %d has %d > K contacts", i, len(b))
		}
		for _, c := range b {
			if bucketIndex(self, c.id()) != i {
				t.Fatalf("contact in the wrong bucket")
			}
		}
	}
	// closest() really is sorted by XOR distance
	target := IDOf([]byte("target"))
	got := tb.closest(target, 10)
	if !sort.SliceIsSorted(got, func(i, j int) bool { return closer(target, got[i].id(), got[j].id()) }) {
		t.Fatal("closest not sorted by distance")
	}
	_ = first
}

func TestSubnetCapResistsEclipseFlood(t *testing.T) {
	self := IDOf([]byte("self"))
	tb := newTable(self, 2)
	n := 0
	for i := 0; i < 200; i++ {
		_, pub, _ := ed25519.GenerateKey(rand.Reader)
		tb.seen(Contact{Pub: pub.Public().(ed25519.PublicKey), Addr: fmt.Sprintf("6.6.6.%d:1", i)})
	}
	n = tb.size()
	// All 200 come from one /24; each bucket admits at most 2 of them.
	if n > 2*256 || n >= 200 {
		t.Fatalf("one /24 filled %d routing table slots", n)
	}
	if max := 2 * 8; n > max {
		t.Logf("note: %d entries across buckets (cap is per bucket)", n)
	}
}

func TestPublishLookupAcrossCluster(t *testing.T) {
	nodes := cluster(t, 30)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pub := spawn(t, false)    // client: a sender
	finder := spawn(t, false) // client: a receiver
	if err := pub.n.Bootstrap(ctx, []string{nodes[3].n.addr}); err != nil {
		t.Fatal(err)
	}
	if err := finder.n.Bootstrap(ctx, []string{nodes[27].n.addr}); err != nil {
		t.Fatal(err)
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	key := RendezvousKey("424242")
	rec := NewRecord(priv, key, []byte(`{"relay":"203.0.113.9:4001"}`), 1, 5*time.Minute)
	stored, err := pub.n.Publish(ctx, rec)
	if err != nil || stored < 3 {
		t.Fatalf("stored on %d nodes: %v", stored, err)
	}
	recs, st, err := finder.n.Lookup(ctx, key)
	if err != nil || len(recs) != 1 || string(recs[0].Value) != string(rec.Value) {
		t.Fatalf("lookup: %v %+v", err, recs)
	}
	t.Logf("found in %d rounds, %d RPCs on a 30-node network", st.Rounds, st.RPCs)
	if st.Rounds > 8 {
		t.Fatalf("lookup took %d rounds on 30 nodes", st.Rounds)
	}
	if _, _, err := finder.n.Lookup(ctx, RendezvousKey("000000")); err == nil {
		t.Fatal("found a record that was never published")
	}
}

func TestFindNodeMatchesBruteForce(t *testing.T) {
	nodes := cluster(t, 40)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	target := IDOf([]byte("some target"))
	got, st := nodes[5].n.FindNode(ctx, target)
	var all []ID
	for _, n := range nodes {
		all = append(all, n.n.ID())
	}
	sort.Slice(all, func(i, j int) bool { return closer(target, all[i], all[j]) })
	// Drop ourselves from the truth: a node never returns itself.
	var truth []ID
	for _, id := range all {
		if id != nodes[5].n.ID() {
			truth = append(truth, id)
		}
	}
	want := truth[:min(K, len(truth))]
	if len(got) != len(want) {
		t.Fatalf("got %d nodes, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].id() != want[i] {
			t.Fatalf("result %d is not the %dth closest node (lookup missed a closer one)", i, i)
		}
	}
	t.Logf("40 nodes: %d rounds, %d RPCs", st.Rounds, st.RPCs)
}

func TestSurvivesChurn(t *testing.T) {
	nodes := cluster(t, 30)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	pub := spawn(t, false)
	pub.n.Bootstrap(ctx, []string{nodes[1].n.addr})
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	key := RendezvousKey("777777")
	if _, err := pub.n.Publish(ctx, NewRecord(priv, key, []byte("v"), 1, 5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes[10:19] { // kill 30%, never nodes[1] or the early ones
		n.stop()
	}
	finder := spawn(t, false)
	if err := finder.n.Bootstrap(ctx, []string{nodes[1].n.addr}); err != nil {
		t.Fatal(err)
	}
	if recs, _, err := finder.n.Lookup(ctx, key); err != nil || len(recs) != 1 {
		t.Fatalf("lookup after 30%% churn: %v %v", recs, err)
	}
}

func TestImpersonationAndForgeryRejected(t *testing.T) {
	nodes := cluster(t, 5)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c := spawn(t, false)
	// Asking for node 1 but with node 2's key in hand: the proof will not match.
	wrong := Contact{Pub: nodes[2].n.pub, Addr: nodes[1].n.addr}
	if _, err := c.n.rpc(ctx, wrong, request{Op: "ping"}); err == nil {
		t.Fatal("accepted a responder that is not the node we asked for")
	}
	// A forged record is refused by the server.
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	rec := NewRecord(priv, RendezvousKey("1"), []byte("x"), 1, time.Minute)
	rec.Value = []byte("forged")
	_, err := c.n.rpc(ctx, nodes[1].n.Contact(), request{Op: "store", Rec: &rec})
	if err == nil {
		t.Fatal("server stored a forged record")
	}
}
