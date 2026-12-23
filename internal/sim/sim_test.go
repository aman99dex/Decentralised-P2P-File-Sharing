// Package sim holds the Phase 7 proof: simulations of many real nodes (real QUIC on loopback,
// real DHT, real swarm) that produce the numbers in docs/benchmarks.md. Each test prints
// "RESULT key=value" lines. Run with: go test -run Sim -v ./internal/sim
//
// These are slow and timing-based, so they are skipped under -short and without P2P_SIM=1.
package sim

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	mrand "math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/dht"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/qtls"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/swarm"
)

func gate(t *testing.T) {
	if testing.Short() || os.Getenv("P2P_SIM") != "1" {
		t.Skip("simulation: set P2P_SIM=1 to run")
	}
}

func result(t *testing.T, format string, a ...any) {
	t.Helper()
	fmt.Printf("RESULT "+format+"\n", a...)
}

func ctxT(t *testing.T, d time.Duration) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

func udpTransport(t *testing.T) *quic.Transport {
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	tr := &quic.Transport{Conn: udp}
	t.Cleanup(func() { tr.Close() })
	return tr
}

type dnode struct {
	n    *dht.Node
	addr string
}

func dhtServer(t *testing.T, ctx context.Context) *dnode {
	tr := udpTransport(t)
	addr := tr.Conn.LocalAddr().String()
	n, err := dht.New(tr, dht.Options{Addr: addr})
	if err != nil {
		t.Fatal(err)
	}
	go n.Serve(ctx)
	return &dnode{n, addr}
}

func median(xs []int) float64 {
	sort.Ints(xs)
	return float64(xs[len(xs)/2])
}

func percentile(xs []int, p float64) int {
	sort.Ints(xs)
	return xs[int(float64(len(xs)-1)*p)]
}

func TestSimDHT(t *testing.T) {
	gate(t)
	const N = 50
	ctx := ctxT(t, 10*time.Minute)
	var nodes []*dnode
	for i := 0; i < N; i++ {
		nn := dhtServer(t, ctx)
		if i > 0 {
			if err := nn.n.Bootstrap(ctx, []string{nodes[0].addr, nodes[mrand.IntN(i)].addr}); err != nil {
				t.Fatal(err)
			}
		}
		nodes = append(nodes, nn)
	}
	time.Sleep(time.Second)

	client := func() *dht.Node {
		n, _ := dht.New(udpTransport(t), dht.Options{})
		if err := n.Bootstrap(ctx, []string{nodes[mrand.IntN(N)].addr}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	publisher := client() // one is enough; each lookup below starts from a fresh client, as a user's does
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	var rounds, rpcs []int
	found := 0
	const lookups = 100
	for i := 0; i < lookups; i++ {
		key := dht.RendezvousKey(fmt.Sprint(100000 + i))
		if _, err := publisher.Publish(ctx, dht.NewRecord(priv, key, []byte("v"), 1, dht.MaxTTL)); err != nil {
			t.Fatal(err)
		}
		recs, st, err := client().Lookup(ctx, key)
		if err == nil && len(recs) == 1 {
			found++
		}
		rounds = append(rounds, st.Rounds)
		rpcs = append(rpcs, st.RPCs)
	}
	result(t, "dht_nodes=%d", N)
	result(t, "dht_lookups=%d found=%d", lookups, found)
	result(t, "dht_rounds_median=%.0f p90=%d max=%d", median(rounds), percentile(rounds, 0.9), percentile(rounds, 1))
	result(t, "dht_rpcs_median=%.0f", median(rpcs))
	if found != lookups {
		t.Fatalf("%d of %d lookups failed", lookups-found, lookups)
	}
}

type seeder struct {
	tr   *quic.Transport
	srv  *swarm.Server
	addr string
}

func startSeeder(t *testing.T, sh *swarm.Share, mbps float64) *seeder {
	tr := udpTransport(t)
	srv := swarm.NewServer()
	srv.SetUploadLimit(int64(mbps * 1e6))
	srv.Add(sh)
	conf, _ := qtls.Server(swarm.ALPN)
	ln, err := tr.Listen(conf, qtls.Config())
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go srv.Handle(c)
		}
	}()
	return &seeder{tr, srv, tr.Conn.LocalAddr().String()}
}

func makeFile(t *testing.T, mb int) (path string, data []byte) {
	path = filepath.Join(t.TempDir(), "data.bin")
	data = make([]byte, mb<<20)
	rand.Read(data)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return
}

func yes(string, int, int64) bool { return true }

func TestSimSwarmSpeedup(t *testing.T) {
	gate(t)
	path, data := makeFile(t, 96)
	sh, err := swarm.NewShare(path)
	if err != nil {
		t.Fatal(err)
	}
	const perSeeder = 6.0 // MB/s: each seeder is the bottleneck, as a home upload link would be
	run := func(n int) time.Duration {
		var provs [][]string
		for i := 0; i < n; i++ {
			provs = append(provs, []string{startSeeder(t, sh, perSeeder).addr})
		}
		dest := t.TempDir()
		start := time.Now()
		if _, err := swarm.Download(ctxT(t, 2*time.Minute), udpTransport(t), sh.Link, provs, swarm.Options{Dest: dest, Confirm: yes}); err != nil {
			t.Fatal(err)
		}
		el := time.Since(start)
		if got, _ := os.ReadFile(filepath.Join(dest, "data.bin")); !bytes.Equal(got, data) {
			t.Fatal("downloaded file differs")
		}
		return el
	}
	one := run(1)
	four := run(4)
	result(t, "swarm_file_mb=96 seeder_upload_mbps=%.0f", perSeeder)
	result(t, "swarm_1_seeder_s=%.1f", one.Seconds())
	result(t, "swarm_4_seeders_s=%.1f", four.Seconds())
	result(t, "swarm_speedup=%.2fx", one.Seconds()/four.Seconds())
}

func TestSimSwarmChurn(t *testing.T) {
	gate(t)
	path, data := makeFile(t, 24)
	sh, _ := swarm.NewShare(path)
	const runs, seeders, kill = 20, 10, 3 // 30% of the seeders die mid-download
	ok := 0
	for r := 0; r < runs; r++ {
		var ss []*seeder
		var provs [][]string
		for i := 0; i < seeders; i++ {
			s := startSeeder(t, sh, 3)
			ss = append(ss, s)
			provs = append(provs, []string{s.addr})
		}
		var wg sync.WaitGroup
		for _, i := range mrand.Perm(seeders)[:kill] {
			wg.Add(1)
			go func() {
				defer wg.Done()
				time.Sleep(time.Duration(100+mrand.IntN(500)) * time.Millisecond)
				ss[i].tr.Close() // the node vanishes without saying goodbye
			}()
		}
		dest := t.TempDir()
		_, err := swarm.Download(ctxT(t, time.Minute), udpTransport(t), sh.Link, provs,
			swarm.Options{Dest: dest, Confirm: yes, StallTimeout: 2 * time.Second})
		wg.Wait()
		if got, _ := os.ReadFile(filepath.Join(dest, "data.bin")); err == nil && bytes.Equal(got, data) {
			ok++
		} else {
			t.Logf("run %d failed: %v", r, err)
		}
	}
	result(t, "churn_runs=%d seeders=%d killed=%d completed=%d", runs, seeders, kill, ok)
	if ok != runs {
		t.Fatalf("%d of %d downloads failed under churn", runs-ok, runs)
	}
}

func TestSimCorruption(t *testing.T) {
	gate(t)
	path, data := makeFile(t, 8)
	sh, _ := swarm.NewShare(path)
	const runs = 20
	ok, totalBad := 0, 0
	for r := 0; r < runs; r++ {
		// One seeder's copy is corrupted at random places; two are honest.
		badData := bytes.Clone(data)
		for k := 0; k < 1+mrand.IntN(40); k++ {
			badData[mrand.IntN(len(badData))] ^= 0xff
		}
		badPath := filepath.Join(t.TempDir(), "data.bin")
		os.WriteFile(badPath, badData, 0o644)
		evil, err := swarm.WithPath(sh, func(int) string { return badPath })
		if err != nil {
			t.Fatal(err)
		}
		provs := [][]string{{startSeeder(t, evil, 20).addr}, {startSeeder(t, sh, 20).addr}, {startSeeder(t, sh, 20).addr}}
		dest := t.TempDir()
		res, err := swarm.Download(ctxT(t, time.Minute), udpTransport(t), sh.Link, provs, swarm.Options{Dest: dest, Confirm: yes})
		if got, _ := os.ReadFile(filepath.Join(dest, "data.bin")); err == nil && bytes.Equal(got, data) {
			ok++
			totalBad += res.BadChunks
		} else {
			t.Logf("run %d: %v", r, err)
		}
	}
	result(t, "corruption_runs=%d correct_files=%d bad_chunks_detected=%d", runs, ok, totalBad)
	if ok != runs {
		t.Fatalf("%d of %d runs ended with a wrong or missing file", runs-ok, runs)
	}
}
