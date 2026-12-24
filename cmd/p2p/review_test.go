package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/dht"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/qtls"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/relay"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/session"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/wordcode"
)

// dhtRelay runs a relay with a DHT node and returns its address.
func dhtRelay(t *testing.T, ctx context.Context) string {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := c.LocalAddr().String()
	c.Close()
	var out lockedBuffer
	go run(ctx, []string{"relay", "--listen", addr, "--public", addr}, strings.NewReader(""), &out, &out)
	waitFor(t, &out, "listening")
	return addr
}

func dhtClient(t *testing.T, ctx context.Context, boot string) *dht.Node {
	t.Helper()
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	tr := &quic.Transport{Conn: udp}
	t.Cleanup(func() { tr.Close(); udp.Close() })
	node, err := dht.New(tr, dht.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := node.Bootstrap(ctx, []string{boot}); err != nil {
		t.Fatal(err)
	}
	return node
}

// plant publishes a record that says the sender of nameplate is waiting at relayAddr.
func plant(t *testing.T, ctx context.Context, node *dht.Node, nameplate, relayAddr string, seq uint64) ed25519.PublicKey {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	val, _ := json.Marshal(map[string]string{"relay": relayAddr})
	if _, err := node.Publish(ctx, dht.NewRecord(priv, dht.RendezvousKey(nameplate), val, seq, dht.MaxTTL)); err != nil {
		t.Fatal(err)
	}
	return pub
}

// forge publishes n records for nameplate that lead to the attacker's relay, where each one runs
// a full PAKE with a guess at the words. It returns the count of guesses that got an answer.
func forge(t *testing.T, ctx context.Context, boot, nameplate string, n int) *atomic.Int32 {
	t.Helper()
	node := dhtClient(t, ctx, boot)
	guesses := new(atomic.Int32)
	for i := range n {
		cfg := relay.DefaultConfig("127.0.0.1:0")
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
		evil, err := relay.Listen(cfg)
		if err != nil {
			t.Fatal(err)
		}
		go evil.Serve(ctx)
		p, err := relay.AllocateNameplate(ctx, nil, evil.Addr().String(), nameplate)
		if err != nil {
			t.Fatal(err)
		}
		// A high sequence number used to put a record at the front of the queue.
		pub := plant(t, ctx, node, nameplate, evil.Addr().String(), uint64(1000+i))
		go func() {
			st, err := p.Wait(ctx)
			if err != nil {
				return
			}
			words, _ := wordcode.New()
			if _, err := session.Handshake(st, true, nameplate, words, pub); errors.Is(err, session.ErrBadCode) {
				guesses.Add(1)
			}
		}()
	}
	return guesses
}

// Every record under a nameplate used to be tried, so eight forged ones were eight guesses.
func TestForgedRecordsGetFewGuesses(t *testing.T) {
	t.Setenv("P2P_CODE", "")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	boot := dhtRelay(t, ctx)
	guesses := forge(t, ctx, boot, "424242", 8)
	words, _ := wordcode.New()
	var out, errOut bytes.Buffer
	rc := run(ctx, []string{"receive", "--yes", "--bootstrap", boot, "--dest", t.TempDir()}, strings.NewReader("424242-"+words+"\n"), &out, &errOut)
	time.Sleep(300 * time.Millisecond) // the last guesser learns its answer after we have left
	if n := guesses.Load(); rc != 1 || n < 1 || n > 3 {
		t.Fatalf("exit code %d, %d guesses answered, want 1 to 3: %s", rc, n, errOut.String())
	}
}

// Two forged records must not keep the receiver from an honest sender, whether they lead to someone
// who guesses at the words or to a relay that never answers.
func TestTwoForgedRecordsDoNotBlockTheSender(t *testing.T) {
	t.Run("guessing", func(t *testing.T) {
		withForgers(t, func(ctx context.Context, boot, nameplate string) { forge(t, ctx, boot, nameplate, 2) })
	})
	t.Run("silent", func(t *testing.T) {
		withForgers(t, func(ctx context.Context, boot, nameplate string) {
			conf, err := qtls.Server(relay.ALPN)
			if err != nil {
				t.Fatal(err)
			}
			ln, err := quic.ListenAddr("127.0.0.1:0", conf, qtls.Config())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { ln.Close() })
			node := dhtClient(t, ctx, boot)
			for range 2 {
				plant(t, ctx, node, nameplate, ln.Addr().String(), 1)
			}
		})
	})
}

// withForgers sends a file, lets plant add records under the same nameplate, and receives it.
func withForgers(t *testing.T, plant func(ctx context.Context, boot, nameplate string)) {
	t.Helper()
	t.Setenv("P2P_CODE", "")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	boot := dhtRelay(t, ctx)
	src := filepath.Join(t.TempDir(), "f.txt")
	os.WriteFile(src, []byte("hello"), 0o644)
	var sOut lockedBuffer
	sent := make(chan int, 1)
	go func() {
		sent <- run(ctx, []string{"send", "--bootstrap", boot, src}, strings.NewReader(""), &sOut, &sOut)
	}()
	waitFor(t, &sOut, "Code: ")
	_, code, _ := strings.Cut(sOut.String(), "Code: ")
	code, _, _ = strings.Cut(code, "\n")
	nameplate, _, err := wordcode.Parse(code)
	if err != nil {
		t.Fatal(err)
	}
	plant(ctx, boot, nameplate)
	dest := t.TempDir()
	var out, errOut bytes.Buffer
	if rc := run(ctx, []string{"receive", "--yes", "--bootstrap", boot, "--dest", dest}, strings.NewReader(code+"\n"), &out, &errOut); rc != 0 {
		t.Fatalf("exit code %d: %s", rc, errOut.String())
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "f.txt")); string(b) != "hello" {
		t.Fatalf("got %q", b)
	}
	if rc := <-sent; rc != 0 {
		t.Fatalf("sender: %s", sOut.String())
	}
}

// A machine with many addresses made a record over the size limit, which was refused, and the
// share was never announced.
func TestProviderRecordFitsWithManyAddresses(t *testing.T) {
	addrs := []string{"203.0.113.7:4001"}
	for i := range 40 {
		addrs = append(addrs, fmt.Sprintf("[2001:db8:85a3:8d3:1319:8a2e:370:%04x]:51234", 0x7000+i))
	}
	val, used := providerValue(addrs)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	rec := dht.NewRecord(priv, dht.ProviderKey([32]byte{}), val, 1, dht.MaxTTL)
	if err := rec.Verify(time.Now()); err != nil {
		t.Fatal(err)
	}
	if len(used) < 5 || used[0] != addrs[0] {
		t.Fatalf("kept %v", used)
	}
}
