package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/dht"
)

func TestRun(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string // substring expected in stdout ("" = don't check)
		wantStderr string // substring expected in stderr ("" = don't check)
	}{
		{"no args prints usage", nil, 2, "", "Usage:"},
		{"version", []string{"version"}, 0, "p2p dev", ""},
		{"help", []string{"--help"}, 0, "Usage:", ""},
		{"unknown command", []string{"frobnicate"}, 2, "", `unknown command "frobnicate"`},
		{"get refuses link in argv", []string{"get", "p2p:abc"}, 2, "", "never on the command line"},
		{"send a missing file", []string{"send", "no-such-file"}, 1, "", "no-such-file"},
		{"receive refuses code in argv", []string{"receive", "4-a-b-c", "--relay", "x:1"}, 2, "", "never on the command line"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("P2P_RELAY", "")
			var stdout, stderr bytes.Buffer
			code := run(context.Background(), tt.args, strings.NewReader(""), &stdout, &stderr)

			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d", code, tt.wantCode)
			}
			if !strings.Contains(stdout.String(), tt.wantStdout) {
				t.Errorf("stdout = %q, want it to contain %q", stdout.String(), tt.wantStdout)
			}
			if !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr.String(), tt.wantStderr)
			}
		})
	}
}

// lockedBuffer lets the test read the sender's output while the command is still running.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuffer) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// TestSendReceiveCommands drives the real commands against a real relay, exactly as two
// people would: the receiver types the code the sender printed.
func TestSendReceiveCommands(t *testing.T) {
	t.Setenv("P2P_CODE", "")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	var relayErr lockedBuffer
	go run(ctx, []string{"relay", "--listen", "127.0.0.1:34871"}, strings.NewReader(""), &relayErr, &relayErr)
	for i := 0; !strings.Contains(relayErr.String(), "listening"); i++ {
		if i > 100 {
			t.Fatal("relay did not start: " + relayErr.String())
		}
		time.Sleep(50 * time.Millisecond)
	}

	src := filepath.Join(t.TempDir(), "hello.txt")
	os.WriteFile(src, []byte("hello over the relay"), 0o644)

	var sendOut, sendErr lockedBuffer
	sendDone := make(chan int, 1)
	go func() {
		sendDone <- run(ctx, []string{"send", "--relay", "127.0.0.1:34871", src}, strings.NewReader(""), &sendOut, &sendErr)
	}()
	var code string
	for i := 0; code == ""; i++ {
		if m := regexp.MustCompile(`Code: (\S+)`).FindStringSubmatch(sendOut.String()); m != nil {
			code = m[1]
		}
		if i > 100 {
			t.Fatalf("no code printed: %q %q", sendOut.String(), sendErr.String())
		}
		time.Sleep(50 * time.Millisecond)
	}

	dest := t.TempDir()
	var recvOut, recvErr bytes.Buffer
	rc := run(ctx, []string{"receive", "--relay", "127.0.0.1:34871", "--dest", dest},
		strings.NewReader(code+"\ny\n"), &recvOut, &recvErr)
	if rc != 0 {
		t.Fatalf("receive exit %d: %s", rc, recvErr.String())
	}
	if sc := <-sendDone; sc != 0 {
		t.Fatalf("send exit %d: %s", sc, sendErr.String())
	}
	got, err := os.ReadFile(filepath.Join(dest, "hello.txt"))
	if err != nil || string(got) != "hello over the relay" {
		t.Fatalf("received %q, %v", got, err)
	}
	if !strings.Contains(recvOut.String(), "Receive hello.txt (20 B, 1 file)? [y/N]") {
		t.Fatalf("prompt not as specified: %q", recvOut.String())
	}
}

// TestDHTRendezvousAcrossRelays: the sender talks only to relay B and the receiver only to
// relay C, and the code still finds its way, because the relays form a DHT.
func TestDHTRendezvousAcrossRelays(t *testing.T) {
	t.Setenv("P2P_CODE", "")
	t.Setenv("P2P_BOOTSTRAP", "")
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	startRelay := func(port string, boot string) *lockedBuffer {
		var out lockedBuffer
		args := []string{"relay", "--listen", "127.0.0.1:" + port, "--public", "127.0.0.1:" + port}
		if boot != "" {
			args = append(args, "--bootstrap", boot)
		}
		go run(ctx, args, strings.NewReader(""), &out, &out)
		for i := 0; !strings.Contains(out.String(), "listening"); i++ {
			if i > 100 {
				t.Fatal("relay did not start: " + out.String())
			}
			time.Sleep(50 * time.Millisecond)
		}
		return &out
	}
	startRelay("34881", "")
	b := startRelay("34882", "127.0.0.1:34881")
	c := startRelay("34883", "127.0.0.1:34881")
	for _, o := range []*lockedBuffer{b, c} {
		for i := 0; !strings.Contains(o.String(), "joined the DHT"); i++ {
			if i > 200 {
				t.Fatal("relay did not join the DHT: " + o.String())
			}
			time.Sleep(50 * time.Millisecond)
		}
	}

	src := filepath.Join(t.TempDir(), "dht.txt")
	os.WriteFile(src, []byte("found through the DHT"), 0o644)
	var sendOut, sendErr lockedBuffer
	sendDone := make(chan int, 1)
	go func() {
		sendDone <- run(ctx, []string{"send", "--bootstrap", "127.0.0.1:34882", src}, strings.NewReader(""), &sendOut, &sendErr)
	}()
	var code string
	for i := 0; code == ""; i++ {
		if m := regexp.MustCompile(`Code: (\d{6}-\S+)`).FindStringSubmatch(sendOut.String()); m != nil {
			code = m[1]
		}
		if i > 200 {
			t.Fatalf("no 6-digit code printed: %q %q", sendOut.String(), sendErr.String())
		}
		time.Sleep(50 * time.Millisecond)
	}

	// An attacker publishes a record under the same nameplate (sequence number 99, so it sorts
	// first) pointing at a relay that has never heard of it. The receiver must skip it and
	// still reach the real sender.
	nameplate, _, _ := strings.Cut(code, "-")
	udp, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer udp.Close()
	tr := &quic.Transport{Conn: udp}
	evil, _ := dht.New(tr, dht.Options{})
	defer evil.Close()
	if err := evil.Bootstrap(ctx, []string{"127.0.0.1:34883"}); err != nil {
		t.Fatal(err)
	}
	_, evilKey, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := evil.Publish(ctx, dht.NewRecord(evilKey, dht.RendezvousKey(nameplate), []byte(`{"relay":"127.0.0.1:34881"}`), 99, dht.MaxTTL)); err != nil {
		t.Fatal(err)
	}

	dest := t.TempDir()
	var recvOut, recvErr bytes.Buffer
	rc := run(ctx, []string{"receive", "--bootstrap", "127.0.0.1:34883", "--dest", dest},
		strings.NewReader(code+"\ny\n"), &recvOut, &recvErr)
	if rc != 0 {
		t.Fatalf("receive exit %d: %s\n%s", rc, recvErr.String(), recvOut.String())
	}
	if sc := <-sendDone; sc != 0 {
		t.Fatalf("send exit %d: %s", sc, sendErr.String())
	}
	if got, _ := os.ReadFile(filepath.Join(dest, "dht.txt")); string(got) != "found through the DHT" {
		t.Fatalf("received %q", got)
	}
}

// TestShareGetAndReseed: share a folder, download it (finding the provider through the DHT),
// let that downloader seed, stop the original, and download again from the downloader alone.
func TestShareGetAndReseed(t *testing.T) {
	t.Setenv("P2P_CODE", "")
	t.Setenv("P2P_BOOTSTRAP", "")
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	var relayOut lockedBuffer
	go run(ctx, []string{"relay", "--listen", "127.0.0.1:34891", "--public", "127.0.0.1:34891"},
		strings.NewReader(""), &relayOut, &relayOut)
	waitFor(t, &relayOut, "listening")

	src := filepath.Join(t.TempDir(), "album")
	os.MkdirAll(filepath.Join(src, "sub"), 0o755)
	big := bytes.Repeat([]byte("swarm!"), 400_000) // 2.4 MB, 10 chunks
	os.WriteFile(filepath.Join(src, "big.bin"), big, 0o644)
	os.WriteFile(filepath.Join(src, "sub", "note.txt"), []byte("hello swarm"), 0o644)

	shareCtx, stopShare := context.WithCancel(ctx)
	var shareOut, shareErr lockedBuffer
	go run(shareCtx, []string{"share", "--bootstrap", "127.0.0.1:34891", src}, strings.NewReader(""), &shareOut, &shareErr)
	waitFor(t, &shareOut, "Announced")
	link := regexp.MustCompile(`Link: (p2p:\S+)`).FindStringSubmatch(shareOut.String())[1]
	t.Setenv("P2P_LINK", link)

	seedCtx, stopSeed := context.WithCancel(ctx)
	defer stopSeed()
	destA := t.TempDir()
	var aOut, aErr lockedBuffer
	go run(seedCtx, []string{"get", "--bootstrap", "127.0.0.1:34891", "--seed", "--dest", destA},
		strings.NewReader("y\n"), &aOut, &aErr)
	waitFor(t, &aOut, "Seeding")
	if got, _ := os.ReadFile(filepath.Join(destA, "album", "big.bin")); !bytes.Equal(got, big) {
		t.Fatalf("first download is wrong: %s", aErr.String())
	}

	stopShare() // the original sharer goes away
	time.Sleep(300 * time.Millisecond)

	destB := t.TempDir()
	var bOut, bErr bytes.Buffer
	if rc := run(ctx, []string{"get", "--bootstrap", "127.0.0.1:34891", "--dest", destB},
		strings.NewReader("y\n"), &bOut, &bErr); rc != 0 {
		t.Fatalf("second get exit %d: %s\n%s", rc, bErr.String(), bOut.String())
	}
	if got, _ := os.ReadFile(filepath.Join(destB, "album", "big.bin")); !bytes.Equal(got, big) {
		t.Fatal("second download is wrong")
	}
	if got, _ := os.ReadFile(filepath.Join(destB, "album", "sub", "note.txt")); string(got) != "hello swarm" {
		t.Fatalf("note.txt = %q", got)
	}
}

func waitFor(t *testing.T, b *lockedBuffer, substr string) {
	t.Helper()
	for i := 0; !strings.Contains(b.String(), substr); i++ {
		if i > 400 {
			t.Fatalf("timed out waiting for %q in %q", substr, b.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// startRelay runs `p2p relay` in-process and returns once it listens.
func startRelay(t *testing.T, ctx context.Context, addr string) {
	t.Helper()
	var out lockedBuffer
	go run(ctx, []string{"relay", "--listen", addr}, strings.NewReader(""), &out, &out)
	waitFor(t, &out, "listening")
}

func waitCode(t *testing.T, out *lockedBuffer) string {
	t.Helper()
	waitFor(t, out, `"code"`)
	return regexp.MustCompile(`"code":"(\d\S*?)"`).FindStringSubmatch(out.String())[1]
}

// Ctrl-C (a cancelled context) used to be swallowed: once the transfer had started nothing
// looked at it. Both sides must stop within seconds, say why, keep what was verified, and the
// next attempt must continue from there. The folder has an empty file, which used to make
// every retry fail with "already exists".
func TestInterruptThenResume(t *testing.T) {
	t.Setenv("P2P_CODE", "")
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	const addr = "127.0.0.1:34901"
	startRelay(t, ctx, addr)

	src := filepath.Join(t.TempDir(), "album")
	os.MkdirAll(src, 0o755)
	big := make([]byte, 200<<20)
	rand.Read(big)
	os.WriteFile(filepath.Join(src, "big.bin"), big, 0o644)
	os.WriteFile(filepath.Join(src, "empty"), nil, 0o644)
	dest := t.TempDir()

	attempt := func(interruptReceiver bool) (sendCode, recvCode int, recvOut, sendErr string) {
		var sOut, sErr, rOut, rErr lockedBuffer
		sc, rc := make(chan int, 1), make(chan int, 1)
		go func() {
			sc <- run(ctx, []string{"send", "--json", "--relay-only", "--relay", addr, src}, strings.NewReader(""), &sOut, &sErr)
		}()
		code := waitCode(t, &sOut)
		rctx, stop := context.WithCancel(ctx)
		defer stop()
		go func() {
			rc <- run(rctx, []string{"receive", "--json", "--yes", "--relay-only", "--relay", addr, "--dest", dest},
				strings.NewReader(code+"\n"), &rOut, &rErr)
		}()
		if interruptReceiver {
			for i := 0; ; i++ { // let some verified bytes reach the disk first
				if st, err := os.Stat(filepath.Join(dest, "album", "empty")); err == nil && st != nil && i > 0 {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			time.Sleep(150 * time.Millisecond)
			stop()
			start := time.Now()
			defer func() {
				if el := time.Since(start); el > 15*time.Second {
					t.Errorf("stopping took %v", el)
				}
			}()
		}
		return <-sc, <-rc, rOut.String() + rErr.String(), sErr.String()
	}

	sc, rc, out, sendErr := attempt(true)
	if rc != 130 || !strings.Contains(out, "interrupted") {
		t.Fatalf("receiver exit %d, want 130: %s", rc, out)
	}
	if sc != 1 || !strings.Contains(sendErr, "the other side") {
		t.Fatalf("sender exit %d: %q", sc, sendErr)
	}
	if _, err := os.Stat(filepath.Join(dest, "album", "big.bin.p2ppart")); err != nil {
		t.Fatalf("no partial file kept: %v", err)
	}
	sc, rc, out, sendErr = attempt(false)
	if sc != 0 || rc != 0 {
		t.Fatalf("second attempt: send %d %s, receive %d %s", sc, sendErr, rc, out)
	}
	if got, _ := os.ReadFile(filepath.Join(dest, "album", "big.bin")); !bytes.Equal(got, big) {
		t.Fatal("resumed file differs")
	}
}

// With no relay configured the two sides find each other by multicast.
func TestLANWithoutRelay(t *testing.T) {
	t.Setenv("P2P_CODE", "")
	t.Setenv("P2P_RELAY", "")
	t.Setenv("P2P_BOOTSTRAP", "")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	src := filepath.Join(t.TempDir(), "hello.txt")
	os.WriteFile(src, []byte("no relay involved"), 0o644)
	var sOut, sErr, rOut, rErr lockedBuffer
	sc := make(chan int, 1)
	go func() { sc <- run(ctx, []string{"send", "--json", src}, strings.NewReader(""), &sOut, &sErr) }()
	code := waitCode(t, &sOut)
	dest := t.TempDir()
	if rc := run(ctx, []string{"receive", "--json", "--yes", "--dest", dest}, strings.NewReader(code+"\n"), &rOut, &rErr); rc != 0 {
		t.Fatalf("receive exit %d: %s", rc, rErr.String())
	}
	if c := <-sc; c != 0 {
		t.Fatalf("send exit %d: %s", c, sErr.String())
	}
	if got, _ := os.ReadFile(filepath.Join(dest, "hello.txt")); string(got) != "no relay involved" {
		t.Fatalf("got %q", got)
	}
	if !strings.Contains(rOut.String(), `"path":"lan"`) {
		t.Fatalf("not a LAN transfer: %s", rOut.String())
	}
}
