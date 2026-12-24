package swarm

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/manifest"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/qtls"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/safepath"
)

// node is a QUIC transport on loopback, optionally serving shares.
type node struct {
	tr   *quic.Transport
	srv  *Server
	addr string
}

func newNode(t *testing.T, serve bool) *node {
	t.Helper()
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	n := &node{tr: &quic.Transport{Conn: udp}, srv: NewServer(), addr: udp.LocalAddr().String()}
	if serve {
		conf, _ := qtls.Server(ALPN)
		ln, err := n.tr.Listen(conf, qtls.Config())
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				c, err := ln.Accept(context.Background())
				if err != nil {
					return
				}
				go n.srv.Handle(c)
			}
		}()
		t.Cleanup(func() { ln.Close() })
	}
	t.Cleanup(func() { n.tr.Close() })
	return n
}

func rnd(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// tree makes a folder with a multi-chunk file, a small file in a subfolder and an empty file.
func tree(t *testing.T, bigChunks int) (root string, want map[string][]byte) {
	root = filepath.Join(t.TempDir(), "share")
	want = map[string][]byte{
		"share/big.bin":     rnd(bigChunks*plainChunk + 321),
		"share/sub/tiny.go": []byte("package tiny\n"),
		"share/empty":       nil,
	}
	for name, data := range want {
		p := filepath.Join(filepath.Dir(root), filepath.FromSlash(name))
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return
}

func yes(string, int, int64) bool { return true }

func checkFiles(t *testing.T, dest string, want map[string][]byte) {
	t.Helper()
	for name, data := range want {
		got, err := os.ReadFile(filepath.Join(dest, filepath.FromSlash(name)))
		if err != nil || !bytes.Equal(got, data) {
			t.Errorf("%s: wrong content (err=%v)", name, err)
		}
		if _, err := os.Stat(filepath.Join(dest, filepath.FromSlash(name)) + safepath.PartSuffix); err == nil {
			t.Errorf("%s: .part left behind", name)
		}
	}
}

func ctxT(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestLinkRoundTrip(t *testing.T) {
	var l Link
	rand.Read(l.Root[:])
	rand.Read(l.Key[:])
	got, err := ParseLink(l.String())
	if err != nil || got != l {
		t.Fatalf("round trip: %v", err)
	}
	for _, bad := range []string{"", "p2p:abc", "p2p:" + l.String()[4:20], "http://x"} {
		if _, err := ParseLink(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestSingleSeeder(t *testing.T) {
	root, want := tree(t, 6)
	sh, err := NewShare(root)
	if err != nil {
		t.Fatal(err)
	}
	seed := newNode(t, true)
	seed.srv.Add(sh)
	dl := newNode(t, false)
	dest := t.TempDir()
	res, err := Download(ctxT(t), dl.tr, sh.Link, [][]string{{seed.addr}}, Options{Dest: dest, Confirm: yes})
	if err != nil {
		t.Fatal(err)
	}
	checkFiles(t, dest, want)
	if res.Name != "share" || len(res.Files) != 3 {
		t.Fatalf("result %+v", res)
	}
}

func TestSeveralSeedersAllContribute(t *testing.T) {
	root, want := tree(t, 60) // 15 MB: enough chunks for the work to spread out
	sh, _ := NewShare(root)
	var provs [][]string
	for range 4 {
		s := newNode(t, true)
		s.srv.Add(sh)
		provs = append(provs, []string{s.addr})
	}
	dl := newNode(t, false)
	dest := t.TempDir()
	res, err := Download(ctxT(t), dl.tr, sh.Link, provs, Options{Dest: dest, Confirm: yes})
	if err != nil {
		t.Fatal(err)
	}
	checkFiles(t, dest, want)
	if len(res.FromPeers) < 3 {
		t.Fatalf("only %d of 4 seeders served chunks: %v", len(res.FromPeers), res.FromPeers)
	}
	t.Logf("chunks per seeder: %v", res.FromPeers)
}

// A seeder whose file was changed after the share was built serves chunks that do not match
// the leaves. The downloader must detect it, drop that peer, and finish from the honest one.
func TestCorruptingSeederIsDroppedAndDownloadStillCompletes(t *testing.T) {
	root, want := tree(t, 20)
	sh, _ := NewShare(root)
	good := newNode(t, true)
	good.srv.Add(sh)

	// Same share metadata, but its plaintext is altered on disk.
	badRoot := filepath.Join(t.TempDir(), "share")
	for name, data := range want {
		p := filepath.Join(filepath.Dir(badRoot), filepath.FromSlash(name))
		os.MkdirAll(filepath.Dir(p), 0o755)
		corrupted := append([]byte(nil), data...)
		if len(corrupted) > 1000 {
			for i := 0; i < len(corrupted); i += 50_000 {
				corrupted[i] ^= 0xff
			}
		}
		os.WriteFile(p, corrupted, 0o644)
	}
	evil, err := WithPath(sh, func(i int) string {
		return filepath.Join(filepath.Dir(badRoot), filepath.FromSlash(sh.Index.Files[i].Path))
	})
	if err != nil {
		t.Fatal(err)
	}
	bad := newNode(t, true)
	bad.srv.Add(evil)

	dl := newNode(t, false)
	dest := t.TempDir()
	if _, err := Download(ctxT(t), dl.tr, sh.Link, [][]string{{bad.addr}, {good.addr}}, Options{Dest: dest, Confirm: yes}); err != nil {
		t.Fatal(err)
	}
	checkFiles(t, dest, want) // not one corrupt byte made it to disk
}

func TestResumeSkipsChunksAlreadyOnDisk(t *testing.T) {
	root, want := tree(t, 8)
	sh, _ := NewShare(root)
	seed := newNode(t, true)
	seed.srv.Add(sh)
	dest := t.TempDir()
	big := want["share/big.bin"]
	part := make([]byte, len(big))
	copy(part[:3*plainChunk], big[:3*plainChunk]) // chunks 0-2 present
	copy(part[5*plainChunk:6*plainChunk], rnd(plainChunk))
	p := filepath.Join(dest, "share", "big.bin"+safepath.PartSuffix)
	os.MkdirAll(filepath.Dir(p), 0o755)
	os.WriteFile(p, part, 0o644)

	dl := newNode(t, false)
	res, err := Download(ctxT(t), dl.tr, sh.Link, [][]string{{seed.addr}}, Options{Dest: dest, Confirm: yes})
	if err != nil {
		t.Fatal(err)
	}
	checkFiles(t, dest, want)
	big9 := manifest.NumChunks(int64(len(big)))
	small := 1
	if got, wantN := res.FromPeers[seed.addr], big9+small-3; got != wantN {
		t.Fatalf("fetched %d chunks, want %d (3 should have been skipped)", got, wantN)
	}
}

func TestWrongKeyCannotReadIndex(t *testing.T) {
	root, _ := tree(t, 2)
	sh, _ := NewShare(root)
	seed := newNode(t, true)
	seed.srv.Add(sh)
	link := sh.Link
	link.Key[0] ^= 1
	dl := newNode(t, false)
	dest := t.TempDir()
	if _, err := Download(ctxT(t), dl.tr, link, [][]string{{seed.addr}}, Options{Dest: dest, Confirm: yes}); err == nil {
		t.Fatal("a wrong key was accepted")
	}
	if ents, _ := os.ReadDir(dest); len(ents) != 0 {
		t.Fatal("files were written with a wrong key")
	}
}

func TestWrongRootRejected(t *testing.T) {
	root, _ := tree(t, 2)
	sh, _ := NewShare(root)
	seed := newNode(t, true)
	seed.srv.Add(sh)
	link := sh.Link
	link.Root[0] ^= 1 // a link whose root no provider has
	dl := newNode(t, false)
	if _, err := Download(ctxT(t), dl.tr, link, [][]string{{seed.addr}}, Options{Dest: t.TempDir(), Confirm: yes}); err == nil {
		t.Fatal("download with an unknown root succeeded")
	}
}

func TestHostileIndexRejectedBeforeAnyWrite(t *testing.T) {
	for _, name := range []string{"../evil", "/abs", "CON", "a/../../b"} {
		src := filepath.Join(t.TempDir(), "f")
		os.WriteFile(src, []byte("hello"), 0o644)
		sh, err := buildShare(Index{Name: name, Files: []IndexFile{{name, 5}}}, func(int) string { return src })
		if err != nil {
			t.Fatal(err)
		}
		seed := newNode(t, true)
		seed.srv.Add(sh)
		dl := newNode(t, false)
		dest := filepath.Join(t.TempDir(), "dest")
		if _, err := Download(ctxT(t), dl.tr, sh.Link, [][]string{{seed.addr}}, Options{Dest: dest, Confirm: yes}); err == nil {
			t.Errorf("%q accepted", name)
		}
		if _, err := os.Stat(dest); err == nil {
			t.Errorf("%q: dest created", name)
		}
	}
}

func TestDeclineWritesNothing(t *testing.T) {
	root, _ := tree(t, 2)
	sh, _ := NewShare(root)
	seed := newNode(t, true)
	seed.srv.Add(sh)
	dl := newNode(t, false)
	dest := t.TempDir()
	_, err := Download(ctxT(t), dl.tr, sh.Link, [][]string{{seed.addr}}, Options{Dest: dest,
		Confirm: func(string, int, int64) bool { return false }})
	if err != ErrDeclined {
		t.Fatalf("got %v", err)
	}
	if ents, _ := os.ReadDir(dest); len(ents) != 0 {
		t.Fatal("declined download wrote files")
	}
}

// A downloader that seeds becomes a provider: after the origin disappears, a second
// downloader completes from the first one alone.
func TestDownloaderBecomesSeeder(t *testing.T) {
	root, want := tree(t, 12)
	sh, _ := NewShare(root)
	origin := newNode(t, true)
	origin.srv.Add(sh)

	a := newNode(t, true)
	destA := t.TempDir()
	if _, err := Download(ctxT(t), a.tr, sh.Link, [][]string{{origin.addr}}, Options{Dest: destA, Confirm: yes, Seed: a.srv}); err != nil {
		t.Fatal(err)
	}
	origin.tr.Close() // the origin is gone

	b := newNode(t, false)
	destB := t.TempDir()
	res, err := Download(ctxT(t), b.tr, sh.Link, [][]string{{a.addr}}, Options{Dest: destB, Confirm: yes})
	if err != nil {
		t.Fatalf("download from the first downloader: %v", err)
	}
	checkFiles(t, destB, want)
	if res.FromPeers[a.addr] == 0 {
		t.Fatal("nothing came from the first downloader")
	}
}

// The prompt shows only the share's name, so its files must live under that name.
func TestIndexNameMustMatchFiles(t *testing.T) {
	src := filepath.Join(t.TempDir(), "f")
	os.WriteFile(src, []byte("hello"), 0o644)
	sh, err := buildShare(Index{Name: "holiday.jpg", Files: []IndexFile{{".bashrc", 5}}}, func(int) string { return src })
	if err != nil {
		t.Fatal(err)
	}
	seed := newNode(t, true)
	seed.srv.Add(sh)
	asked := false
	_, err = Download(ctxT(t), newNode(t, false).tr, sh.Link, [][]string{{seed.addr}},
		Options{Dest: t.TempDir(), Confirm: func(string, int, int64) bool { asked = true; return false }})
	if err == nil || asked {
		t.Fatalf("a share named holiday.jpg carrying .bashrc reached the prompt (err=%v)", err)
	}
}

// Cancelling must stop every worker before Download returns, keep what was verified, and let
// the next run pick up from there, including the empty file the first run already created.
func TestCancelThenResume(t *testing.T) {
	root, want := tree(t, 40)
	sh, _ := NewShare(root)
	seed := newNode(t, true)
	seed.srv.Add(sh)
	seed.srv.SetUploadLimit(5e6)
	dest := t.TempDir()
	ctx, cancel := context.WithCancel(ctxT(t))
	_, err := Download(ctx, newNode(t, false).tr, sh.Link, [][]string{{seed.addr}},
		Options{Dest: dest, Confirm: yes, Progress: func(done, total int64) {
			if done > total/4 {
				cancel()
			}
		}})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
	seed.srv.SetUploadLimit(0)
	res, err := Download(ctxT(t), newNode(t, false).tr, sh.Link, [][]string{{seed.addr}}, Options{Dest: dest, Confirm: yes})
	if err != nil {
		t.Fatal(err)
	}
	checkFiles(t, dest, want)
	if n := res.FromPeers[seed.addr]; n >= 41 {
		t.Fatalf("resume fetched %d chunks: nothing was kept", n)
	}
}

func TestUploadLimitIsReached(t *testing.T) {
	l := &limiter{bps: 10e6}
	start := time.Now()
	for range 80 {
		l.wait(sealedMax) // 21 MB in all: 2.1 s at the cap
	}
	got := 80 * sealedMax / time.Since(start).Seconds() / 1e6
	if got < 9 || got > 11.5 {
		t.Fatalf("a 10 MB/s cap gave %.1f MB/s", got)
	}
}
