package transfer

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/manifest"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/secure"
)

var ke = bytes.Repeat([]byte{9}, 16)

// link returns a sender-side and receiver-side secure.Conn over real loopback TCP, which
// buffers like the real transports do (net.Pipe is unbuffered and would deadlock on errors).
func link(t *testing.T) (s, r *secure.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() { c, _ := ln.Accept(); accepted <- c }()
	cs, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cr := <-accepted
	t.Cleanup(func() { cs.Close(); cr.Close() })
	if s, err = secure.New(cs, ke, 0, true); err != nil {
		t.Fatal(err)
	}
	if r, err = secure.New(cr, ke, 0, false); err != nil {
		t.Fatal(err)
	}
	return
}

func yes(string, int, int64) bool { return true }

func randBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func makeTree(t *testing.T) (src string, want map[string][]byte) {
	src = filepath.Join(t.TempDir(), "photos")
	want = map[string][]byte{
		"photos/big.bin":         randBytes(manifest.ChunkSize*3 + 123),
		"photos/empty":           nil,
		"photos/sub/dir/tiny.go": []byte("package x\n"),
		"photos/exact.bin":       randBytes(manifest.ChunkSize),
	}
	for name, data := range want {
		p := filepath.Join(filepath.Dir(src), filepath.FromSlash(name))
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return
}

type outcome struct {
	res *Result
	err error
}

//nolint:staticcheck // two outcomes, not a result and its error
func run(t *testing.T, src, dest string, confirm func(string, int, int64) bool, prog func(int64)) (sendErr error, got outcome) {
	t.Helper()
	m, err := manifest.Scan(src)
	if err != nil {
		t.Fatal(err)
	}
	s, r := link(t)
	ch := make(chan outcome, 1)
	go func() {
		res, err := Receive(r, Options{Dest: dest, Confirm: confirm})
		ch <- outcome{res, err}
	}()
	sendErr = Send(s, m, countSent(prog))
	return sendErr, <-ch
}

// countSent adapts Send's (done, total) callback to the number of bytes sent in this run.
func countSent(f func(int64)) func(done, total int64) {
	first := int64(-1)
	return func(done, _ int64) {
		if first < 0 {
			first = done
		}
		if f != nil {
			f(done - first)
		}
	}
}

func TestRoundTrip(t *testing.T) {
	src, want := makeTree(t)
	dest := t.TempDir()
	sendErr, got := run(t, src, dest, yes, nil)
	if sendErr != nil || got.err != nil {
		t.Fatalf("send=%v receive=%v", sendErr, got.err)
	}
	if got.res.Name != "photos" || len(got.res.Files) != 4 {
		t.Fatalf("bad result %+v", got.res)
	}
	for name, data := range want {
		b, err := os.ReadFile(filepath.Join(dest, filepath.FromSlash(name)))
		if err != nil || !bytes.Equal(b, data) {
			t.Errorf("%s: wrong content (err=%v)", name, err)
		}
		if _, err := os.Stat(filepath.Join(dest, filepath.FromSlash(name)) + partSuffix); err == nil {
			t.Errorf("%s: .part file left behind", name)
		}
	}
}

func TestResumeSkipsVerifiedChunks(t *testing.T) {
	src, want := makeTree(t)
	dest := t.TempDir()
	big := want["photos/big.bin"]
	// A crashed earlier attempt: chunks 0 and 2 are good, chunk 1 is garbage, 3 is missing.
	part := make([]byte, len(big))
	copy(part, big[:manifest.ChunkSize])
	copy(part[2*manifest.ChunkSize:], big[2*manifest.ChunkSize:3*manifest.ChunkSize])
	copy(part[manifest.ChunkSize:], randBytes(manifest.ChunkSize))
	p := filepath.Join(dest, "photos", "big.bin"+partSuffix)
	os.MkdirAll(filepath.Dir(p), 0o755)
	os.WriteFile(p, part, 0o644)

	var sent int64
	sendErr, got := run(t, src, dest, yes, func(n int64) { sent = n })
	if sendErr != nil || got.err != nil {
		t.Fatalf("send=%v receive=%v", sendErr, got.err)
	}
	full := int64(len(big)) + int64(len(want["photos/exact.bin"])) + 10
	resumed := int64(2 * manifest.ChunkSize)
	if sent != full-resumed {
		t.Fatalf("sent %d bytes, want %d (two chunks should have been skipped)", sent, full-resumed)
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "photos", "big.bin")); !bytes.Equal(b, big) {
		t.Fatal("resumed file is wrong")
	}
}

func TestDeclineWritesNothing(t *testing.T) {
	src, _ := makeTree(t)
	dest := t.TempDir()
	sendErr, got := run(t, src, dest, func(string, int, int64) bool { return false }, nil)
	if !errors.Is(sendErr, ErrDeclined) || !errors.Is(got.err, ErrDeclined) {
		t.Fatalf("send=%v receive=%v", sendErr, got.err)
	}
	if ents, _ := os.ReadDir(dest); len(ents) != 0 {
		t.Fatalf("declined transfer wrote %d entries", len(ents))
	}
}

func TestExistingFileIsNeverOverwritten(t *testing.T) {
	src, _ := makeTree(t)
	dest := t.TempDir()
	os.MkdirAll(filepath.Join(dest, "photos"), 0o755)
	os.WriteFile(filepath.Join(dest, "photos", "exact.bin"), []byte("precious"), 0o644)
	sendErr, got := run(t, src, dest, yes, nil)
	if sendErr == nil || got.err == nil {
		t.Fatalf("send=%v receive=%v, want both to fail", sendErr, got.err)
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "photos", "exact.bin")); string(b) != "precious" {
		t.Fatal("existing file was overwritten")
	}
}

// hostile drives the sender side by hand so tests can lie.
type hostile struct {
	c *secure.Conn
}

func (h *hostile) offer(t *testing.T, name string, files []manifest.File) {
	root := manifest.ContentRoot(files)
	head, _ := json.Marshal(offerMsg{name, len(files), hex.EncodeToString(root[:])})
	h.c.WriteMsg(msgOffer, head)
	var fm []fileMsg
	for _, f := range files {
		fm = append(fm, fileMsg{f.Path, f.Size, hex.EncodeToString(f.Root[:])})
	}
	b, _ := json.Marshal(fm)
	h.c.WriteMsg(msgFiles, b)
}

func fileOf(path string, data []byte) manifest.File {
	var leaves []manifest.Hash
	for off := 0; off < len(data); off += manifest.ChunkSize {
		leaves = append(leaves, manifest.LeafHash(data[off:min(off+manifest.ChunkSize, len(data))]))
	}
	return manifest.File{Path: path, Size: int64(len(data)), Root: manifest.MTH(leaves), Leaves: leaves}
}

func TestHostileNamesRejectedBeforeAnyWrite(t *testing.T) {
	for _, bad := range []string{"../evil", "a/../../evil", "/abs", `a\b`, "CON", "x:y", "ok/trailing."} {
		dest := filepath.Join(t.TempDir(), "dest")
		s, r := link(t)
		ch := make(chan error, 1)
		go func() { _, err := Receive(r, Options{Dest: dest, Confirm: yes}); ch <- err }()
		h := &hostile{c: s}
		h.offer(t, bad, []manifest.File{fileOf(bad, []byte("pwned"))})
		if err := <-ch; err == nil {
			t.Errorf("%q accepted", bad)
		}
		if _, err := os.Stat(dest); err == nil {
			t.Errorf("%q: dest was created", bad)
		}
	}
}

func TestCorruptChunkRejectedAndNotWritten(t *testing.T) {
	data := randBytes(1000)
	f := fileOf("f.bin", data)
	dest := t.TempDir()
	s, r := link(t)
	ch := make(chan error, 1)
	go func() { _, err := Receive(r, Options{Dest: dest, Confirm: yes}); ch <- err }()
	h := &hostile{c: s}
	h.offer(t, "f.bin", []manifest.File{f})
	if _, err := expect(s, msgAccept); err != nil {
		t.Fatal(err)
	}
	s.WriteMsg(msgLeaves, append(make([]byte, 8), f.Leaves[0][:]...))
	if _, err := expect(s, msgHave); err != nil {
		t.Fatal(err)
	}
	bad := append([]byte(nil), data...)
	bad[10] ^= 0xff
	s.WriteMsg(msgChunk, append(binary.BigEndian.AppendUint64(nil, 0), bad...))
	err := <-ch
	if err == nil || !strings.Contains(err.Error(), "failed verification") {
		t.Fatalf("got %v, want a verification failure", err)
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "f.bin"+partSuffix)); bytes.Contains(b, bad[:20]) {
		t.Fatal("corrupt chunk reached the disk")
	}
	if _, err := os.Stat(filepath.Join(dest, "f.bin")); err == nil {
		t.Fatal("final file exists after a failed transfer")
	}
}

func TestLyingContentRootRejected(t *testing.T) {
	f := fileOf("f.bin", []byte("abc"))
	s, r := link(t)
	ch := make(chan error, 1)
	go func() { _, err := Receive(r, Options{Dest: t.TempDir(), Confirm: yes}); ch <- err }()
	// Claim a different size than the content root covers.
	root := manifest.ContentRoot([]manifest.File{f})
	f.Size = 99
	head, _ := json.Marshal(offerMsg{"f.bin", 1, hex.EncodeToString(root[:])})
	s.WriteMsg(msgOffer, head)
	b, _ := json.Marshal([]fileMsg{{f.Path, f.Size, hex.EncodeToString(f.Root[:])}})
	s.WriteMsg(msgFiles, b)
	if err := <-ch; err == nil {
		t.Fatal("size not covered by the content root was accepted")
	}
}

func TestSymlinkedSubdirectoryRefused(t *testing.T) {
	outside := t.TempDir()
	dest := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dest, "photos")); err != nil {
		t.Skip("cannot create symlinks here:", err)
	}
	src, _ := makeTree(t)
	sendErr, got := run(t, src, dest, yes, nil)
	if sendErr == nil || got.err == nil {
		t.Fatalf("send=%v receive=%v, want failure", sendErr, got.err)
	}
	if ents, _ := os.ReadDir(outside); len(ents) != 0 {
		t.Fatal("wrote through a symlink")
	}
}
