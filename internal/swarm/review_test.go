package swarm

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/manifest"
)

// Hashing a tree's leaves in pairs gives a shorter list with the same Merkle root. A hostile
// seeder that offered it as the leaf list blocked the download, with an honest seeder present.
func TestInteriorNodesAreNotLeaves(t *testing.T) {
	root, want := tree(t, 20)
	sh, err := NewShare(root)
	if err != nil {
		t.Fatal(err)
	}
	var fake []manifest.Hash
	for i := 0; i < len(sh.Leaves); i += 2 {
		fake = append(fake, manifest.MTH(sh.Leaves[i:min(i+2, len(sh.Leaves))]))
	}
	if manifest.MTH(fake) != manifest.MTH(sh.Leaves) {
		t.Fatal("the attack is built wrongly: different Merkle root")
	}
	bad, good := newNode(t, true), newNode(t, true)
	bad.srv.Add(&Share{Link: sh.Link, Leaves: fake, lay: layout{start: []int{0}, total: len(fake)}, have: make([]bool, len(fake))})
	good.srv.Add(sh)
	for i := range 10 { // which seeder is asked first is chance
		dest := t.TempDir()
		_, err := Download(ctxT(t), newNode(t, false).tr, sh.Link, [][]string{{bad.addr}, {good.addr}}, Options{Dest: dest, Confirm: yes})
		if err != nil {
			t.Fatalf("run %d: %v", i, err)
		}
		checkFiles(t, dest, want)
	}
}

// Sealing a changed file under the same key and nonce hands an outsider, who knows the root but
// not the key, the XOR of the two versions.
func TestChangedFileIsNotServed(t *testing.T) {
	src := filepath.Join(t.TempDir(), "f.txt")
	v1 := bytes.Repeat([]byte("salary: 100000\n"), 100)
	v2 := bytes.Repeat([]byte("salary: 250000\n"), 100)
	os.WriteFile(src, v1, 0o644)
	sh, err := NewShare(src)
	if err != nil {
		t.Fatal(err)
	}
	s := newNode(t, true)
	s.srv.Add(sh)
	ask := func() ([]byte, bool) {
		p, err := DialPeer(ctxT(t), newNode(t, false).tr, []string{s.addr}, sh.Link.Root)
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		p.Request(1)
		_, ct, ok, err := p.Next()
		if err != nil {
			t.Fatal(err)
		}
		return ct, ok
	}
	if _, ok := ask(); !ok {
		t.Fatal("the unchanged file was not served")
	}
	os.WriteFile(src, v2, 0o644)
	if ct, ok := ask(); ok || len(ct) > 0 {
		t.Fatalf("%d bytes of a changed file left the seeder", len(ct))
	}
}

// A slow seeder took 16 chunks and the fast one, long finished, waited for them.
func TestSlowSeederDoesNotHoldUpFastOne(t *testing.T) {
	root, want := tree(t, 40)
	sh, err := NewShare(root)
	if err != nil {
		t.Fatal(err)
	}
	fast, slow := newNode(t, true), newNode(t, true)
	fast.srv.Add(sh)
	slow.srv.Add(sh)
	slow.srv.SetUploadLimit(60_000) // 16 chunks take 70 s
	dest := t.TempDir()
	start := time.Now()
	res, err := Download(ctxT(t), newNode(t, false).tr, sh.Link, [][]string{{fast.addr}, {slow.addr}}, Options{Dest: dest, Confirm: yes})
	if err != nil {
		t.Fatal(err)
	}
	checkFiles(t, dest, want)
	t.Logf("%v, chunks %v", time.Since(start), res.FromPeers)
	if el := time.Since(start); el > 10*time.Second {
		t.Fatalf("took %v with a fast seeder that has everything", el)
	}
}
