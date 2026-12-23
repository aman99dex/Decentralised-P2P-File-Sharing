package manifest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func leaf(b byte) Hash { return LeafHash([]byte{b}) }

func TestKnownRFC6962Values(t *testing.T) {
	// SHA-256("") is the root of the empty tree; SHA-256(0x00) is the leaf hash of empty data.
	if hex.EncodeToString(func() []byte { r := MTH(nil); return r[:] }()) != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatal("empty root wrong")
	}
	l := LeafHash(nil)
	if hex.EncodeToString(l[:]) != "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d" {
		t.Fatal("empty leaf hash wrong")
	}
}

// ref is an independent, bottom-up-by-span implementation of the RFC 6962 definition.
func ref(l []Hash) Hash {
	if len(l) == 1 {
		return l[0]
	}
	k := 1
	for k < len(l)-0 && k*2 < len(l) {
		k *= 2
	}
	a, b := ref(l[:k]), ref(l[k:])
	return sha256.Sum256(append(append([]byte{1}, a[:]...), b[:]...))
}

func TestMTHShapeAndNoDuplication(t *testing.T) {
	for n := 1; n <= 40; n++ {
		var ls []Hash
		for i := 0; i < n; i++ {
			ls = append(ls, leaf(byte(i)))
		}
		if MTH(ls) != ref(ls) {
			t.Fatalf("n=%d differs from reference", n)
		}
	}
	a, b, c := leaf(1), leaf(2), leaf(3)
	if MTH([]Hash{a, b, c}) == MTH([]Hash{a, b, c, c}) {
		t.Fatal("CVE-2012-2459 shape: duplicated last leaf gives the same root")
	}
}

func TestScanAndVerify(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "pics")
	os.MkdirAll(filepath.Join(root, "sub"), 0o755)
	big := bytes.Repeat([]byte("x"), ChunkSize*2+17)
	os.WriteFile(filepath.Join(root, "a.bin"), big, 0o644)
	os.WriteFile(filepath.Join(root, "sub", "empty"), nil, 0o644)
	os.WriteFile(filepath.Join(root, "sub", "b.txt"), []byte("hi"), 0o644)

	m, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if m.Name != "pics" || len(m.Files) != 3 || m.Total() != int64(len(big))+2 {
		t.Fatalf("bad manifest: %+v", m)
	}
	if m.Files[0].Path != "pics/a.bin" || len(m.Files[0].Leaves) != 3 || len(m.Files[1].Leaves) != 1 || len(m.Files[2].Leaves) != 0 {
		t.Fatalf("bad files: %+v", m.Files)
	}
	if err := m.Verify(); err != nil {
		t.Fatal(err)
	}
	m.Files[1].Size++ // names and sizes are authenticated by the content root
	if m.Verify() == nil {
		t.Fatal("tampered size accepted")
	}
}

func TestHashFileDetectsChange(t *testing.T) {
	if _, err := HashFile(bytes.NewReader([]byte("abc")), 5); err == nil {
		t.Fatal("short file accepted")
	}
	if _, err := HashFile(bytes.NewReader([]byte("abcdef")), 5); err == nil {
		t.Fatal("grown file accepted")
	}
}

func TestCheckSizes(t *testing.T) {
	if CheckSizes([]File{{Size: MaxTotalSize + 1}}) == nil || CheckSizes([]File{{Size: -1}}) == nil || CheckSizes(nil) == nil {
		t.Fatal("bad sizes accepted")
	}
	if CheckSizes([]File{{Size: 10}}) != nil {
		t.Fatal("good size rejected")
	}
}
