package safepath

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestKnownBad(t *testing.T) {
	for _, n := range []string{
		"", "/etc/passwd", "../x", "a/../../x", "a/./b", "a//b", `a\b`, "C:/x", "a.txt:ads",
		"a\x00b", "a\x1b[31mb", "trailing.", "trailing ", "CON", "con.txt", "a/NUL.tar.gz", "lpt9",
		strings.Repeat("a", 256), strings.Repeat("a/", 3000) + "a", "bad\xffutf8",
	} {
		if err := Check(n); err == nil {
			t.Errorf("accepted %q", n)
		}
	}
}

func TestKnownGood(t *testing.T) {
	for _, n := range []string{"a.txt", "dir/sub/file.tar.gz", "héllo wörld.txt", ".hidden", "console.log", "a b/c"} {
		if err := Check(n); err != nil {
			t.Errorf("rejected %q: %v", n, err)
		}
	}
}

func TestDuplicatesIgnoreCase(t *testing.T) {
	if CheckAll([]string{"a/B.txt", "a/b.TXT"}) == nil {
		t.Fatal("case-fold duplicate accepted")
	}
	if err := CheckAll([]string{"a", "b"}); err != nil {
		t.Fatal(err)
	}
}

func TestDisplayStripsEscapes(t *testing.T) {
	if got := Display("a\x1b[2Jb"); strings.ContainsRune(got, 0x1b) {
		t.Fatalf("escape survived: %q", got)
	}
}

// The property from ADR-0009: the output is inside dest, or there is an error.
func FuzzJoin(f *testing.F) {
	for _, s := range []string{"a", "../a", "a/../b", "a/b/c", "..", "a\x00", "C:\\x"} {
		f.Add(s)
	}
	dest := filepath.Join(f.TempDir(), "dest")
	f.Fuzz(func(t *testing.T, name string) {
		p, err := Join(dest, name)
		if err != nil {
			return
		}
		rel, err := filepath.Rel(dest, p)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			t.Fatalf("Join(%q) = %q escapes dest", name, p)
		}
	})
}
