package transfer

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/manifest"
)

// Two receives of report.pdf into one folder, same size, different content. They shared one
// partial file, so one of them reported "verified" for a file with the other's bytes in it.
func TestTwoReceivesOfOneNameDoNotMix(t *testing.T) {
	const chunks = 40
	dest := t.TempDir()
	type side struct {
		data []byte
		err  error
		done chan struct{}
	}
	var sides [2]*side
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	for i := range sides {
		s := &side{data: bytes.Repeat([]byte{byte('A' + i)}, chunks*manifest.ChunkSize), done: make(chan struct{})}
		for c := range chunks {
			s.data[c*manifest.ChunkSize] = byte(c)
		}
		sides[i] = s
		src := filepath.Join(t.TempDir(), "report.pdf")
		if err := os.WriteFile(src, s.data, 0o644); err != nil {
			t.Fatal(err)
		}
		m, err := manifest.Scan(src)
		if err != nil {
			t.Fatal(err)
		}
		a, b := link(t)
		go Send(a, m, nil)
		go func() {
			defer close(s.done)
			first := true
			_, s.err = Receive(b, Options{Dest: dest, Confirm: yes, Progress: func(int64, int64) {
				if first { // hold each side at the point where its partial file exists
					first = false
					started <- struct{}{}
					<-release
				}
			}})
			started <- struct{}{} // a side that was refused never gets as far as Progress
		}()
	}
	<-started
	<-started
	close(release)
	<-sides[0].done
	<-sides[1].done
	got, err := os.ReadFile(filepath.Join(dest, "report.pdf"))
	if err != nil {
		t.Fatal(err)
	}
	ok := 0
	for i, s := range sides {
		if s.err != nil {
			t.Logf("receive %d: %v", i, s.err)
			continue
		}
		ok++
		if !bytes.Equal(got, s.data) {
			t.Errorf("receive %d reported success, but the file has other content", i)
		}
	}
	if ok != 1 {
		t.Errorf("%d receives succeeded, want exactly 1", ok)
	}
	if ents, _ := os.ReadDir(dest); len(ents) != 1 {
		t.Errorf("left behind: %v", ents)
	}
}

// Names of 248 to 255 bytes are legal but leave no room for ".p2ppart".
func TestLongNames(t *testing.T) {
	dir := t.TempDir()
	name := strings.Repeat("n", 251) + ".txt"
	src := filepath.Join(dir, name)
	if err := os.WriteFile(src, []byte("x"), 0o644); err != nil {
		t.Skipf("this filesystem does not take such a name: %v", err)
	}
	m, err := manifest.Scan(src)
	if err != nil {
		t.Fatal(err)
	}
	a, b := link(t)
	go Send(a, m, nil)
	dest := t.TempDir()
	if _, err := Receive(b, Options{Dest: dest, Confirm: yes}); err != nil {
		var pe *os.PathError
		t.Fatalf("%v (path error: %v)", err, errors.As(err, &pe))
	}
	if ents, _ := os.ReadDir(dest); len(ents) != 1 || ents[0].Name() != name {
		t.Fatalf("got %v", ents)
	}
}
