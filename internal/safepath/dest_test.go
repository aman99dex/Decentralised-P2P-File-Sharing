package safepath

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func all(int, []byte) bool { return true }

func open(t *testing.T, dir, name string) *Dest {
	t.Helper()
	d, err := OpenDest(dir, name)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestOneReceiverPerName(t *testing.T) {
	dir := t.TempDir()
	a := open(t, dir, "report.pdf")
	if _, err := OpenDest(dir, "report.pdf"); !errors.Is(err, ErrBusy) {
		t.Fatalf("a second receive of the same name: %v", err)
	}
	open(t, dir, "other.pdf").Close() // another name is none of its business
	a.Close()
	open(t, dir, "report.pdf").Close()
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("lock files left behind: %v", ents)
	}
}

// The claim must hold between processes, and end with a process that is killed.
func TestClaimEndsWithTheProcess(t *testing.T) {
	if dir := os.Getenv("P2P_TEST_CLAIM"); dir != "" {
		open(t, dir, "f")
		os.WriteFile(filepath.Join(dir, "ready"), nil, 0o644)
		time.Sleep(time.Minute)
		return
	}
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestClaimEndsWithTheProcess$")
	cmd.Env = append(os.Environ(), "P2P_TEST_CLAIM="+dir)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, err := os.Stat(filepath.Join(dir, "ready")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the other process never started")
		}
	}
	_, err := OpenDest(dir, "f")
	cmd.Process.Kill() // no clean-up of any kind
	cmd.Wait()
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("while another process holds the name: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "f"+lockSuffix)); err != nil {
		t.Fatalf("the killed process left no lock file, so this test proves nothing: %v", err)
	}
	open(t, dir, "f").Close()
}

// The partial file cannot be removed while the folder it is in is closed to us. The final file
// is in place by then, so the receive has succeeded.
func TestCommitSucceedsWhenThePartCannotBeRemoved(t *testing.T) {
	dir := t.TempDir()
	d := open(t, dir, "f")
	defer d.Close()
	if _, _, err := d.Prepare("f", 5, all); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(dir, "f"+PartSuffix)
	h := holdOpen(t, keep)
	err := d.Commit("f")
	h()
	if err != nil {
		t.Fatalf("Commit failed after the file was in place: %v", err)
	}
	if _, done, err := d.Prepare("f", 5, all); err != nil || !done {
		t.Fatalf("not recognised as finished: %v %v", done, err)
	}
	if _, err := os.Stat(keep); err == nil {
		t.Fatal("the left-over partial file was not cleaned up")
	}
}

// finish receives content as f and leaves the partial linked to it, as a crash between Commit's
// two steps does.
func finish(t *testing.T, d *Dest, dir, content string) {
	t.Helper()
	receive(t, d, content)
	if err := os.Link(filepath.Join(dir, "f"), filepath.Join(dir, "f"+PartSuffix)); err != nil {
		t.Skipf("no hard links here: %v", err)
	}
}

func receive(t *testing.T, d *Dest, content string) {
	t.Helper()
	if _, done, err := d.Prepare("f", int64(len(content)), func(int, []byte) bool { return false }); err != nil || done {
		t.Fatal(done, err)
	}
	p, err := d.OpenPart("f")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.WriteAt([]byte(content), 0); err != nil {
		t.Fatal(err)
	}
	p.Close()
	if err := d.Commit("f"); err != nil {
		t.Fatal(err)
	}
}

// A left-over partial is the finished file under a second name. Receiving a new version into it
// overwrote the old one, even after the user had moved that somewhere safe.
func TestLeftOverPartialDoesNotOverwriteTheFinishedFile(t *testing.T) {
	dir := t.TempDir()
	d := open(t, dir, "f")
	defer d.Close()
	finish(t, d, dir, "version 1")
	kept := filepath.Join(dir, "kept")
	if err := os.Rename(filepath.Join(dir, "f"), kept); err != nil {
		t.Fatal(err)
	}
	receive(t, d, "version 2")
	for path, want := range map[string]string{kept: "version 1", filepath.Join(dir, "f"): "version 2"} {
		if b, err := os.ReadFile(path); string(b) != want {
			t.Errorf("%s holds %q, want %q (%v)", filepath.Base(path), b, want, err)
		}
	}
}

func TestLeftOverPartialThatCannotBeRemovedIsAnError(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Unix removes a file whoever has it open")
	}
	dir := t.TempDir()
	d := open(t, dir, "f")
	defer d.Close()
	finish(t, d, dir, "version 1")
	kept := filepath.Join(dir, "kept")
	if err := os.Rename(filepath.Join(dir, "f"), kept); err != nil {
		t.Fatal(err)
	}
	defer holdOpen(t, filepath.Join(dir, "f"+PartSuffix))()
	if _, _, err := d.Prepare("f", 3, all); err == nil {
		t.Error("accepted a partial that is another file")
	}
	if b, _ := os.ReadFile(kept); string(b) != "version 1" {
		t.Errorf("the finished file now holds %q", b)
	}
}

func TestFilesystemWithoutLocks(t *testing.T) {
	if err := lockErr(errNoLocks); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("%v would stop every receive on such a filesystem", err)
	}
}
