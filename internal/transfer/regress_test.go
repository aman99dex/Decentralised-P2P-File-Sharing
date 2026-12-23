package transfer

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/manifest"
)

// receiveFrom runs Receive against a hand-driven sender and returns its error.
func receiveFrom(t *testing.T, dest string, confirm func(string, int, int64) bool, drive func(h *hostile)) error {
	t.Helper()
	s, r := link(t)
	ch := make(chan error, 1)
	go func() { _, err := Receive(r, Options{Dest: dest, Confirm: confirm}); ch <- err }()
	drive(&hostile{c: s})
	return <-ch
}

// An interrupted folder transfer leaves its empty files (created at once) and any file already
// moved into place. The next attempt must accept those instead of saying "already exists".
func TestResumeAcceptsIdenticalFinishedFiles(t *testing.T) {
	src, want := makeTree(t)
	dest := t.TempDir()
	os.MkdirAll(filepath.Join(dest, "photos"), 0o755)
	os.WriteFile(filepath.Join(dest, "photos", "empty"), nil, 0o644)
	os.WriteFile(filepath.Join(dest, "photos", "exact.bin"), want["photos/exact.bin"], 0o644)
	var sent int64
	sendErr, got := run(t, src, dest, yes, func(n int64) { sent = n })
	if sendErr != nil || got.err != nil {
		t.Fatalf("send=%v receive=%v", sendErr, got.err)
	}
	if wantSent := int64(len(want["photos/big.bin"]) + len(want["photos/sub/dir/tiny.go"])); sent != wantSent {
		t.Fatalf("sent %d bytes, want %d: the finished file was sent again", sent, wantSent)
	}
	for name, data := range want {
		if b, _ := os.ReadFile(filepath.Join(dest, filepath.FromSlash(name))); !bytes.Equal(b, data) {
			t.Errorf("%s is wrong", name)
		}
	}
}

// Same size, different content: refuse, and leave the user's file alone.
func TestSameSizeDifferentFileIsNotOverwritten(t *testing.T) {
	src, want := makeTree(t)
	dest := t.TempDir()
	os.MkdirAll(filepath.Join(dest, "photos"), 0o755)
	mine := randBytes(len(want["photos/exact.bin"]))
	os.WriteFile(filepath.Join(dest, "photos", "exact.bin"), mine, 0o644)
	if _, got := run(t, src, dest, yes, nil); got.err == nil {
		t.Fatal("a different file of the same size was accepted")
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "photos", "exact.bin")); !bytes.Equal(b, mine) {
		t.Fatal("existing file was changed")
	}
}

// The prompt shows the offer's name. If the files are not under that name, the user approves
// "holiday.jpg" and gets ".bashrc".
func TestOfferNameMustMatchFiles(t *testing.T) {
	for _, path := range []string{".bashrc", "holiday.jpg.exe", "other/holiday.jpg"} {
		asked := false
		err := receiveFrom(t, t.TempDir(), func(string, int, int64) bool { asked = true; return false }, func(h *hostile) {
			h.offer(t, "holiday.jpg", []manifest.File{fileOf(path, []byte("x"))})
		})
		if err == nil || asked {
			t.Errorf("offer named holiday.jpg carrying %q reached the prompt (err=%v)", path, err)
		}
	}
}

// "a" is written as "a.p2ppart" first, so a second file with that name would share its bytes.
func TestPartSuffixNamesRefused(t *testing.T) {
	asked := false
	err := receiveFrom(t, t.TempDir(), func(string, int, int64) bool { asked = true; return false }, func(h *hostile) {
		h.offer(t, "d", []manifest.File{fileOf("d/a", []byte("one")), fileOf("d/a.P2PPART", nil)})
	})
	if err == nil || asked {
		t.Fatal("a name that collides with a partial file reached the prompt")
	}
}

// Path lengths used to be checked only after the whole file list had been collected, so a
// sender could make the receiver hold up to 100,000 names of almost 1 MiB each.
func TestOversizedNameRejectedOnArrival(t *testing.T) {
	err := receiveFrom(t, t.TempDir(), yes, func(h *hostile) {
		head, _ := json.Marshal(offerMsg{"d", 1000, strings.Repeat("00", 32)})
		h.c.WriteMsg(msgOffer, head)
		b, _ := json.Marshal([]fileMsg{{"d/" + strings.Repeat("a", 900_000), 1, hex.EncodeToString(make([]byte, 32))}})
		h.c.WriteMsg(msgFiles, b)
		// 999 files are still owed: a receiver that waits for them hangs here.
	})
	if err == nil {
		t.Fatal("accepted a 900 kB name")
	}
}

// A receiver that stops early (disk full, bad chunk) must reach the sender as a message, and
// before the sender has pushed the rest of the file.
func TestSenderStopsWhenReceiverReportsAnError(t *testing.T) {
	src := filepath.Join(t.TempDir(), "big")
	os.WriteFile(src, randBytes(400*manifest.ChunkSize), 0o644)
	m, err := manifest.Scan(src)
	if err != nil {
		t.Fatal(err)
	}
	s, r := link(t)
	go func() {
		readOffer(r)
		r.WriteMsg(msgAccept, nil)
		expect(r, msgLeaves)
		r.WriteMsg(msgHave, make([]byte, 4+(len(m.Files[0].Leaves)+7)/8))
		expect(r, msgChunk)
		r.WriteMsg(msgError, []byte("disk full"))
		for {
			if _, _, err := r.ReadMsg(); err != nil {
				return
			}
		}
	}()
	var sent int64
	err = Send(s, m, func(n, _ int64) { sent = n })
	if err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("got %v, want the receiver's reason", err)
	}
	if sent == m.Total() {
		t.Fatal("the sender pushed the whole file after the receiver had given up")
	}
}

func TestErrorsSentToPeerCarryNoLocalPath(t *testing.T) {
	_, err := os.Open(filepath.Join(t.TempDir(), "private-user-name"))
	s, r := link(t)
	fail(s, err)
	if _, err := expect(r, msgOffer); err == nil || strings.Contains(err.Error(), "private-user-name") {
		t.Fatalf("peer saw %v", err)
	}
}
