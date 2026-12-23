package secure

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
)

var ke = bytes.Repeat([]byte{7}, 16)

// pair returns two Conns joined by an in-memory buffer each way, so tests can tamper.
func pair(t *testing.T) (s, r *Conn, s2r, r2s *bytes.Buffer) {
	s2r, r2s = &bytes.Buffer{}, &bytes.Buffer{}
	var err error
	if s, err = New(rw{r2s, s2r}, ke, 0, true); err != nil {
		t.Fatal(err)
	}
	if r, err = New(rw{s2r, r2s}, ke, 0, false); err != nil {
		t.Fatal(err)
	}
	return
}

type rw struct {
	io.Reader
	io.Writer
}

func TestRoundTripBothWaysThenEnd(t *testing.T) {
	s, r, _, _ := pair(t)
	s.WriteMsg(1, []byte("hello"))
	if typ, p, err := r.ReadMsg(); err != nil || typ != 1 || string(p) != "hello" {
		t.Fatalf("got %d %q %v", typ, p, err)
	}
	r.WriteMsg(2, nil)
	if typ, p, err := s.ReadMsg(); err != nil || typ != 2 || len(p) != 0 {
		t.Fatalf("got %d %q %v", typ, p, err)
	}
	s.End()
	if _, _, err := r.ReadMsg(); err != io.EOF {
		t.Fatalf("after END got %v, want io.EOF", err)
	}
}

func TestMissingEndIsAFailure(t *testing.T) {
	s, r, _, _ := pair(t)
	s.WriteMsg(1, []byte("x"))
	r.ReadMsg()
	if _, _, err := r.ReadMsg(); err != io.ErrUnexpectedEOF {
		t.Fatalf("got %v, want ErrUnexpectedEOF", err)
	}
}

func TestTamperReplayReorderTruncate(t *testing.T) {
	// flipped bit
	s, r, s2r, _ := pair(t)
	s.WriteMsg(1, []byte("hello"))
	s2r.Bytes()[10] ^= 1
	if _, _, err := r.ReadMsg(); err == nil {
		t.Fatal("tampered record accepted")
	}
	// replayed record: the same frame twice
	s, r, s2r, _ = pair(t)
	s.WriteMsg(1, []byte("hello"))
	frame := append([]byte(nil), s2r.Bytes()...)
	r.ReadMsg()
	s2r.Write(frame)
	if _, _, err := r.ReadMsg(); err == nil {
		t.Fatal("replayed record accepted")
	}
	// reordered records
	s, r, s2r, _ = pair(t)
	s.WriteMsg(1, []byte("one"))
	n1 := s2r.Len()
	s.WriteMsg(1, []byte("two"))
	b := s2r.Bytes()
	swapped := append(append([]byte(nil), b[n1:]...), b[:n1]...)
	s2r.Reset()
	s2r.Write(swapped)
	if _, _, err := r.ReadMsg(); err == nil {
		t.Fatal("reordered record accepted")
	}
	// truncated frame
	s, r, s2r, _ = pair(t)
	s.WriteMsg(1, []byte("hello"))
	s2r.Truncate(s2r.Len() - 3)
	if _, _, err := r.ReadMsg(); err == nil {
		t.Fatal("truncated record accepted")
	}
}

func TestDirectionsAndPathsUseDifferentKeys(t *testing.T) {
	// A record sent sender→receiver must not decrypt as receiver→sender (nonce/key reuse).
	s, _, s2r, _ := pair(t)
	s.WriteMsg(1, []byte("hello"))
	echo, _ := New(rw{s2r, &bytes.Buffer{}}, ke, 0, true) // a sender reading sender frames
	if _, _, err := echo.ReadMsg(); err == nil {
		t.Fatal("record decrypted under the wrong direction's key")
	}
	s, _, s2r, _ = pair(t)
	s.WriteMsg(1, []byte("hello"))
	other, _ := New(rw{s2r, &bytes.Buffer{}}, ke, 1, false) // same direction, path 1
	if _, _, err := other.ReadMsg(); err == nil {
		t.Fatal("record decrypted under another path's key")
	}
}

func TestOversizeFrameRejectedBeforeAllocation(t *testing.T) {
	hdr := binary.BigEndian.AppendUint32(nil, MaxFrame+1)
	if _, err := ReadFrame(bytes.NewReader(hdr)); err == nil {
		t.Fatal("oversize length accepted")
	}
	s, _, _, _ := pair(t)
	if s.WriteMsg(1, make([]byte, MaxPayload+1)) == nil {
		t.Fatal("oversize payload accepted")
	}
	if s.WriteMsg(1, make([]byte, MaxPayload)) != nil {
		t.Fatal("max payload rejected")
	}
}

func FuzzReadMsg(f *testing.F) {
	f.Add([]byte{0, 0, 0, 20, 1, 2, 3})
	f.Fuzz(func(t *testing.T, data []byte) {
		c, _ := New(rw{bytes.NewReader(data), io.Discard}, ke, 0, false)
		for i := 0; i < 4; i++ {
			if _, _, err := c.ReadMsg(); err != nil {
				return
			}
		}
	})
}
