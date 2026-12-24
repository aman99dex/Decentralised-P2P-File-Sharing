// Package secure is the end-to-end record layer (ADR-0004). It runs over any byte stream,
// including one spliced through an untrusted relay: everything below it is hostile.
//
// Wire format: uint32 BE length | ciphertext, at most MaxFrame. The plaintext is
// type ‖ payload, so even the message type is hidden from the relay.
package secure

import (
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	MaxFrame = 1 << 20 // largest frame, plain or encrypted
	// TypeEnd is the explicit last record. A stream that closes without it is a failure.
	TypeEnd byte = 0xff
	// MaxPayload is the largest payload one record can carry.
	MaxPayload = MaxFrame - 1 - chacha20poly1305.Overhead
)

// WriteFrame writes length | data in a single Write so frames never interleave.
func WriteFrame(w io.Writer, data []byte) error {
	if len(data) > MaxFrame {
		return fmt.Errorf("frame of %d bytes exceeds the %d byte limit", len(data), MaxFrame)
	}
	buf := binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(data)), uint32(len(data)))
	_, err := w.Write(append(buf, data...))
	return err
}

// ReadFrame reads one frame. A length above MaxFrame is rejected before any allocation.
func ReadFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > MaxFrame {
		return nil, fmt.Errorf("frame of %d bytes exceeds the %d byte limit", n, MaxFrame)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return buf, nil
}

// Conn sends and receives encrypted records. It is not safe for concurrent writers or
// concurrent readers; one goroutine each is fine.
type Conn struct {
	rw      io.ReadWriter
	send    cipher.AEAD
	recv    cipher.AEAD
	sendCtr uint64
	recvCtr uint64
	gotEnd  bool
	sentEnd bool
	out     []byte // reused frame buffer: a transfer writes thousands of 256 KiB records
}

// SetDeadline bounds the reads and writes under way and to come, when the stream underneath
// supports it (every real one does). The zero time removes the bound.
func (c *Conn) SetDeadline(t time.Time) {
	if d, ok := c.rw.(interface{ SetDeadline(time.Time) error }); ok {
		_ = d.SetDeadline(t) // fails only on a closed stream, which the next read reports
	}
}

// New derives per-direction, per-path keys from the PAKE secret ke:
// k = HKDF-SHA256(ke, "p2p/1 rec" ‖ dir ‖ pathID). Directions and paths each get their own
// key, so no (key, nonce) pair is ever used twice.
func New(rw io.ReadWriter, ke []byte, pathID uint32, isSender bool) (*Conn, error) {
	s2r, err := key(ke, "s2r", pathID)
	if err != nil {
		return nil, err
	}
	r2s, err := key(ke, "r2s", pathID)
	if err != nil {
		return nil, err
	}
	if !isSender {
		s2r, r2s = r2s, s2r // swap so send/recv mean "mine"/"theirs"
	}
	return &Conn{rw: rw, send: s2r, recv: r2s}, nil
}

func key(ke []byte, dir string, pathID uint32) (cipher.AEAD, error) {
	info := binary.BigEndian.AppendUint32([]byte("p2p/1 rec "+dir), pathID)
	k, err := hkdf.Key(sha256.New, ke, nil, string(info), chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	return chacha20poly1305.New(k)
}

func nonce(ctr uint64) []byte {
	n := make([]byte, chacha20poly1305.NonceSize)
	binary.BigEndian.PutUint64(n[4:], ctr)
	return n
}

// WriteMsg encrypts and sends one record.
func (c *Conn) WriteMsg(typ byte, payload []byte) error {
	if c.sentEnd {
		return errors.New("secure: write after END")
	}
	if len(payload) > MaxPayload {
		return fmt.Errorf("secure: payload of %d bytes exceeds %d", len(payload), MaxPayload)
	}
	// Build length ‖ type ‖ payload in one buffer and seal it in place.
	n := 1 + len(payload) + chacha20poly1305.Overhead
	c.out = binary.BigEndian.AppendUint32(c.out[:0], uint32(n))
	c.out = append(append(c.out, typ), payload...)
	aad := [4]byte(c.out[:4])
	c.out = c.send.Seal(c.out[:4], nonce(c.sendCtr), c.out[4:], aad[:])
	c.sendCtr++
	if typ == TypeEnd {
		c.sentEnd = true
	}
	_, err := c.rw.Write(c.out)
	return err
}

// ReadMsg receives and authenticates one record. After the peer's END it returns io.EOF;
// a stream that ends without END returns io.ErrUnexpectedEOF. Any record that fails to
// authenticate (tampered, replayed, reordered, truncated) is a permanent error.
func (c *Conn) ReadMsg() (typ byte, payload []byte, err error) {
	if c.gotEnd {
		return 0, nil, io.EOF
	}
	ct, err := ReadFrame(c.rw)
	if err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF // closed without END
		}
		return 0, nil, err
	}
	aad := binary.BigEndian.AppendUint32(nil, uint32(len(ct)))
	plain, err := c.recv.Open(ct[:0], nonce(c.recvCtr), ct, aad)
	if err != nil || len(plain) == 0 {
		return 0, nil, errors.New("secure: record failed authentication")
	}
	c.recvCtr++
	if plain[0] == TypeEnd {
		c.gotEnd = true
		return 0, nil, io.EOF
	}
	return plain[0], plain[1:], nil
}

// End sends the explicit END record.
func (c *Conn) End() error { return c.WriteMsg(TypeEnd, nil) }
