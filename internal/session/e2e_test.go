package session_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/manifest"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/relay"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/session"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/transfer"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/wordcode"
)

func startRelay(t *testing.T, mutate func(*relay.Config)) string {
	t.Helper()
	cfg := relay.DefaultConfig("127.0.0.1:0")
	cfg.UnpairedTimeout = 3 * time.Second
	if mutate != nil {
		mutate(&cfg)
	}
	srv, err := relay.Listen(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go srv.Serve(ctx)
	t.Cleanup(cancel)
	return srv.Addr().String()
}

func ctxT(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// sendOverRelay mirrors what `p2p send` does and returns the code once allocated.
func sendOverRelay(t *testing.T, addr, src string) (code string, done chan error) {
	words, _ := wordcode.New()
	p, err := relay.Allocate(ctxT(t), nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	code = wordcode.Code(p.Nameplate, words)
	done = make(chan error, 1)
	go func() {
		st, err := p.Wait(ctxT(t))
		if err != nil {
			done <- err
			return
		}
		defer st.Close()
		c, err := session.Handshake(st, true, p.Nameplate, words, nil)
		if err != nil {
			done <- err
			return
		}
		m, err := manifest.Scan(src)
		if err != nil {
			done <- err
			return
		}
		done <- transfer.Send(c.Conn, m, nil)
	}()
	return code, done
}

func receiveOverRelay(t *testing.T, addr, code, dest string) (*transfer.Result, error) {
	np, words, err := wordcode.Parse(code)
	if err != nil {
		return nil, err
	}
	st, err := relay.Claim(ctxT(t), nil, addr, np)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	c, err := session.Handshake(st, false, np, words, nil)
	if err != nil {
		return nil, err
	}
	return transfer.Receive(c.Conn, transfer.Options{Dest: dest, Confirm: func(string, int, int64) bool { return true }})
}

func TestEndToEndOverRelay(t *testing.T) {
	addr := startRelay(t, nil)
	src := filepath.Join(t.TempDir(), "docs")
	os.MkdirAll(filepath.Join(src, "sub"), 0o755)
	big := bytes.Repeat([]byte("0123456789abcdef"), 1<<18) // 4 MiB, 16 chunks
	os.WriteFile(filepath.Join(src, "big.bin"), big, 0o644)
	os.WriteFile(filepath.Join(src, "sub", "note.txt"), []byte("hello"), 0o644)

	code, sent := sendOverRelay(t, addr, src)
	dest := t.TempDir()
	res, err := receiveOverRelay(t, addr, code, dest)
	if err != nil {
		t.Fatalf("receive: %v", err)
	}
	if err := <-sent; err != nil {
		t.Fatalf("send: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(dest, "docs", "big.bin")); !bytes.Equal(got, big) {
		t.Fatal("big.bin differs")
	}
	if got, _ := os.ReadFile(filepath.Join(dest, "docs", "sub", "note.txt")); string(got) != "hello" || res.Total != int64(len(big))+5 {
		t.Fatalf("note.txt = %q, total %d", got, res.Total)
	}
}

func TestWrongCodeFailsBothSides(t *testing.T) {
	addr := startRelay(t, nil)
	src := filepath.Join(t.TempDir(), "f.txt")
	os.WriteFile(src, []byte("secret"), 0o644)
	code, sent := sendOverRelay(t, addr, src)
	np, _, _ := wordcode.Parse(code)
	other, _ := wordcode.New()
	dest := t.TempDir()
	_, err := receiveOverRelay(t, addr, wordcode.Code(np, other), dest)
	if !errors.Is(err, session.ErrBadCode) {
		t.Fatalf("receiver got %v, want ErrBadCode", err)
	}
	if err := <-sent; err == nil {
		t.Fatal("sender succeeded despite a wrong code")
	}
	if ents, _ := os.ReadDir(dest); len(ents) != 0 {
		t.Fatal("files were written after a failed code check")
	}
	// The nameplate is burned: the right code no longer works either.
	if _, err := receiveOverRelay(t, addr, code, dest); err == nil {
		t.Fatal("a burned nameplate accepted a second claim")
	}
}

func TestUnknownNameplateAndRateLimit(t *testing.T) {
	addr := startRelay(t, func(c *relay.Config) { c.ClaimsPerMin = 2 })
	for range 2 {
		if _, err := relay.Claim(ctxT(t), nil, addr, "99999"); err == nil {
			t.Fatal("unknown nameplate claimed")
		}
	}
	_, err := relay.Claim(ctxT(t), nil, addr, "99999")
	if err == nil || !bytes.Contains([]byte(err.Error()), []byte("too many attempts")) {
		t.Fatalf("third claim = %v, want the rate limit", err)
	}
}

func TestUnpairedSenderTimesOut(t *testing.T) {
	addr := startRelay(t, func(c *relay.Config) { c.UnpairedTimeout = 300 * time.Millisecond })
	p, err := relay.Allocate(ctxT(t), nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Wait(ctxT(t)); err == nil {
		t.Fatal("Wait returned without a receiver")
	}
}
