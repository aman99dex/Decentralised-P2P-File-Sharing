package relay

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"testing"
	"time"
)

// pair starts a relay with cfg changed by tweak and returns a sender's and a receiver's stream.
func pair(t *testing.T, tweak func(*Config)) (srv *Server, connect func() (snd, rcv *Stream)) {
	t.Helper()
	cfg := DefaultConfig("127.0.0.1:0")
	cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	tweak(&cfg)
	srv, err := Listen(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	go srv.Serve(ctx)
	return srv, func() (*Stream, *Stream) {
		p, err := Allocate(ctx, nil, srv.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		rcv, err := Claim(ctx, nil, srv.Addr().String(), p.Nameplate)
		if err != nil {
			t.Fatal(err)
		}
		snd, err := p.Wait(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { snd.Abort(); rcv.Abort() })
		rcv.SetDeadline(time.Now().Add(20 * time.Second))
		snd.SetDeadline(time.Now().Add(20 * time.Second))
		return snd, rcv
	}
}

// carried sends n bytes and reports how many arrived and whether the stream ended cleanly.
func carried(snd, rcv *Stream, n int) (int, error) {
	go func() {
		_, _ = snd.Write(bytes.Repeat([]byte("x"), n))
		_ = snd.Stream.Close() // FIN only
	}()
	got, err := io.Copy(io.Discard, rcv)
	return int(got), err
}

func TestSessionByteLimit(t *testing.T) {
	_, connect := pair(t, func(c *Config) { c.MaxBytes = 100_000 })
	snd, rcv := connect()
	if n, err := carried(snd, rcv, 50_000); n != 50_000 || err != nil {
		t.Fatalf("under the limit: %d bytes, %v", n, err)
	}
	snd, rcv = connect()
	if n, err := carried(snd, rcv, 5_000_000); n > 100_000 || err == nil {
		t.Fatalf("over the limit: %d bytes, error %v; a cut-off must not look like a clean end", n, err)
	}
}

func TestSessionTimeLimit(t *testing.T) {
	_, connect := pair(t, func(c *Config) { c.MaxSession = 500 * time.Millisecond })
	_, rcv := connect()
	start := time.Now()
	if _, err := rcv.Read(make([]byte, 1)); err == nil {
		t.Fatal("read something from a silent peer")
	}
	if el := time.Since(start); el > 5*time.Second {
		t.Fatalf("a 0.5 s session was cut after %v", el)
	}
}

func TestDailyBudget(t *testing.T) {
	srv, connect := pair(t, func(c *Config) { c.DailyBytes = 200_000 })
	snd, rcv := connect()
	if n, err := carried(snd, rcv, 150_000); n != 150_000 || err != nil {
		t.Fatalf("within the budget: %d bytes, %v", n, err)
	}
	snd, rcv = connect() // the budget is for the whole relay, not for one session
	if n, err := carried(snd, rcv, 150_000); n > 50_000 || err == nil {
		t.Fatalf("over the budget: %d bytes, error %v", n, err)
	}
	srv.mu.Lock()
	srv.day-- // the next day
	srv.mu.Unlock()
	snd, rcv = connect()
	if n, err := carried(snd, rcv, 150_000); n != 150_000 || err != nil {
		t.Fatalf("the next day: %d bytes, %v", n, err)
	}
}

func TestConnectionLimit(t *testing.T) {
	srv, _ := pair(t, func(c *Config) { c.MaxConns = 1 })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	p, err := Allocate(ctx, nil, srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if _, err := Allocate(ctx, nil, srv.Addr().String()); err == nil {
		t.Fatal("a second connection was admitted")
	}
}
