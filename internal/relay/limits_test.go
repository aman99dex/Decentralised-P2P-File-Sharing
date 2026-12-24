package relay

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/qtls"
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

// silent runs a server that takes connections as a relay does and never says anything.
func silent(t *testing.T) string {
	t.Helper()
	conf, err := qtls.Server(ALPN)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := quic.ListenAddr("127.0.0.1:0", conf, qtls.Config())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

// Keep-alives hold the connection to a silent relay open for ever, so the wait needs its own end.
func TestSilentRelay(t *testing.T) {
	t.Parallel()
	addr := silent(t)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	start := time.Now()
	if _, err := Claim(ctx, nil, addr, "424242"); err == nil || ctx.Err() != nil {
		t.Fatalf("still waiting after %v (%v)", time.Since(start), err)
	}

	ctx, cancel = context.WithCancel(context.Background())
	time.AfterFunc(300*time.Millisecond, cancel)
	start = time.Now()
	_, err := Claim(ctx, nil, addr, "424242")
	if el := time.Since(start); !errors.Is(err, context.Canceled) || el > 3*time.Second {
		t.Fatalf("Ctrl-C took %v (%v)", el, err)
	}
}
