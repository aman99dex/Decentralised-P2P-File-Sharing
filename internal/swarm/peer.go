package swarm

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/manifest"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/qtls"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/safepath"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/secure"
)

// ALPN names the swarm protocol on a QUIC connection.
const ALPN = "p2p/1-swarm"

// Wire format: one QUIC stream per peer connection, frames as in secure.WriteFrame, the first
// byte of each frame is the operation. Everything served is ciphertext, so no extra
// encryption is needed on this stream (QUIC's own TLS still hides it from the network).
const (
	opHello    = 'H' // H root(32)           → h total(u32)
	opLeaves   = 'L' // L start(u32) n(u32)  → l hashes…
	opBitmap   = 'B' // B                    → b bitmap
	opChunk    = 'R' // R g(u32)             → c g(u32) ciphertext | n g(u32)
	respHello  = 'h'
	respLeaves = 'l'
	respBitmap = 'b'
	respChunk  = 'c'
	respNone   = 'n'
	respError  = 'x'

	maxLeavesPerReq = 4096

	// DefaultStall is how long we wait for a response before dropping a peer.
	DefaultStall = 15 * time.Second

	maxServed    = 256             // inbound connections served at once
	idleTimeout  = 2 * time.Minute // a downloader that neither asks nor reads is dropped
	limiterBurst = 100 * time.Millisecond
)

// Server serves shares to anyone who asks for one by root. Whether a peer may read the
// content is decided by the key, not here: it never leaves the link.
type Server struct {
	mu     sync.Mutex
	shares map[[32]byte]*Share
	limit  *limiter // nil means unlimited
	active int
}

func NewServer() *Server { return &Server{shares: map[[32]byte]*Share{}} }

// SetUploadLimit caps the bytes per second this server sends across all its connections
// (0 removes the cap).
func (sv *Server) SetUploadLimit(bytesPerSec int64) {
	sv.mu.Lock()
	defer sv.mu.Unlock()
	if bytesPerSec <= 0 {
		sv.limit = nil
		return
	}
	sv.limit = &limiter{bps: float64(bytesPerSec)}
}

func (sv *Server) throttle(n int) {
	sv.mu.Lock()
	l := sv.limit
	sv.mu.Unlock()
	if l != nil {
		l.wait(n)
	}
}

// limiter spaces sends so the long-run rate stays at bps. Waiters queue behind one another.
type limiter struct {
	mu   sync.Mutex
	bps  float64
	next time.Time
}

func (l *limiter) wait(n int) {
	l.mu.Lock()
	now := time.Now()
	// A sleep always overshoots a little. Letting the schedule lag by up to limiterBurst wins
	// that time back; resetting to now on every call would run well below the cap.
	if floor := now.Add(-limiterBurst); l.next.Before(floor) {
		l.next = floor
	}
	l.next = l.next.Add(time.Duration(float64(n) / l.bps * float64(time.Second)))
	d := time.Until(l.next)
	l.mu.Unlock()
	// Only sleep once we are a timer tick ahead: sleeping for a few milliseconds overshoots
	// badly on coarse timers (Windows ~15 ms), and the schedule keeps the average rate exact.
	if d >= 20*time.Millisecond {
		time.Sleep(d)
	}
}

// Add starts serving s; Remove stops.
func (sv *Server) Add(s *Share) {
	sv.mu.Lock()
	sv.shares[s.Link.Root] = s
	sv.mu.Unlock()
}

func (sv *Server) Remove(root [32]byte) {
	sv.mu.Lock()
	delete(sv.shares, root)
	sv.mu.Unlock()
}

func (sv *Server) get(root [32]byte) *Share {
	sv.mu.Lock()
	defer sv.mu.Unlock()
	return sv.shares[root]
}

// Handle serves one inbound swarm connection until it closes.
func (sv *Server) Handle(c *quic.Conn) {
	sv.mu.Lock()
	full := sv.active >= maxServed
	if !full {
		sv.active++
	}
	sv.mu.Unlock()
	if full {
		c.CloseWithError(1, "too many downloaders")
		return
	}
	defer func() { sv.mu.Lock(); sv.active--; sv.mu.Unlock() }()
	defer c.CloseWithError(0, "")
	ctx, cancel := context.WithTimeout(c.Context(), 10*time.Second)
	st, err := c.AcceptStream(ctx)
	cancel()
	if err != nil {
		return
	}
	defer st.Close()
	var sh *Share
	for {
		st.SetDeadline(time.Now().Add(idleTimeout))
		f, err := secure.ReadFrame(st)
		if err != nil || len(f) == 0 {
			return
		}
		var resp []byte
		switch f[0] {
		case opHello:
			if len(f) != 33 {
				return
			}
			if sh = sv.get([32]byte(f[1:])); sh == nil {
				_ = secure.WriteFrame(st, append([]byte{respError}, "unknown share"...))
				return
			}
			resp = binary.BigEndian.AppendUint32([]byte{respHello}, uint32(sh.Total()))
		case opLeaves:
			if sh == nil || len(f) != 9 {
				return
			}
			start, n := int(binary.BigEndian.Uint32(f[1:])), int(binary.BigEndian.Uint32(f[5:]))
			if n < 1 || n > maxLeavesPerReq || start < 0 || start+n > len(sh.Leaves) {
				return
			}
			resp = []byte{respLeaves}
			for _, l := range sh.Leaves[start : start+n] {
				resp = append(resp, l[:]...)
			}
		case opBitmap:
			if sh == nil {
				return
			}
			resp = append([]byte{respBitmap}, sh.Bitmap()...)
		case opChunk:
			if sh == nil || len(f) != 5 {
				return
			}
			g := int(binary.BigEndian.Uint32(f[1:]))
			ct, err := sh.Chunk(g)
			if err != nil {
				resp = binary.BigEndian.AppendUint32([]byte{respNone}, uint32(g))
			} else {
				sv.throttle(len(ct))
				resp = append(binary.BigEndian.AppendUint32([]byte{respChunk}, uint32(g)), ct...)
			}
		default:
			return
		}
		st.SetWriteDeadline(time.Now().Add(idleTimeout)) // the throttle may have used up the first one
		if err := secure.WriteFrame(st, resp); err != nil {
			return
		}
	}
}

// Peer is a client-side connection to one provider.
type Peer struct {
	Addr  string
	Total int
	// Stall is how long a read may wait for the peer before it is considered gone. A peer that
	// crashes or loses power sends nothing, and QUIC would only notice at its 60 s idle timeout.
	Stall time.Duration
	conn  *quic.Conn
	st    *quic.Stream
}

// DialPeer dials every candidate address at once and returns the first provider that
// answers a HELLO for root. The provider may be unreachable (NATed, offline): that is an
// error here, and the caller simply has fewer peers.
func DialPeer(ctx context.Context, tr *quic.Transport, addrs []string, root [32]byte) (*Peer, error) {
	type res struct {
		p   *Peer
		err error
	}
	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out := make(chan res, len(addrs))
	for _, a := range addrs {
		go func() {
			p, err := dialOne(dctx, tr, a, root)
			out <- res{p, err}
		}()
	}
	last := errors.New("no addresses")
	var won *Peer
	for range addrs {
		r := <-out
		switch {
		case r.err != nil:
			last = r.err
		case won == nil:
			won = r.p
			cancel()
		default:
			r.p.Close()
		}
	}
	if won == nil {
		return nil, last
	}
	return won, nil
}

func dialOne(ctx context.Context, tr *quic.Transport, addr string, root [32]byte) (*Peer, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	c, err := tr.Dial(ctx, ua, qtls.Client(ALPN), qtls.Config())
	if err != nil {
		return nil, err
	}
	st, err := c.OpenStreamSync(ctx)
	if err != nil {
		c.CloseWithError(1, "")
		return nil, err
	}
	p := &Peer{Addr: addr, conn: c, st: st, Stall: DefaultStall}
	stop := context.AfterFunc(ctx, func() { st.SetDeadline(time.Now()) })
	defer stop()
	if err := secure.WriteFrame(st, append([]byte{opHello}, root[:]...)); err != nil {
		p.Close()
		return nil, err
	}
	f, err := p.read(respHello)
	if err == nil && len(f) != 4 {
		err = errors.New("wrong length")
	}
	if err != nil {
		p.Close()
		return nil, fmt.Errorf("%s: bad HELLO reply: %w", addr, err)
	}
	p.Total = int(binary.BigEndian.Uint32(f))
	st.SetDeadline(time.Time{})
	return p, nil
}

func (p *Peer) Close() { p.conn.CloseWithError(0, "") }

func (p *Peer) read(want byte) ([]byte, error) {
	p.st.SetReadDeadline(time.Now().Add(p.Stall))
	f, err := secure.ReadFrame(p.st)
	if err != nil {
		return nil, err
	}
	if len(f) == 0 {
		return nil, errors.New("empty frame")
	}
	if f[0] == respError {
		return nil, errors.New("peer: " + safepath.Display(string(f[1:])))
	}
	if f[0] != want {
		return nil, fmt.Errorf("unexpected response %q", f[0])
	}
	return f[1:], nil
}

// Leaves fetches n leaves starting at start.
func (p *Peer) Leaves(start, n int) ([]manifest.Hash, error) {
	req := binary.BigEndian.AppendUint32([]byte{opLeaves}, uint32(start))
	if err := secure.WriteFrame(p.st, binary.BigEndian.AppendUint32(req, uint32(n))); err != nil {
		return nil, err
	}
	b, err := p.read(respLeaves)
	if err != nil {
		return nil, err
	}
	if len(b) != n*32 {
		return nil, errors.New("wrong number of leaves")
	}
	out := make([]manifest.Hash, n)
	for i := range out {
		out[i] = manifest.Hash(b[i*32 : i*32+32])
	}
	return out, nil
}

// Bitmap fetches which chunks the peer has, as a bool per chunk.
func (p *Peer) Bitmap() ([]bool, error) {
	if err := secure.WriteFrame(p.st, []byte{opBitmap}); err != nil {
		return nil, err
	}
	b, err := p.read(respBitmap)
	if err != nil {
		return nil, err
	}
	if len(b) != (p.Total+7)/8 {
		return nil, errors.New("bitmap of the wrong length")
	}
	have := make([]bool, p.Total)
	for g := range have {
		have[g] = b[g/8]>>(g%8)&1 == 1
	}
	return have, nil
}

// Request asks for chunk g without waiting. Responses arrive in request order via Next.
func (p *Peer) Request(g int) error {
	return secure.WriteFrame(p.st, binary.BigEndian.AppendUint32([]byte{opChunk}, uint32(g)))
}

// Next reads the next chunk response: the chunk number, its ciphertext, and whether the peer
// actually had it.
func (p *Peer) Next() (g int, ct []byte, ok bool, err error) {
	p.st.SetReadDeadline(time.Now().Add(p.Stall))
	f, err := secure.ReadFrame(p.st)
	if err != nil {
		return 0, nil, false, err
	}
	switch {
	case len(f) == 5 && f[0] == respNone:
		return int(binary.BigEndian.Uint32(f[1:])), nil, false, nil
	case len(f) >= 5 && f[0] == respChunk && len(f)-5 <= sealedMax:
		return int(binary.BigEndian.Uint32(f[1:])), f[5:], true, nil
	}
	return 0, nil, false, errors.New("malformed chunk response")
}
