// Package relay is the rendezvous + blind stream splice (SPEC §3). A sender asks for a
// nameplate; a receiver claims it; the relay then copies bytes between the two QUIC streams
// without understanding them. Everything it forwards is end-to-end encrypted by the layers
// above (ADR-0004), so the relay is untrusted by construction. QUIC's own TLS here uses a
// throwaway self-signed certificate and authenticates nobody.
package relay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/dht"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/qtls"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/secure"
)

// ALPN is the protocol name negotiated at connect time. Unknown versions are rejected.
const ALPN = "p2p/1"

// Config limits what one client can cost the relay (SPEC §7).
type Config struct {
	Addr            string        // UDP listen address, e.g. ":4001"
	MaxConns        int           // concurrent connections in total
	MaxPerIP        int           // concurrent connections per client network (IPv4 address or IPv6 /64)
	ClaimsPerMin    int           // nameplate claims per IP per minute (stops squatting races)
	UnpairedTimeout time.Duration // how long a sender may wait for a receiver
	MaxSession      time.Duration // hard cap on a paired session's length
	MaxBytes        int64         // hard cap on bytes forwarded per direction
	DailyBytes      int64         // egress budget per UTC day for the whole relay (0 = unlimited)
	Logger          *slog.Logger
	// DHT, if set, serves connections that negotiate the DHT protocol on the same UDP port.
	DHT interface {
		Handle(context.Context, *quic.Conn)
	}
}

// DefaultConfig returns the limits we ship with.
func DefaultConfig(addr string) Config {
	return Config{
		Addr: addr, MaxConns: 4096, MaxPerIP: 8, ClaimsPerMin: 5,
		UnpairedTimeout: 10 * time.Minute, MaxSession: 6 * time.Hour, MaxBytes: 256 << 30,
		Logger: slog.Default(),
	}
}

// handshakesPerSec is how many handshakes per second the relay accepts without QUIC Retry.
const handshakesPerSec = 50

// burst counts events in the current second.
type burst struct {
	mu  sync.Mutex
	sec int64
	n   int
}

func (b *burst) over(limit int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if now := time.Now().Unix(); now != b.sec {
		b.sec, b.n = now, 0
	}
	b.n++
	return b.n > limit
}

type request struct {
	Op        string `json:"op"` // "send" or "recv"
	Nameplate string `json:"nameplate,omitempty"`
}

type reply struct {
	OK        bool   `json:"ok"`
	Nameplate string `json:"nameplate,omitempty"`
	Err       string `json:"err,omitempty"`
	// Observed is the client's public address as the relay sees it (address echo, ADR-0005).
	Observed string `json:"observed,omitempty"`
}

// claimant is a receiver waiting to be spliced. The sender's handler owns both streams from
// the moment it takes one off the channel, so the two handlers never write at once.
type claimant struct {
	st   *quic.Stream
	conn *quic.Conn
	done chan struct{} // closed when the splice is over
}

// Server is a running relay.
type Server struct {
	cfg Config
	tr  *quic.Transport
	ln  *quic.Listener

	mu     sync.Mutex
	conns  int
	day    int64                 // UTC day number that spent belongs to
	spent  int64                 // bytes forwarded that day
	table  map[int]chan claimant // nameplate → where a receiver's stream is delivered
	perIP  map[string]int
	claims map[string][]time.Time
	swept  time.Time // when claims was last cleaned
}

// Listen starts the relay's UDP listener. Call Serve to run it.
func Listen(cfg Config) (*Server, error) {
	tlsConf, err := qtls.Server(ALPN, dht.ALPN)
	if err != nil {
		return nil, err
	}
	ua, err := net.ResolveUDPAddr("udp", cfg.Addr)
	if err != nil {
		return nil, err
	}
	udp, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, err
	}
	// A handshake costs us a signature. When they arrive faster than real use explains, make
	// each client prove it can receive at its address first (QUIC Retry), which a flood with
	// forged source addresses cannot do.
	var fresh burst
	tr := &quic.Transport{Conn: udp, VerifySourceAddress: func(net.Addr) bool { return fresh.over(handshakesPerSec) }}
	ln, err := tr.Listen(tlsConf, qtls.Config())
	if err != nil {
		udp.Close()
		return nil, err
	}
	return &Server{cfg: cfg, tr: tr, ln: ln, table: map[int]chan claimant{}, perIP: map[string]int{}, claims: map[string][]time.Time{}}, nil
}

// SetDHT attaches a DHT node that serves DHT connections on this relay's port. Call before Serve.
func (s *Server) SetDHT(h interface {
	Handle(context.Context, *quic.Conn)
}) {
	s.cfg.DHT = h
}

// Transport is the relay's QUIC transport, so a DHT node can share its UDP socket.
func (s *Server) Transport() *quic.Transport { return s.tr }

// Addr is the address the relay is listening on.
func (s *Server) Addr() net.Addr { return s.ln.Addr() }

// Serve accepts connections until ctx is cancelled.
func (s *Server) Serve(ctx context.Context) error {
	go func() { <-ctx.Done(); s.ln.Close(); s.tr.Close() }()
	for {
		conn, err := s.ln.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go s.handle(conn)
	}
}

func (s *Server) handle(conn *quic.Conn) {
	ip := clientNet(conn.RemoteAddr())
	if why := s.acquire(ip); why != "" {
		conn.CloseWithError(1, why)
		return
	}
	defer s.release(ip)
	if conn.ConnectionState().TLS.NegotiatedProtocol == dht.ALPN {
		if s.cfg.DHT != nil {
			s.cfg.DHT.Handle(conn.Context(), conn)
		} else {
			conn.CloseWithError(1, "this relay does not run a DHT node")
		}
		return
	}
	defer conn.CloseWithError(0, "")

	ctx, cancel := context.WithTimeout(conn.Context(), 10*time.Second)
	st, err := conn.AcceptStream(ctx)
	cancel()
	if err != nil {
		return
	}
	// Closing the connection straight after writing would discard the reply still in flight
	// (the client would see a bare "application error"). FIN the stream, then give the client
	// a moment to read it and hang up first.
	defer func() {
		st.Close()
		select {
		case <-conn.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}()
	st.SetReadDeadline(time.Now().Add(10 * time.Second))
	req, err := readJSON[request](st)
	st.SetReadDeadline(time.Time{})
	if err != nil {
		return
	}
	switch req.Op {
	case "send":
		s.handleSend(conn, st, req.Nameplate)
	case "recv":
		s.handleRecv(conn, st, ip, req.Nameplate)
	default:
		_ = writeJSON(st, reply{Err: "unknown op"})
	}
}

func (s *Server) handleSend(conn *quic.Conn, st *quic.Stream, requested string) {
	np, ch, err := s.allocate(requested)
	if err != nil {
		_ = writeJSON(st, reply{Err: err.Error()})
		return
	}
	defer func() {
		s.remove(np, ch)
		select { // claimed in the instant we gave up: tell the receiver instead of leaving it waiting
		case peer := <-ch:
			_ = writeJSON(peer.st, reply{Err: "the sender has just gone away"})
			close(peer.done)
		default:
		}
	}()
	if writeJSON(st, reply{OK: true, Nameplate: strconv.Itoa(np), Observed: conn.RemoteAddr().String()}) != nil {
		return
	}
	select {
	case peer := <-ch:
		defer close(peer.done)
		if writeJSON(peer.st, reply{OK: true, Observed: peer.conn.RemoteAddr().String()}) != nil {
			return
		}
		if writeJSON(st, reply{OK: true}) != nil { // "paired": the PAKE starts now
			return
		}
		start := time.Now()
		n := s.splice(conn, st, peer)
		s.cfg.Logger.Info("session", "bytes", n, "seconds", int(time.Since(start).Seconds()))
	case <-time.After(s.cfg.UnpairedTimeout):
		_ = writeJSON(st, reply{Err: "timed out waiting for a receiver"})
	case <-conn.Context().Done():
	}
}

func (s *Server) handleRecv(conn *quic.Conn, st *quic.Stream, ip, nameplate string) {
	if !s.allowClaim(ip) {
		_ = writeJSON(st, reply{Err: "too many attempts; wait a minute"})
		return
	}
	np, err := strconv.Atoi(nameplate)
	peer := claimant{st: st, conn: conn, done: make(chan struct{})}
	if err != nil || !s.claim(np, peer) {
		_ = writeJSON(st, reply{Err: "no such code, or it was already used"})
		return
	}
	select {
	case <-peer.done:
	case <-conn.Context().Done():
	}
}

// splice copies both directions until each side finishes or a limit trips, then gives the
// clients a moment to read what is in flight before the connections are torn down.
func (s *Server) splice(aConn *quic.Conn, a *quic.Stream, b claimant) (total int64) {
	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.MaxSession)
	defer cancel()
	go func() {
		<-ctx.Done()
		if ctx.Err() == context.DeadlineExceeded {
			aConn.CloseWithError(2, "session time limit")
			b.conn.CloseWithError(2, "session time limit")
		}
	}()
	var wg sync.WaitGroup
	var sum atomic.Int64
	wg.Add(2)
	pipe := func(dst, src *quic.Stream) {
		defer wg.Done()
		n, err := io.Copy(dst, io.LimitReader(&metered{src, s}, s.cfg.MaxBytes))
		sum.Add(n)
		if err != nil || n >= s.cfg.MaxBytes { // abort rather than look like a clean EOF
			dst.CancelWrite(3)
			src.CancelRead(3)
			return
		}
		dst.Close() // FIN: the peer reads EOF
	}
	go pipe(b.st, a)
	go pipe(a, b.st)
	wg.Wait()
	for _, c := range []*quic.Conn{aConn, b.conn} {
		select {
		case <-c.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}
	return sum.Load()
}

// metered charges what is read to the relay's daily budget.
type metered struct {
	r io.Reader
	s *Server
}

func (m *metered) Read(p []byte) (int, error) {
	n, err := m.r.Read(p)
	if n > 0 && !m.s.spend(int64(n)) {
		return 0, errors.New("daily budget used up")
	}
	return n, err
}

// spend records n forwarded bytes and reports whether the day's budget still covers them.
func (s *Server) spend(n int64) bool {
	if s.cfg.DailyBytes == 0 {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if today := time.Now().Unix() / 86400; today != s.day {
		s.day, s.spent = today, 0
	}
	s.spent += n
	return s.spent <= s.cfg.DailyBytes
}

// clientNet is the unit the per-client limits count: an IPv4 address, or an IPv6 /64, since
// one IPv6 customer controls at least 2^64 addresses.
func clientNet(a net.Addr) string {
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return a.String()
	}
	ip := ap.Addr().Unmap().WithZone("")
	if ip.Is6() {
		p, _ := ip.Prefix(64) // cannot fail: 64 is a valid length for IPv6
		return p.String()
	}
	return ip.String()
}

// allocate picks a random free nameplate in [1, max(100, 10×active)] (ADR-0008). Random, so
// it cannot be predicted the way "smallest free number" can; small, so codes stay short.
// A client may ask for a specific nameplate (DHT mode uses random 6-digit ones that are unique
// across relays, ADR-0008); it gets it only if free.
func (s *Server) allocate(requested string) (int, chan claimant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if requested != "" {
		np, err := strconv.Atoi(requested)
		if _, taken := s.table[np]; err != nil || np < 1 || np > 999_999 || taken {
			return 0, nil, errors.New("that nameplate is taken; pick another")
		}
		ch := make(chan claimant, 1)
		s.table[np] = ch
		return np, ch, nil
	}
	span := max(100, 10*len(s.table))
	for range 100 {
		np := mrand.IntN(span) + 1
		if _, taken := s.table[np]; !taken {
			ch := make(chan claimant, 1)
			s.table[np] = ch
			return np, ch, nil
		}
	}
	return 0, nil, errors.New("relay is busy; try again")
}

// claim hands peer to the sender waiting on np. A nameplate is single use: it is gone from
// the table before anyone else can ask for it.
func (s *Server) claim(np int, peer claimant) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	ch, ok := s.table[np]
	if !ok {
		return false
	}
	delete(s.table, np)
	ch <- peer // never blocks: capacity 1 and only one claim can find the entry
	return true
}

func (s *Server) remove(np int, ch chan claimant) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.table[np] == ch {
		delete(s.table, np)
	}
}

// acquire admits a connection, or says why not.
func (s *Server) acquire(ip string) (refusal string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.conns >= s.cfg.MaxConns:
		return "relay is full; try again later"
	case s.perIP[ip] >= s.cfg.MaxPerIP:
		return "too many connections from your address"
	}
	s.conns++
	s.perIP[ip]++
	return ""
}

func (s *Server) release(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.conns--
	if s.perIP[ip]--; s.perIP[ip] <= 0 {
		delete(s.perIP, ip)
	}
}

// allowClaim is a sliding-window limit on claims per IP, so an attacker cannot race to
// claim every live nameplate the moment it appears.
func (s *Server) allowClaim(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	recent := s.claims[ip][:0]
	for _, t := range s.claims[ip] {
		if now.Sub(t) < time.Minute {
			recent = append(recent, t)
		}
	}
	if len(recent) >= s.cfg.ClaimsPerMin {
		s.claims[ip] = recent
		return false
	}
	s.claims[ip] = append(recent, now)
	if now.Sub(s.swept) > time.Minute { // forget clients whose last claim no longer counts
		s.swept = now
		for k, ts := range s.claims {
			if now.Sub(ts[len(ts)-1]) >= time.Minute {
				delete(s.claims, k)
			}
		}
	}
	return true
}

// Control messages are small JSON frames; anything big is a client misbehaving.
func readJSON[T any](r io.Reader) (v T, err error) {
	b, err := secure.ReadFrame(r)
	if err != nil {
		return v, err
	}
	if len(b) > 4096 {
		return v, fmt.Errorf("control message too large")
	}
	return v, json.Unmarshal(b, &v)
}

func writeJSON(w io.Writer, v any) error {
	b, _ := json.Marshal(v)
	return secure.WriteFrame(w, b)
}
