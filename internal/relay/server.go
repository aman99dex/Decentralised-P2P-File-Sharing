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
	"strconv"
	"sync"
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
	MaxPerIP        int           // concurrent connections per client IP
	ClaimsPerMin    int           // nameplate claims per IP per minute (stops squatting races)
	UnpairedTimeout time.Duration // how long a sender may wait for a receiver
	MaxSession      time.Duration // hard cap on a paired session's length
	MaxBytes        int64         // hard cap on bytes forwarded per direction
	Logger          *slog.Logger
	// DHT, if set, serves connections that negotiate the DHT protocol on the same UDP port.
	DHT interface {
		Handle(context.Context, *quic.Conn)
	}
}

// DefaultConfig returns the limits we ship with.
func DefaultConfig(addr string) Config {
	return Config{
		Addr: addr, MaxPerIP: 8, ClaimsPerMin: 5,
		UnpairedTimeout: 10 * time.Minute, MaxSession: 6 * time.Hour, MaxBytes: 256 << 30,
		Logger: slog.Default(),
	}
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
	table  map[int]chan claimant // nameplate → where a receiver's stream is delivered
	perIP  map[string]int
	claims map[string][]time.Time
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
	tr := &quic.Transport{Conn: udp}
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
	ip, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	if !s.acquire(ip) {
		conn.CloseWithError(1, "too many connections from your address")
		return
	}
	defer s.release(ip)
	if conn.ConnectionState().TLS.NegotiatedProtocol == dht.ALPN {
		if s.cfg.DHT != nil {
			s.cfg.DHT.Handle(context.Background(), conn)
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
		writeJSON(st, reply{Err: "unknown op"})
	}
}

func (s *Server) handleSend(conn *quic.Conn, st *quic.Stream, requested string) {
	np, ch, err := s.allocate(requested)
	if err != nil {
		writeJSON(st, reply{Err: err.Error()})
		return
	}
	defer s.remove(np, ch)
	if writeJSON(st, reply{OK: true, Nameplate: strconv.Itoa(np), Observed: conn.RemoteAddr().String()}) != nil {
		return
	}
	select {
	case peer := <-ch:
		defer close(peer.done)
		if writeJSON(st, reply{OK: true}) != nil { // "paired": the PAKE starts now
			return
		}
		s.cfg.Logger.Info("paired", "nameplate", np)
		s.splice(conn, st, peer)
	case <-time.After(s.cfg.UnpairedTimeout):
		writeJSON(st, reply{Err: "timed out waiting for a receiver"})
	case <-conn.Context().Done():
	}
}

func (s *Server) handleRecv(conn *quic.Conn, st *quic.Stream, ip, nameplate string) {
	if !s.allowClaim(ip) {
		writeJSON(st, reply{Err: "too many attempts; wait a minute"})
		return
	}
	np, err := strconv.Atoi(nameplate)
	ch := s.take(np)
	if err != nil || ch == nil {
		writeJSON(st, reply{Err: "no such code, or it was already used"})
		return
	}
	peer := claimant{st: st, conn: conn, done: make(chan struct{})}
	if writeJSON(st, reply{OK: true, Observed: conn.RemoteAddr().String()}) != nil {
		return
	}
	ch <- peer // buffered; the sender's handler splices
	select {
	case <-peer.done:
	case <-conn.Context().Done():
	}
}

// splice copies both directions until each side finishes or a limit trips, then gives the
// clients a moment to read what is in flight before the connections are torn down.
func (s *Server) splice(aConn *quic.Conn, a *quic.Stream, b claimant) {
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
	wg.Add(2)
	pipe := func(dst, src *quic.Stream) {
		defer wg.Done()
		n, err := io.Copy(dst, io.LimitReader(src, s.cfg.MaxBytes))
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

// take removes and returns the entry for np: a nameplate is single use.
func (s *Server) take(np int) chan claimant {
	s.mu.Lock()
	defer s.mu.Unlock()
	ch := s.table[np]
	delete(s.table, np)
	return ch
}

func (s *Server) remove(np int, ch chan claimant) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.table[np] == ch {
		delete(s.table, np)
	}
}

func (s *Server) acquire(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.perIP[ip] >= s.cfg.MaxPerIP {
		return false
	}
	s.perIP[ip]++
	return true
}

func (s *Server) release(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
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
	if len(s.claims) > 100_000 { // ponytail: crude bound on memory; a sweeper if this ever matters
		clear(s.claims)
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
