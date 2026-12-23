// Package direct tries to upgrade a relayed session to a direct peer-to-peer QUIC path
// (ADR-0005, ADR-0010). Both peers share ONE UDP socket between the relay connection, the
// address probe and the peer connection, so the NAT mapping the relay saw is the one the
// peer can reach.
//
// Everything here runs inside the already-authenticated relay session: candidates are
// exchanged encrypted, and a new path is trusted only after a MAC bound to the PAKE
// transcript is verified ON that path (a completed QUIC handshake proves nothing; a hostile
// relay knows both addresses and could dial in first).
package direct

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/qtls"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/secure"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/session"
)

// ALPN names the direct-path protocol, distinct from the relay's.
const ALPN = "p2p/1-direct"

// Control message types on the relayed path (the transfer protocol uses 1–9).
const (
	msgCandidates byte = 0x20
	msgResult     byte = 0x21
	msgSync       byte = 0x22 // 1 = ping, 2 = pong, 3 = go
)

const (
	pathID        = 1 // the relayed path is 0 (ADR-0004)
	maxCandidates = 16
	maxLearned    = 4                // addresses learned from the peer's punch packets
	negotiation   = 10 * time.Second // for each exchange of control messages
)

// ErrNoDirect means no direct path could be established; the caller stays on the relay.
var ErrNoDirect = errors.New("no direct path")

// Endpoint owns the single UDP socket and the QUIC transport on top of it.
type Endpoint struct {
	udp      *net.UDPConn
	Tr       *quic.Transport
	incoming chan *quic.Conn
	ln       *quic.Listener

	mu       sync.Mutex
	handlers map[string]func(*quic.Conn)
}

// NewEndpoint opens a UDP socket on an OS-chosen port and starts accepting direct
// connections on it. Use Tr for the relay connection too. extraALPNs lets other protocols
// (the swarm) share the socket; register their handlers with Handle.
func NewEndpoint(extraALPNs ...string) (*Endpoint, error) {
	udp, err := net.ListenUDP("udp", &net.UDPAddr{})
	if err != nil {
		return nil, err
	}
	tlsConf, err := qtls.Server(append([]string{ALPN}, extraALPNs...)...)
	if err != nil {
		udp.Close()
		return nil, err
	}
	tr := &quic.Transport{Conn: udp}
	ln, err := tr.Listen(tlsConf, qtls.Config())
	if err != nil {
		udp.Close()
		return nil, err
	}
	e := &Endpoint{udp: udp, Tr: tr, ln: ln, incoming: make(chan *quic.Conn, 8), handlers: map[string]func(*quic.Conn){}}
	go e.acceptLoop()
	return e, nil
}

func (e *Endpoint) acceptLoop() {
	for {
		c, err := e.ln.Accept(context.Background())
		if err != nil {
			return
		}
		proto := c.ConnectionState().TLS.NegotiatedProtocol
		e.mu.Lock()
		h := e.handlers[proto]
		e.mu.Unlock()
		if h != nil {
			go h(c)
			continue
		}
		select {
		case e.incoming <- c:
		default: // nobody is waiting for it: refuse rather than pile up
			c.CloseWithError(1, "busy")
		}
	}
}

// Handle routes inbound connections that negotiate alpn to h.
func (e *Endpoint) Handle(alpn string, h func(*quic.Conn)) {
	e.mu.Lock()
	e.handlers[alpn] = h
	e.mu.Unlock()
}

// Candidates lists the addresses a peer could dial us on (interface addresses with our port,
// plus the public address a relay or DHT node observed).
func (e *Endpoint) Candidates(observed string) []string {
	return localCandidates(e.Port(), Options{Observed: observed})
}

// Port is the local UDP port.
func (e *Endpoint) Port() int { return e.udp.LocalAddr().(*net.UDPAddr).Port }

// Close shuts the endpoint down.
func (e *Endpoint) Close() error {
	e.ln.Close()
	e.Tr.Close()
	return e.udp.Close()
}

// Options tune Upgrade.
type Options struct {
	Observed      string        // our public address from the relay's address echo
	AllowLoopback bool          // tests only: advertise and dial loopback addresses
	Local         []string      // tests only: advertise exactly these instead of the interface addresses
	Timeout       time.Duration // how long to try before giving up (default 6s)
}

// Info describes the direct path a transfer will use. Close it when the transfer is over.
type Info struct {
	Remote string
	RTT    time.Duration

	st *qtls.Stream
}

// Close ends the path gracefully (see qtls.Stream.Close).
func (i *Info) Close() { i.st.Close() }

// Abort drops the path at once.
func (i *Info) Abort() { i.st.Abort() }

// path is one confirmed candidate connection.
type path struct {
	qc   *quic.Conn
	st   *quic.Stream
	conn *secure.Conn
	addr net.Addr
}

func (p *path) info() *Info {
	return &Info{Remote: p.addr.String(), RTT: p.qc.ConnectionStats().SmoothedRTT, st: qtls.NewStream(p.qc, p.st)}
}

// Upgrade tries to move the session to a direct path. Both peers must call it at the same
// point. On success it returns an encrypted Conn on the new path (fresh keys, path 1). On
// ErrNoDirect both sides stay on s.Conn. Whether the attempt succeeded is agreed over the
// relayed path, so the peers never end up on different paths.
func Upgrade(ctx context.Context, e *Endpoint, s *session.Session, isSender bool, o Options) (*secure.Conn, *Info, error) {
	if o.Timeout == 0 {
		o.Timeout = 6 * time.Second
	}
	mine := o.Local
	if mine == nil {
		mine = localCandidates(e.Port(), o)
	}
	// The peer is authenticated but may still stall; without a bound it would hang us here.
	s.Conn.SetDeadline(time.Now().Add(negotiation))
	defer s.Conn.SetDeadline(time.Time{})
	b, _ := json.Marshal(mine)
	if err := s.Conn.WriteMsg(msgCandidates, b); err != nil {
		return nil, nil, err
	}
	p, err := expect(s.Conn, msgCandidates)
	if err != nil {
		return nil, nil, err
	}
	var raw []string
	if err := json.Unmarshal(p, &raw); err != nil {
		return nil, nil, errors.New("malformed candidates")
	}
	theirs := parseCandidates(raw, o.AllowLoopback)

	// Start together (as DCUtR does): a NAT drops, or on Linux mis-maps, a packet that arrives
	// before its own side has sent anything to that peer, so both sides must begin at the
	// same instant, with each NAT seeing its own outbound packet first.
	if err := syncStart(s.Conn, isSender); err != nil {
		return nil, nil, err
	}
	s.Conn.SetDeadline(time.Now().Add(o.Timeout + negotiation))
	actx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	var won *path
	if len(theirs) > 0 {
		mark, err := punchMark(s.Ke)
		if err != nil {
			return nil, nil, err
		}
		go punch(actx, e, theirs, mark)
		if isSender {
			won = dialAny(actx, e, s, theirs, mark)
		} else {
			won = accept(actx, e, s)
		}
	}
	ok := won != nil

	// Agree on the outcome over the relayed path. Use the direct path only if both succeeded.
	drop := func() {
		if won != nil {
			won.qc.CloseWithError(0, "")
		}
	}
	if err := s.Conn.WriteMsg(msgResult, []byte{b2i(ok)}); err != nil {
		drop()
		return nil, nil, err
	}
	res, err := expect(s.Conn, msgResult)
	if err != nil {
		drop()
		return nil, nil, err
	}
	if !ok || len(res) != 1 || res[0] != 1 {
		drop()
		return nil, nil, ErrNoDirect
	}
	return won.conn, won.info(), nil
}

func b2i(b bool) byte {
	if b {
		return 1
	}
	return 0
}

func expect(c *secure.Conn, want byte) ([]byte, error) {
	typ, p, err := c.ReadMsg()
	if err != nil {
		return nil, err
	}
	if typ != want {
		return nil, fmt.Errorf("unexpected message type %d (wanted %d)", typ, want)
	}
	return p, nil
}

// dialAny is the sender's side: dial every candidate at once; the first that confirms wins.
// It also dials any new address that the peer's punch packets arrive from. Behind a symmetric
// NAT the peer's packets leave through a port nobody could have listed, and if our own NAT lets
// them in, that port is the way back (ICE calls this a peer-reflexive candidate, RFC 8445).
func dialAny(ctx context.Context, e *Endpoint, s *session.Session, addrs []netip.AddrPort, mark []byte) *path {
	dctx, cancel := context.WithCancel(ctx)
	defer cancel()
	out := make(chan *path)
	var wg sync.WaitGroup
	dial := func(a netip.AddrPort) {
		defer wg.Done()
		if p := dialOne(dctx, e, s, a); p != nil {
			out <- p
		}
	}
	known := map[netip.AddrPort]bool{}
	for _, a := range addrs {
		known[a] = true
		wg.Add(1)
		go dial(a)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 128)
		for learned := 0; learned < maxLearned; {
			n, from, err := e.Tr.ReadNonQUICPacket(dctx, buf)
			if err != nil {
				return
			}
			ua, ok := from.(*net.UDPAddr)
			if !ok || !hmac.Equal(buf[:n], mark) {
				continue // not our peer: a stranger must not make us dial an address of its choice
			}
			a := netip.AddrPortFrom(ua.AddrPort().Addr().Unmap(), ua.AddrPort().Port())
			if known[a] {
				continue
			}
			known[a] = true
			learned++
			wg.Add(1)
			go dial(a)
		}
	}()
	go func() { wg.Wait(); close(out) }()
	var won *path
	for p := range out {
		if won == nil {
			won = p
			cancel() // stop the other attempts
			continue
		}
		p.qc.CloseWithError(0, "lost the race") // a second confirmed path: drop it
	}
	return won
}

func dialOne(ctx context.Context, e *Endpoint, s *session.Session, a netip.AddrPort) *path {
	ua := net.UDPAddrFromAddrPort(a)
	qc, err := e.Tr.Dial(ctx, ua, qtls.Client(ALPN), qtls.Config())
	if err != nil {
		return nil
	}
	st, err := qc.OpenStreamSync(ctx)
	if err == nil {
		var conn *secure.Conn
		if conn, err = confirmPath(ctx, st, s, true); err == nil {
			return &path{qc, st, conn, ua}
		}
	}
	qc.CloseWithError(1, "")
	return nil
}

// punchMark is the payload of our punch packets: a zero byte, which QUIC packets never start
// with (RFC 9443), and a value only the two peers can compute.
func punchMark(ke []byte) ([]byte, error) {
	k, err := hkdf.Key(sha256.New, ke, nil, "p2p/1 punch", 16)
	return append([]byte{0}, k...), err
}

// punch sends small UDP packets toward the peer's candidates until ctx ends. They open (and
// keep open) a hole in our own NAT for the peer's address, and need no answer.
func punch(ctx context.Context, e *Endpoint, addrs []netip.AddrPort, mark []byte) {
	t := time.NewTicker(200 * time.Millisecond)
	defer t.Stop()
	for {
		for _, a := range addrs {
			_, _ = e.Tr.WriteTo(mark, net.UDPAddrFromAddrPort(a)) // sent again in 200 ms
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// syncStart makes both sides begin the attempt at the same moment. The sender measures the
// round trip over the relayed path, tells the receiver to go, and waits half a round trip,
// which is how long the receiver's "go" takes to arrive.
func syncStart(c *secure.Conn, isSender bool) error {
	if !isSender {
		if err := readSync(c, 1); err != nil {
			return err
		}
		if err := c.WriteMsg(msgSync, []byte{2}); err != nil {
			return err
		}
		return readSync(c, 3)
	}
	t0 := time.Now()
	if err := c.WriteMsg(msgSync, []byte{1}); err != nil {
		return err
	}
	if err := readSync(c, 2); err != nil {
		return err
	}
	rtt := time.Since(t0)
	if err := c.WriteMsg(msgSync, []byte{3}); err != nil {
		return err
	}
	time.Sleep(rtt / 2)
	return nil
}

func readSync(c *secure.Conn, want byte) error {
	p, err := expect(c, msgSync)
	if err != nil {
		return err
	}
	if len(p) != 1 || p[0] != want {
		return errors.New("unexpected sync message")
	}
	return nil
}

// accept is the receiver's side: wait for the sender's QUIC connection and confirm it.
func accept(ctx context.Context, e *Endpoint, s *session.Session) *path {
	for {
		select {
		case <-ctx.Done():
			return nil
		case qc := <-e.incoming:
			actx, cancel := context.WithTimeout(ctx, 3*time.Second)
			st, err := qc.AcceptStream(actx)
			if err != nil {
				cancel()
				qc.CloseWithError(1, "")
				continue
			}
			conn, err := confirmPath(actx, st, s, false)
			cancel()
			if err != nil {
				qc.CloseWithError(1, "") // a stranger, or a hostile relay dialing in: no MAC, no path
				continue
			}
			return &path{qc, st, conn, qc.RemoteAddr()}
		}
	}
}

// confirmPath proves both ends hold the PAKE secret ON this path: each sends
// MAC(k_path, "path-ok" ‖ role ‖ path_id ‖ TT) and verifies the other's (ADR-0004 §5). The
// sender speaks first, so a stranger who dials in never gets a valid MAC out of us.
func confirmPath(ctx context.Context, rw *quic.Stream, s *session.Session, isSender bool) (*secure.Conn, error) {
	stop := context.AfterFunc(ctx, func() { rw.SetDeadline(time.Now()) })
	defer stop()
	kp, err := hkdf.Key(sha256.New, s.Ke, nil, "p2p/1 path-ok", 32)
	if err != nil {
		return nil, err
	}
	mac := func(role string) []byte {
		m := hmac.New(sha256.New, kp)
		m.Write([]byte("path-ok " + role))
		m.Write(binary.BigEndian.AppendUint32(nil, pathID))
		m.Write(s.TT)
		return m.Sum(nil)
	}
	mine, theirs := "recv", "send"
	if isSender {
		mine, theirs = "send", "recv"
	}
	if isSender {
		if err := secure.WriteFrame(rw, mac(mine)); err != nil {
			return nil, err
		}
	}
	got, err := secure.ReadFrame(rw)
	if err != nil {
		return nil, err
	}
	if !hmac.Equal(got, mac(theirs)) {
		return nil, errors.New("path confirmation failed")
	}
	if !isSender {
		if err := secure.WriteFrame(rw, mac(mine)); err != nil {
			return nil, err
		}
	}
	rw.SetDeadline(time.Time{})
	return secure.New(rw, s.Ke, pathID, isSender)
}

// localCandidates lists the addresses the peer could try: every usable interface address
// with our socket's port, plus the public address the relay observed.
func localCandidates(port int, o Options) []string {
	seen := map[string]bool{}
	var out []string
	add := func(ap netip.AddrPort) {
		if s := ap.String(); !seen[s] && usable(ap, o.AllowLoopback) {
			seen[s] = true
			out = append(out, s)
		}
	}
	if ap, err := netip.ParseAddrPort(o.Observed); err == nil {
		add(ap)
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(ipn.IP); ok {
					add(netip.AddrPortFrom(ip.Unmap(), uint16(port)))
				}
			}
		}
	}
	return out
}

// parseCandidates validates what the peer sent. The peer is authenticated but not trusted:
// bound the list, and refuse addresses we should never send packets to.
func parseCandidates(raw []string, allowLoopback bool) []netip.AddrPort {
	var out []netip.AddrPort
	for _, s := range raw {
		if len(out) == maxCandidates {
			break
		}
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			continue
		}
		// Unmap first: ::ffff:0.0.0.0 must be judged as 0.0.0.0.
		if ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()); usable(ap, allowLoopback) {
			out = append(out, ap)
		}
	}
	return out
}

func usable(ap netip.AddrPort, allowLoopback bool) bool {
	a := ap.Addr()
	if ap.Port() == 0 || !a.IsValid() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() ||
		a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return false
	}
	return allowLoopback || !a.IsLoopback()
}
