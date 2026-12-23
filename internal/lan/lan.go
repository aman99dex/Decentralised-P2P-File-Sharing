// Package lan finds a sender on the local network, so two machines on the same Wi-Fi need no
// relay and no internet (ADR-0013). The receiver multicasts a question carrying a hash of the
// code's nameplate; the sender with that nameplate answers with its QUIC port. Nothing here is
// trusted: whoever answers still has to pass the PAKE, and gets one guess at the words per run.
package lan

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"net"
	"time"

	"github.com/quic-go/quic-go"
	"golang.org/x/net/ipv4"

	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/direct"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/qtls"
)

// ALPN names a session that starts directly on a LAN connection, with no relay before it.
const ALPN = "p2p/1-lan"

// group is in the administratively scoped range (RFC 2365), which routers do not forward.
var group = &net.UDPAddr{IP: net.IPv4(239, 255, 77, 80), Port: 27180}

const (
	askTag    = "p2p/1 who has "
	answerTag = "p2p/1 i have  "
	hashLen   = 16
	askEvery  = 500 * time.Millisecond
	findFor   = 10 * time.Second
)

// ErrNotFound means nobody on this network answered for the code.
var ErrNotFound = errors.New("no sender with this code answered on the local network; " +
	"if the sender is elsewhere, both sides need the same --relay (or --bootstrap)")

func tag(prefix, nameplate string) []byte {
	h := sha256.Sum256([]byte("p2p/1 lan " + nameplate))
	return append([]byte(prefix), h[:hashLen]...)
}

// Pending is a sender waiting for a receiver on the local network.
type Pending struct {
	Nameplate string
	conns     chan *quic.Conn
	pc        *net.UDPConn
}

// Announce picks a nameplate and answers questions about it until Close. ep must have been
// created with ALPN among its extra protocols.
func Announce(ep *direct.Endpoint) (*Pending, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(999))
	if err != nil {
		return nil, err
	}
	// ListenMulticastUDP lets several senders on one machine share the port.
	pc, err := net.ListenMulticastUDP("udp4", nil, group)
	if err != nil {
		return nil, fmt.Errorf("cannot listen for receivers on the local network: %w", err)
	}
	p := &Pending{Nameplate: fmt.Sprint(n.Int64() + 1), conns: make(chan *quic.Conn, 1), pc: pc}
	m := ipv4.NewPacketConn(pc)
	// Go switches loopback off here. Windows reads that option on the receiving socket (POSIX
	// systems read it on the sending one), so two terminals on one Windows machine need it.
	_ = m.SetMulticastLoopback(true)
	for _, ifi := range interfaces() {
		_ = m.JoinGroup(&ifi, group) // fails on the interface joined above, and on ones without IPv4
	}
	ep.Handle(ALPN, func(c *quic.Conn) {
		select {
		case p.conns <- c:
		default:
			c.CloseWithError(1, "busy")
		}
	})
	go p.answer(ep.Port())
	return p, nil
}

func (p *Pending) answer(port int) {
	ask := tag(askTag, p.Nameplate)
	reply := binary.BigEndian.AppendUint16(tag(answerTag, p.Nameplate), uint16(port))
	buf := make([]byte, 256)
	for {
		n, from, err := p.pc.ReadFromUDP(buf)
		if err != nil {
			return // closed
		}
		if bytes.HasPrefix(buf[:n], ask) && n >= len(reply) { // never answer with more than we were sent
			_, _ = p.pc.WriteToUDP(reply, from) // the receiver asks again if this is lost
		}
	}
}

// Wait returns the stream to the first receiver that connects.
func (p *Pending) Wait(ctx context.Context) (*qtls.Stream, error) {
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case c := <-p.conns:
			// The sender speaks first in the PAKE, and a QUIC stream is invisible to the other end
			// until something is written to it. So this side opens the stream, though it was dialed.
			st, err := c.OpenStream()
			if err != nil {
				c.CloseWithError(1, "")
				continue
			}
			return qtls.NewStream(c, st), nil
		}
	}
}

// Close stops answering.
func (p *Pending) Close() { p.pc.Close() }

// Find asks the local network for nameplate and connects to whoever answers.
func Find(ctx context.Context, ep *direct.Endpoint, nameplate string) (*qtls.Stream, error) {
	ctx, cancel := context.WithTimeout(ctx, findFor)
	defer cancel()
	pc, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return nil, err
	}
	defer pc.Close()
	defer context.AfterFunc(ctx, func() { pc.Close() })()
	go ask(ctx, pc, append(tag(askTag, nameplate), 0, 0)) // padded to the size of the answer

	want := tag(answerTag, nameplate)
	buf := make([]byte, 256)
	for {
		n, from, err := pc.ReadFromUDP(buf)
		if ctx.Err() != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return nil, ErrNotFound
			}
			return nil, ctx.Err()
		}
		if err != nil || n != len(want)+2 || !bytes.HasPrefix(buf[:n], want) {
			continue // Windows reports an ICMP "port unreachable" as a read error; keep listening
		}
		to := &net.UDPAddr{IP: from.IP, Port: int(binary.BigEndian.Uint16(buf[len(want):]))}
		dctx, stop := context.WithTimeout(ctx, 3*time.Second)
		c, err := ep.Tr.Dial(dctx, to, qtls.Client(ALPN), qtls.Config())
		if err != nil {
			stop()
			continue
		}
		st, err := c.AcceptStream(dctx)
		stop()
		if err != nil {
			c.CloseWithError(1, "")
			continue
		}
		return qtls.NewStream(c, st), nil
	}
}

func ask(ctx context.Context, pc *net.UDPConn, q []byte) {
	m := ipv4.NewPacketConn(pc)
	_ = m.SetMulticastTTL(1)
	_ = m.SetMulticastLoopback(true) // so that two terminals on one machine work
	for ctx.Err() == nil {
		for _, ifi := range interfaces() {
			if m.SetMulticastInterface(&ifi) == nil {
				_, _ = pc.WriteToUDP(q, group) // best effort on every interface, and repeated
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(askEvery):
		}
	}
}

func interfaces() []net.Interface {
	all, _ := net.Interfaces()
	var out []net.Interface
	for _, i := range all {
		if i.Flags&net.FlagUp != 0 && i.Flags&net.FlagMulticast != 0 {
			out = append(out, i)
		}
	}
	return out
}
