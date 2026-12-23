package relay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/qtls"
)

// Stream is a relayed byte stream to the peer. Close it when the transfer is finished.
type Stream struct {
	*quic.Stream
	conn *quic.Conn
	// Observed is our public address as the relay saw it (address echo, ADR-0005).
	Observed string
	once     sync.Once
}

// Close sends FIN, waits (briefly) for the peer's FIN, then closes the connection. Closing
// the connection straight away would discard bytes still in flight, such as the final END
// record. The peer's FIN proves it read everything we sent: both sides call Close only after
// the protocol is over, and a side closes its end only once it has read what it expected.
// It is safe to call more than once.
func (s *Stream) Close() error {
	s.once.Do(func() {
		s.Stream.Close()
		s.Stream.SetReadDeadline(time.Now().Add(5 * time.Second))
		io.Copy(io.Discard, s.Stream) // returns at the peer's FIN, an error, or the deadline
		s.conn.CloseWithError(0, "done")
	})
	return nil
}

// Pending is a sender waiting at a relay for a receiver to claim its nameplate.
type Pending struct {
	Nameplate string
	// Observed is our public address as the relay saw it.
	Observed string
	st       *Stream
}

// dial connects to the relay. With a Transport it shares that Transport's UDP socket, which
// is what lets the NAT mapping the relay observed be reused for the direct path (ADR-0005).
func dial(ctx context.Context, tr *quic.Transport, addr string) (*quic.Conn, error) {
	if tr == nil {
		return quic.DialAddr(ctx, addr, qtls.Client(ALPN), qtls.Config())
	}
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	return tr.Dial(ctx, ua, qtls.Client(ALPN), qtls.Config())
}

func request1(ctx context.Context, tr *quic.Transport, addr string, req request) (*Stream, reply, error) {
	conn, err := dial(ctx, tr, addr)
	if err != nil {
		return nil, reply{}, fmt.Errorf("cannot reach relay %s: %w", addr, err)
	}
	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		conn.CloseWithError(1, "")
		return nil, reply{}, err
	}
	s := &Stream{Stream: st, conn: conn}
	if err := writeJSON(s, req); err != nil {
		s.Close()
		return nil, reply{}, err
	}
	rep, err := readReply(ctx, s)
	if err != nil {
		s.Close()
		return nil, reply{}, err
	}
	s.Observed = rep.Observed
	return s, rep, nil
}

// readReply reads one reply, giving up if ctx ends first.
func readReply(ctx context.Context, s *Stream) (reply, error) {
	stop := context.AfterFunc(ctx, func() { s.Stream.SetReadDeadline(time.Now()) })
	defer stop()
	rep, err := readJSON[reply](s)
	if err != nil {
		if ctx.Err() != nil {
			return rep, ctx.Err()
		}
		return rep, err
	}
	if !rep.OK {
		return rep, errors.New("relay: " + rep.Err)
	}
	return rep, nil
}

// Allocate asks the relay at addr for a nameplate. tr may be nil; pass the Endpoint's
// Transport to reuse its UDP socket for the direct path.
func Allocate(ctx context.Context, tr *quic.Transport, addr string) (*Pending, error) {
	return AllocateNameplate(ctx, tr, addr, "")
}

// AllocateNameplate is Allocate asking for a specific nameplate ("" lets the relay choose).
func AllocateNameplate(ctx context.Context, tr *quic.Transport, addr, nameplate string) (*Pending, error) {
	s, rep, err := request1(ctx, tr, addr, request{Op: "send", Nameplate: nameplate})
	if err != nil {
		return nil, err
	}
	return &Pending{Nameplate: rep.Nameplate, Observed: rep.Observed, st: s}, nil
}

// Wait blocks until a receiver claims the nameplate, then returns the spliced stream.
func (p *Pending) Wait(ctx context.Context) (*Stream, error) {
	if _, err := readReply(ctx, p.st); err != nil {
		p.st.Close()
		return nil, err
	}
	return p.st, nil
}

// Close abandons a pending allocation.
func (p *Pending) Close() { p.st.Close() }

// Claim connects to the relay and claims the sender's nameplate.
func Claim(ctx context.Context, tr *quic.Transport, addr, nameplate string) (*Stream, error) {
	s, _, err := request1(ctx, tr, addr, request{Op: "recv", Nameplate: nameplate})
	return s, err
}
