package relay

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/qtls"
)

// Stream is a relayed byte stream to the peer. Close it when the transfer is finished.
type Stream = qtls.Stream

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
	ua, err := qtls.Resolve(ctx, addr)
	if err != nil {
		return nil, err
	}
	return tr.Dial(ctx, ua, qtls.Client(ALPN), qtls.Config())
}

// answerTimeout covers a whole request: name lookup, dial, and the relay's first reply. In DHT mode
// the relay's address comes from a record anyone can forge, so a silent one must not hold us up.
const answerTimeout = 10 * time.Second

func request1(ctx context.Context, tr *quic.Transport, addr string, req request) (*Stream, reply, error) {
	ctx, cancel := context.WithTimeout(ctx, answerTimeout)
	defer cancel()
	conn, err := dial(ctx, tr, addr)
	if err != nil {
		return nil, reply{}, fmt.Errorf("cannot reach relay %s: %w", addr, err)
	}
	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		conn.CloseWithError(1, "")
		return nil, reply{}, err
	}
	s := qtls.NewStream(conn, st)
	stop := context.AfterFunc(ctx, s.Abort)
	var rep reply
	if err = writeJSON(s, req); err == nil {
		rep, err = readReply(ctx, s)
	}
	if !stop() { // the time ran out, and the connection is gone
		return nil, reply{}, fmt.Errorf("relay %s did not answer: %w", addr, ctx.Err())
	}
	if err != nil {
		s.Abort()
		return nil, reply{}, err
	}
	s.Observed = rep.Observed
	return s, rep, nil
}

// readReply reads one reply, giving up if ctx ends first.
func readReply(ctx context.Context, s *Stream) (reply, error) {
	stop := context.AfterFunc(ctx, func() { s.SetReadDeadline(time.Now()) })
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
