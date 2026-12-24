package qtls

import (
	"io"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

// CodeInterrupted is the QUIC application error code for "the user stopped it".
const CodeInterrupted = 4

// Stream is the one stream a session uses, together with the connection that carries it.
// Relayed, direct and LAN paths all end up as one of these.
type Stream struct {
	*quic.Stream
	conn *quic.Conn
	// Observed is our public address as the relay saw it (address echo, ADR-0005).
	Observed string
	once     sync.Once
}

// NewStream pairs a stream with its connection.
func NewStream(c *quic.Conn, st *quic.Stream) *Stream { return &Stream{Stream: st, conn: c} }

// Close sends FIN, waits (briefly) for the peer's FIN, then closes the connection. Closing
// the connection straight away would discard bytes still in flight, such as the final END
// record. The peer's FIN proves it read everything we sent: both sides call Close only after
// the protocol is over. It is safe to call more than once.
func (s *Stream) Close() error {
	s.once.Do(func() {
		s.Stream.Close()
		s.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.Copy(io.Discard, s.Stream) // returns at the peer's FIN, an error, or the deadline
		s.conn.CloseWithError(0, "done")
	})
	return nil
}

// Abort drops the connection at once, telling the other end why. It unblocks any read or
// write in progress, which is how Ctrl-C reaches a transfer.
func (s *Stream) Abort() { s.once.Do(func() { s.conn.CloseWithError(CodeInterrupted, "interrupted") }) }
