// Package transfer moves a manifest's files over an authenticated secure.Conn.
//
//	sender                          receiver
//	OFFER, FILES…        ───────▶   validate names, limits, content root; ask the user
//	                     ◀───────   ACCEPT (or REJECT)
//	LEAVES…              ───────▶   check each file's leaves against its root
//	                     ◀───────   HAVE per file (chunks already good on disk, by re-hashing)
//	CHUNK…               ───────▶   verify each chunk against its leaf, then write it
//	                     ◀───────   DONE (every chunk verified, files in place)
//	END                  ───────▶
//
// The receiver treats everything the sender says as hostile (ADR-0009).
package transfer

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/manifest"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/safepath"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/secure"
)

// Message types. They travel inside encrypted records, so a relay cannot see them.
const (
	msgOffer  byte = 1
	msgFiles  byte = 2
	msgAccept byte = 3
	msgReject byte = 4
	msgLeaves byte = 5
	msgHave   byte = 6
	msgChunk  byte = 7
	msgDone   byte = 8
	msgError  byte = 9
)

const (
	leavesPerMsg = 4096      // 128 KiB of hashes per LEAVES record
	filesBatch   = 512 << 10 // approximate bytes of file entries per FILES record
	partSuffix   = safepath.PartSuffix

	// maxNameBytes bounds the memory a sender's file list can take before the user is asked.
	maxNameBytes = 32 << 20
	// stall is how long one chunk may take to move before the peer is considered gone.
	// Generous on purpose: 256 KiB in two minutes is 2 kB/s.
	stall = 2 * time.Minute
)

// ErrDeclined is returned to the sender when the receiver says no, and to the receiver when
// its own Confirm said no.
var ErrDeclined = errors.New("transfer declined")

type offerMsg struct {
	Name  string `json:"name"`
	Files int    `json:"files"`
	Root  string `json:"root"`
}

type fileMsg struct {
	Path string `json:"p"`
	Size int64  `json:"s"`
	Root string `json:"r"`
}

// expect reads one record and returns its payload, turning the peer's REJECT or ERROR into
// a Go error. want may be 0 to accept either of several types handled by the caller.
func expect(c *secure.Conn, want byte) ([]byte, error) {
	typ, p, err := c.ReadMsg()
	if err != nil {
		return nil, err
	}
	switch typ {
	case want:
		return p, nil
	case msgReject:
		return nil, fmt.Errorf("%w: %s", ErrDeclined, safepath.Display(string(p)))
	case msgError:
		return nil, peerError(safepath.Display(string(p)))
	}
	return nil, fmt.Errorf("unexpected message type %d (wanted %d)", typ, want)
}

// peerError is a reason the other side gave for stopping.
type peerError string

func (e peerError) Error() string { return "the other side stopped: " + string(e) }

// fail tells the peer why we are stopping, best effort, and returns err. File errors are cut
// down to their cause ("no space left on device"): the path names our user and folders.
func fail(c *secure.Conn, err error) error {
	msg := err.Error()
	var pe *fs.PathError
	var le *os.LinkError
	switch {
	case errors.As(err, &pe):
		msg = pe.Err.Error()
	case errors.As(err, &le):
		msg = le.Err.Error()
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	_ = c.WriteMsg(msgError, []byte(msg)) // err matters more than failing to report it
	return err
}

// Send offers m to the receiver and streams the chunks it still needs. progress, if not
// nil, is called with the bytes the receiver has or has been sent, and the total.
func Send(c *secure.Conn, m *manifest.Manifest, progress func(done, total int64)) error {
	head, _ := json.Marshal(offerMsg{m.Name, len(m.Files), hex.EncodeToString(m.Root[:])})
	if err := c.WriteMsg(msgOffer, head); err != nil {
		return err
	}
	var batch []fileMsg
	size := 0
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		b, _ := json.Marshal(batch)
		batch, size = nil, 0
		return c.WriteMsg(msgFiles, b)
	}
	for _, f := range m.Files {
		batch = append(batch, fileMsg{f.Path, f.Size, hex.EncodeToString(f.Root[:])})
		if size += len(f.Path) + 120; size >= filesBatch {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	if err := flush(); err != nil {
		return err
	}
	if _, err := expect(c, msgAccept); err != nil {
		return err
	}

	for i, f := range m.Files {
		for start := 0; start < len(f.Leaves); start += leavesPerMsg {
			end := min(start+leavesPerMsg, len(f.Leaves))
			p := binary.BigEndian.AppendUint32(nil, uint32(i))
			p = binary.BigEndian.AppendUint32(p, uint32(start))
			for _, l := range f.Leaves[start:end] {
				p = append(p, l[:]...)
			}
			if err := c.WriteMsg(msgLeaves, p); err != nil {
				return err
			}
		}
	}

	have := make([][]byte, len(m.Files))
	for i, f := range m.Files {
		n := len(f.Leaves)
		if n == 0 {
			continue
		}
		p, err := expect(c, msgHave)
		if err != nil {
			return err
		}
		if len(p) != 4+(n+7)/8 || binary.BigEndian.Uint32(p) != uint32(i) {
			return fail(c, errors.New("malformed HAVE"))
		}
		have[i] = p[4:]
	}

	// From here the receiver speaks once: DONE, or the reason it gave up (disk full, bad
	// chunk). Listen while sending, so a failure stops us at once instead of after the rest of
	// the file.
	verdict := make(chan error, 1)
	go func() { _, err := expect(c, msgDone); verdict <- err }()

	total := m.Total()
	done := total // counts what the receiver already had, so a resumed transfer starts part way
	for i, f := range m.Files {
		for idx := range f.Leaves {
			if have[i][idx/8]>>(idx%8)&1 == 0 {
				done -= int64(manifest.ChunkLen(f.Size, idx))
			}
		}
	}
	if progress != nil {
		progress(done, total)
	}
	buf := make([]byte, 8+manifest.ChunkSize)
	for i, f := range m.Files {
		if len(f.Leaves) == 0 {
			continue
		}
		if err := sendFile(c, m, i, have[i], buf, verdict, func(n int) {
			if done += int64(n); progress != nil {
				progress(done, total)
			}
		}); err != nil {
			return err
		}
	}

	c.SetDeadline(time.Time{}) // the receiver may still be flushing to a slow disk
	if err := <-verdict; err != nil {
		return err
	}
	return c.End()
}

// sendFile streams the chunks of file i that the receiver does not have.
func sendFile(c *secure.Conn, m *manifest.Manifest, i int, have, buf []byte, verdict <-chan error, sent func(int)) error {
	f := m.Files[i]
	fh, err := os.Open(m.FullPath(i))
	if err != nil {
		return fail(c, err)
	}
	defer fh.Close()
	binary.BigEndian.PutUint32(buf, uint32(i))
	for idx := range f.Leaves {
		if have[idx/8]>>(idx%8)&1 == 1 {
			continue
		}
		select {
		case err := <-verdict:
			if err == nil {
				err = errors.New("the receiver said it was done too early")
			}
			return err
		default:
		}
		n := manifest.ChunkLen(f.Size, idx)
		binary.BigEndian.PutUint32(buf[4:], uint32(idx))
		if _, err := fh.ReadAt(buf[8:8+n], int64(idx)*manifest.ChunkSize); err != nil {
			return fail(c, fmt.Errorf("%s changed while sending: %w", f.Path, err))
		}
		if manifest.LeafHash(buf[8:8+n]) != f.Leaves[idx] {
			return fail(c, fmt.Errorf("%s changed while sending", f.Path))
		}
		c.SetDeadline(time.Now().Add(stall))
		if err := c.WriteMsg(msgChunk, buf[:8+n]); err != nil {
			// The receiver's own explanation, if it got through, beats "stream closed".
			var why peerError
			select {
			case v := <-verdict:
				if errors.As(v, &why) {
					return why
				}
			case <-time.After(time.Second):
			}
			return err
		}
		sent(n)
	}
	return nil
}

// Options configure Receive.
type Options struct {
	Dest string // directory the files are written under
	// Confirm is shown the (sanitised) name, file count and total size and must return true
	// to proceed. Nothing is written before it does.
	Confirm func(name string, files int, total int64) bool
	// Progress is called with verified bytes so far and the total, including resumed chunks.
	Progress func(done, total int64)
}

// Result describes a finished receive.
type Result struct {
	Name  string
	Files []string // final paths on disk
	Total int64
}

// Receive runs the receiver side. On any failure it tells the sender and returns the error.
func Receive(c *secure.Conn, o Options) (*Result, error) {
	m, err := readOffer(c)
	if err != nil {
		return nil, fail(c, err)
	}
	for _, f := range m.Files {
		if err := safepath.Conflict(o.Dest, f.Path, f.Size); err != nil {
			return nil, fail(c, err)
		}
	}
	if !o.Confirm(safepath.Display(m.Name), len(m.Files), m.Total()) {
		_ = c.WriteMsg(msgReject, []byte("receiver declined")) // we are leaving either way
		return nil, ErrDeclined
	}
	if err := c.WriteMsg(msgAccept, nil); err != nil {
		return nil, err
	}
	if err := readLeaves(c, m); err != nil {
		return nil, fail(c, err)
	}
	dest, err := safepath.OpenDest(o.Dest, m.Name)
	if err != nil {
		return nil, fail(c, err)
	}
	defer dest.Close()
	if err := receiveChunks(c, m, dest, o.Progress); err != nil {
		return nil, err
	}
	res := &Result{Name: safepath.Display(m.Name), Total: m.Total()}
	for _, f := range m.Files {
		res.Files = append(res.Files, dest.Path(f.Path))
	}
	// Every file is verified and in place, so this side has succeeded whatever happens next.
	// Tell the sender, then wait for its END so that DONE is not lost by closing too soon.
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if c.WriteMsg(msgDone, nil) == nil {
		_, _, _ = c.ReadMsg()
	}
	return res, nil
}

// receiveChunks works out what is missing, asks for it, and writes each chunk once it has
// been verified. It keeps one file open at a time: a folder of 100,000 files must not need
// 100,000 file descriptors.
func receiveChunks(c *secure.Conn, m *manifest.Manifest, dest *safepath.Dest, progress func(done, total int64)) error {
	total := m.Total()
	have := make([][]bool, len(m.Files))
	missing := make([]int, len(m.Files)) // chunks still to come, per file
	var done int64
	left := 0
	for i, f := range m.Files {
		var inPlace bool
		var err error
		have[i], inPlace, err = dest.Prepare(f.Path, f.Size, func(idx int, b []byte) bool {
			return manifest.LeafHash(b) == f.Leaves[idx]
		})
		if err != nil {
			return fail(c, err)
		}
		bits := binary.BigEndian.AppendUint32(nil, uint32(i))
		bits = append(bits, make([]byte, (len(have[i])+7)/8)...)
		for idx, ok := range have[i] {
			if ok {
				done += int64(manifest.ChunkLen(f.Size, idx))
				bits[4+idx/8] |= 1 << (idx % 8)
			} else {
				missing[i]++
			}
		}
		left += missing[i]
		if missing[i] == 0 && !inPlace { // a complete partial file: only the final move was lost
			if err := dest.Commit(f.Path); err != nil {
				return fail(c, err)
			}
		}
		if len(f.Leaves) > 0 {
			if err := c.WriteMsg(msgHave, bits); err != nil {
				return err
			}
		}
	}
	if progress != nil {
		progress(done, total)
	}

	cur := -1
	var part *os.File
	defer func() {
		if part != nil {
			part.Close()
		}
	}()
	for ; left > 0; left-- {
		c.SetDeadline(time.Now().Add(stall))
		p, err := expect(c, msgChunk)
		if err != nil {
			return err
		}
		if len(p) < 8 {
			return fail(c, errors.New("short CHUNK"))
		}
		fi, idx := int(binary.BigEndian.Uint32(p)), int(binary.BigEndian.Uint32(p[4:]))
		data := p[8:]
		if fi >= len(m.Files) || idx >= len(m.Files[fi].Leaves) {
			return fail(c, errors.New("CHUNK out of range"))
		}
		f := m.Files[fi]
		if have[fi][idx] {
			return fail(c, errors.New("CHUNK sent twice"))
		}
		if len(data) != manifest.ChunkLen(f.Size, idx) || manifest.LeafHash(data) != f.Leaves[idx] {
			return fail(c, fmt.Errorf("chunk %d of %s failed verification", idx, safepath.Display(f.Path)))
		}
		if fi != cur {
			if part != nil {
				if err := part.Close(); err != nil {
					return fail(c, err)
				}
			}
			if part, err = dest.OpenPart(f.Path); err != nil {
				return fail(c, err)
			}
			cur = fi
		}
		// Verified: only now does it touch the disk.
		if _, err := part.WriteAt(data, int64(idx)*manifest.ChunkSize); err != nil {
			return fail(c, err)
		}
		have[fi][idx] = true
		done += int64(len(data))
		if missing[fi]--; missing[fi] == 0 {
			err := part.Close()
			part, cur = nil, -1
			if err == nil {
				err = dest.Commit(f.Path)
			}
			if err != nil {
				return fail(c, err)
			}
		}
		if progress != nil {
			progress(done, total)
		}
	}
	return nil
}

// readOffer reads OFFER and FILES, enforcing every limit before anything is allocated.
func readOffer(c *secure.Conn) (*manifest.Manifest, error) {
	p, err := expect(c, msgOffer)
	if err != nil {
		return nil, err
	}
	var o offerMsg
	if err := json.Unmarshal(p, &o); err != nil {
		return nil, errors.New("malformed OFFER")
	}
	if o.Files < 1 || o.Files > manifest.MaxFiles {
		return nil, fmt.Errorf("offer has %d files; the limit is %d", o.Files, manifest.MaxFiles)
	}
	m := &manifest.Manifest{Name: o.Name}
	var paths []string
	nameBytes := 0
	if m.Root, err = hash(o.Root); err != nil {
		return nil, err
	}
	for len(m.Files) < o.Files {
		p, err := expect(c, msgFiles)
		if err != nil {
			return nil, err
		}
		var batch []fileMsg
		if err := json.Unmarshal(p, &batch); err != nil || len(batch) == 0 || len(m.Files)+len(batch) > o.Files {
			return nil, errors.New("malformed FILES")
		}
		for _, f := range batch {
			r, err := hash(f.Root)
			if err != nil {
				return nil, err
			}
			if nameBytes += len(f.Path); nameBytes > maxNameBytes {
				return nil, fmt.Errorf("file names take more than %d bytes", maxNameBytes)
			}
			if err := safepath.Check(f.Path); err != nil {
				return nil, fmt.Errorf("unsafe name %q: %w", safepath.Display(f.Path), err)
			}
			paths = append(paths, f.Path)
			m.Files = append(m.Files, manifest.File{Path: f.Path, Size: f.Size, Root: r})
		}
	}
	if err := safepath.CheckOffer(o.Name, paths); err != nil {
		return nil, err
	}
	if err := manifest.CheckSizes(m.Files); err != nil {
		return nil, err
	}
	if manifest.ContentRoot(m.Files) != m.Root {
		return nil, errors.New("file list does not match the content root")
	}
	return m, nil
}

func hash(s string) (h manifest.Hash, err error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(h) {
		return h, errors.New("malformed hash")
	}
	return manifest.Hash(b), nil
}

// readLeaves collects each file's leaves (sent in order, in batches) and checks them
// against the file's root.
func readLeaves(c *secure.Conn, m *manifest.Manifest) error {
	for i := range m.Files {
		f := &m.Files[i]
		want := manifest.NumChunks(f.Size)
		f.Leaves = make([]manifest.Hash, 0, min(want, leavesPerMsg)) // grow as hashes arrive, not on the sender's word
		for len(f.Leaves) < want {
			p, err := expect(c, msgLeaves)
			if err != nil {
				return err
			}
			if len(p) < 8 || (len(p)-8)%32 != 0 || len(p) == 8 ||
				binary.BigEndian.Uint32(p) != uint32(i) || binary.BigEndian.Uint32(p[4:]) != uint32(len(f.Leaves)) {
				return errors.New("malformed LEAVES")
			}
			for b := p[8:]; len(b) > 0; b = b[32:] {
				if len(f.Leaves) == want {
					return errors.New("too many leaves")
				}
				f.Leaves = append(f.Leaves, manifest.Hash(b[:32]))
			}
		}
		if manifest.MTH(f.Leaves) != f.Root {
			return fmt.Errorf("%s: leaves do not match the file root", safepath.Display(f.Path))
		}
	}
	return nil
}
