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
	"io"
	"os"
	"path/filepath"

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
	partSuffix   = ".p2ppart"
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
		return nil, fmt.Errorf("peer reported an error: %s", safepath.Display(string(p)))
	}
	return nil, fmt.Errorf("unexpected message type %d (wanted %d)", typ, want)
}

// fail tells the peer why we are stopping, best effort, and returns err.
func fail(c *secure.Conn, err error) error {
	c.WriteMsg(msgError, []byte(err.Error()))
	return err
}

// Send offers m to the receiver and streams the chunks it still needs. progress, if not
// nil, is called with the running count of chunk bytes written to the wire.
func Send(c *secure.Conn, m *manifest.Manifest, progress func(sent int64)) error {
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

	var sent int64
	buf := make([]byte, 8+manifest.ChunkSize)
	for i, f := range m.Files {
		if len(f.Leaves) == 0 {
			continue
		}
		fh, err := os.Open(m.FullPath(i))
		if err != nil {
			return fail(c, err)
		}
		for idx := range f.Leaves {
			if have[i][idx/8]>>(idx%8)&1 == 1 {
				continue
			}
			n := manifest.ChunkLen(f.Size, idx)
			binary.BigEndian.PutUint32(buf, uint32(i))
			binary.BigEndian.PutUint32(buf[4:], uint32(idx))
			if _, err := fh.ReadAt(buf[8:8+n], int64(idx)*manifest.ChunkSize); err != nil {
				fh.Close()
				return fail(c, fmt.Errorf("%s changed while sending: %w", f.Path, err))
			}
			if manifest.LeafHash(buf[8:8+n]) != f.Leaves[idx] {
				fh.Close()
				return fail(c, fmt.Errorf("%s changed while sending", f.Path))
			}
			if err := c.WriteMsg(msgChunk, buf[:8+n]); err != nil {
				fh.Close()
				return err
			}
			sent += int64(n)
			if progress != nil {
				progress(sent)
			}
		}
		fh.Close()
	}

	if _, err := expect(c, msgDone); err != nil {
		return err
	}
	return c.End()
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
	names := make([]string, len(m.Files))
	finals := make([]string, len(m.Files))
	for i, f := range m.Files {
		names[i] = f.Path
	}
	if err := safepath.CheckAll(names); err != nil {
		return nil, fail(c, err)
	}
	for i := range m.Files {
		if finals[i], err = safepath.Join(o.Dest, names[i]); err != nil {
			return nil, fail(c, err)
		}
		if _, err := os.Lstat(finals[i]); err == nil {
			return nil, fail(c, fmt.Errorf("%s already exists; move it away first", safepath.Display(names[i])))
		}
	}
	if !o.Confirm(safepath.Display(m.Name), len(m.Files), m.Total()) {
		c.WriteMsg(msgReject, []byte("receiver declined"))
		return nil, ErrDeclined
	}
	if err := c.WriteMsg(msgAccept, nil); err != nil {
		return nil, err
	}
	if err := readLeaves(c, m); err != nil {
		return nil, fail(c, err)
	}

	parts, have, err := preparePartFiles(o.Dest, m, finals)
	if err != nil {
		return nil, fail(c, err)
	}
	defer func() {
		for _, p := range parts {
			if p != nil {
				p.Close()
			}
		}
	}()

	var done int64
	missing := 0
	for i, f := range m.Files {
		for idx := range f.Leaves {
			if have[i][idx/8]>>(idx%8)&1 == 1 {
				done += int64(manifest.ChunkLen(f.Size, idx))
			} else {
				missing++
			}
		}
		if len(f.Leaves) > 0 {
			if err := c.WriteMsg(msgHave, append(binary.BigEndian.AppendUint32(nil, uint32(i)), have[i]...)); err != nil {
				return nil, err
			}
		}
	}
	total := m.Total()
	if o.Progress != nil {
		o.Progress(done, total)
	}

	for ; missing > 0; missing-- {
		p, err := expect(c, msgChunk)
		if err != nil {
			return nil, err
		}
		if len(p) < 8 {
			return nil, fail(c, errors.New("short CHUNK"))
		}
		fi, idx := int(binary.BigEndian.Uint32(p)), int(binary.BigEndian.Uint32(p[4:]))
		data := p[8:]
		if fi >= len(m.Files) || idx >= len(m.Files[fi].Leaves) {
			return nil, fail(c, errors.New("CHUNK out of range"))
		}
		f := m.Files[fi]
		if have[fi][idx/8]>>(idx%8)&1 == 1 {
			return nil, fail(c, errors.New("CHUNK sent twice"))
		}
		if len(data) != manifest.ChunkLen(f.Size, idx) || manifest.LeafHash(data) != f.Leaves[idx] {
			return nil, fail(c, fmt.Errorf("chunk %d of %s failed verification", idx, safepath.Display(f.Path)))
		}
		// Verified: only now does it touch the disk.
		if _, err := parts[fi].WriteAt(data, int64(idx)*manifest.ChunkSize); err != nil {
			return nil, fail(c, err)
		}
		have[fi][idx/8] |= 1 << (idx % 8)
		done += int64(len(data))
		if o.Progress != nil {
			o.Progress(done, total)
		}
	}

	res := &Result{Name: safepath.Display(m.Name), Total: total}
	for i, f := range m.Files {
		if parts[i] != nil {
			if err := parts[i].Close(); err != nil {
				return nil, fail(c, err)
			}
			parts[i] = nil
			if _, err := os.Lstat(finals[i]); err == nil {
				return nil, fail(c, fmt.Errorf("%s appeared during the transfer", safepath.Display(f.Path)))
			}
			if err := os.Rename(finals[i]+partSuffix, finals[i]); err != nil {
				return nil, fail(c, err)
			}
		}
		res.Files = append(res.Files, finals[i])
	}
	if err := c.WriteMsg(msgDone, nil); err != nil {
		return nil, err
	}
	// The transfer only counts as complete once the sender's END arrives.
	if _, _, err := c.ReadMsg(); err != io.EOF {
		return nil, errors.New("connection ended without a clean END")
	}
	return res, nil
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
			m.Files = append(m.Files, manifest.File{Path: f.Path, Size: f.Size, Root: r})
		}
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
		f.Leaves = make([]manifest.Hash, 0, want)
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

// preparePartFiles opens (or creates) <final>.p2ppart for every non-empty file and works
// out which chunks are already on disk by re-hashing them. Empty files are created
// directly. No state file is kept: the disk is the truth (ADR-0006).
func preparePartFiles(dest string, m *manifest.Manifest, finals []string) ([]*os.File, [][]byte, error) {
	parts := make([]*os.File, len(m.Files))
	have := make([][]byte, len(m.Files))
	closeAll := func() {
		for _, p := range parts {
			if p != nil {
				p.Close()
			}
		}
	}
	for i, f := range m.Files {
		if err := safepath.MkdirAll(dest, filepath.Dir(finals[i])); err != nil {
			closeAll()
			return nil, nil, err
		}
		have[i] = make([]byte, (len(f.Leaves)+7)/8)
		if len(f.Leaves) == 0 {
			e, err := os.OpenFile(finals[i], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
			if err != nil {
				closeAll()
				return nil, nil, err
			}
			e.Close()
			continue
		}
		part := finals[i] + partSuffix
		if st, err := os.Lstat(part); err == nil && !st.Mode().IsRegular() {
			closeAll()
			return nil, nil, fmt.Errorf("%s is not a regular file", part)
		}
		fh, err := os.OpenFile(part, os.O_RDWR|os.O_CREATE, 0o644)
		if err != nil {
			closeAll()
			return nil, nil, err
		}
		parts[i] = fh
		if err := fh.Truncate(f.Size); err != nil {
			closeAll()
			return nil, nil, err
		}
		buf := make([]byte, manifest.ChunkSize)
		for idx, leaf := range f.Leaves {
			n := manifest.ChunkLen(f.Size, idx)
			if _, err := fh.ReadAt(buf[:n], int64(idx)*manifest.ChunkSize); err == nil && manifest.LeafHash(buf[:n]) == leaf {
				have[i][idx/8] |= 1 << (idx % 8)
			}
		}
	}
	return parts, have, nil
}
