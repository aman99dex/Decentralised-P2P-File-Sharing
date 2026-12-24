package swarm

import (
	"context"
	"crypto/cipher"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/manifest"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/safepath"
)

const (
	pipelineDepth  = 16 // outstanding chunk requests per peer (16 × 256 KiB in flight)
	endgameDepth   = 2  // of those, how many may be repeats of requests other peers have not answered
	pickSample     = 64 // eligible chunks examined per pick (approximate rarest-first)
	maxTotalChunks = manifest.MaxTotalSize / plainChunk
)

// Options configure Download.
type Options struct {
	Dest string
	// Confirm is shown the sanitised name, file count and total size once the index has been
	// decrypted and validated; nothing is written before it returns true.
	Confirm  func(name string, files int, total int64) bool
	Progress func(done, total int64)
	// Seed, if set, serves the chunks we already hold to other downloaders while we download,
	// and keeps serving the finished files until the caller calls Seed.Remove(link.Root).
	Seed *Server
	// StallTimeout is how long a peer may stay silent before it is dropped and its requests
	// are given to others (0 means DefaultStall).
	StallTimeout time.Duration
}

// Result describes a finished download.
type Result struct {
	Name  string
	Files []string
	Total int64
	// FromPeers counts verified chunks received per provider address.
	FromPeers map[string]int
	// BadChunks counts chunks rejected for failing verification (each cost its sender the
	// connection). They were fetched again from other peers.
	BadChunks int
}

// ErrDeclined is returned when Confirm says no.
var ErrDeclined = errors.New("download declined")

type dl struct {
	lay   layout
	share *Share
	files []IndexFile
	dest  *safepath.Dest
	opt   Options

	mu       sync.Mutex
	done     []bool
	inflight []int // peers each chunk is currently requested from
	asked    []int // when it was last requested, as a value of turn
	turn     int
	avail    []int
	left     int
	doneB    int64
	total    int64
	fromPeer map[string]int
	bad      int
	err      error         // a local failure (disk full), which no other peer can fix
	over     chan struct{} // closed once nothing is missing, or err is set

	fmu  sync.Mutex
	open map[int]*os.File // partial files open for writing, by file number
}

// Download fetches the share named by link from the given providers (each a list of
// candidate addresses). Every chunk is verified against the Merkle root before it is
// decrypted and written.
func Download(ctx context.Context, tr *quic.Transport, link Link, providers [][]string, o Options) (*Result, error) {
	peers := dialAll(ctx, tr, link.Root, providers)
	if len(peers) == 0 {
		return nil, errors.New("no provider could be reached (a provider must be publicly reachable or on your LAN)")
	}
	stall := o.StallTimeout
	if stall == 0 {
		stall = DefaultStall
	}
	for _, p := range peers {
		p.Stall = stall
	}
	defer func() {
		for _, p := range peers {
			p.Close()
		}
	}()

	// 1. Leaves, from the first peer whose list hashes to the root we were given.
	leaves, err := fetchLeaves(peers, link.Root)
	if err != nil {
		return nil, err
	}
	aead := newAEAD(link.Key)

	// 2. The encrypted index: chunk 0 says how long it is.
	getChunk := func(g int) ([]byte, error) {
		for _, p := range peers {
			if err := p.Request(g); err != nil {
				continue
			}
			rg, ct, ok, err := p.Next()
			if err != nil || !ok || rg != g || manifest.LeafHash(ct) != leaves[g] {
				continue
			}
			if pt, err := aead.Open(nil, nonce(g), ct, nil); err == nil {
				return pt, nil
			}
		}
		return nil, fmt.Errorf("could not fetch chunk %d from any peer", g)
	}
	first, err := getChunk(0)
	if err != nil {
		return nil, err
	}
	if len(first) < 4 {
		return nil, errors.New("malformed index")
	}
	ilen := int(binary.BigEndian.Uint32(first))
	if ilen < 0 || ilen > maxIndex {
		return nil, errors.New("index too large")
	}
	nIdx := (4 + ilen + plainChunk - 1) / plainChunk
	if nIdx > len(leaves) {
		return nil, errors.New("index longer than the share")
	}
	blob := first
	for g := 1; g < nIdx; g++ {
		pt, err := getChunk(g)
		if err != nil {
			return nil, err
		}
		blob = append(blob, pt...)
	}
	if len(blob) != 4+ilen {
		return nil, errors.New("index length mismatch")
	}
	var idx Index
	if err := json.Unmarshal(blob[4:], &idx); err != nil {
		return nil, errors.New("malformed index")
	}
	files := make([]manifest.File, len(idx.Files))
	names := make([]string, len(idx.Files))
	var total int64
	for i, f := range idx.Files {
		files[i] = manifest.File{Path: f.Path, Size: f.Size}
		names[i] = f.Path
		total += f.Size
	}
	if err := manifest.CheckSizes(files); err != nil {
		return nil, err
	}
	if err := safepath.CheckOffer(idx.Name, names); err != nil {
		return nil, err
	}
	lay := newLayout(nIdx, idx.Files)
	if lay.total != len(leaves) {
		return nil, errors.New("index does not match the share's chunk count")
	}
	for _, f := range idx.Files {
		if err := safepath.Conflict(o.Dest, f.Path, f.Size); err != nil {
			return nil, err
		}
	}
	if o.Confirm != nil && !o.Confirm(safepath.Display(idx.Name), len(idx.Files), total) {
		return nil, ErrDeclined
	}

	// 3. Files on disk, and what we already have (resume by re-encrypting and re-hashing).
	dest, err := safepath.OpenDest(o.Dest, idx.Name)
	if err != nil {
		return nil, err
	}
	defer dest.Close()
	d := &dl{lay: lay, files: idx.Files, dest: dest, opt: o, total: total, fromPeer: map[string]int{},
		done: make([]bool, lay.total), inflight: make([]int, lay.total), asked: make([]int, lay.total), avail: make([]int, lay.total),
		over: make(chan struct{}), open: map[int]*os.File{}}
	defer d.closeFiles() //nolint:errcheck // the success path checks it below
	d.share = &Share{Link: link, Index: idx, Leaves: leaves, aead: aead, lay: lay, have: make([]bool, lay.total),
		path: func(i int) string {
			final := dest.Path(idx.Files[i].Path)
			if _, err := os.Stat(final); err == nil { // already moved into place
				return final
			}
			return dest.PartPath(idx.Files[i].Path)
		}}
	if d.share.idx, err = encodeIndex(idx); err != nil {
		return nil, err
	}
	inPlace := make([]bool, len(idx.Files))
	for i, f := range idx.Files {
		start := lay.start[i]
		have, done, err := dest.Prepare(f.Path, f.Size, func(ci int, b []byte) bool {
			return manifest.LeafHash(aead.Seal(nil, nonce(start+ci), b, nil)) == leaves[start+ci]
		})
		if err != nil {
			return nil, err
		}
		inPlace[i] = done
		copy(d.done[start:], have)
	}
	for g := 0; g < nIdx; g++ {
		d.done[g] = true
	}
	copy(d.share.have, d.done)
	for g, c := range d.done {
		if !c {
			d.left++
		} else if g >= nIdx {
			d.doneB += int64(chunkPlainLen(lay, idx.Files, g))
		}
	}
	if d.left == 0 {
		close(d.over)
	}
	if o.Seed != nil {
		o.Seed.Add(d.share) // stays registered after Download returns; the caller removes it
	}
	if o.Progress != nil {
		o.Progress(d.doneB, total)
	}

	// 4. Swarm.
	var wg sync.WaitGroup
	for _, p := range peers {
		wg.Add(1)
		go func() { // each on its own, so a peer that is slow to answer does not hold up the rest
			defer wg.Done()
			have, err := p.Bitmap()
			if err != nil || len(have) != lay.total {
				return
			}
			d.mu.Lock()
			for g, h := range have {
				if h {
					d.avail[g]++
				}
			}
			d.mu.Unlock()
			d.worker(ctx, p, have, leaves, aead)
		}()
	}
	finished := make(chan struct{})
	go func() { wg.Wait(); close(finished) }()
	select {
	case <-finished:
	case <-d.over: // do not wait for a slow peer's duplicate of a chunk we already have
	case <-ctx.Done():
	}
	for _, p := range peers {
		p.Close() // unblocks every worker, so none still writes to a file after we return
	}
	<-finished
	if d.err != nil {
		return nil, d.err
	}
	if d.left > 0 {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("all providers went away with %d chunks still missing", d.left)
	}

	// 5. Move into place.
	if err := d.closeFiles(); err != nil {
		return nil, err
	}
	res := &Result{Name: safepath.Display(idx.Name), Total: total, FromPeers: d.fromPeer, BadChunks: d.bad}
	for i, f := range idx.Files {
		if !inPlace[i] {
			if err := dest.Commit(f.Path); err != nil {
				return nil, err
			}
		}
		res.Files = append(res.Files, dest.Path(f.Path))
	}
	return res, nil
}

func chunkPlainLen(lay layout, files []IndexFile, g int) int {
	fi, ci := lay.locate(g)
	return manifest.ChunkLen(files[fi].Size, ci)
}

func dialAll(ctx context.Context, tr *quic.Transport, root [32]byte, providers [][]string) []*Peer {
	var mu sync.Mutex
	var wg sync.WaitGroup
	var peers []*Peer
	for _, addrs := range providers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if p, err := DialPeer(ctx, tr, addrs, root); err == nil {
				mu.Lock()
				peers = append(peers, p)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return peers
}

func fetchLeaves(peers []*Peer, root [32]byte) ([]manifest.Hash, error) {
	lastErr := errors.New("no peers")
	for _, p := range peers {
		if p.Total < 1 || p.Total > maxTotalChunks+1<<20 {
			lastErr = errors.New("provider reports an implausible chunk count")
			continue
		}
		leaves := make([]manifest.Hash, 0, min(p.Total, maxLeavesPerReq)) // grows as hashes arrive, not on the peer's word
		for len(leaves) < p.Total {
			n := min(maxLeavesPerReq, p.Total-len(leaves))
			l, err := p.Leaves(len(leaves), n)
			if err != nil {
				lastErr = err
				break
			}
			leaves = append(leaves, l...)
		}
		if len(leaves) != p.Total {
			continue
		}
		if shareRoot(leaves) != root {
			lastErr = errors.New("a provider sent leaves that do not match the link's root")
			continue
		}
		return leaves, nil
	}
	return nil, lastErr
}

// pick chooses the next chunk to request from a peer, or -1. It prefers chunks few peers
// have (rarest-first, so rare chunks do not vanish when their only holder leaves), sampling
// a window of eligible chunks from a random start so the first picks are random too.
//
// Once every missing chunk has been requested from someone (the endgame), a peer with nothing
// better to do repeats the request that has waited longest, if repeat allows it. Otherwise one
// slow peer would hold the download up for as long as its whole queue takes.
// ponytail: a sample of 64, not a global rarity index; O(1) per pick instead of O(N), except
// near the end, where it walks the whole list. Keep a list of missing chunks if that ever shows.
func (d *dl) pick(have []bool, mine map[int]bool, repeat bool) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := len(d.done)
	best, bestAvail, seen := -1, 1<<30, 0
	again := -1
	start := rand.IntN(n)
	for k := 0; k < n && seen < pickSample; k++ {
		g := (start + k) % n
		if d.done[g] || !have[g] || mine[g] {
			continue
		}
		if d.inflight[g] > 0 {
			if again < 0 || d.asked[g] < d.asked[again] {
				again = g
			}
			continue
		}
		seen++
		if d.avail[g] < bestAvail {
			best, bestAvail = g, d.avail[g]
		}
	}
	if best < 0 && repeat {
		best = again
	}
	if best >= 0 {
		d.inflight[best]++
		d.turn++
		d.asked[best] = d.turn
	}
	return best
}

func (d *dl) release(g int) {
	d.mu.Lock()
	d.inflight[g]--
	d.mu.Unlock()
}

// worker drives one peer: keep pipelineDepth requests in flight, verify and store each
// answer in order. A bad chunk, or any error, ends the worker (the peer is dropped and its
// outstanding chunks go back to the pool).
func (d *dl) worker(ctx context.Context, p *Peer, have []bool, leaves []manifest.Hash, aead cipher.AEAD) {
	var out []int
	mine := map[int]bool{}
	defer func() {
		for _, g := range out {
			d.release(g)
		}
	}()
	for ctx.Err() == nil {
		for len(out) < pipelineDepth {
			g := d.pick(have, mine, len(out) < endgameDepth)
			if g < 0 {
				break
			}
			if err := p.Request(g); err != nil {
				d.release(g)
				return
			}
			out = append(out, g)
			mine[g] = true
		}
		if len(out) == 0 {
			d.mu.Lock()
			left := d.left
			d.mu.Unlock()
			if left == 0 {
				return
			}
			// Everything we could ask this peer for is in flight elsewhere or done; wait.
			select {
			case <-time.After(50 * time.Millisecond):
			case <-ctx.Done():
			}
			if !d.anyWorkFor(have, mine) {
				return
			}
			continue
		}
		g, ct, ok, err := p.Next()
		if err != nil || g != out[0] {
			return
		}
		out = out[1:]
		delete(mine, g)
		d.release(g)
		if !ok {
			have[g] = false // this peer does not have it after all
			continue
		}
		if manifest.LeafHash(ct) != leaves[g] {
			d.mu.Lock()
			d.bad++
			d.mu.Unlock()
			return // a bad chunk: drop the peer
		}
		pt, err := aead.Open(nil, nonce(g), ct, nil)
		if err != nil || len(pt) != chunkPlainLen(d.lay, d.files, g) {
			return
		}
		if !d.store(p.Addr, g, pt) {
			return
		}
	}
}

// anyWorkFor reports whether this peer could still contribute: some chunk is missing that it
// has and is not already requested from it.
func (d *dl) anyWorkFor(have []bool, mine map[int]bool) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.left == 0 {
		return false
	}
	for g := range d.done {
		if !d.done[g] && have[g] && !mine[g] {
			return true
		}
	}
	return false
}

func (d *dl) store(addr string, g int, pt []byte) bool {
	fi, ci := d.lay.locate(g)
	d.mu.Lock()
	if d.done[g] { // an endgame duplicate: the first copy won
		d.mu.Unlock()
		return true
	}
	d.mu.Unlock()
	if err := d.write(fi, pt, int64(ci)*plainChunk); err != nil {
		d.mu.Lock()
		if d.err == nil && d.left > 0 {
			d.err = err
			close(d.over)
		}
		d.mu.Unlock()
		return false
	}
	d.mu.Lock()
	if !d.done[g] {
		d.done[g] = true
		d.left--
		d.doneB += int64(len(pt))
		d.fromPeer[addr]++
		d.share.mark(g)
		if d.left == 0 && d.err == nil {
			close(d.over)
		}
	}
	if d.opt.Progress != nil {
		d.opt.Progress(d.doneB, d.total) // under the lock: callers need not be safe for concurrent use
	}
	d.mu.Unlock()
	return true
}

// maxOpen is how many partial files are held open at once. A share may have far more files
// than a process may have descriptors, and chunks of all of them arrive in any order. Opening
// the file for every chunk is not an option either: on Windows each close after a write makes
// the virus scanner read the file again, which made downloads 20 times slower.
const maxOpen = 64

// write stores one verified chunk.
// ponytail: one lock around all disk writes; they go to the page cache, far faster than any peer.
func (d *dl) write(fi int, b []byte, off int64) error {
	d.fmu.Lock()
	defer d.fmu.Unlock()
	f := d.open[fi]
	if f == nil {
		if len(d.open) >= maxOpen {
			for i, old := range d.open { // any one will do
				delete(d.open, i)
				if err := old.Close(); err != nil {
					return err
				}
				break
			}
		}
		var err error
		if f, err = d.dest.OpenPart(d.files[fi].Path); err != nil {
			return err
		}
		d.open[fi] = f
	}
	_, err := f.WriteAt(b, off)
	return err
}

// closeFiles closes every open partial file and returns the first error, since a full disk
// may only show up on close.
func (d *dl) closeFiles() (err error) {
	d.fmu.Lock()
	defer d.fmu.Unlock()
	for i, f := range d.open {
		if e := f.Close(); err == nil {
			err = e
		}
		delete(d.open, i)
	}
	return err
}
