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
	"path/filepath"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/manifest"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/safepath"
)

const (
	pipelineDepth  = 16 // outstanding chunk requests per peer (16 × 256 KiB in flight)
	endgameChunks  = 8  // when this few chunks remain, ask every peer for them
	pickSample     = 64 // eligible chunks examined per pick (approximate rarest-first)
	maxTotalChunks = manifest.MaxTotalSize / plainChunk
	partSuffix     = ".p2ppart"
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
	link   Link
	lay    layout
	share  *Share
	files  []*os.File // part files; nil for empty files
	finals []string
	opt    Options

	mu       sync.Mutex
	done     []bool
	inflight []int
	avail    []int
	left     int
	doneB    int64
	total    int64
	fromPeer map[string]int
	bad      int
	wake     chan struct{}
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
	for i, f := range idx.Files {
		files[i] = manifest.File{Path: f.Path, Size: f.Size}
		names[i] = f.Path
	}
	if err := manifest.CheckSizes(files); err != nil {
		return nil, err
	}
	if err := safepath.CheckAll(names); err != nil {
		return nil, err
	}
	lay := newLayout(nIdx, idx.Files)
	if lay.total != len(leaves) {
		return nil, errors.New("index does not match the share's chunk count")
	}
	var total int64
	for _, f := range idx.Files {
		total += f.Size
	}
	if o.Confirm != nil && !o.Confirm(safepath.Display(idx.Name), len(idx.Files), total) {
		return nil, ErrDeclined
	}

	// 3. Files on disk, and what we already have (resume by re-encrypting and re-hashing).
	d := &dl{link: link, lay: lay, opt: o, total: total, fromPeer: map[string]int{},
		done: make([]bool, lay.total), inflight: make([]int, lay.total), avail: make([]int, lay.total),
		wake: make(chan struct{}, 1)}
	d.finals = make([]string, len(idx.Files))
	d.files = make([]*os.File, len(idx.Files))
	for i, f := range idx.Files {
		if d.finals[i], err = safepath.Join(o.Dest, f.Path); err != nil {
			return nil, err
		}
		if _, err := os.Lstat(d.finals[i]); err == nil {
			return nil, fmt.Errorf("%s already exists; move it away first", safepath.Display(f.Path))
		}
	}
	d.share = &Share{Link: link, Index: idx, Leaves: leaves, aead: aead, lay: lay, have: make([]bool, lay.total),
		path: func(i int) string {
			if _, err := os.Stat(d.finals[i]); err == nil { // already moved into place
				return d.finals[i]
			}
			return d.finals[i] + partSuffix
		}}
	d.share.idx, _ = encodeIndex(idx)
	defer func() {
		for _, f := range d.files {
			if f != nil {
				f.Close()
			}
		}
	}()
	if err := d.prepare(idx, leaves, aead); err != nil {
		return nil, err
	}
	for g := 0; g < nIdx; g++ {
		d.done[g] = true
	}
	for g, c := range d.done {
		d.share.have[g] = c
	}
	for _, c := range d.done {
		if !c {
			d.left++
		}
	}
	for g := range d.done {
		if d.done[g] && g >= nIdx {
			d.doneB += int64(chunkPlainLen(lay, idx.Files, g))
		}
	}
	if o.Seed != nil {
		o.Seed.Add(d.share) // stays registered after Download returns; the caller removes it
	}
	if o.Progress != nil {
		o.Progress(d.doneB, total)
	}

	// 4. Swarm.
	var wg sync.WaitGroup
	alive := 0
	for _, p := range peers {
		have, err := p.Bitmap()
		if err != nil || len(have) != lay.total {
			continue
		}
		alive++
		d.mu.Lock()
		for g, h := range have {
			if h {
				d.avail[g]++
			}
		}
		d.mu.Unlock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.worker(ctx, p, have, leaves, aead)
		}()
	}
	if alive == 0 {
		return nil, errors.New("no provider answered with a usable bitmap")
	}
	finished := make(chan struct{})
	go func() { wg.Wait(); close(finished) }()
	select {
	case <-finished:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	d.mu.Lock()
	left := d.left
	d.mu.Unlock()
	if left > 0 {
		return nil, fmt.Errorf("all providers went away with %d chunks still missing", left)
	}

	// 5. Move into place.
	res := &Result{Name: safepath.Display(idx.Name), Total: total, FromPeers: d.fromPeer, BadChunks: d.bad}
	for i := range idx.Files {
		if d.files[i] != nil {
			if err := d.files[i].Close(); err != nil {
				return nil, err
			}
			d.files[i] = nil
			if _, err := os.Lstat(d.finals[i]); err == nil {
				return nil, fmt.Errorf("%s appeared during the download", safepath.Display(idx.Files[i].Path))
			}
			if err := os.Rename(d.finals[i]+partSuffix, d.finals[i]); err != nil {
				return nil, err
			}
		}
		res.Files = append(res.Files, d.finals[i])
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
	var lastErr error = errors.New("no peers")
	for _, p := range peers {
		if p.Total < 1 || p.Total > maxTotalChunks+1<<20 {
			lastErr = errors.New("provider reports an implausible chunk count")
			continue
		}
		leaves := make([]manifest.Hash, 0, p.Total)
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
		if manifest.MTH(leaves) != root {
			lastErr = errors.New("a provider sent leaves that do not match the link's root")
			continue
		}
		return leaves, nil
	}
	return nil, lastErr
}

// prepare creates or reopens each file's .part file and marks the chunks already on disk
// (found by sealing the plaintext and comparing against the leaf, so nothing can be stale).
func (d *dl) prepare(idx Index, leaves []manifest.Hash, aead cipher.AEAD) error {
	for i, f := range idx.Files {
		if err := safepath.MkdirAll(d.opt.Dest, filepath.Dir(d.finals[i])); err != nil {
			return err
		}
		n := manifest.NumChunks(f.Size)
		if n == 0 {
			e, err := os.OpenFile(d.finals[i], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
			if err != nil {
				return err
			}
			e.Close()
			continue
		}
		part := d.finals[i] + partSuffix
		if st, err := os.Lstat(part); err == nil && !st.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file", part)
		}
		fh, err := os.OpenFile(part, os.O_RDWR|os.O_CREATE, 0o644)
		if err != nil {
			return err
		}
		d.files[i] = fh
		if err := fh.Truncate(f.Size); err != nil {
			return err
		}
		buf := make([]byte, plainChunk)
		for ci := 0; ci < n; ci++ {
			g := d.lay.start[i] + ci
			l := manifest.ChunkLen(f.Size, ci)
			if _, err := fh.ReadAt(buf[:l], int64(ci)*plainChunk); err == nil &&
				manifest.LeafHash(aead.Seal(nil, nonce(g), buf[:l], nil)) == leaves[g] {
				d.done[g] = true
			}
		}
	}
	return nil
}

// pick chooses the next chunk to request from a peer, or -1. It prefers chunks few peers
// have (rarest-first, so rare chunks do not vanish when their only holder leaves), sampling
// a window of eligible chunks from a random start so the first picks are random too.
// ponytail: a sample of 64, not a global rarity index; O(1) per pick instead of O(N).
func (d *dl) pick(have []bool, mine map[int]bool) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	endgame := d.left <= endgameChunks
	n := len(d.done)
	best, bestAvail, seen := -1, 1<<30, 0
	start := rand.IntN(n)
	for k := 0; k < n && seen < pickSample; k++ {
		g := (start + k) % n
		if d.done[g] || !have[g] || mine[g] {
			continue
		}
		if d.inflight[g] > 0 && !endgame {
			continue
		}
		seen++
		if d.avail[g] < bestAvail {
			best, bestAvail = g, d.avail[g]
		}
	}
	if best >= 0 {
		d.inflight[best]++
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
			g := d.pick(have, mine)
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
		if err != nil || len(pt) != chunkPlainLen(d.lay, d.share.Index.Files, g) {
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
	if _, err := d.files[fi].WriteAt(pt, int64(ci)*plainChunk); err != nil {
		return false
	}
	d.mu.Lock()
	if !d.done[g] {
		d.done[g] = true
		d.left--
		d.doneB += int64(len(pt))
		d.fromPeer[addr]++
		d.share.mark(g)
	}
	done, total := d.doneB, d.total
	d.mu.Unlock()
	if d.opt.Progress != nil {
		d.opt.Progress(done, total)
	}
	return true
}
