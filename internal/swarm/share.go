// Package swarm implements `p2p share` / `p2p get`: many peers serving the same encrypted
// content to many downloaders (SPEC phase 6).
//
// Content model. A share is one logical stream of fixed-size chunks: first the encrypted
// index (names and sizes), then each file's chunks in index order. Every chunk is sealed with
// ChaCha20-Poly1305 under a random per-share key, nonce = global chunk number. The Merkle
// root covers the CIPHERTEXT and the number of chunks, so anyone can verify a chunk without being
// able to read it, and the link p2p:<root>.<key> carries both. Encryption is deterministic, so any peer holding the
// plaintext (even a partial downloader) can re-encrypt any chunk it has to serve it.
package swarm

import (
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/manifest"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/safepath"
)

const (
	plainChunk = manifest.ChunkSize
	sealedMax  = plainChunk + chacha20poly1305.Overhead
	maxIndex   = 64 << 20 // an index larger than this is refused before it is read
)

// Link is what `p2p share` prints and `p2p get` takes. It is a bearer token: whoever holds it
// can read the content, and it cannot be revoked.
type Link struct {
	Root [32]byte
	Key  [32]byte
}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func (l Link) String() string {
	return "p2p:" + strings.ToLower(b32.EncodeToString(l.Root[:])) + "." + strings.ToLower(b32.EncodeToString(l.Key[:]))
}

// ParseLink parses the output of Link.String.
func ParseLink(s string) (Link, error) {
	var l Link
	body, ok := strings.CutPrefix(strings.TrimSpace(s), "p2p:")
	rs, ks, ok2 := strings.Cut(body, ".")
	if !ok || !ok2 {
		return l, errors.New("a share link looks like p2p:<root>.<key>")
	}
	for _, f := range []struct {
		s   string
		dst *[32]byte
	}{{rs, &l.Root}, {ks, &l.Key}} {
		b, err := b32.DecodeString(strings.ToUpper(f.s))
		if err != nil || len(b) != 32 {
			return Link{}, errors.New("malformed share link")
		}
		copy(f.dst[:], b)
	}
	return l, nil
}

// IndexFile is one file as listed in the encrypted index.
type IndexFile struct {
	Path string `json:"p"`
	Size int64  `json:"s"`
}

// Index is the share's table of contents; it is encrypted inside the chunks.
type Index struct {
	Name  string      `json:"name"`
	Files []IndexFile `json:"files"`
}

// layout maps global chunk numbers to (file, chunk-in-file). Chunks [0, nIdx) are the index.
type layout struct {
	nIdx  int
	start []int // global number of each file's first chunk
	total int
}

func newLayout(nIdx int, files []IndexFile) layout {
	l := layout{nIdx: nIdx, start: make([]int, len(files))}
	n := nIdx
	for i, f := range files {
		l.start[i] = n
		n += manifest.NumChunks(f.Size)
	}
	l.total = n
	return l
}

// locate returns the file and the chunk number within it for a global data chunk number.
func (l layout) locate(g int) (file, idx int) {
	lo, hi := 0, len(l.start)-1
	for lo < hi { // last file whose start <= g
		mid := (lo + hi + 1) / 2
		if l.start[mid] <= g {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return lo, g - l.start[lo]
}

// shareRoot is what the link carries. The Merkle root alone does not say how many leaves it has:
// the level of nodes above the leaves hashes to the same root, so a hostile peer could pass that
// off as the leaf list, and then no honest chunk would verify. (RFC 6962 signs the tree size
// next to the root for the same reason.)
func shareRoot(leaves []manifest.Hash) [32]byte {
	b := binary.BigEndian.AppendUint64([]byte("p2p/1 share root"), uint64(len(leaves)))
	mth := manifest.MTH(leaves)
	return sha256.Sum256(append(b, mth[:]...))
}

func nonce(g int) []byte {
	n := make([]byte, chacha20poly1305.NonceSize)
	binary.BigEndian.PutUint64(n[4:], uint64(g))
	return n
}

func newAEAD(key [32]byte) cipher.AEAD {
	a, _ := chacha20poly1305.New(key[:]) // only fails on a wrong key length
	return a
}

// encodeIndex serialises the index as u32 length ‖ JSON and splits it into plaintext chunks.
func encodeIndex(idx Index) ([][]byte, error) {
	j, err := json.Marshal(idx)
	if err != nil {
		return nil, err
	}
	blob := binary.BigEndian.AppendUint32(nil, uint32(len(j)))
	blob = append(blob, j...)
	var chunks [][]byte
	for off := 0; off < len(blob); off += plainChunk {
		chunks = append(chunks, blob[off:min(off+plainChunk, len(blob))])
	}
	return chunks, nil
}

// Share is something a peer can serve: either a complete share built from local files, or
// a partial download in progress (Have marks the chunks present).
type Share struct {
	Link   Link
	Index  Index
	Leaves []manifest.Hash

	aead cipher.AEAD
	lay  layout
	idx  [][]byte           // sealed-from plaintext index chunks
	path func(i int) string // where file i's plaintext currently lives

	mu   sync.Mutex
	have []bool // nil means complete
}

// NewShare hashes the given file or folder into a new share with a fresh random key.
// ponytail: manifest.Scan hashes every file once and buildShare seals it again; a stat-only
// walker would halve the startup cost.
func NewShare(root string) (*Share, error) {
	m, err := manifest.Scan(root)
	if err != nil {
		return nil, err
	}
	if err := safepath.CheckOffer(m.Name, m.Paths()); err != nil {
		return nil, fmt.Errorf("receivers would refuse this: %w", err)
	}
	idx := Index{Name: m.Name}
	for _, f := range m.Files {
		idx.Files = append(idx.Files, IndexFile{f.Path, f.Size})
	}
	return buildShare(idx, m.FullPath)
}

// buildShare seals every chunk once to learn its leaf and the root. Ciphertext is not kept.
func buildShare(idx Index, path func(i int) string) (*Share, error) {
	s := &Share{Index: idx, path: path}
	if _, err := rand.Read(s.Link.Key[:]); err != nil {
		return nil, err
	}
	s.aead = newAEAD(s.Link.Key)
	var err error
	if s.idx, err = encodeIndex(s.Index); err != nil {
		return nil, err
	}
	s.lay = newLayout(len(s.idx), s.Index.Files)
	if err := s.hash(); err != nil {
		return nil, err
	}
	s.Link.Root = shareRoot(s.Leaves)
	return s, nil
}

// hash seals every chunk to learn its leaf.
func (s *Share) hash() error {
	s.Leaves = make([]manifest.Hash, s.lay.total)
	for g := range s.Leaves {
		ct, err := s.sealed(g)
		if err != nil {
			return err
		}
		s.Leaves[g] = manifest.LeafHash(ct)
	}
	return nil
}

// mark records that chunk g is now on disk and can be served.
func (s *Share) mark(g int) {
	s.mu.Lock()
	s.have[g] = true
	s.mu.Unlock()
}

// Total is the number of chunks in the share.
func (s *Share) Total() int { return s.lay.total }

// Has reports whether chunk g can be served.
func (s *Share) Has(g int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return g >= 0 && g < s.lay.total && (s.have == nil || s.have[g])
}

// Bitmap returns which chunks we have, packed LSB first.
func (s *Share) Bitmap() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := make([]byte, (s.lay.total+7)/8)
	for g := 0; g < s.lay.total; g++ {
		if s.have == nil || s.have[g] {
			b[g/8] |= 1 << (g % 8)
		}
	}
	return b
}

// Chunk returns the sealed (ciphertext) chunk g, re-encrypting from plaintext on disk. If the
// file has changed since it was hashed, the result must not leave this function: it would be a
// second plaintext under the same key and nonce, and whoever holds both ciphertexts learns the
// XOR of the two versions without knowing the key.
func (s *Share) Chunk(g int) ([]byte, error) {
	if !s.Has(g) {
		return nil, errors.New("chunk not available")
	}
	ct, err := s.sealed(g)
	if err != nil {
		return nil, err
	}
	if manifest.LeafHash(ct) != s.Leaves[g] {
		return nil, errors.New("the file changed since it was shared")
	}
	return ct, nil
}

func (s *Share) sealed(g int) ([]byte, error) {
	if g < s.lay.nIdx {
		return s.aead.Seal(nil, nonce(g), s.idx[g], nil), nil
	}
	fi, ci := s.lay.locate(g)
	f := s.Index.Files[fi]
	fh, err := os.Open(s.path(fi))
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	buf := make([]byte, manifest.ChunkLen(f.Size, ci))
	if _, err := fh.ReadAt(buf, int64(ci)*plainChunk); err != nil {
		return nil, fmt.Errorf("%s changed while sharing: %w", safepath.Display(f.Path), err)
	}
	return s.aead.Seal(nil, nonce(g), buf, nil), nil
}

// WithPath returns a share that claims to be s but was hashed from the plaintext behind path. Tests
// and the simulation use it as a hostile seeder: its chunks pass its own check, so it serves
// them, and they do not match the link.
func WithPath(s *Share, path func(i int) string) (*Share, error) {
	evil := &Share{Link: s.Link, Index: s.Index, aead: s.aead, lay: s.lay, idx: s.idx, path: path}
	return evil, evil.hash()
}
