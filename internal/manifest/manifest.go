// Package manifest describes a set of files as 256 KiB chunks under an RFC 6962 Merkle
// tree (ADR-0006). A chunk can be checked on its own against a root the receiver trusts.
package manifest

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
)

const (
	ChunkSize = 256 << 10
	MaxFiles  = 100_000
	// MaxTotalSize bounds the leaf list a receiver will allocate: 1 TiB is 4M leaves, 128 MiB.
	MaxTotalSize = 1 << 40
)

// Hash is a SHA-256 digest.
type Hash = [32]byte

// File is one file in a manifest. Leaves is not part of the offer; it travels separately.
type File struct {
	Path   string // "/"-separated, relative
	Size   int64
	Root   Hash
	Leaves []Hash
}

// Manifest is everything a receiver needs to verify a transfer.
type Manifest struct {
	Name  string // what the sender called it (top-level file or folder name)
	Files []File
	Root  Hash // content root, see ContentRoot

	dir string // set by Scan: Path is relative to this directory
}

// NumChunks is how many chunks a file of this size has. An empty file has none.
func NumChunks(size int64) int { return int((size + ChunkSize - 1) / ChunkSize) }

// ChunkLen is the length of chunk i of a file of the given size.
func ChunkLen(size int64, i int) int {
	if rest := size - int64(i)*ChunkSize; rest < ChunkSize {
		return int(rest)
	}
	return ChunkSize
}

// LeafHash is SHA-256(0x00 ‖ chunk). The 0x00/0x01 prefixes make a leaf hash unable to
// equal an interior-node hash, which blocks second-preimage tricks on the tree.
func LeafHash(chunk []byte) Hash {
	h := sha256.New()
	h.Write([]byte{0})
	h.Write(chunk)
	return Hash(h.Sum(nil))
}

func nodeHash(l, r Hash) Hash {
	h := sha256.New()
	h.Write([]byte{1})
	h.Write(l[:])
	h.Write(r[:])
	return Hash(h.Sum(nil))
}

// MTH is the RFC 6962 §2.1 Merkle Tree Hash over already-hashed leaves. It splits at the
// largest power of two below n and never duplicates a node, so [a,b,c] and [a,b,c,c]
// have different roots (unlike Bitcoin, CVE-2012-2459).
func MTH(leaves []Hash) Hash {
	switch n := len(leaves); n {
	case 0:
		return sha256.Sum256(nil)
	case 1:
		return leaves[0]
	default:
		k := 1
		for k*2 < n {
			k *= 2
		}
		return nodeHash(MTH(leaves[:k]), MTH(leaves[k:]))
	}
}

// ContentRoot is MTH over one entry per file, sorted by path, each
// SHA-256(0x02 ‖ len‖path ‖ size ‖ file_root). Names and sizes are authenticated too.
func ContentRoot(files []File) Hash {
	idx := make([]int, len(files))
	for i := range idx {
		idx[i] = i
	}
	sort.Slice(idx, func(a, b int) bool { return files[idx[a]].Path < files[idx[b]].Path })
	entries := make([]Hash, len(files))
	for i, j := range idx {
		f := files[j]
		h := sha256.New()
		h.Write([]byte{2})
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(f.Path))))
		h.Write([]byte(f.Path))
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(f.Size)))
		h.Write(f.Root[:])
		entries[i] = Hash(h.Sum(nil))
	}
	return MTH(entries)
}

// HashFile reads r in chunks and returns its leaves and root; it fails if r does not
// hold exactly size bytes.
func HashFile(r io.Reader, size int64) ([]Hash, error) {
	leaves := make([]Hash, 0, NumChunks(size))
	buf := make([]byte, ChunkSize)
	var done int64
	for done < size {
		n := ChunkLen(size, len(leaves))
		if _, err := io.ReadFull(r, buf[:n]); err != nil {
			return nil, fmt.Errorf("file changed while hashing: %w", err)
		}
		leaves = append(leaves, LeafHash(buf[:n]))
		done += int64(n)
	}
	if n, _ := r.Read(buf[:1]); n != 0 {
		return nil, errors.New("file grew while hashing")
	}
	return leaves, nil
}

// Scan builds a manifest for a file or a folder. Only regular files are included:
// symlinks and special files are skipped (ADR-0009: no symlinks cross the wire).
func Scan(path string) (*Manifest, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	m := &Manifest{Name: filepath.Base(path), dir: filepath.Dir(path)}
	add := func(name, full string) error {
		f, err := os.Open(full)
		if err != nil {
			return err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return err
		}
		leaves, err := HashFile(f, info.Size())
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		m.Files = append(m.Files, File{Path: name, Size: info.Size(), Root: MTH(leaves), Leaves: leaves})
		return nil
	}
	switch {
	case st.Mode().IsRegular():
		err = add(m.Name, path)
	case st.IsDir():
		err = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				return err // directories, symlinks and special files carry no bytes
			}
			rel, err := filepath.Rel(filepath.Dir(path), p)
			if err != nil {
				return err
			}
			if len(m.Files) >= MaxFiles {
				return fmt.Errorf("more than %d files", MaxFiles)
			}
			return add(filepath.ToSlash(rel), p)
		})
	default:
		err = fmt.Errorf("%s is neither a regular file nor a folder", path)
	}
	if err != nil {
		return nil, err
	}
	if len(m.Files) == 0 {
		return nil, errors.New("nothing to send: no regular files found")
	}
	sort.Slice(m.Files, func(a, b int) bool { return m.Files[a].Path < m.Files[b].Path })
	m.Root = ContentRoot(m.Files)
	return m, nil
}

// FullPath is where file i lives on the sender's disk. Only valid after Scan.
func (m *Manifest) FullPath(i int) string {
	return filepath.Join(m.dir, filepath.FromSlash(m.Files[i].Path))
}

// Paths lists every file's wire name.
func (m *Manifest) Paths() []string {
	out := make([]string, len(m.Files))
	for i, f := range m.Files {
		out[i] = f.Path
	}
	return out
}

// Total is the sum of all file sizes.
func (m *Manifest) Total() (n int64) {
	for _, f := range m.Files {
		n += f.Size
	}
	return n
}

// Summary is a one-line description for prompts, e.g. "holiday (412 MB, 38 files)".
func Summary(name string, files int, total int64) string {
	return fmt.Sprintf("%s (%s, %d file%s)", name, HumanBytes(total), files, map[bool]string{true: "", false: "s"}[files == 1])
}

// HumanBytes formats a byte count with decimal units, like the SPEC's "412 MB".
func HumanBytes(n int64) string {
	const unit = 1000
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "kMGTPE"[exp])
}

// Verify checks a received manifest the way ADR-0006 requires before anything is
// allocated or written: limits, leaf counts, per-file roots and the content root.
func (m *Manifest) Verify() error {
	if len(m.Files) == 0 || len(m.Files) > MaxFiles {
		return fmt.Errorf("bad file count %d", len(m.Files))
	}
	for _, f := range m.Files {
		if f.Size < 0 {
			return errors.New("negative file size")
		}
		if len(f.Leaves) != NumChunks(f.Size) {
			return fmt.Errorf("%s: %d leaves for %d bytes", f.Path, len(f.Leaves), f.Size)
		}
		if MTH(f.Leaves) != f.Root {
			return fmt.Errorf("%s: leaves do not match the file root", f.Path)
		}
	}
	if ContentRoot(m.Files) != m.Root {
		return errors.New("files do not match the content root")
	}
	return nil
}

// CheckSizes validates the file list before any leaf is allocated.
func CheckSizes(files []File) error {
	if len(files) == 0 || len(files) > MaxFiles {
		return fmt.Errorf("bad file count %d", len(files))
	}
	var total int64
	for _, f := range files {
		if f.Size < 0 || f.Size > MaxTotalSize {
			return fmt.Errorf("bad size for a file: %d", f.Size)
		}
		if total += f.Size; total > MaxTotalSize {
			return fmt.Errorf("transfer larger than the %d byte limit", int64(MaxTotalSize))
		}
	}
	return nil
}
