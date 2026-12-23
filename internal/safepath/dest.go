package safepath

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/manifest"
)

// PartSuffix marks a file that is still being received.
const PartSuffix = ".p2ppart"

// CheckOffer validates a whole offer: every path is safe, and every path is the offered name
// itself or lies inside the folder of that name. The prompt shows only the name, so without the
// second rule a user could approve "holiday.jpg" and receive ".bashrc".
func CheckOffer(name string, paths []string) error {
	if err := Check(name); err != nil {
		return fmt.Errorf("unsafe name %q: %w", Display(name), err)
	}
	if strings.Contains(name, "/") {
		return fmt.Errorf("unsafe name %q: contains a slash", Display(name))
	}
	for _, p := range paths {
		if p != name && !strings.HasPrefix(p, name+"/") {
			return fmt.Errorf("%q is not part of %q", Display(p), Display(name))
		}
	}
	return CheckAll(paths)
}

// Dest is the folder a transfer writes into. Every operation goes through os.Root, so the
// kernel resolves each path relative to an open directory: a symlink swapped in between a
// check and a write cannot send bytes outside the folder (ADR-0009).
type Dest struct{ root *os.Root }

// OpenDest creates dir if needed and opens it. dir itself may be a symlink; that is the
// user's choice.
func OpenDest(dir string) (*Dest, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return &Dest{r}, nil
}

// Close releases the folder.
func (d *Dest) Close() error { return d.root.Close() }

// Conflict reports whether something that cannot be the file we are about to receive already
// sits at name. A regular file of the same size may be the finished result of an earlier
// attempt; Prepare compares its content. Conflict writes nothing, so it can run before the
// user has accepted.
func Conflict(dir, name string, size int64) error {
	p, err := Join(dir, name)
	if err != nil {
		return err
	}
	st, err := os.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Size() != size {
		return existsErr(name)
	}
	return nil
}

func existsErr(name string) error {
	return fmt.Errorf("%s already exists; move it away first", Display(name))
}

// Prepare gets name ready to receive size bytes and reports which chunks are already good.
// good is asked about each chunk found on disk. No progress file is kept: the disk is the
// truth (ADR-0006). done means the finished file is already in place.
func (d *Dest) Prepare(name string, size int64, good func(idx int, chunk []byte) bool) (have []bool, done bool, err error) {
	if err := Check(name); err != nil {
		return nil, false, err
	}
	have = make([]bool, manifest.NumChunks(size))
	if st, err := d.root.Lstat(name); err == nil {
		if !st.Mode().IsRegular() || st.Size() != size {
			return nil, false, existsErr(name)
		}
		f, err := d.root.Open(name)
		if err != nil {
			return nil, false, err
		}
		defer f.Close()
		if err := scan(f, size, have, good); err != nil {
			return nil, false, err
		}
		for _, ok := range have {
			if !ok {
				return nil, false, existsErr(name)
			}
		}
		return have, true, nil
	}
	if dir := path.Dir(name); dir != "." {
		if err := d.root.MkdirAll(dir, 0o755); err != nil {
			return nil, false, err
		}
	}
	if size == 0 {
		f, err := d.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			return nil, false, err
		}
		return have, true, f.Close()
	}
	st, err := d.root.Lstat(name + PartSuffix)
	fresh := errors.Is(err, fs.ErrNotExist)
	if err == nil && !st.Mode().IsRegular() {
		return nil, false, fmt.Errorf("%s is not a regular file", Display(name+PartSuffix))
	}
	f, err := d.root.OpenFile(name+PartSuffix, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	if err := f.Truncate(size); err != nil {
		return nil, false, err
	}
	if fresh { // nothing to resume: do not hash a file full of zeros
		return have, false, nil
	}
	return have, false, scan(f, size, have, good)
}

func scan(f *os.File, size int64, have []bool, good func(int, []byte) bool) error {
	buf := make([]byte, manifest.ChunkSize)
	for i := range have {
		b := buf[:manifest.ChunkLen(size, i)]
		if _, err := f.ReadAt(b, int64(i)*manifest.ChunkSize); err != nil {
			return err
		}
		have[i] = good(i, b)
	}
	return nil
}

// OpenPart opens the partial file of name, which Prepare created.
func (d *Dest) OpenPart(name string) (*os.File, error) {
	return d.root.OpenFile(name+PartSuffix, os.O_RDWR, 0o644)
}

// Commit moves a complete partial file to its final name and never replaces an existing file.
// A hard link fails if the target exists, atomically; a plain rename would overwrite it.
func (d *Dest) Commit(name string) error {
	part := name + PartSuffix
	err := d.root.Link(part, name)
	switch {
	case err == nil:
		return d.root.Remove(part)
	case errors.Is(err, fs.ErrExist):
		return existsErr(name)
	}
	// FAT, exFAT and some network drives have no hard links. The check-then-rename below can
	// race with another local program; it is the best those filesystems offer.
	if _, err := d.root.Lstat(name); err == nil {
		return existsErr(name)
	}
	return d.root.Rename(part, name)
}

// Path is where name lives on disk, for messages and for seeding.
func (d *Dest) Path(name string) string {
	return filepath.Join(d.root.Name(), filepath.FromSlash(name))
}
