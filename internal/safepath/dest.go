package safepath

import (
	"crypto/sha256"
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

// lockSuffix marks the file whose OS lock says "someone is receiving this name".
const lockSuffix = ".p2plock"

// sideName is name with suffix added. A name that is already near the 255-byte limit of most
// filesystems has its end replaced by a hash to make room.
func sideName(name, suffix string) string {
	dir, base := path.Split(name)
	if len(base)+len(suffix) > maxSegment {
		h := sha256.Sum256([]byte(base))
		tail := fmt.Sprintf("~%x", h[:8])
		base = strings.ToValidUTF8(base[:maxSegment-len(suffix)-len(tail)], "") + tail
	}
	return dir + base + suffix
}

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
type Dest struct {
	root     *os.Root
	lock     *os.File
	lockName string
}

// ErrBusy means another receive of the same name into the same folder is running.
var ErrBusy = errors.New("another p2p is already receiving this name into this folder")

// OpenDest creates dir if needed, opens it, and claims name, the top-level name everything will
// be written under, until Close. Without the claim, two receives of the same name would write
// their chunks into one partial file and both report it verified. dir itself may be a symlink;
// that is the user's choice.
func OpenDest(dir, name string) (*Dest, error) {
	if err := Check(name); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G703: dir is the user's own --dest; names from the sender go through the root below
		return nil, err
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	d := &Dest{root: r, lockName: sideName(name, lockSuffix)}
	if err := d.acquire(); err != nil {
		_ = r.Close()
		return nil, fmt.Errorf("%s: %w", Display(name), err)
	}
	return d, nil
}

// acquire takes an OS lock on the lock file. The lock belongs to the open file, not to the
// file's existence, so a crash releases it and the empty file left behind blocks nobody.
func (d *Dest) acquire() error {
	for range 10 {
		f, err := d.root.OpenFile(d.lockName, os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			return err
		}
		// A filesystem without locks (some network mounts) must still be usable; there, two
		// receives of one name at once are not detected.
		if err := tryLock(f); err != nil && !errors.Is(err, errors.ErrUnsupported) {
			f.Close()
			return err
		}
		// The previous holder may have removed the file between our open and our lock. Then we
		// locked a file nobody else can find, so start again.
		mine, err1 := f.Stat()
		now, err2 := d.root.Lstat(d.lockName)
		if err1 == nil && err2 == nil && os.SameFile(mine, now) {
			d.lock = f
			return nil
		}
		f.Close()
	}
	return ErrBusy
}

// Close gives up the claim and releases the folder.
func (d *Dest) Close() error {
	_ = d.root.Remove(d.lockName) // before unlocking, so that nobody can lock it in between and lose it
	d.lock.Close()
	return d.root.Close()
}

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
		_ = d.root.Remove(sideName(name, PartSuffix)) // left over if Commit could not remove it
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
	part := sideName(name, PartSuffix)
	st, err := d.root.Lstat(part)
	fresh := errors.Is(err, fs.ErrNotExist)
	if err == nil && !st.Mode().IsRegular() {
		return nil, false, fmt.Errorf("%s is not a regular file", Display(part))
	}
	flags := os.O_RDWR
	if err == nil {
		if fresh, err = d.dropLinked(part); err != nil {
			return nil, false, err
		}
	}
	if fresh {
		flags |= os.O_CREATE | os.O_EXCL
	}
	f, err := d.root.OpenFile(part, flags, 0o644)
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

// dropLinked removes part if the file has a second name. That name is a finished file: Commit
// links before it removes, and a crash or a program holding the partial open can come between.
// Writing to the partial would then overwrite the finished file, wherever it has been moved.
func (d *Dest) dropLinked(part string) (dropped bool, err error) {
	f, err := d.root.Open(part)
	if err != nil {
		return false, err
	}
	linked, err := hardLinked(f)
	_ = f.Close()
	if err != nil || !linked {
		return false, err
	}
	if err := d.root.Remove(part); err != nil {
		return false, fmt.Errorf("%s is a second name of a finished file and cannot be removed: %w", Display(part), err)
	}
	return true, nil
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
	return d.root.OpenFile(sideName(name, PartSuffix), os.O_RDWR, 0o644)
}

// Commit moves a complete partial file to its final name and never replaces an existing file.
// A hard link fails if the target exists, atomically; a plain rename would overwrite it.
func (d *Dest) Commit(name string) error {
	part := sideName(name, PartSuffix)
	err := d.root.Link(part, name)
	switch {
	case err == nil:
		// The file is in place, so this has succeeded. The other name may be impossible to remove
		// just now (on Windows, while someone reads it). Prepare never writes to one that is left.
		_ = d.root.Remove(part)
		return nil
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

// PartPath is where the partial file of name lives on disk.
func (d *Dest) PartPath(name string) string { return d.Path(sideName(name, PartSuffix)) }

// Path is where name lives on disk, for messages and for seeding.
func (d *Dest) Path(name string) string {
	return filepath.Join(d.root.Name(), filepath.FromSlash(name))
}
