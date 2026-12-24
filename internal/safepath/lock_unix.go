//go:build unix

package safepath

import (
	"errors"
	"os"
	"syscall"
)

// tryLock takes an exclusive lock that ends when f is closed or the process dies. flock belongs
// to the open file, so it also keeps two receives in one process apart (fcntl locks do not).
func tryLock(f *os.File) error {
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		switch {
		case errors.Is(err, syscall.EINTR):
			continue
		case errors.Is(err, syscall.EWOULDBLOCK):
			return ErrBusy
		}
		return lockErr(err)
	}
}

// lockErr marks the errors that mean "this filesystem has no locks". ENOLCK is what NFS says when
// its lock service is not running, and Go does not count it as unsupported.
func lockErr(err error) error {
	if errors.Is(err, syscall.ENOLCK) {
		return errors.ErrUnsupported
	}
	return err
}

// hardLinked reports whether f has more than one name.
func hardLinked(f *os.File) (bool, error) {
	st, err := f.Stat()
	if err != nil {
		return false, err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	return ok && sys.Nlink > 1, nil
}
