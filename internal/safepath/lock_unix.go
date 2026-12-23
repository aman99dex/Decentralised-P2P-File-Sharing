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
		return err
	}
}
