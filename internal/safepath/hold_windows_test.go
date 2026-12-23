package safepath

import (
	"testing"

	"golang.org/x/sys/windows"
)

// holdOpen opens path the way many Windows programs do, without letting others delete it.
func holdOpen(t *testing.T, path string) (release func()) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	return func() { windows.CloseHandle(h) }
}

var errNoLocks = windows.ERROR_INVALID_FUNCTION
