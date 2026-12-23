//go:build unix

package safepath

import (
	"syscall"
	"testing"
)

var errNoLocks = syscall.ENOLCK

// holdOpen does nothing here: Unix removes a file whoever has it open.
func holdOpen(*testing.T, string) (release func()) { return func() {} }
