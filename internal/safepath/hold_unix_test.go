//go:build unix

package safepath

import "testing"

// holdOpen does nothing here: Unix removes a file whoever has it open.
func holdOpen(*testing.T, string) (release func()) { return func() {} }
