// Package safepath is the only way a name from the sender becomes a path on disk (ADR-0009).
// Every name in a manifest is hostile until Join accepts it.
package safepath

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

const (
	maxSegment = 255
	maxTotal   = 4096
)

var reserved = map[string]bool{"con": true, "prn": true, "aux": true, "nul": true}

func init() {
	for i := 1; i <= 9; i++ {
		reserved[fmt.Sprintf("com%d", i)] = true
		reserved[fmt.Sprintf("lpt%d", i)] = true
	}
}

// Check validates a wire name ("/"-separated, relative) without touching the filesystem.
func Check(name string) error {
	if name == "" {
		return errors.New("empty name")
	}
	if len(name) > maxTotal {
		return errors.New("name too long")
	}
	if !utf8.ValidString(name) {
		return errors.New("name is not valid UTF-8")
	}
	if strings.HasPrefix(name, "/") {
		return errors.New("absolute path")
	}
	for _, r := range name {
		switch {
		case r == '\\':
			return errors.New("backslash in name")
		case r == ':':
			return errors.New("colon in name (drive letter or alternate data stream)")
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
			return errors.New("control character in name")
		}
	}
	for _, seg := range strings.Split(name, "/") {
		switch {
		case seg == "" || seg == "." || seg == "..":
			return fmt.Errorf("bad path segment %q", seg)
		case len(seg) > maxSegment:
			return errors.New("path segment too long")
		case strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " "):
			return fmt.Errorf("segment %q ends with a dot or space", seg)
		}
		stem, _, _ := strings.Cut(seg, ".")
		if reserved[strings.ToLower(stem)] {
			return fmt.Errorf("segment %q is a reserved Windows name", seg)
		}
	}
	return nil
}

// Join returns dest/name for a name that passed Check, and confirms the cleaned result is
// still inside dest. Asking "is it inside?" beats searching for "..": it checks the
// property we care about.
func Join(dest, name string) (string, error) {
	if err := Check(name); err != nil {
		return "", fmt.Errorf("unsafe name %q: %w", Display(name), err)
	}
	p := filepath.Join(dest, filepath.FromSlash(name))
	rel, err := filepath.Rel(dest, p)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("unsafe name %q: escapes the destination", Display(name))
	}
	return p, nil
}

// CheckAll validates every name and rejects duplicates after case-folding, since Windows
// and macOS treat "A" and "a" as the same file.
func CheckAll(names []string) error {
	seen := make(map[string]bool, len(names))
	for _, n := range names {
		if err := Check(n); err != nil {
			return fmt.Errorf("unsafe name %q: %w", Display(n), err)
		}
		k := strings.ToLower(n)
		if seen[k] {
			return fmt.Errorf("duplicate name %q (names are compared ignoring case)", Display(n))
		}
		seen[k] = true
	}
	return nil
}

// Display makes a sender-controlled string safe to print: control characters (including
// ANSI escape sequences) are replaced.
func Display(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return '�'
		}
		return r
	}, s)
}

// MkdirAll creates dir under dest one component at a time, refusing to pass through a
// symlink: a planted link would redirect later writes outside dest (ADR-0009). dest itself
// may be a symlink; that is the user's choice.
func MkdirAll(dest, dir string) error {
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return err
	}
	rel, err := filepath.Rel(dest, dir)
	if err != nil {
		return err
	}
	cur := dest
	for _, seg := range strings.Split(rel, string(filepath.Separator)) {
		if seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		st, err := os.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			if err = os.Mkdir(cur, 0o755); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		if !st.IsDir() {
			return fmt.Errorf("%s is not a plain directory; refusing to write through it", cur)
		}
	}
	return nil
}
