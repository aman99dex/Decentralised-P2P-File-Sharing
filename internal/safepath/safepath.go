// Package safepath is the only way a name from the sender becomes a path on disk (ADR-0009).
// Every name in a manifest is hostile until Join accepts it.
package safepath

import (
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxSegment = 255
	maxTotal   = 4096
)

// Windows device names. The superscript digits count too: COM¹ opens the same device as COM1.
var reserved = map[string]bool{"con": true, "prn": true, "aux": true, "nul": true, "conin$": true, "conout$": true}

func init() {
	for _, d := range "123456789¹²³" {
		reserved["com"+string(d)] = true
		reserved["lpt"+string(d)] = true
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
		case runtime.GOOS == "windows" && strings.ContainsRune(`<>"|?*`, r):
			return fmt.Errorf("%q cannot appear in a Windows file name", r)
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
		if reserved[strings.ToLower(strings.TrimRight(stem, " "))] {
			return fmt.Errorf("segment %q is a reserved Windows name", seg)
		}
		if l := strings.ToLower(seg); strings.HasSuffix(l, PartSuffix) || strings.HasSuffix(l, lockSuffix) {
			return fmt.Errorf("segment %q is a name p2p uses for unfinished downloads", seg)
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
// ANSI escape sequences) are replaced, and so are invisible format characters such as
// U+202E, which would show "gpj.exe" as "exe.jpg".
func Display(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.C, r) {
			return '�'
		}
		return r
	}, s)
}
