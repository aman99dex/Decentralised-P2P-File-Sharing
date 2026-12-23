// Package wordcode builds and parses code phrases: <nameplate>-<w1>-<w2>-<w3> (ADR-0008).
//
// The nameplate is public (it finds the other peer). The three PGP-list words are the
// 24-bit secret. Words alternate between the even and odd lists, so a dropped or swapped
// word lands in the wrong list and is reported instead of silently producing a wrong key.
package wordcode

import (
	"crypto/rand"
	"fmt"
	"strconv"
	"strings"
)

const numWords = 3

var index [2]map[string]byte

func init() {
	for l := range index {
		index[l] = make(map[string]byte, 256)
		for i, w := range words[l] {
			index[l][w] = byte(i)
		}
	}
}

// New returns a fresh secret: three random words joined by "-".
func New() (string, error) {
	var b [numWords]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	w := make([]string, numWords)
	for i, v := range b {
		w[i] = words[i%2][v]
	}
	return strings.Join(w, "-"), nil
}

// Code joins a nameplate and the secret words into what the sender prints.
func Code(nameplate, secret string) string { return nameplate + "-" + secret }

// Parse splits what the receiver typed into its nameplate and canonical secret words.
// It is forgiving about case and surrounding space, and strict about everything else.
func Parse(code string) (nameplate, secret string, err error) {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(code)), "-")
	if len(parts) != numWords+1 {
		return "", "", fmt.Errorf("a code looks like 4-tiger-orbit-quantum: a number and %d words", numWords)
	}
	if n, err := strconv.Atoi(parts[0]); err != nil || n < 1 {
		return "", "", fmt.Errorf("the code must start with a number, not %q", parts[0])
	}
	for i, w := range parts[1:] {
		if _, ok := index[i%2][w]; !ok {
			if _, other := index[(i+1)%2][w]; other {
				return "", "", fmt.Errorf("word %d (%q) is in the wrong place: a word was swapped or dropped", i+1, w)
			}
			return "", "", fmt.Errorf("word %d (%q) is not in the word list", i+1, w)
		}
	}
	return parts[0], strings.Join(parts[1:], "-"), nil
}
