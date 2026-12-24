package wordcode

import "testing"

func TestListsAreComplete(t *testing.T) {
	for l := range words {
		if len(index[l]) != 256 {
			t.Fatalf("list %d has %d distinct words, want 256", l, len(index[l]))
		}
	}
}

func TestRoundTrip(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	n, got, err := Parse(" 4-" + s + "\n")
	if err != nil || n != "4" || got != s {
		t.Fatalf("Parse = %q %q %v, want 4 %q", n, got, err, s)
	}
}

func TestDetectsSwapAndDrop(t *testing.T) {
	s, _ := New()
	w := splitWords(s)
	for name, code := range map[string]string{
		"swapped": "4-" + w[1] + "-" + w[0] + "-" + w[2],
		"dropped": "4-" + w[0] + "-" + w[1],
		"no num":  w[0] + "-" + w[1] + "-" + w[2],
		"unknown": "4-zzzz-" + w[1] + "-" + w[2],
		"zero":    "0-" + s,
	} {
		if _, _, err := Parse(code); err == nil {
			t.Errorf("%s: accepted %q", name, code)
		}
	}
}

func splitWords(s string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '-' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return out
}
