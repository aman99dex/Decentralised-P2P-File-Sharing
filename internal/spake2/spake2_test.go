package spake2

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"os"
	"regexp"
	"strings"
	"testing"
)

type vector struct {
	idA, idB string
	f        map[string][]byte
	raw      map[string]string
}

var (
	reHead  = regexp.MustCompile(`^ spake2: A='(.*)', B='(.*)'$`)
	reField = regexp.MustCompile(`^ ([A-Za-z() ]+?) = 0x([0-9a-f]*)$`)
	reHex   = regexp.MustCompile(`^[0-9a-f]+$`)
)

// parseVectors reads RFC 9382 Appendix B exactly as printed in the RFC.
func parseVectors(t *testing.T) []vector {
	raw, err := os.ReadFile("testdata/rfc9382_appendix_b.txt")
	if err != nil {
		t.Fatal(err)
	}
	var vs []vector
	var last string
	var cur *vector
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimRight(line, "\r")
		if m := reHead.FindStringSubmatch(line); m != nil {
			vs = append(vs, vector{idA: m[1], idB: m[2], f: map[string][]byte{}, raw: map[string]string{}})
			cur = &vs[len(vs)-1]
			continue
		}
		if cur == nil {
			continue
		}
		hexs := ""
		if m := reField.FindStringSubmatch(line); m != nil {
			last = strings.ToLower(strings.ReplaceAll(m[1], " ", ""))
			hexs = m[2]
		} else if s := strings.TrimSpace(line); reHex.MatchString(s) && last != "" {
			hexs = s
		} else {
			continue
		}
		cur.raw[last] += hexs
	}
	for i := range vs {
		for k, h := range vs[i].raw {
			b, err := hex.DecodeString(h)
			if err != nil {
				t.Fatalf("%s: %v", k, err)
			}
			vs[i].f[k] = b
		}
	}
	return vs
}

func TestRFC9382Vectors(t *testing.T) {
	vs := parseVectors(t)
	if len(vs) != 4 {
		t.Fatalf("parsed %d vectors, want 4", len(vs))
	}
	for _, v := range vs {
		w, x, y := v.f["w"], v.f["x"], v.f["y"]
		ea, pA, err := start(true, w, []byte(v.idA), []byte(v.idB), nil, new(big.Int).SetBytes(x))
		if err != nil {
			t.Fatal(err)
		}
		eb, pB, err := start(false, w, []byte(v.idA), []byte(v.idB), nil, new(big.Int).SetBytes(y))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(pA, v.f["pa"]) || !bytes.Equal(pB, v.f["pb"]) {
			t.Fatalf("A=%q B=%q: public messages differ from the RFC", v.idA, v.idB)
		}
		ka, err := ea.Finish(pB)
		if err != nil {
			t.Fatal(err)
		}
		kb, err := eb.Finish(pA)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(ka.TT, v.f["tt"]) || !bytes.Equal(kb.TT, v.f["tt"]) {
			t.Fatalf("A=%q B=%q: TT differs", v.idA, v.idB)
		}
		if !bytes.Equal(ka.Ke, v.f["ke"]) || !bytes.Equal(kb.Ke, v.f["ke"]) {
			t.Fatalf("A=%q B=%q: Ke differs", v.idA, v.idB)
		}
		if !bytes.Equal(ka.Confirm, v.f["aconf"]) || !bytes.Equal(kb.Confirm, v.f["bconf"]) {
			t.Fatalf("A=%q B=%q: confirmation MACs differ", v.idA, v.idB)
		}
		if !ka.Verify(kb.Confirm) || !kb.Verify(ka.Confirm) {
			t.Fatal("peers do not verify each other")
		}
	}
}

func run(t *testing.T, wA, wB []byte) (*Keys, *Keys) {
	ea, pA, err := Start(true, wA, IDSender, IDReceiver, AAD)
	if err != nil {
		t.Fatal(err)
	}
	eb, pB, err := Start(false, wB, IDSender, IDReceiver, AAD)
	if err != nil {
		t.Fatal(err)
	}
	ka, err := ea.Finish(pB)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := eb.Finish(pA)
	if err != nil {
		t.Fatal(err)
	}
	return ka, kb
}

func TestRightAndWrongCode(t *testing.T) {
	ka, kb := run(t, DeriveW("4", "tiger-orbit-quantum"), DeriveW("4", "tiger-orbit-quantum"))
	if !ka.Verify(kb.Confirm) || !kb.Verify(ka.Confirm) || !bytes.Equal(ka.Ke, kb.Ke) {
		t.Fatal("same code must agree")
	}
	ka, kb = run(t, DeriveW("4", "tiger-orbit-quantum"), DeriveW("4", "tiger-orbit-quantam"))
	if ka.Verify(kb.Confirm) || kb.Verify(ka.Confirm) || bytes.Equal(ka.Ke, kb.Ke) {
		t.Fatal("different code must fail confirmation")
	}
}

func TestRejectsBadPeerMessages(t *testing.T) {
	ea, pA, _ := Start(true, DeriveW("1", "a-b-c"), IDSender, IDReceiver, AAD)
	for name, msg := range map[string][]byte{
		"reflected": pA,
		"infinity":  {0},
		"off curve": append([]byte{4}, make([]byte, 64)...),
		"short":     pA[:10],
	} {
		if _, err := ea.Finish(msg); err == nil {
			t.Errorf("%s message accepted", name)
		}
	}
}

func FuzzFinish(f *testing.F) {
	_, pB, _ := Start(false, DeriveW("1", "a-b-c"), IDSender, IDReceiver, AAD)
	f.Add(pB)
	f.Fuzz(func(t *testing.T, msg []byte) {
		ea, _, _ := Start(true, DeriveW("1", "a-b-c"), IDSender, IDReceiver, AAD)
		ea.Finish(msg) // must not panic
	})
}
