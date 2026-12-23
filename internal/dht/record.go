package dht

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sort"
	"sync"
	"time"
)

// Limits on what a node will store for someone else (SPEC §7, ADR-0008).
const (
	MaxValue     = 512
	MaxTTL       = 10 * time.Minute // a rendezvous record lives as long as a sender waits
	maxPerKey    = 8
	maxKeys      = 100_000
	clockSkewMax = 30 * time.Second
)

// RendezvousKey is where a code's nameplate is looked up. It is derived from the public
// nameplate only, never from the secret words: a key derived from the words would let anyone
// enumerate every code offline (ADR-0008).
func RendezvousKey(nameplate string) [32]byte {
	return sha256.Sum256([]byte("p2p/1 rendezvous " + nameplate))
}

// ProviderKey is where the providers of a share are listed, keyed by the share's public
// root (which reveals nothing: the content is encrypted under a key only the link holds).
func ProviderKey(root [32]byte) [32]byte {
	return sha256.Sum256(append([]byte("p2p/1 providers "), root[:]...))
}

// Record is a signed claim "under Key, the holder of Pub says Value" (BEP 44 style, but
// with an expiry instead of a salt). Whoever stores it can check it was not forged.
type Record struct {
	Key    []byte `json:"key"`
	Value  []byte `json:"value"`
	Pub    []byte `json:"pub"`
	Seq    uint64 `json:"seq"`
	Expiry int64  `json:"expiry"` // unix seconds
	Sig    []byte `json:"sig"`
}

func (r *Record) signedBytes() []byte {
	b := []byte("p2p/dht/1 record")
	for _, f := range [][]byte{r.Key, r.Value, r.Pub} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f)))
		b = append(b, f...)
	}
	b = binary.BigEndian.AppendUint64(b, r.Seq)
	return binary.BigEndian.AppendUint64(b, uint64(r.Expiry))
}

// NewRecord signs a record that expires after ttl.
func NewRecord(priv ed25519.PrivateKey, key [32]byte, value []byte, seq uint64, ttl time.Duration) Record {
	r := Record{Key: key[:], Value: value, Pub: priv.Public().(ed25519.PublicKey), Seq: seq, Expiry: time.Now().Add(ttl).Unix()}
	r.Sig = ed25519.Sign(priv, r.signedBytes())
	return r
}

// Verify checks the shape, the signature and the lifetime. now is a parameter for tests.
func (r *Record) Verify(now time.Time) error {
	switch {
	case len(r.Key) != 32 || len(r.Pub) != ed25519.PublicKeySize || len(r.Sig) != ed25519.SignatureSize:
		return errors.New("malformed record")
	case len(r.Value) > MaxValue:
		return errors.New("record value too large")
	}
	exp := time.Unix(r.Expiry, 0)
	if !exp.After(now) {
		return errors.New("record expired")
	}
	if exp.After(now.Add(MaxTTL + clockSkewMax)) {
		return errors.New("record lifetime too long")
	}
	if !ed25519.Verify(r.Pub, r.signedBytes(), r.Sig) {
		return errors.New("bad record signature")
	}
	return nil
}

// store holds the records this node is responsible for.
type store struct {
	mu    sync.Mutex
	recs  map[[32]byte]map[string]Record // key → publisher pubkey → newest record
	swept time.Time
}

func newStore() *store { return &store{recs: map[[32]byte]map[string]Record{}} }

// put adds a verified record. The newest Seq per publisher wins; each key keeps at most
// maxPerKey publishers so one key cannot be used to fill the disk.
func (s *store) put(r Record, now time.Time) error {
	if err := r.Verify(now); err != nil {
		return err
	}
	key := [32]byte(r.Key)
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.recs[key]
	if m == nil {
		if len(s.recs) >= maxKeys {
			s.sweep(now)
		}
		if len(s.recs) >= maxKeys {
			return errors.New("store full")
		}
		m = map[string]Record{}
		s.recs[key] = m
	}
	if old, ok := m[string(r.Pub)]; ok && old.Seq > r.Seq {
		return nil // a stale replay: ignore quietly
	}
	if _, ok := m[string(r.Pub)]; !ok && len(m) >= maxPerKey {
		// Make room by dropping the record that expires soonest, if ours outlives it.
		var worst string
		var worstExp int64 = 1 << 62
		for p, o := range m {
			if o.Expiry < worstExp {
				worst, worstExp = p, o.Expiry
			}
		}
		if worstExp >= r.Expiry {
			return errors.New("too many records under this key")
		}
		delete(m, worst)
	}
	m[string(r.Pub)] = r
	return nil
}

// sweep forgets expired records, at most once a second so that a full store does not turn
// every request into a walk over all of it.
func (s *store) sweep(now time.Time) {
	if now.Sub(s.swept) < time.Second {
		return
	}
	s.swept = now
	for k, m := range s.recs {
		for p, r := range m {
			if !time.Unix(r.Expiry, 0).After(now) {
				delete(m, p)
			}
		}
		if len(m) == 0 {
			delete(s.recs, k)
		}
	}
}

// get returns the live records under key.
func (s *store) get(key [32]byte, now time.Time) []Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Record
	for p, r := range s.recs[key] {
		if !time.Unix(r.Expiry, 0).After(now) {
			delete(s.recs[key], p)
			continue
		}
		out = append(out, r)
	}
	if len(s.recs[key]) == 0 {
		delete(s.recs, key)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Seq > out[j].Seq })
	return out
}
