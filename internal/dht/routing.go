package dht

import (
	"crypto/sha256"
	"math/bits"
	"net"
	"sort"
	"sync"
)

// K is the bucket size and the replication factor; Alpha is the lookup parallelism
// (Kademlia paper §2; IPFS uses the same K).
const (
	K     = 20
	Alpha = 3
)

// ID is a node's position in the keyspace: SHA-256 of its public key, so an ID cannot be
// chosen freely (S/Kademlia). Distance between IDs is their XOR.
type ID [32]byte

// IDOf derives the ID for a public key.
func IDOf(pub []byte) ID { return sha256.Sum256(pub) }

func (a ID) xor(b ID) (d ID) {
	for i := range a {
		d[i] = a[i] ^ b[i]
	}
	return d
}

// less reports whether a is closer to target than b.
func closer(target, a, b ID) bool {
	da, db := a.xor(target), b.xor(target)
	for i := range da {
		if da[i] != db[i] {
			return da[i] < db[i]
		}
	}
	return false
}

// bucketIndex is the length of the common prefix of a and b: 0 means they differ in the
// first bit (the far half of the keyspace), 255 means they differ only in the last.
func bucketIndex(a, b ID) int {
	d := a.xor(b)
	for i, x := range d {
		if x != 0 {
			return i*8 + bits.LeadingZeros8(x)
		}
	}
	return 255
}

// Contact is how to reach a node. Its ID is IDOf(Pub).
type Contact struct {
	Pub  []byte `json:"pub"`
	Addr string `json:"addr"` // host:port, UDP

	remote string // the ip:port it answered from; Addr may be a hostname, and is the node's own claim
}

func (c Contact) id() ID { return IDOf(c.Pub) }

// table is the Kademlia routing table: one bucket per prefix length, each holding up to K
// contacts ordered least recently seen first. Long-lived nodes stay (they are the ones least
// likely to be an attacker's fresh Sybils), and a full bucket only admits a newcomer if its
// oldest entry stops answering.
type table struct {
	mu        sync.Mutex
	self      ID
	maxSubnet int // contacts per /24 per bucket; 0 = unlimited (eclipse resistance, ADR)
	buckets   [256][]Contact
}

func newTable(self ID, maxSubnet int) *table { return &table{self: self, maxSubnet: maxSubnet} }

// seen records that c just answered us. If the bucket is full it returns the oldest contact,
// which the caller should ping: keep it if it answers (call seen on it), otherwise evict it
// and add c.
func (t *table) seen(c Contact) (oldest *Contact) {
	id := c.id()
	if id == t.self {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	b := &t.buckets[bucketIndex(t.self, id)]
	for i, e := range *b {
		if e.id() == id {
			rest := append((*b)[:i:i], (*b)[i+1:]...)
			if t.crowded(rest, c) { // it moved into a subnet that is already full: keep the old entry
				return nil
			}
			*b = append(rest, c)
			return nil
		}
	}
	if t.crowded(*b, c) {
		return nil
	}
	if len(*b) < K {
		*b = append(*b, c)
		return nil
	}
	o := (*b)[0]
	return &o
}

// replace swaps a dead contact for a newcomer.
func (t *table) replace(dead, fresh Contact) {
	t.remove(dead)
	t.seen(fresh)
}

func (t *table) remove(c Contact) {
	id := c.id()
	t.mu.Lock()
	defer t.mu.Unlock()
	b := &t.buckets[bucketIndex(t.self, id)]
	for i, e := range *b {
		if e.id() == id {
			*b = append((*b)[:i:i], (*b)[i+1:]...)
			return
		}
	}
}

// closest returns up to n known contacts nearest to target, nearest first.
func (t *table) closest(target ID, n int) []Contact {
	t.mu.Lock()
	var all []Contact
	for _, b := range t.buckets {
		all = append(all, b...)
	}
	t.mu.Unlock()
	sort.Slice(all, func(i, j int) bool { return closer(target, all[i].id(), all[j].id()) })
	if len(all) > n {
		all = all[:n]
	}
	return all
}

func (t *table) size() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for _, b := range t.buckets {
		n += len(b)
	}
	return n
}

// crowded reports whether b already holds as many contacts from c's subnet as we allow. It
// goes by the address the node answered from: by name, one host could be any number of nodes.
func (t *table) crowded(b []Contact, c Contact) bool {
	if t.maxSubnet == 0 {
		return false
	}
	key, n := subnet24(c.remote), 0
	for _, o := range b {
		if subnet24(o.remote) == key {
			n++
		}
	}
	return n >= t.maxSubnet
}

func subnet24(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return ""
	}
	ip := net.ParseIP(host)
	if ip4 := ip.To4(); ip4 != nil {
		return ip4.Mask(net.CIDRMask(24, 32)).String()
	}
	if ip != nil {
		return ip.Mask(net.CIDRMask(48, 128)).String()
	}
	return ""
}
