// Package spake2 implements SPAKE2 from RFC 9382, ciphersuite P256-SHA256-HKDF-HMAC,
// in the asymmetric form (sender = A uses M, receiver = B uses N). See ADR-0003.
//
// The curve arithmetic is filippo.io/nistec; this package only adds the protocol on top.
package spake2

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"

	"filippo.io/nistec"
)

// order is the P-256 group order (the RFC calls it p). The cofactor h is 1.
var order, _ = new(big.Int).SetString("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)

// M and N are the RFC 9382 §6 constants for P-256 (compressed SEC1).
var pointM, pointN = mustPoint("02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f"),
	mustPoint("03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49")

func mustPoint(h string) *nistec.P256Point {
	b, _ := hex.DecodeString(h)
	p, err := nistec.NewP256Point().SetBytes(b)
	if err != nil {
		panic(err)
	}
	return p
}

// Identities and associated data used by the p2p protocol (ADR-0003).
var (
	IDSender   = []byte("p2p/1 send")
	IDReceiver = []byte("p2p/1 recv")
	AAD        = []byte("p2p/1")
)

// DeriveW turns the secret words into the SPAKE2 password scalar:
// SHA-512(len‖"p2p/1" ‖ len‖nameplate ‖ len‖words) mod n. A 512-bit hash reduced mod a
// 256-bit order has negligible bias (RFC 9382 §3.2). Only the words are secret; the
// nameplate is mixed in so a code is bound to its mailbox.
func DeriveW(nameplate, words string) []byte {
	h := sha512.New()
	for _, f := range []string{"p2p/1", nameplate, words} {
		h.Write(lenPrefix([]byte(f)))
	}
	return scalarBytes(new(big.Int).Mod(new(big.Int).SetBytes(h.Sum(nil)), order))
}

// Keys is the output of a finished exchange.
type Keys struct {
	Ke      []byte // shared secret (16 bytes); feeds the record layer
	Confirm []byte // the MAC this side must send
	Expect  []byte // the MAC the peer must send
	TT      []byte // transcript, bound into later path confirmation
}

// Verify checks the peer's confirmation MAC in constant time.
func (k *Keys) Verify(peerMAC []byte) bool { return hmac.Equal(k.Expect, peerMAC) }

// Exchange is one side of a SPAKE2 run.
type Exchange struct {
	isA       bool
	idA, idB  []byte
	aad       []byte
	w         *big.Int
	x         *big.Int
	msg       []byte // our public message (pA or pB), uncompressed SEC1
	peerBlind *nistec.P256Point
}

// Start begins an exchange. w comes from DeriveW; aad is bound into the confirmation keys
// (p2p passes AAD, the protocol version, so a downgrade fails confirmation).
func Start(isA bool, w, idA, idB, aad []byte) (*Exchange, []byte, error) {
	x, err := rand.Int(rand.Reader, order)
	if err != nil {
		return nil, nil, err
	}
	return start(isA, w, idA, idB, aad, x)
}

// start is Start with a chosen x, so the RFC test vectors can pin it.
func start(isA bool, w, idA, idB, aad []byte, x *big.Int) (*Exchange, []byte, error) {
	wi := new(big.Int).SetBytes(w)
	if wi.Cmp(order) >= 0 {
		return nil, nil, errors.New("spake2: w not reduced")
	}
	myBlind, peerBlind := pointM, pointN // A blinds with M, B with N
	if !isA {
		myBlind, peerBlind = pointN, pointM
	}
	// msg = w*blind + x*P
	xp, err := nistec.NewP256Point().ScalarBaseMult(scalarBytes(x))
	if err != nil {
		return nil, nil, err
	}
	wb, err := nistec.NewP256Point().ScalarMult(myBlind, scalarBytes(wi))
	if err != nil {
		return nil, nil, err
	}
	msg := nistec.NewP256Point().Add(wb, xp).Bytes()
	return &Exchange{isA: isA, idA: idA, idB: idB, aad: aad, w: wi, x: x, msg: msg, peerBlind: peerBlind}, msg, nil
}

// Finish consumes the peer's message and derives the keys and confirmation MACs.
func (e *Exchange) Finish(peerMsg []byte) (*Keys, error) {
	if len(peerMsg) != 65 || peerMsg[0] != 4 {
		return nil, errors.New("spake2: peer message must be an uncompressed point")
	}
	if bytes.Equal(peerMsg, e.msg) {
		return nil, errors.New("spake2: reflected message") // ADR-0003: pA == pB
	}
	peer, err := nistec.NewP256Point().SetBytes(peerMsg) // checks the point is on the curve
	if err != nil {
		return nil, err
	}
	// K = x * (peer - w*blind); subtraction is addition of (n-w)*blind.
	negW := new(big.Int).Mod(new(big.Int).Neg(e.w), order)
	nb, err := nistec.NewP256Point().ScalarMult(e.peerBlind, scalarBytes(negW))
	if err != nil {
		return nil, err
	}
	k, err := nistec.NewP256Point().ScalarMult(nistec.NewP256Point().Add(peer, nb), scalarBytes(e.x))
	if err != nil {
		return nil, err
	}
	kb := k.Bytes()
	if len(kb) == 1 { // point at infinity
		return nil, errors.New("spake2: degenerate key")
	}

	pA, pB := e.msg, peerMsg
	if !e.isA {
		pA, pB = peerMsg, e.msg
	}
	var tt []byte
	for _, f := range [][]byte{e.idA, e.idB, pA, pB, kb, scalarBytes(e.w)} {
		tt = append(tt, lenPrefix(f)...)
	}
	sum := sha256.Sum256(tt)
	ke, ka := sum[:16], sum[16:]
	kc, err := hkdf.Key(sha256.New, ka, nil, "ConfirmationKeys"+string(e.aad), 32)
	if err != nil {
		return nil, err
	}
	macA, macB := mac(kc[:16], tt), mac(kc[16:], tt)
	keys := &Keys{Ke: ke, TT: tt}
	if e.isA {
		keys.Confirm, keys.Expect = macA, macB
	} else {
		keys.Confirm, keys.Expect = macB, macA
	}
	return keys, nil
}

func mac(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)
}

func lenPrefix(b []byte) []byte {
	return append(binary.LittleEndian.AppendUint64(nil, uint64(len(b))), b...)
}

func scalarBytes(x *big.Int) []byte { return x.FillBytes(make([]byte, 32)) }
