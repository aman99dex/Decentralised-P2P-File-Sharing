// Package qtls holds the QUIC/TLS settings shared by the relay and direct paths. TLS here
// only makes QUIC work: certificates are throwaway and nobody is authenticated by them.
// Trust comes from the PAKE and the record layer above (ADR-0004).
package qtls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"time"

	"github.com/quic-go/quic-go"
)

// SelfSigned makes a fresh P-256 certificate valid for a year.
func SelfSigned() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "p2p"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// Server returns a TLS config for a listener speaking the given ALPN protocols.
func Server(alpns ...string) (*tls.Config, error) {
	cert, err := SelfSigned()
	if err != nil {
		return nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: alpns}, nil
}

// Client returns a TLS config for dialing. InsecureSkipVerify is deliberate: the peer or
// relay is untrusted and its certificate is throwaway (see the package comment).
func Client(alpn string) *tls.Config {
	return &tls.Config{InsecureSkipVerify: true, NextProtos: []string{alpn}} //nolint:gosec // see above
}

// Config is the QUIC configuration for every p2p connection. The larger flow-control windows
// keep a fast, long link from stalling on QUIC's conservative 6 MB per-stream default.
func Config() *quic.Config {
	return &quic.Config{
		MaxIdleTimeout:             60 * time.Second,
		KeepAlivePeriod:            15 * time.Second,
		MaxStreamReceiveWindow:     32 << 20,
		MaxConnectionReceiveWindow: 64 << 20,
		MaxIncomingUniStreams:      -1, // no protocol here uses them
	}
}

// Resolve is net.ResolveUDPAddr with a context. Addresses come from strangers' DHT records, and
// a name whose server never answers must not outlast the caller's deadline.
func Resolve(ctx context.Context, addr string) (*net.UDPAddr, error) {
	host, service, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := net.DefaultResolver.LookupPort(ctx, "udp", service)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	best := ips[0]
	for _, ip := range ips {
		if ip.IP.To4() != nil { // IPv4 first, as net.ResolveUDPAddr does
			best = ip
			break
		}
	}
	return &net.UDPAddr{IP: best.IP, Port: port, Zone: best.Zone}, nil
}
