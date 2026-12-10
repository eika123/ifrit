package core

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"math/big"
	"net"
	"strings"
	"time"

	"github.com/eika123/ifrit/core/discovery"
	"github.com/eika123/ifrit/core/internal/testutil"
)

func addPeer(node *Node) (*discovery.Peer, *ecdsa.PrivateKey, error) {
	privKey, err := genKeys()
	if err != nil {
		return nil, nil, err
	}

	c := genCert(privKey, node.view.NumRings())

	id := string(c.SubjectKeyId)

	err = node.view.AddFull(id, c)
	if err != nil {
		return nil, nil, err
	}

	p := node.view.Peer(id)

	node.view.AddLive(p)

	testutil.AddTestNote(node.view, p, privKey, 1)

	return p, privKey, nil
}

func genCert(priv *ecdsa.PrivateKey, rings uint32) *x509.Certificate {
	pk := pkix.Name{
		Locality: []string{"127.0.0.1:8000", "pingAddr", "httpAddr"},
	}

	c, err := selfSignedCert(priv, pk)
	if err != nil {
		panic(err)
	}

	return c
}

func genInvalidSignatureCert(priv *ecdsa.PrivateKey, rings uint32) *x509.Certificate {
	pk := pkix.Name{
		Locality: []string{"127.0.0.1:8000", "pingAddr", "httpAddr"},
	}

	c, err := selfSignedCert(priv, pk)
	if err != nil {
		panic(err)
	}

	c.Signature = []byte("Invalid signature")

	return c
}

func genInvalidIdCert(priv *ecdsa.PrivateKey, rings uint32) *x509.Certificate {
	pk := pkix.Name{
		Locality: []string{"127.0.0.1:8000", "pingAddr", "httpAddr"},
	}

	c, err := selfSignedCert(priv, pk)
	if err != nil {
		panic(err)
	}

	c.SubjectKeyId = []byte("Invalid id")

	return c
}

func genKeys() (*ecdsa.PrivateKey, error) {
	privKey, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		return nil, err
	}

	return privKey, nil
}

func selfSignedCert(priv *ecdsa.PrivateKey, pk pkix.Name) (*x509.Certificate, error) {
	ringBytes := make([]byte, 4)
	binary.LittleEndian.PutUint32(ringBytes[0:], uint32(32))

	ext := pkix.Extension{
		Id:       []int{2, 5, 13, 37},
		Critical: false,
		Value:    ringBytes,
	}

	serviceAddr := strings.Split(pk.Locality[0], ":")
	if len(serviceAddr) <= 0 {
		return nil, errors.New("No service addr in identity")
	}

	ip := net.ParseIP(serviceAddr[0])
	if ip == nil {
		return nil, errors.New("Could not parse ip address")
	}

	serial, err := genSerialNumber()
	if err != nil {
		return nil, err
	}

	// TODO generate ids and serial numbers differently
	newCert := &x509.Certificate{
		SerialNumber:          serial,
		SubjectKeyId:          genId(),
		Subject:               pk,
		BasicConstraintsValid: true,
		NotBefore:             time.Now().AddDate(-10, 0, 0),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		ExtraExtensions:       []pkix.Extension{ext},
		PublicKey:             &priv.PublicKey,
		IPAddresses:           []net.IP{ip},
		IsCA:                  true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth,
			x509.ExtKeyUsageServerAuth},
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment |
			x509.KeyUsageCertSign,
	}

	signedCert, err := x509.CreateCertificate(rand.Reader, newCert,
		newCert, priv.Public(), priv)
	if err != nil {
		return nil, err
	}

	parsed, err := x509.ParseCertificate(signedCert)
	if err != nil {
		return nil, err
	}

	return parsed, nil
}

func genId() []byte {
	nonce := make([]byte, 32)
	rand.Read(nonce)
	return nonce
}

func genSerialNumber() (*big.Int, error) {
	sLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	s, err := rand.Int(rand.Reader, sLimit)
	if err != nil {
		return nil, err
	}

	return s, nil
}
