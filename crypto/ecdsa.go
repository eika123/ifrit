package crypto

import (
	"crypto/ecdsa"
	"crypto/rand"
	"errors"
	"math/big"

	log "github.com/inconshreveable/log15"
)

var errNilPrivateKey = errors.New("crypto: private key is nil")

// Sign computes the SHA-256 digest and ECDSA-signs data using priv.
func Sign(priv *ecdsa.PrivateKey, data []byte) ([]byte, []byte, error) {
	if priv == nil {
		return nil, nil, errNilPrivateKey
	}
	hash := HashContent(data)
	r, s, err := ecdsa.Sign(rand.Reader, priv, hash)
	if err != nil {
		return nil, nil, err
	}
	return r.Bytes(), s.Bytes(), nil
}

// Verify validates an ECDSA signature (r, s) over data using pub.
func Verify(data, r, s []byte, pub *ecdsa.PublicKey) bool {
	if pub == nil {
		log.Error("Peer had no publicKey")
		return false
	}

	var rInt, sInt big.Int
	b := HashContent(data)
	rInt.SetBytes(r)
	sInt.SetBytes(s)

	return ecdsa.Verify(pub, b, &rInt, &sInt)
}
