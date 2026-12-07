package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSignAndVerify(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	msg := []byte("hello ifrit")
	r, s, err := Sign(priv, msg)
	require.NoError(t, err)
	assert.True(t, Verify(msg, r, s, &priv.PublicKey))

	// Tampered content, nil key, nil priv
	assert.False(t, Verify([]byte("tampered"), r, s, &priv.PublicKey))
	assert.False(t, Verify(msg, r, s, nil))

	_, _, err = Sign(nil, msg)
	require.Error(t, err)
}
