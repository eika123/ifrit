package core

import (
	"crypto/ecdsa"

	"github.com/eika123/ifrit/core/discovery"
	"github.com/eika123/ifrit/core/internal/testutil"
)

// TESTING ONLY
func only_tst__addPeer(node *Node) (*discovery.Peer, *ecdsa.PrivateKey, error) {
	privKey, err := testutil.GenKeys()
	if err != nil {
		return nil, nil, err
	}

	c := testutil.GenCert(privKey)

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
