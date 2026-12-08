package core

import (
	"bytes"

	"github.com/eika123/ifrit/core/discovery"
	"github.com/eika123/ifrit/digestmaps"
	"github.com/eika123/ifrit/reconcile"
)

var zeroFingerprint [8]byte

// FingerprintData returns the canonical 8-byte big-endian fingerprint of the
// registered data store, or an 8-byte zero slice when no data store is registered.
func (n *Node) FingerprintData() []byte {
	n.dataReconcilerMutex.RLock()
	rec := n.dataStoreReconciler
	n.dataReconcilerMutex.RUnlock()
	if rec != nil {
		if fp := rec.Fingerprint(); len(fp) > 0 {
			return fp
		}
	}
	return zeroFingerprint[:8:8]
}

func (n *Node) serviceFingerprintBytes() []byte {
	return digestmaps.EncodeDigestSymbol(n.view.ServiceFingerprint())
}

func (n *Node) accusationFingerprintBytes() []byte {
	return digestmaps.EncodeDigestSymbol(n.view.AccusationFingerprint())
}

func (n *Node) viewFingerprintBytes() []byte {
	return digestmaps.EncodeDigestSymbol(n.view.Fingerprint())
}

// isDivergent checks if peer p's reported fingerprints differ from local node's current fingerprints.
func (n *Node) isDivergent(p *discovery.Peer) bool {
	dataDiff, accDiff, viewDiff, serviceDiff := n.divergentSets(p)
	return dataDiff || accDiff || viewDiff || serviceDiff
}

// divergentSets returns boolean indicators for which specific sets differ between peer p and the local node.
func (n *Node) divergentSets(peer *discovery.Peer) (dataDiff, accDiff, viewDiff, serviceDiff bool) {
	if peer == nil {
		return false, false, false, false
	}
	dataDiff = !bytes.Equal(peer.FingerprintData(), n.FingerprintData())
	accDiff = !bytes.Equal(peer.FingerprintAccusations(), n.accusationFingerprintBytes())
	viewDiff = !bytes.Equal(peer.FingerprintView(), n.viewFingerprintBytes())
	serviceDiff = !bytes.Equal(peer.FingerprintServices(), n.serviceFingerprintBytes())
	return
}

// RegisterDataStore registers an application's typed data store on the node
// using the default reconcile.ItemCodec for type T.
func RegisterDataStore[T any](n *Node, store digestmaps.ReverseIndexStore[T, digestmaps.DigestSymbol]) {
	RegisterDataStoreWithCodec(n, store, nil)
}

// RegisterDataStoreWithCodec registers an application's typed data store on the node
// with a custom reconcile.ItemCodec.
func RegisterDataStoreWithCodec[T any](n *Node, store digestmaps.ReverseIndexStore[T, digestmaps.DigestSymbol], codec reconcile.ItemCodec[T]) {
	RegisterReconcilableDataStore(n, store, codec)
}
