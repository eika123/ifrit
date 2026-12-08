package discovery

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/eika123/ifrit/crypto"
	"github.com/eika123/ifrit/digestmaps"
	"github.com/eika123/ifrit/reconcile/naive"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type testServiceSigner struct {
	priv *ecdsa.PrivateKey
}

func (s *testServiceSigner) Sign(content []byte) ([]byte, []byte, error) {
	return crypto.Sign(s.priv, content)
}

func genTestServicePeer(t *testing.T, idx int) (*Peer, *testServiceSigner) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	idSum := sha256.Sum256(fmt.Appendf(nil, "service-test-peer-%d", idx))
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(int64(idx + 1)),
		Subject: pkix.Name{
			Locality: []string{
				fmt.Sprintf("127.0.0.1:%d", 20000+idx*2),
				fmt.Sprintf("127.0.0.1:%d", 20001+idx*2),
			},
		},
		SubjectKeyId: idSum[:],
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	p, err := newPeer(cert, 5)
	require.NoError(t, err)
	return p, &testServiceSigner{priv: priv}
}

func TestServiceNote_BinaryRoundTripAndDistinctEpochs(t *testing.T) {
	peer, sig := genTestServicePeer(t, 1)
	hasher := digestmaps.MustDefaultHasher[*ServiceNote]()

	v0 := NewServiceVector()
	v1, ok := v0.AddItem(digestmaps.VersionedItem[ServiceEntry]{Item: ServiceEntry{ID: "dht"}, Version: 1})
	require.True(t, ok)
	note1, err := NewSignedServiceNote(peer.Id, v1, sig)
	require.NoError(t, err)
	assert.Equal(t, uint64(1), note1.Epoch())
	assert.True(t, note1.HasService("dht"))
	ver, ok := note1.ServiceVersion("dht")
	require.True(t, ok)
	assert.Equal(t, uint64(1), ver)

	raw, err := note1.MarshalBinary()
	require.NoError(t, err)
	decoded, err := UnmarshalServiceNote(raw)
	require.NoError(t, err)
	assert.Equal(t, note1.Id(), decoded.Id())
	assert.Equal(t, note1.Epoch(), decoded.Epoch())
	assert.Equal(t, note1.Vector().Fingerprint(), decoded.Vector().Fingerprint())
	assert.Equal(t, hasher(note1), hasher(decoded))

	// Removing "dht" at epoch 2 and re-adding "dht" v1 at epoch 3 must produce a DISTINCT
	// CryptographicIdentity digest even though VectorFingerprint() is identical to epoch 1.
	v2, removed := v1.Remove("dht")
	require.True(t, removed)
	v3, added := v2.AddItem(digestmaps.VersionedItem[ServiceEntry]{Item: ServiceEntry{ID: "dht"}, Version: 1})
	require.True(t, added)
	note3, err := NewSignedServiceNote(peer.Id, v3, sig)
	require.NoError(t, err)

	assert.Equal(t, uint64(3), note3.Epoch())
	assert.Equal(t, note1.Vector().Fingerprint(), note3.Vector().Fingerprint())
	assert.NotEqual(t, hasher(note1), hasher(note3), "distinct epochs with same services must produce distinct store digests")
}

func TestServiceAccusation_BinaryRoundTrip(t *testing.T) {
	accuser, sig := genTestServicePeer(t, 1)
	accused, _ := genTestServicePeer(t, 2)
	hasher := digestmaps.MustDefaultHasher[*ServiceAccusation]()

	acc, err := NewSignedServiceAccusation(accused.Id, accuser.Id, "dht", 4, 2, sig)
	require.NoError(t, err)

	raw, err := acc.MarshalBinary()
	require.NoError(t, err)
	decoded, err := UnmarshalServiceAccusation(raw)
	require.NoError(t, err)

	assert.Equal(t, acc.Accused(), decoded.Accused())
	assert.Equal(t, acc.Accuser(), decoded.Accuser())
	assert.Equal(t, acc.ServiceID(), decoded.ServiceID())
	assert.Equal(t, acc.ServiceVersion(), decoded.ServiceVersion())
	assert.Equal(t, acc.RingNum(), decoded.RingNum())
	assert.Equal(t, hasher(acc), hasher(decoded))
}

func newTestServiceDirectory(t *testing.T, self *Peer, numRings uint32) *ServiceDirectory {
	t.Helper()
	svcStore, err := naive.NewReconcilableStore(digestmaps.MustDefaultHasher[*ServiceNote]())
	require.NoError(t, err)
	accStore, err := naive.NewReconcilableStore(digestmaps.MustDefaultHasher[*ServiceAccusation]())
	require.NoError(t, err)
	sd, err := NewServiceDirectory(self, numRings, svcStore, accStore)
	require.NoError(t, err)
	return sd
}

func TestNewServiceDirectory_FailsClosedOnNilStores(t *testing.T) {
	self, _ := genTestServicePeer(t, 0)
	svcStore, err := naive.NewReconcilableStore(digestmaps.MustDefaultHasher[*ServiceNote]())
	require.NoError(t, err)
	accStore, err := naive.NewReconcilableStore(digestmaps.MustDefaultHasher[*ServiceAccusation]())
	require.NoError(t, err)

	_, err = NewServiceDirectory(self, 3, nil, accStore)
	require.Error(t, err)

	_, err = NewServiceDirectory(self, 3, svcStore, nil)
	require.Error(t, err)
}

func TestServiceDirectory_SparseRingSuperOverlayAndPredecessorVerification(t *testing.T) {
	const numRings = 5
	self, selfSig := genTestServicePeer(t, 0)
	sd := newTestServiceDirectory(t, self, numRings)

	// Create 49 other live peers; only 3 of them (indices 7, 23, 41) plus self host "dht".
	liveMap := map[string]*Peer{self.Id: self}
	isLive := func(id string) (*Peer, bool) {
		p, ok := liveMap[id]
		return p, ok
	}

	sparseIndices := map[int]bool{7: true, 23: true, 41: true}
	var sparsePeers []*Peer
	var nonDHTPeer *Peer

	for i := 1; i < 50; i++ {
		p, pSig := genTestServicePeer(t, i)
		liveMap[p.Id] = p
		if sparseIndices[i] {
			sparsePeers = append(sparsePeers, p)
			v, _ := NewServiceVector().AddItem(digestmaps.VersionedItem[ServiceEntry]{Item: ServiceEntry{ID: "dht"}, Version: 1})
			note, err := NewSignedServiceNote(p.Id, v, pSig)
			require.NoError(t, err)
			require.True(t, sd.PromoteServiceNote(note, isLive))
		} else if nonDHTPeer == nil {
			nonDHTPeer = p
		}
	}

	_, overlay, err := sd.RegisterLocalService(selfSig, "dht", 1, nil)
	require.NoError(t, err)
	require.NotNil(t, overlay)

	// Members("dht") returns only the 3 remote sparse peers (not the 46 non-dht peers).
	members := sd.Members("dht")
	require.Len(t, members, 3)

	// RingSuperOverlay connects self directly to the sparse peers (ignoring the 46 non-dht peers).
	neighbours := overlay.Neighbours()
	require.NotEmpty(t, neighbours)
	sparseIDSet := make(map[string]bool)
	for _, sp := range sparsePeers {
		sparseIDSet[sp.Id] = true
	}
	for _, nb := range neighbours {
		assert.True(t, sparseIDSet[nb.ID], "super-overlay neighbour must belong to S_dht")
	}

	// Predecessor verification: find the true predecessor of sparsePeers[0] on ring 1 in S_dht.
	target := sparsePeers[0]
	allDHT := append([]*Peer{self}, sparsePeers...)
	truePredecessors := 0
	for _, candidate := range allDHT {
		if candidate.Id == target.Id {
			continue
		}
		if sd.IsServicePredecessor("dht", target.Id, candidate.Id, 1) {
			truePredecessors++
			// Also verify standalone IsPredecessorInMemberSet agrees with RingSuperOverlay.
			assert.True(t, IsPredecessorInMemberSet(sd.membersByService["dht"], target.Id, candidate.Id, 1))
		}
	}
	assert.Equal(t, 1, truePredecessors, "exactly one member in S_dht must be the predecessor of target on ring 1")

	// A non-dht peer is never a valid predecessor in S_dht.
	assert.False(t, sd.IsServicePredecessor("dht", target.Id, nonDHTPeer.Id, 1))
}

func TestServiceDirectory_PerServiceRebuttalIsolationAndEviction(t *testing.T) {
	const numRings = 3
	self, selfSig := genTestServicePeer(t, 0)
	peerB, sigB := genTestServicePeer(t, 1)

	sd := newTestServiceDirectory(t, self, numRings)

	liveMap := map[string]*Peer{self.Id: self, peerB.Id: peerB}
	isLive := func(id string) (*Peer, bool) {
		p, ok := liveMap[id]
		return p, ok
	}

	// Both self and peerB host "dht" v1 and "pubsub" v1.
	_, _, err := sd.RegisterLocalService(selfSig, "dht", 1, nil)
	require.NoError(t, err)
	_, _, err = sd.RegisterLocalService(selfSig, "pubsub", 1, nil)
	require.NoError(t, err)

	vB1, _ := NewServiceVector().AddItem(digestmaps.VersionedItem[ServiceEntry]{Item: ServiceEntry{ID: "dht"}, Version: 1})
	vB2, _ := vB1.AddItem(digestmaps.VersionedItem[ServiceEntry]{Item: ServiceEntry{ID: "pubsub"}, Version: 1})
	noteB, err := NewSignedServiceNote(peerB.Id, vB2, sigB)
	require.NoError(t, err)
	require.True(t, sd.PromoteServiceNote(noteB, isLive))

	// In a 2-node super-overlay {self, peerB}, self is peerB's predecessor on ring 1.
	_, err = sd.CreateServiceAccusation(selfSig, peerB, "dht", 1, isLive)
	require.NoError(t, err)
	assert.True(t, sd.HasServiceTimeout(peerB.Id, "dht"))

	// Unrelated service "pubsub" upgrades to v2 on peerB (advancing ServiceNote.Epoch()),
	// while "dht" remains at v1. The suspicion timer for "dht" MUST NOT be cancelled!
	vB3, _ := vB2.AddItem(digestmaps.VersionedItem[ServiceEntry]{Item: ServiceEntry{ID: "pubsub"}, Version: 2})
	noteBPubsubBump, err := NewSignedServiceNote(peerB.Id, vB3, sigB)
	require.NoError(t, err)
	require.True(t, sd.PromoteServiceNote(noteBPubsubBump, isLive))
	assert.True(t, sd.HasServiceTimeout(peerB.Id, "dht"), "unrelated service update must not cancel dht accusation")

	// When removalTimeout elapses without a "dht" version bump, peerB is evicted from "dht"
	// while staying in "pubsub" (and host peerB remains alive).
	sd.CheckTimeouts(time.Now().Add(2*time.Minute), 60.0)
	assert.Empty(t, sd.Members("dht"), "expired service suspicion must evict peerB from dht")
	assert.Len(t, sd.Members("pubsub"), 1, "peerB must remain a member of pubsub")

	// When peerB later bumps "dht" to v2, it is re-admitted to "dht".
	vB4, _ := vB3.AddItem(digestmaps.VersionedItem[ServiceEntry]{Item: ServiceEntry{ID: "dht"}, Version: 2})
	noteBRebut, err := NewSignedServiceNote(peerB.Id, vB4, sigB)
	require.NoError(t, err)
	require.True(t, sd.PromoteServiceNote(noteBRebut, isLive))
	assert.Len(t, sd.Members("dht"), 1)

	// Verify local health-check-gated rebuttal:
	healthy := true
	_, _, err = sd.RegisterLocalService(selfSig, "worker", 1, func() bool { return healthy })
	require.NoError(t, err)

	rebutAnn, rebutted, err := sd.ShouldRebutService(selfSig, "worker", 1)
	require.NoError(t, err)
	assert.True(t, rebutted)
	ver, ok := rebutAnn.ServiceVersion("worker")
	require.True(t, ok)
	assert.Equal(t, uint64(2), ver)

	// When health check returns false, ShouldRebutService unregisters "worker" instead of rebutting.
	healthy = false
	unregAnn, rebutted, err := sd.ShouldRebutService(selfSig, "worker", 2)
	require.NoError(t, err)
	assert.False(t, rebutted)
	assert.False(t, unregAnn.HasService("worker"))
}

func TestServiceDirectory_LiveMembersAllMembersAndIsLiveMember(t *testing.T) {
	const numRings = 3
	self, selfSig := genTestServicePeer(t, 0)
	peerLive, sigLive := genTestServicePeer(t, 1)
	peerEvicted, sigEvicted := genTestServicePeer(t, 2)
	peerDead, sigDead := genTestServicePeer(t, 3)
	peerOtherSvc, sigOtherSvc := genTestServicePeer(t, 4)

	sd := newTestServiceDirectory(t, self, numRings)

	allPeers := map[string]*Peer{
		self.Id:         self,
		peerLive.Id:     peerLive,
		peerEvicted.Id:  peerEvicted,
		peerDead.Id:     peerDead,
		peerOtherSvc.Id: peerOtherSvc,
	}
	livePeers := map[string]*Peer{
		self.Id:         self,
		peerLive.Id:     peerLive,
		peerEvicted.Id:  peerEvicted,
		peerDead.Id:     peerDead,
		peerOtherSvc.Id: peerOtherSvc,
	}
	isLive := func(id string) (*Peer, bool) {
		p, ok := livePeers[id]
		return p, ok
	}
	peerLookup := func(id string) *Peer {
		return allPeers[id]
	}

	_, _, err := sd.RegisterLocalService(selfSig, "dht", 1, nil)
	require.NoError(t, err)

	// peerLive, peerEvicted, and peerDead announce "dht"; peerOtherSvc announces only "pubsub".
	for _, entry := range []struct {
		peer *Peer
		sig  signer
		svc  string
	}{
		{peerLive, sigLive, "dht"},
		{peerEvicted, sigEvicted, "dht"},
		{peerDead, sigDead, "dht"},
		{peerOtherSvc, sigOtherSvc, "pubsub"},
	} {
		vec, _ := NewServiceVector().AddItem(digestmaps.VersionedItem[ServiceEntry]{Item: ServiceEntry{ID: entry.svc}, Version: 1})
		note, noteErr := NewSignedServiceNote(entry.peer.Id, vec, entry.sig)
		require.NoError(t, noteErr)
		require.True(t, sd.PromoteServiceNote(note, isLive))
	}

	// Initially all 3 remote "dht" peers are live members.
	assert.Len(t, sd.Members("dht"), 3)
	assert.Len(t, sd.AllMembers("dht", peerLookup), 3)
	assert.True(t, sd.IsLiveMember("dht", self.Id))
	assert.True(t, sd.IsLiveMember("dht", peerLive.Id))
	assert.True(t, sd.IsLiveMember("dht", peerEvicted.Id))
	assert.True(t, sd.IsLiveMember("dht", peerDead.Id))
	assert.False(t, sd.IsLiveMember("dht", peerOtherSvc.Id))

	// Simulate peerDead dying in the base Fireflies view.
	delete(livePeers, peerDead.Id)
	sd.OnPeerDead(peerDead)

	// Simulate peerEvicted getting evicted from "dht" via service accusation timeout
	// (find its predecessor on ring 1 so the accusation is valid).
	var accuserID string
	var accuserSig signer
	sigByID := map[string]signer{
		self.Id:        selfSig,
		peerLive.Id:    sigLive,
		peerEvicted.Id: sigEvicted,
	}
	for id, s := range sigByID {
		if id != peerEvicted.Id && sd.IsServicePredecessor("dht", peerEvicted.Id, id, 1) {
			accuserID = id
			accuserSig = s
			break
		}
	}
	require.NotNil(t, accuserSig, "must find a valid predecessor for peerEvicted on ring 1")
	acc, err := NewSignedServiceAccusation(peerEvicted.Id, accuserID, "dht", 1, 1, accuserSig)
	require.NoError(t, err)
	_, err = sd.ValidateAndPromoteAccusation(acc, isLive)
	require.NoError(t, err)
	sd.CheckTimeouts(time.Now().Add(2*time.Minute), 60.0)

	// Live Members("dht") now contains ONLY peerLive (self excluded, dead & evicted excluded).
	liveDHT := sd.Members("dht")
	require.Len(t, liveDHT, 1)
	assert.Equal(t, PeerInfo{ID: peerLive.Id, Addr: peerLive.Addr}, liveDHT[0])

	// AllMembers("dht") still contains all 3 remote peers (live + dead + evicted, excluding self and peerOtherSvc).
	allDHT := sd.AllMembers("dht", peerLookup)
	assert.ElementsMatch(t, []PeerInfo{
		{ID: peerLive.Id, Addr: peerLive.Addr},
		{ID: peerEvicted.Id, Addr: peerEvicted.Addr},
		{ID: peerDead.Id, Addr: peerDead.Addr},
	}, allDHT)

	// IsLiveMember reflects the exact live membership state in O(1).
	assert.True(t, sd.IsLiveMember("dht", self.Id))
	assert.True(t, sd.IsLiveMember("dht", peerLive.Id))
	assert.False(t, sd.IsLiveMember("dht", peerEvicted.Id))
	assert.False(t, sd.IsLiveMember("dht", peerDead.Id))
	assert.False(t, sd.IsLiveMember("dht", peerOtherSvc.Id))
	assert.False(t, sd.IsLiveMember("unknown-service", peerLive.Id))
}

func TestServiceNote_DataAddrsRoundTripCanonicalOrderAndAliasing(t *testing.T) {
	var nilNote *ServiceNote
	assert.Nil(t, nilNote.DataAddrs("dht"))

	peer, sig := genTestServicePeer(t, 1)
	inputAddrs := []string{"127.0.0.1:9102", "127.0.0.1:9101", "127.0.0.1:9101"}

	vA, _ := NewServiceVector().AddItem(digestmaps.VersionedItem[ServiceEntry]{
		Item:    ServiceEntry{ID: "video", DataAddrs: inputAddrs},
		Version: 1,
	})
	noteA, err := NewSignedServiceNote(peer.Id, vA, sig)
	require.NoError(t, err)

	// Mutating caller's input slice after signing must not mutate noteA.
	inputAddrs[0] = "evil.host:666"
	gotA := noteA.DataAddrs("video")
	assert.Equal(t, []string{"127.0.0.1:9101", "127.0.0.1:9102"}, gotA)

	// Mutating returned slice must not mutate noteA.
	gotA[0] = "evil.host:777"
	assert.Equal(t, []string{"127.0.0.1:9101", "127.0.0.1:9102"}, noteA.DataAddrs("video"))

	// Canonical ordering/dedup produces identical UnsignedBytes and VectorFingerprint.
	vB, _ := NewServiceVector().AddItem(digestmaps.VersionedItem[ServiceEntry]{
		Item:    ServiceEntry{ID: "video", DataAddrs: []string{"127.0.0.1:9101", "127.0.0.1:9102"}},
		Version: 1,
	})
	noteB, err := NewSignedServiceNote(peer.Id, vB, sig)
	require.NoError(t, err)
	assert.Equal(t, noteA.UnsignedBytes(), noteB.UnsignedBytes())
	assert.Equal(t, noteA.Vector().Fingerprint(), noteB.Vector().Fingerprint())

	// Binary round-trip preserves DataAddrs and valid ECDSA signature.
	raw, err := noteA.MarshalBinary()
	require.NoError(t, err)
	decoded, err := UnmarshalServiceNote(raw)
	require.NoError(t, err)
	assert.Equal(t, []string{"127.0.0.1:9101", "127.0.0.1:9102"}, decoded.DataAddrs("video"))

	rBytes, sBytes := decoded.Signature()
	hash := crypto.HashContent(decoded.UnsignedBytes())
	assert.True(t, ecdsa.Verify(peer.PublicKey(), hash, new(big.Int).SetBytes(rBytes), new(big.Int).SetBytes(sBytes)))

	// Tampering with 1 byte of DataAddrs invalidates ECDSA signature verification.
	tampered := append([]byte(nil), raw...)
	idx := len(tampered) - len(rBytes) - len(sBytes) - 10
	tampered[idx] ^= 0x01
	if tamperedNote, decErr := UnmarshalServiceNote(tampered); decErr == nil {
		tr, ts := tamperedNote.Signature()
		tHash := crypto.HashContent(tamperedNote.UnsignedBytes())
		assert.False(t, ecdsa.Verify(peer.PublicKey(), tHash, new(big.Int).SetBytes(tr), new(big.Int).SetBytes(ts)))
	}
}

func TestServiceNote_DataAddrsMalformedAndByzantineBounds(t *testing.T) {
	peer, sig := genTestServicePeer(t, 1)
	sd := newTestServiceDirectory(t, peer, 3)

	// Exceeding MaxDataAddrsPerService must fail.
	tooMany := make([]string, MaxDataAddrsPerService+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("127.0.0.1:%d", 9000+i)
	}
	_, _, err := sd.RegisterLocalService(sig, "video", 1, nil, tooMany...)
	assert.ErrorIs(t, err, ErrTooManyDataAddrs)

	// Exceeding MaxDataAddrLength must fail.
	longHost := make([]byte, MaxDataAddrLength)
	for i := range longHost {
		longHost[i] = 'a'
	}
	_, _, err = sd.RegisterLocalService(sig, "video", 1, nil, string(longHost)+":9000")
	assert.ErrorIs(t, err, ErrInvalidDataAddr)

	// Malformed host:port, empty string, out-of-range ports, whitespace.
	for _, bad := range []string{"", "no-port", "127.0.0.1:0", "127.0.0.1:70000", "127.0.0.1:-1", "127.0.0.1:9000 ", ":9000"} {
		_, _, err = sd.RegisterLocalService(sig, "video", 1, nil, bad)
		assert.ErrorIs(t, err, ErrInvalidDataAddr, "expected error for %q", bad)
	}

	// Truncated and trailing-byte wire payloads must fail UnmarshalServiceNote.
	v, _ := NewServiceVector().AddItem(digestmaps.VersionedItem[ServiceEntry]{
		Item:    ServiceEntry{ID: "video", DataAddrs: []string{"127.0.0.1:9101"}},
		Version: 1,
	})
	note, err := NewSignedServiceNote(peer.Id, v, sig)
	require.NoError(t, err)
	raw, err := note.MarshalBinary()
	require.NoError(t, err)

	_, err = UnmarshalServiceNote(raw[:len(raw)-5])
	assert.ErrorIs(t, err, ErrMalformedServiceNote)
	_, err = UnmarshalServiceNote(append(raw, 0xFF))
	assert.ErrorIs(t, err, ErrMalformedServiceNote)
}

func TestServiceDirectory_DataAddrsSameVersionUpdateEvictionAndRebuttal(t *testing.T) {
	self, selfSig := genTestServicePeer(t, 0)
	peerB, sigB := genTestServicePeer(t, 1)
	sd := newTestServiceDirectory(t, self, 3)

	liveMap := map[string]*Peer{self.Id: self, peerB.Id: peerB}
	isLive := func(id string) (*Peer, bool) {
		p, ok := liveMap[id]
		return p, ok
	}

	// Register self with DataAddrs at v1.
	note1, _, err := sd.RegisterLocalService(selfSig, "video", 1, nil, "127.0.0.1:9101", "127.0.0.1:9102")
	require.NoError(t, err)
	assert.Equal(t, []string{"127.0.0.1:9101", "127.0.0.1:9102"}, sd.ServiceDataAddrs("video", self.Id))

	// Identical re-registration at v1 is an idempotent no-op (same epoch).
	noteSame, _, err := sd.RegisterLocalService(selfSig, "video", 1, nil, "127.0.0.1:9102", "127.0.0.1:9101")
	require.NoError(t, err)
	assert.Equal(t, note1.Epoch(), noteSame.Epoch())

	// Same-version re-registration with CHANGED DataAddrs auto-bumps version and publishes new addrs!
	noteUpdated, _, err := sd.RegisterLocalService(selfSig, "video", 1, nil, "127.0.0.1:9201")
	require.NoError(t, err)
	assert.Greater(t, noteUpdated.Epoch(), note1.Epoch())
	ver, ok := noteUpdated.ServiceVersion("video")
	require.True(t, ok)
	assert.Equal(t, uint64(2), ver)
	assert.Equal(t, []string{"127.0.0.1:9201"}, sd.ServiceDataAddrs("video", self.Id))

	// ShouldRebutService must preserve DataAddrs when bumping version during rebuttal.
	rebutNote, rebutted, err := sd.ShouldRebutService(selfSig, "video", 2)
	require.NoError(t, err)
	assert.True(t, rebutted)
	ver, _ = rebutNote.ServiceVersion("video")
	assert.Equal(t, uint64(3), ver)
	assert.Equal(t, []string{"127.0.0.1:9201"}, rebutNote.DataAddrs("video"))
	assert.Equal(t, []string{"127.0.0.1:9201"}, sd.ServiceDataAddrs("video", self.Id))

	// UnregisterLocalService clears DataAddrs.
	_, err = sd.UnregisterLocalService(selfSig, "video")
	require.NoError(t, err)
	assert.Nil(t, sd.ServiceDataAddrs("video", self.Id))

	// Remote peerB advertises DataAddrs -> eviction via CheckTimeouts clears ServiceDataAddrs
	// -> re-admission at v2 with new ephemeral DataAddrs restores ServiceDataAddrs.
	_, _, err = sd.RegisterLocalService(selfSig, "video", 1, nil)
	require.NoError(t, err)
	vB1, _ := NewServiceVector().AddItem(digestmaps.VersionedItem[ServiceEntry]{
		Item:    ServiceEntry{ID: "video", DataAddrs: []string{"127.0.0.1:9301"}},
		Version: 1,
	})
	noteB1, err := NewSignedServiceNote(peerB.Id, vB1, sigB)
	require.NoError(t, err)
	require.True(t, sd.PromoteServiceNote(noteB1, isLive))
	assert.Equal(t, []string{"127.0.0.1:9301"}, sd.ServiceDataAddrs("video", peerB.Id))

	// Evict peerB from "video" via service accusation timeout -> ServiceDataAddrs must return nil!
	_, err = sd.CreateServiceAccusation(selfSig, peerB, "video", 1, isLive)
	require.NoError(t, err)
	sd.CheckTimeouts(time.Now().Add(2*time.Minute), 60.0)
	assert.Nil(t, sd.ServiceDataAddrs("video", peerB.Id), "evicted peer must not expose ServiceDataAddrs")

	// Re-admit peerB at v2 with new ephemeral DataAddrs.
	vB2, _ := vB1.AddItem(digestmaps.VersionedItem[ServiceEntry]{
		Item:    ServiceEntry{ID: "video", DataAddrs: []string{"127.0.0.1:9401"}},
		Version: 2,
	})
	noteB2, err := NewSignedServiceNote(peerB.Id, vB2, sigB)
	require.NoError(t, err)
	require.True(t, sd.PromoteServiceNote(noteB2, isLive))
	assert.Equal(t, []string{"127.0.0.1:9401"}, sd.ServiceDataAddrs("video", peerB.Id))

	// Host death (OnPeerDead) also clears ServiceDataAddrs.
	delete(liveMap, peerB.Id)
	sd.OnPeerDead(peerB)
	assert.Nil(t, sd.ServiceDataAddrs("video", peerB.Id), "dead peer must not expose ServiceDataAddrs")
}

func TestServiceNoteAndAccusation_BinaryPeerIDSignMarshalVerifyAndTamper(t *testing.T) {
	// Raw 32-byte binary peer IDs containing invalid UTF-8 sequences (matching real Fireflies SHA-256 IDs).
	rawID1 := string([]byte{
		0x80, 0xff, 0xfe, 0xc3, 0x28, 0xa0, 0xa1, 0xe2,
		0x82, 0x28, 0xf0, 0x90, 0x28, 0xbc, 0x00, 0x01,
		0xde, 0xad, 0xbe, 0xef, 0x99, 0x88, 0x77, 0x66,
		0x55, 0x44, 0x33, 0x22, 0x11, 0xaa, 0xbb, 0xcc,
	})
	rawID2 := string([]byte{
		0xff, 0xfe, 0xfd, 0x80, 0x81, 0x82, 0xc0, 0xc1,
		0xf5, 0xf6, 0x00, 0x02, 0xca, 0xfe, 0xba, 0xbe,
		0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0,
		0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
	})

	peer1, sig1 := genTestServicePeer(t, 10)
	peer2, _ := genTestServicePeer(t, 11)
	peer1.Id = rawID1
	peer2.Id = rawID2

	verifySig := func(pub *ecdsa.PublicKey, unsigned, rBytes, sBytes []byte) bool {
		h := sha256.Sum256(unsigned)
		return ecdsa.Verify(pub, h[:], new(big.Int).SetBytes(rBytes), new(big.Int).SetBytes(sBytes))
	}

	// 1. ServiceNote with raw non-UTF-8 peer ID: MarshalBinary -> UnmarshalServiceNote & ToPbMsg -> ServiceNoteFromPb.
	vv, ok := NewServiceVector().AddItem(digestmaps.VersionedItem[ServiceEntry]{
		Item:    ServiceEntry{ID: "dht", DataAddrs: []string{"127.0.0.1:9101", "127.0.0.1:9102"}},
		Version: 3,
	})
	require.True(t, ok)

	note, err := NewSignedServiceNote(peer1.Id, vv, sig1)
	require.NoError(t, err)

	noteRaw, err := note.MarshalBinary()
	require.NoError(t, err)
	decodedNote, err := UnmarshalServiceNote(noteRaw)
	require.NoError(t, err)
	assert.Equal(t, rawID1, decodedNote.Id())
	assert.Equal(t, note.UnsignedBytes(), decodedNote.UnsignedBytes())
	nr, ns := decodedNote.Signature()
	assert.True(t, verifySig(peer1.PublicKey(), decodedNote.UnsignedBytes(), nr, ns),
		"ServiceNote ECDSA signature must verify after binary round-trip with non-UTF-8 peer ID")

	fromPbNote, err := ServiceNoteFromPb(note.ToPbMsg())
	require.NoError(t, err)
	pr, ps := fromPbNote.Signature()
	assert.True(t, verifySig(peer1.PublicKey(), fromPbNote.UnsignedBytes(), pr, ps),
		"ServiceNote ECDSA signature must verify after ToPbMsg -> ServiceNoteFromPb")

	// Tampering with ServiceNote fields (epoch or DataAddrs) must fail ECDSA verification.
	tamperedNotePb := note.ToPbMsg()
	tamperedNotePb.Epoch++
	tamperedNote, err := ServiceNoteFromPb(tamperedNotePb)
	require.NoError(t, err)
	tr, ts := tamperedNote.Signature()
	assert.False(t, verifySig(peer1.PublicKey(), tamperedNote.UnsignedBytes(), tr, ts),
		"tampered ServiceNote epoch must fail ECDSA verification")

	// 2. ServiceAccusation with raw non-UTF-8 accuser/accused IDs: MarshalBinary -> UnmarshalServiceAccusation & ToPbMsg -> ServiceAccusationFromPb.
	acc, err := NewSignedServiceAccusation(peer2.Id, peer1.Id, "dht", 3, 2, sig1)
	require.NoError(t, err)

	accRaw, err := acc.MarshalBinary()
	require.NoError(t, err)
	decodedAcc, err := UnmarshalServiceAccusation(accRaw)
	require.NoError(t, err)
	assert.Equal(t, rawID1, decodedAcc.Accuser())
	assert.Equal(t, rawID2, decodedAcc.Accused())
	assert.Equal(t, acc.UnsignedBytes(), decodedAcc.UnsignedBytes())
	ar, as := decodedAcc.Signature()
	assert.True(t, verifySig(peer1.PublicKey(), decodedAcc.UnsignedBytes(), ar, as),
		"ServiceAccusation ECDSA signature must verify after binary round-trip with non-UTF-8 peer IDs")

	fromPbAcc, err := ServiceAccusationFromPb(acc.ToPbMsg())
	require.NoError(t, err)
	par, pas := fromPbAcc.Signature()
	assert.True(t, verifySig(peer1.PublicKey(), fromPbAcc.UnsignedBytes(), par, pas),
		"ServiceAccusation ECDSA signature must verify after ToPbMsg -> ServiceAccusationFromPb")

	// Tampering with any signed ServiceAccusation field must fail ECDSA verification.
	for _, mutate := range []struct {
		name string
		fn   func(*ServiceAccusation)
	}{
		{"ringNum", func(a *ServiceAccusation) { a.ringNum++ }},
		{"serviceVersion", func(a *ServiceAccusation) { a.serviceVersion++ }},
		{"serviceID", func(a *ServiceAccusation) { a.serviceID = "other" }},
		{"accused", func(a *ServiceAccusation) { a.accused = rawID1 }},
		{"accuser", func(a *ServiceAccusation) { a.accuser = rawID2 }},
	} {
		t.Run("tamper_"+mutate.name, func(t *testing.T) {
			copyAcc, err := UnmarshalServiceAccusation(accRaw)
			require.NoError(t, err)
			mutate.fn(copyAcc)
			cr, cs := copyAcc.Signature()
			assert.False(t, verifySig(peer1.PublicKey(), copyAcc.UnsignedBytes(), cr, cs),
				"tampered ServiceAccusation %s must fail ECDSA verification", mutate.name)
		})
	}
}

type failingSigner struct{}

func (failingSigner) Sign([]byte) ([]byte, []byte, error) {
	return nil, nil, errors.New("sign failed")
}

func TestServiceDirectory_ShouldRebutServiceBranches(t *testing.T) {
	self, selfSig := genTestServicePeer(t, 0)
	sd := newTestServiceDirectory(t, self, 3)

	t.Run("no local ServiceNote returns false, nil", func(t *testing.T) {
		note, rebutted, err := sd.ShouldRebutService(selfSig, "worker", 1)
		require.NoError(t, err)
		assert.False(t, rebutted)
		assert.Nil(t, note)
	})

	_, _, err := sd.RegisterLocalService(selfSig, "worker", 3, func() bool { return true })
	require.NoError(t, err)

	t.Run("unhosted service returns false, nil", func(t *testing.T) {
		note, rebutted, err := sd.ShouldRebutService(selfSig, "other", 1)
		require.NoError(t, err)
		assert.False(t, rebutted)
		assert.Nil(t, note)
	})

	t.Run("stale accusedVersion < currVer returns false, nil", func(t *testing.T) {
		note, rebutted, err := sd.ShouldRebutService(selfSig, "worker", 2)
		require.NoError(t, err)
		assert.False(t, rebutted)
		assert.Nil(t, note)
	})

	t.Run("signer error during rebuttal returns error", func(t *testing.T) {
		note, rebutted, err := sd.ShouldRebutService(failingSigner{}, "worker", 3)
		require.Error(t, err)
		assert.False(t, rebutted)
		assert.Nil(t, note)
	})

	t.Run("signer error during unhealthy unregister returns error", func(t *testing.T) {
		_, _, err := sd.RegisterLocalService(selfSig, "sick", 1, func() bool { return false })
		require.NoError(t, err)

		note, rebutted, err := sd.ShouldRebutService(failingSigner{}, "sick", 1)
		require.Error(t, err)
		assert.False(t, rebutted)
		assert.Nil(t, note)
	})
}

func TestRingSuperOverlay_GossipPartners(t *testing.T) {
	const numRings = 3
	self, selfSig := genTestServicePeer(t, 0)
	sd := newTestServiceDirectory(t, self, numRings)

	_, ro, err := sd.RegisterLocalService(selfSig, "dht", 1, nil)
	require.NoError(t, err)

	// Empty overlay returns no partners and still advances currGossipRing.
	assert.Empty(t, ro.GossipPartners())

	for i := 1; i <= 3; i++ {
		p, _ := genTestServicePeer(t, i)
		ro.Join(PeerInfo{ID: p.Id, Addr: p.Addr})
	}

	// Cycle through all numRings rings round-robin.
	startRing := ro.currGossipRing
	for step := 0; step < numRings; step++ {
		partners := ro.GossipPartners()
		assert.NotEmpty(t, partners)
		for _, p := range partners {
			assert.NotEqual(t, self.Id, p.ID)
			assert.NotEmpty(t, p.Addr)
		}
	}
	assert.Equal(t, startRing, ro.currGossipRing, "currGossipRing should wrap back after numRings calls")
}

func TestServiceDirectory_NewServiceDirectory(t *testing.T) {
	t.Run("nil peer should return errNoSelf", func(t *testing.T) {
		srvDir, err := NewServiceDirectory(nil, 3, nil, nil)
		require.Error(t, err)
		require.Nil(t, srvDir)
	})

	t.Run("no rings is invalid input", func(t *testing.T) {
		peer := Peer{Id: "peer"}
		srvDir, err := NewServiceDirectory(&peer, 0, nil, nil)
		require.Error(t, err)
		require.Nil(t, srvDir)
	})
}
