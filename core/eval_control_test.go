package core

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"math"
	"os"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/eika123/ifrit/core/discovery"
	"github.com/eika123/ifrit/core/internal/testutil"
	"github.com/eika123/ifrit/crypto"
	proto "github.com/eika123/ifrit/protobuf"
	log "github.com/inconshreveable/log15"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
	"google.golang.org/grpc/credentials"
	grpcPeer "google.golang.org/grpc/peer"
)

type EvalControlTestSuite struct {
	suite.Suite
	n *Node

	priv    *ecdsa.PrivateKey
	privMap map[string]*ecdsa.PrivateKey
}

func TestEvalControlTestSuite(t *testing.T) {
	r := log.Root()

	r.SetHandler(log.CallerFileHandler(log.StreamHandler(os.Stdout, log.TerminalFormat())))

	suite.Run(t, new(EvalControlTestSuite))
}

func (suite *EvalControlTestSuite) SetupTest() {
	priv, err := testutil.GenKeys()
	require.NoError(suite.T(), err, "Failed to generate keys")

	numTestPeers := 100

	ownCert := testutil.GenCert(priv)

	n, err := NewNode(&testutil.CommStub{}, &testutil.PingStub{}, testutil.NewCmStub(ownCert, nil), testutil.NewCryptoStub(priv))
	require.NoError(suite.T(), err, "Failed to create node.")

	suite.n = n

	suite.privMap = make(map[string]*ecdsa.PrivateKey)

	for i := 0; i < numTestPeers; i++ {
		p, peerPriv, err := only_tst__addPeer(suite.n)
		require.NoError(suite.T(), err, "Could not add peer.")
		suite.privMap[p.Id] = peerPriv
	}

	suite.priv = priv
}

func (suite *EvalControlTestSuite) TestEvalNotes() {
	node := suite.n
	p := node.view.Live()[0]
	priv := suite.privMap[p.Id]

	initialFp := node.view.NoteStore().Fingerprint()

	// 1. Valid Note (higher epoch)
	validPb := testutil.NewNote(p.Id, 2, math.MaxUint32, priv)
	require.NoError(suite.T(), node.evalNote(validPb))

	rawValid := discovery.NoteFromPb(validPb)
	stored, found, err := node.view.NoteStore().Contains(rawValid)
	require.NoError(suite.T(), err)
	require.True(suite.T(), found, "Valid note must be present in NoteStore")
	require.Equal(suite.T(), rawValid.Epoch(), stored.Epoch())
	activeNote, found := node.view.ActiveNote(p.Id)
	require.True(suite.T(), found)
	require.Equal(suite.T(), uint64(2), activeNote.Epoch(), "Valid note must update peer active note")
	fpAfterValid := node.view.NoteStore().Fingerprint()
	require.NotEqual(suite.T(), initialFp, fpAfterValid)

	// 2. Note with invalid signature: MUST NOT be stored in NoteStore, and peer active note MUST NOT update
	badSigPb := testutil.NewNote(p.Id, 3, math.MaxUint32, priv)
	badSigPb.Signature = &proto.Signature{R: []byte("tampered_r"), S: []byte("tampered_s")}
	require.Error(suite.T(), node.evalNote(badSigPb))

	rawBadSig := discovery.NoteFromPb(badSigPb)
	_, found, err = node.view.NoteStore().Contains(rawBadSig)
	require.NoError(suite.T(), err)
	require.False(suite.T(), found, "Note with invalid signature MUST NOT be ingested into NoteStore")
	activeNote, found = node.view.ActiveNote(p.Id)
	require.True(suite.T(), found)
	require.Equal(suite.T(), uint64(2), activeNote.Epoch(), "Invalid signature note must NOT update active peer note")

	// 3. Note from completely unknown peer: MUST NOT be stored in NoteStore
	unknownPb := testutil.NewNote("unknown-peer-id-999", 5, math.MaxUint32, priv)
	require.Error(suite.T(), node.evalNote(unknownPb))

	rawUnknown := discovery.NoteFromPb(unknownPb)
	_, found, err = node.view.NoteStore().Contains(rawUnknown)
	require.NoError(suite.T(), err)
	require.False(suite.T(), found, "Note from unknown peer MUST NOT be ingested into NoteStore")

	// 4. Note with invalid mask (violates Byzantine threshold): MUST NOT be stored in NoteStore
	badMaskPb := testutil.NewNote(p.Id, 4, 0, priv)
	require.Error(suite.T(), node.evalNote(badMaskPb))

	rawBadMask := discovery.NoteFromPb(badMaskPb)
	_, found, err = node.view.NoteStore().Contains(rawBadMask)
	require.NoError(suite.T(), err)
	require.False(suite.T(), found, "Note with invalid mask MUST NOT be ingested into NoteStore")

	// 5. Stale / Older epoch note with VALID signature: MUST be stored in NoteStore, but peer active note stays at epoch 2
	stalePb := testutil.NewNote(p.Id, 1, math.MaxUint32, priv)
	require.ErrorIs(suite.T(), node.evalNote(stalePb), errOldNote)

	rawStale := discovery.NoteFromPb(stalePb)
	_, found, err = node.view.NoteStore().Contains(rawStale)
	require.NoError(suite.T(), err)
	require.True(suite.T(), found, "Stale epoch note with valid signature MUST be ingested into NoteStore")
	activeNote, found = node.view.ActiveNote(p.Id)
	require.True(suite.T(), found)
	require.Equal(suite.T(), uint64(2), activeNote.Epoch(), "Stale note must not downgrade active note epoch")

	// 6. Malformed note without signature: MUST NOT be stored in NoteStore
	unsignedPb := &proto.Note{
		Id:    []byte("malformed-node"),
		Epoch: 100,
		Mask:  1,
	}
	require.Error(suite.T(), node.evalNote(unsignedPb))

	rawUnsigned := discovery.NoteFromPb(unsignedPb)
	_, found, err = node.view.NoteStore().Contains(rawUnsigned)
	require.NoError(suite.T(), err)
	require.False(suite.T(), found, "Unsigned/corrupt note MUST NOT be ingested into NoteStore")

	// 7. Idempotence: Duplicate note insertion preserves NoteStore fingerprint
	fpBeforeDup := node.view.NoteStore().Fingerprint()
	require.ErrorIs(suite.T(), node.evalNote(validPb), errOldNote)
	require.Equal(suite.T(), fpBeforeDup, node.view.NoteStore().Fingerprint(), "Duplicate note must preserve XOR fingerprint")
}

func (suite *EvalControlTestSuite) TestMergeAccusations() {
	node := suite.n
	p := node.view.Live()[0]
	succ, prev := node.view.MyRingNeighbours(1)
	priv := suite.privMap[prev.Id]

	initialFp := node.view.AccusationStore().Fingerprint()

	succNote, found := node.view.ActiveNote(succ.Id)
	require.True(suite.T(), found)
	pNote, found := node.view.ActiveNote(p.Id)
	require.True(suite.T(), found)

	// 1. Valid Accusation
	validAccPb := testutil.NewAccusation(succNote.Epoch(), succ.Id, prev.Id, 1, priv)
	node.mergeAccusations([]*proto.Accusation{validAccPb})

	rawValid := discovery.AccusationFromPb(validAccPb)
	stored, found, err := node.view.AccusationStore().Contains(rawValid)
	require.NoError(suite.T(), err)
	require.True(suite.T(), found, "Valid accusation must be stored in AccusationStore")
	require.Equal(suite.T(), rawValid.Epoch(), stored.Epoch())
	fpAfterValid := node.view.AccusationStore().Fingerprint()
	require.NotEqual(suite.T(), initialFp, fpAfterValid)

	// 2. Accusation with invalid signature: MUST NOT be ingested into AccusationStore
	badSigAccPb := testutil.NewAccusation(succNote.Epoch()+1, succ.Id, prev.Id, 1, priv)
	badSigAccPb.Signature = &proto.Signature{R: []byte("tampered_r"), S: []byte("tampered_s")}
	node.mergeAccusations([]*proto.Accusation{badSigAccPb})

	rawBadSig := discovery.AccusationFromPb(badSigAccPb)
	_, found, err = node.view.AccusationStore().Contains(rawBadSig)
	require.NoError(suite.T(), err)
	require.False(suite.T(), found, "Accusation with invalid signature MUST NOT be ingested into AccusationStore")

	// 3. Accusation targeting unknown peer (from valid accuser): MUST be ingested into AccusationStore as orphaned
	unknownAccPb := testutil.NewAccusation(1, "unknown-accused", prev.Id, 1, priv)
	node.mergeAccusations([]*proto.Accusation{unknownAccPb})

	rawUnknown := discovery.AccusationFromPb(unknownAccPb)
	_, found, err = node.view.AccusationStore().Contains(rawUnknown)
	require.NoError(suite.T(), err)
	require.True(suite.T(), found, "Accusation targeting unknown peer from valid accuser MUST be ingested into AccusationStore")

	// 4. Accusation from unknown accuser: MUST NOT be ingested into AccusationStore
	unknownAccuserPb := testutil.NewAccusation(pNote.Epoch(), p.Id, "unknown-accuser", 1, priv)
	node.mergeAccusations([]*proto.Accusation{unknownAccuserPb})

	rawUnknownAccuser := discovery.AccusationFromPb(unknownAccuserPb)
	_, found, err = node.view.AccusationStore().Contains(rawUnknownAccuser)
	require.NoError(suite.T(), err)
	require.False(suite.T(), found, "Accusation from unknown accuser MUST NOT be ingested into AccusationStore")

	// 5. Accusation targeting mismatched epoch: MUST be ingested into AccusationStore (valid accuser)
	mismatchedEpochPb := testutil.NewAccusation(9999, succ.Id, prev.Id, 1, priv)
	node.mergeAccusations([]*proto.Accusation{mismatchedEpochPb})

	rawMismatched := discovery.AccusationFromPb(mismatchedEpochPb)
	_, found, err = node.view.AccusationStore().Contains(rawMismatched)
	require.NoError(suite.T(), err)
	require.True(suite.T(), found, "Accusation targeting mismatched epoch MUST be ingested into AccusationStore")

	// 6. Malformed accusation without signature: MUST NOT be ingested into AccusationStore
	unsignedAccPb := &proto.Accusation{
		Accused: []byte("malformed-accused"),
		Accuser: []byte("malformed-accuser"),
		RingNum: 1,
		Epoch:   10,
	}
	node.mergeAccusations([]*proto.Accusation{unsignedAccPb})

	rawUnsigned := discovery.AccusationFromPb(unsignedAccPb)
	_, found, err = node.view.AccusationStore().Contains(rawUnsigned)
	require.NoError(suite.T(), err)
	require.False(suite.T(), found, "Unsigned/corrupt accusation MUST NOT be ingested into AccusationStore")

	// 7. Idempotence: Duplicate accusation preserves AccusationStore fingerprint
	fpBeforeDup := node.view.AccusationStore().Fingerprint()
	node.mergeAccusations([]*proto.Accusation{validAccPb})
	require.Equal(suite.T(), fpBeforeDup, node.view.AccusationStore().Fingerprint(), "Duplicate accusation must preserve XOR fingerprint")
}

func (suite *EvalControlTestSuite) TestMergeCertificates() {

}

func (suite *EvalControlTestSuite) TestEvalAccusation() {
	var ringNum uint32 = 1
	var randomPeer *discovery.Peer

	node := suite.n

	succ, prev := node.view.MyRingNeighbours(ringNum)

	for _, peer := range node.view.Live() {
		if peer.Id != succ.Id && peer.Id != prev.Id {
			randomPeer = peer
			break
		}
	}

	node.view.ClearTestNote(randomPeer)

	selfId := node.self.Id

	tests := []struct {
		acc     *proto.Accusation
		accuser *discovery.Peer
		accused *discovery.Peer
		out     error

		timer     bool
		rebuttal  bool
		prevNote  *discovery.Note
		isAccused bool
	}{
		{
			acc:       testutil.NewAccusation(1, selfId, succ.Id, 1, suite.privMap[succ.Id]),
			accuser:   succ,
			accused:   node.self,
			out:       errInvalidAccuser,
			timer:     false,
			rebuttal:  false,
			isAccused: false,
		},

		{
			acc:       testutil.NewUnsignedAccusation(1, selfId, prev.Id, 1),
			accuser:   prev,
			accused:   node.self,
			out:       errInvalidSignature,
			timer:     false,
			rebuttal:  false,
			isAccused: false,
		},

		{
			// Stale epoch (0 < current epoch 1) against self is invalid and should not trigger rebuttal.
			acc:       testutil.NewAccusation(0, selfId, prev.Id, 1, suite.privMap[prev.Id]),
			accuser:   prev,
			accused:   node.self,
			out:       errInvalidSelfAccusation,
			timer:     false,
			rebuttal:  false,
			isAccused: false,
		},

		{
			// Accusation matching current epoch (1) triggers rebuttal and advances epoch.
			acc: testutil.NewAccusation(1, selfId, prev.Id, 1,
				suite.privMap[prev.Id]),
			accuser:   prev,
			accused:   node.self,
			out:       nil,
			timer:     false,
			rebuttal:  true,
			prevNote:  node.view.SelfNote(),
			isAccused: false,
		},

		{
			// Catch-up: accusation with higher epoch (10 > current epoch 2, e.g. after restart)
			// should advance the local epoch beyond it (11) and trigger rebuttal.
			acc: testutil.NewAccusation(10, selfId, prev.Id, 1,
				suite.privMap[prev.Id]),
			accuser:   prev,
			accused:   node.self,
			out:       nil,
			timer:     false,
			rebuttal:  true,
			prevNote:  node.view.SelfNote(),
			isAccused: false,
		},

		{
			acc: testutil.NewAccusation(1, succ.Id, prev.Id, 1,
				suite.privMap[prev.Id]),
			accuser:   prev,
			accused:   succ,
			out:       errInvalidAccuser,
			timer:     false,
			rebuttal:  false,
			isAccused: false,
		},

		{
			acc:       testutil.NewAccusation(2, succ.Id, selfId, 1, suite.priv),
			accuser:   node.self,
			accused:   succ,
			out:       errInvalidEpoch,
			timer:     false,
			rebuttal:  false,
			isAccused: false,
		},

		{
			acc:       testutil.NewUnsignedAccusation(1, succ.Id, selfId, 1),
			accuser:   node.self,
			accused:   succ,
			out:       errInvalidSignature,
			timer:     false,
			rebuttal:  false,
			isAccused: false,
		},

		{
			acc:       testutil.NewAccusation(1, succ.Id, selfId, 1, suite.priv),
			accuser:   node.self,
			accused:   succ,
			out:       nil,
			timer:     true,
			rebuttal:  false,
			isAccused: true,
		},

		{
			acc:       testutil.NewAccusation(1, succ.Id, selfId, 1, suite.priv),
			accuser:   node.self,
			accused:   succ,
			out:       errAccAlreadyExists,
			timer:     true,
			rebuttal:  false,
			isAccused: true,
		},
	}

	for i, tc := range tests {
		origSign := tc.acc.GetSignature()
		err := func() error {
			rawAcc := discovery.AccusationFromPb(tc.acc)
			if err := node.verifySignedItem(rawAcc, tc.accuser); err != nil {
				return err
			}
			node.view.AccusationStore().Insert(rawAcc)
			return node.promoteVerifiedAccusation(rawAcc, tc.accuser, tc.accused)
		}()
		require.Equalf(suite.T(), tc.out, err, "Invalid output for test %d.", i)
		if origSign != nil {
			require.NotNilf(suite.T(), tc.acc.GetSignature(),
				"accusation verification must preserve signature for test %d.", i)
		}

		if tc.accused != nil {
			require.Equalf(suite.T(), tc.timer, node.view.HasTimer(tc.accused),
				"Invalid timer state for test %d.", i)

			require.Equalf(suite.T(), tc.isAccused, node.view.IsAccused(tc.accused),
				"Invalid accusation state for test %d.", i)
		}

		if tc.rebuttal {
			require.NotEqualf(suite.T(), tc.prevNote, node.view.SelfNote(),
				"Note not changed after rebuttal for test %d.", i)
		}

		node.view.DeleteTimeout(succ)
		node.view.DeleteTimeout(prev)
		node.view.DeleteTimeout(node.self)
		node.view.DeleteTimeout(randomPeer)
	}

}

func (suite *EvalControlTestSuite) TestEvalNote() {
	node := suite.n

	mask := uint32(math.MaxUint32)

	live := node.view.Live()
	peer := live[0]
	peer2 := live[1]
	peer3 := live[2]

	node.view.ClearTestNote(peer2)

	acc := testutil.NewAccusation(2, peer3.Id, peer2.Id, 1, suite.privMap[peer2.Id])
	testutil.AddTestAccusation(suite.T(), node.view, acc)

	peer3Note, _ := node.view.ActiveNote(peer3.Id)
	err := node.view.StartTimer(peer3, peer3Note, peer2)
	require.NoError(suite.T(), err, "Failed to start timer.")

	peerNote, _ := node.view.ActiveNote(peer.Id)
	peer2Note, _ := node.view.ActiveNote(peer2.Id)

	tests := []struct {
		note *proto.Note
		out  error

		noteHolder  *discovery.Peer
		isAccused   bool
		isAlive     bool
		timer       bool
		replaceNote bool
		prevNote    *discovery.Note
	}{
		{
			note:        testutil.NewNote("Non-existing Id", 1, mask, suite.privMap[peer.Id]),
			out:         errNoPeer,
			noteHolder:  peer,
			isAccused:   false,
			isAlive:     false,
			timer:       false,
			replaceNote: false,
		},

		{
			note:        testutil.NewNote(peer.Id, 1, mask, suite.privMap[peer.Id]),
			out:         errOldNote,
			noteHolder:  peer,
			isAccused:   false,
			isAlive:     false,
			timer:       false,
			replaceNote: false,
		},

		{
			note:        testutil.NewNote(peer.Id, 2, 0, suite.privMap[peer.Id]),
			out:         errInvalidMask,
			noteHolder:  peer,
			isAccused:   false,
			isAlive:     false,
			timer:       false,
			replaceNote: false,
		},

		{
			note:        testutil.NewUnsignedNote(peer.Id, 2, mask),
			out:         errInvalidSignature,
			noteHolder:  peer,
			isAccused:   false,
			isAlive:     false,
			timer:       false,
			replaceNote: false,
		},

		{
			note:        testutil.NewNote(peer.Id, 2, mask, suite.privMap[peer.Id]),
			out:         nil,
			noteHolder:  peer,
			isAccused:   false,
			isAlive:     true,
			timer:       false,
			replaceNote: true,
			prevNote:    peerNote,
		},

		{
			note:        testutil.NewNote(peer2.Id, 1, mask, suite.privMap[peer2.Id]),
			out:         nil,
			noteHolder:  peer2,
			isAccused:   false,
			isAlive:     true,
			timer:       false,
			replaceNote: true,
			prevNote:    peer2Note,
		},

		{
			note:        testutil.NewUnsignedNote(peer3.Id, 2, mask),
			out:         errInvalidSignature,
			noteHolder:  peer3,
			isAccused:   true,
			isAlive:     false,
			timer:       true,
			replaceNote: false,
		},

		{
			note:        testutil.NewNote(peer3.Id, 2, mask, suite.privMap[peer3.Id]),
			out:         nil,
			noteHolder:  peer3,
			isAccused:   true,
			isAlive:     false,
			timer:       true,
			replaceNote: false,
		},

		{
			note:        testutil.NewNote(peer3.Id, 3, mask, suite.privMap[peer3.Id]),
			out:         nil,
			noteHolder:  peer3,
			isAccused:   false,
			isAlive:     true,
			timer:       false,
			replaceNote: true,
			prevNote:    peer3Note,
		},
	}

	for i, t := range tests {
		node.view.RemoveLive(peer)
		node.view.RemoveLive(peer2)
		node.view.RemoveLive(peer3)

		origSign := t.note.GetSignature()
		require.Equalf(suite.T(), t.out, node.evalNote(t.note),
			"Invalid output for test %d.", i)
		if origSign != nil {
			require.NotNilf(suite.T(), t.note.GetSignature(),
				"evalNote must restore note signature for test %d.", i)
		}
		require.Equalf(suite.T(), t.isAccused, node.view.IsAccused(t.noteHolder),
			"Invalid accusation state for test %d.", i)
		require.Equalf(suite.T(), t.isAlive, node.view.IsAlive(t.noteHolder),
			"Invalid live state for test %d.", i)
		require.Equalf(suite.T(), t.timer, node.view.HasTimer(t.noteHolder),
			"Invalid timer state for test %d.", i)

		if t.replaceNote {
			currNote, _ := node.view.ActiveNote(t.noteHolder.Id)
			require.NotEqualf(suite.T(), t.prevNote, currNote,
				"Invalid timer state for test %d.", i)
		}

	}
}

func (suite *EvalControlTestSuite) TestEvalNote_RequiresCertificate() {
	node := suite.n

	// Generate key and certificate for an unknown peer
	priv, err := testutil.GenKeys()
	require.NoError(suite.T(), err)
	cert := testutil.GenCert(priv)
	peerId := string(cert.SubjectKeyId[:])

	require.False(suite.T(), node.view.Exists(peerId), "Peer must not initially exist in full view")

	note := testutil.NewNote(peerId, 1, math.MaxUint32, priv)

	// Step 1: Attempt to evaluate note before certificate is known: must be rejected because peer cert is missing
	require.Error(suite.T(), node.evalNote(note))
	rawNote := discovery.NoteFromPb(note)
	_, found, err := node.view.NoteStore().Contains(rawNote)
	require.NoError(suite.T(), err)
	require.False(suite.T(), found, "Note for unknown peer must not enter NoteStore without certificate")
	_, hasActiveNote := node.view.ActiveNote(peerId)
	require.False(suite.T(), hasActiveNote, "Peer must not have an active note before cert is known")

	// Step 2: Certificate arrives via evalValidCertificate
	require.NoError(suite.T(), node.evalValidCertificate(cert))
	require.True(suite.T(), node.view.Exists(peerId), "Peer must now exist in full view")

	// Step 3: Now note arrives with peer certificate known
	require.NoError(suite.T(), node.evalNote(note))
	_, found, err = node.view.NoteStore().Contains(rawNote)
	require.NoError(suite.T(), err)
	require.True(suite.T(), found, "Note must enter NoteStore now that certificate is known")
	promotedNote, hasActiveNote := node.view.ActiveNote(peerId)
	require.True(suite.T(), hasActiveNote, "Note must be promoted to active note")
	require.Equal(suite.T(), note.GetEpoch(), promotedNote.Epoch())

	peer := node.view.Peer(peerId)
	require.NotNil(suite.T(), peer)
	require.True(suite.T(), node.view.IsAlive(peer), "Peer must now be marked alive")
}

func (suite *EvalControlTestSuite) TestAccusation_PromotedWhenPeerNoteArrivesLater() {
	node := suite.n
	succ, _ := node.view.MyRingNeighbours(1)
	require.NotNil(suite.T(), succ)

	// Step 1: Clear succ's active note so an incoming accusation cannot be evaluated yet
	node.view.ClearTestNote(succ)
	_, hasNote := node.view.ActiveNote(succ.Id)
	require.False(suite.T(), hasNote, "Succ must not have an active note")

	// Step 2: Ingest accusation into AccusationStore (node.self is succ's predecessor on ring 1)
	accEpoch := uint64(2)
	acc := testutil.NewAccusation(accEpoch, succ.Id, node.self.Id, 1, suite.priv)
	node.mergeAccusations([]*proto.Accusation{acc})

	// Verify accusation is in Tier 1 store, but NOT yet active/promoted
	rawAcc := discovery.AccusationFromPb(acc)
	_, found, err := node.view.AccusationStore().Contains(rawAcc)
	require.NoError(suite.T(), err)
	require.True(suite.T(), found, "Accusation must be persisted in Tier 1 AccusationStore")
	require.False(suite.T(), node.view.IsAccused(succ), "Succ must not be marked accused before note arrives")

	// Step 3: Now succ's active note arrives via evalNote
	succNote := testutil.NewNote(succ.Id, accEpoch, math.MaxUint32, suite.privMap[succ.Id])
	require.NoError(suite.T(), node.evalNote(succNote))

	// Verify note was promoted AND orphaned accusation was automatically promoted
	_, hasNote = node.view.ActiveNote(succ.Id)
	require.True(suite.T(), hasNote, "Succ note must be promoted")
	require.True(suite.T(), node.view.IsAccused(succ), "Orphaned accusation must be automatically promoted upon note arrival")
	require.True(suite.T(), node.view.HasTimer(succ), "Suspicion timer must be active for accused peer")
}

func (suite *EvalControlTestSuite) TestAccusation_PromotedWhenPeerCertificateArrivesLater() {
	node := suite.n
	succ, _ := node.view.MyRingNeighbours(1)
	require.NotNil(suite.T(), succ)

	succNote, hasNote := node.view.ActiveNote(succ.Id)
	require.True(suite.T(), hasNote)

	succCertBytes := succ.Certificate()
	succId := succ.Id

	// Step 1: Remove accused (succ) from full view so incoming accusation cannot be verified yet
	err := node.view.RemoveTestFull(succId)
	require.NoError(suite.T(), err)
	require.False(suite.T(), node.view.Exists(succId), "Succ must not exist in full view")

	// Re-insert succ's note into Tier 1 noteStore so it can be promoted when certificate arrives
	_, _, err = node.view.NoteStore().Insert(discovery.NoteFromPb(succNote.ToPbMsg()))
	require.NoError(suite.T(), err)

	// Step 2: Ingest accusation into AccusationStore (node.self is predecessor on ring 1)
	acc := testutil.NewAccusation(succNote.Epoch(), succId, node.self.Id, 1, suite.priv)
	node.mergeAccusations([]*proto.Accusation{acc})

	// Verify accusation is in Tier 1 store, but NOT active/promoted
	rawAcc := discovery.AccusationFromPb(acc)
	_, found, err := node.view.AccusationStore().Contains(rawAcc)
	require.NoError(suite.T(), err)
	require.True(suite.T(), found, "Accusation must be persisted in Tier 1 AccusationStore")
	require.False(suite.T(), node.view.IsAccused(succ), "Succ must not be marked accused before succ cert arrives")

	// Step 3: Now accused peer's certificate arrives via evalValidCertificate
	succCert, err := x509.ParseCertificate(succCertBytes)
	require.NoError(suite.T(), err)
	require.NoError(suite.T(), node.evalValidCertificate(succCert))
	// Since note arrival requires the peer's certificate to verify signature,
	// notes for a peer arrive with or after the peer's certificate:
	require.NoError(suite.T(), node.evalNote(succNote.ToPbMsg()))

	// Verify succ peer is back in full view AND orphaned accusation was promoted
	require.True(suite.T(), node.view.Exists(succId), "Succ must now be in full view")
	require.True(suite.T(), node.view.IsAccused(succ), "Orphaned accusation must be automatically promoted upon cert arrival")
	require.True(suite.T(), node.view.HasTimer(succ), "Suspicion timer must be active for accused peer")
}

func (suite *EvalControlTestSuite) TestEvalCertificate() {
	node := suite.n

	live := node.view.Live()
	peer := live[0]

	tests := []struct {
		cert   *x509.Certificate
		out    error
		exists bool

		nonNilError bool
	}{
		{
			cert:        nil,
			out:         errNilCert,
			exists:      false,
			nonNilError: false,
		},

		{
			cert:        node.idCatalog.Certificate(),
			out:         errSelfCert,
			exists:      false,
			nonNilError: false,
		},

		{
			cert:        testutil.GenInvalidIdCert(suite.privMap[peer.Id]),
			out:         errInvalidId,
			exists:      false,
			nonNilError: false,
		},

		{
			cert:        testutil.GenInvalidSignatureCert(suite.privMap[peer.Id]),
			out:         errSelfCert,
			exists:      false,
			nonNilError: true,
		},

		{
			cert:        testutil.GenCert(suite.privMap[peer.Id]),
			out:         nil,
			exists:      true,
			nonNilError: false,
		},

		{
			cert:        testutil.GenCert(suite.privMap[peer.Id]),
			out:         nil,
			exists:      true,
			nonNilError: false,
		},
	}
	for i, t := range tests {
		valErr := node.validateCertificate(t.cert)
		if !t.nonNilError {
			require.Equalf(suite.T(), t.out, valErr,
				"Invalid output for test %d.", i)
		} else {
			require.Errorf(suite.T(), valErr,
				"Invalid output for test %d.", i)
		}

		if valErr == nil {
			err := node.evalValidCertificate(t.cert)
			require.NoError(suite.T(), err, "evalValidCertificate should succeed for valid cert")
		}

		if t.cert != nil {
			require.Equalf(suite.T(), t.exists, node.view.Exists(string(t.cert.SubjectKeyId)),
				"Invalid exists state for test %d.", i)
		}
	}
}

func (suite *EvalControlTestSuite) TestValidateCtx() {
	node := suite.n

	live := node.view.Live()
	peer := live[0]

	validCert := testutil.GenCert(suite.privMap[peer.Id])

	noAuthInfo := &grpcPeer.Peer{
		AuthInfo: credentials.TLSInfo{},
	}

	validAuthInfo := &grpcPeer.Peer{
		AuthInfo: credentials.TLSInfo{
			State: tls.ConnectionState{
				PeerCertificates: []*x509.Certificate{validCert},
			},
		},
	}

	tests := []struct {
		ctx context.Context
		out error

		cert *x509.Certificate
	}{
		{
			ctx:  context.Background(),
			out:  errNoPeerInCtx,
			cert: nil,
		},

		{
			ctx:  grpcPeer.NewContext(context.Background(), &grpcPeer.Peer{}),
			out:  errNoTLSInfo,
			cert: nil,
		},

		{
			ctx:  grpcPeer.NewContext(context.Background(), noAuthInfo),
			out:  errNoCert,
			cert: nil,
		},

		{
			ctx:  grpcPeer.NewContext(context.Background(), validAuthInfo),
			out:  nil,
			cert: validCert,
		},
	}
	for i, t := range tests {
		c, err := node.validateCtx(t.ctx)
		require.Equalf(suite.T(), t.out, err, "Invalid output for test %d.", i)
		require.Equalf(suite.T(), t.cert, c, "Invalid output for test %d.", i)
	}
}

func countVerify(n *Node) *atomic.Int64 {
	var count atomic.Int64
	if n.testutils == nil {
		n.testutils = &nodeTestutils{}
	}
	prev := n.testutils.verifyFn
	n.testutils.verifyFn = func(data, r, s []byte, pub *ecdsa.PublicKey) bool {
		count.Add(1)
		if prev != nil {
			return prev(data, r, s, pub)
		}
		return crypto.Verify(data, r, s, pub)
	}
	return &count
}

func setTestAnnounceFn(n *Node, fn func(context.Context, string, *proto.AnnounceRequest) (*proto.AnnounceResponse, error)) {
	if n.testutils == nil {
		n.testutils = &nodeTestutils{}
	}
	n.testutils.announceFn = fn
}

func (suite *EvalControlTestSuite) TestVerifySignedMessage_ConcurrentRaceFree() {
	node := suite.n
	p := node.view.Live()[0]
	priv := suite.privMap[p.Id]
	succ, _ := node.view.MyRingNeighbours(1)
	require.NotNil(suite.T(), succ)

	note := discovery.NoteFromPb(testutil.NewNote(p.Id, 2, math.MaxUint32, priv))
	acc := discovery.AccusationFromPb(testutil.NewAccusation(1, succ.Id, node.self.Id, 1, suite.priv))

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			require.NoError(suite.T(), node.verifySignedItem(note, p))
			require.NoError(suite.T(), node.verifySignedItem(acc, node.self))
		}()
	}
	wg.Wait()
}

func (suite *EvalControlTestSuite) TestAccusation_DeferredPromotionSkipsRedundantVerify() {
	node := suite.n
	succ, _ := node.view.MyRingNeighbours(1)
	require.NotNil(suite.T(), succ)

	verifies := countVerify(node)

	node.view.ClearTestNote(succ)
	accEpoch := uint64(2)
	acc := testutil.NewAccusation(accEpoch, succ.Id, node.self.Id, 1, suite.priv)

	// 1. Ingest accusation before succ's note arrives: verified once on ingress.
	node.mergeAccusations([]*proto.Accusation{acc})
	require.Equal(suite.T(), int64(1), verifies.Load())
	require.False(suite.T(), node.view.IsAccused(succ))

	// 2. Succ's note arrives and triggers promotePendingAccusationsForPeer:
	// only the note itself should be verified (1 verify), 0 extra verifies for the accusation.
	succNote := testutil.NewNote(succ.Id, accEpoch, math.MaxUint32, suite.privMap[succ.Id])
	require.NoError(suite.T(), node.evalNote(succNote))
	require.Equal(suite.T(), int64(2), verifies.Load())
	require.True(suite.T(), node.view.IsAccused(succ))
}

func (suite *EvalControlTestSuite) TestSelfAccusationRebuttalTelemetryFlow() {
	node := suite.n
	var ringNum uint32 = 1

	_, prev := node.view.MyRingNeighbours(ringNum)
	require.NotNil(suite.T(), prev, "predecessor must exist on ring")

	var originalAnnounceFn func(context.Context, string, *proto.AnnounceRequest) (*proto.AnnounceResponse, error)
	if node.testutils != nil {
		originalAnnounceFn = node.testutils.announceFn
	}
	defer func() {
		if node.testutils != nil {
			node.testutils.announceFn = originalAnnounceFn
		}
	}()

	var sentAnnounces []*proto.AnnounceRequest
	setTestAnnounceFn(node, func(_ context.Context, _ string, m *proto.AnnounceRequest) (*proto.AnnounceResponse, error) {
		sentAnnounces = append(sentAnnounces, m)
		return &proto.AnnounceResponse{}, nil
	})

	currentNote := node.view.SelfNote()
	require.NotNil(suite.T(), currentNote)
	currentEpoch := currentNote.Epoch()

	// Create valid accusation against self from legitimate predecessor
	acc := testutil.NewAccusation(currentEpoch, node.self.Id, prev.Id, ringNum, suite.privMap[prev.Id])

	// Process accusation against self
	rawAcc := discovery.AccusationFromPb(acc)
	accuser, err := node.validateAccusation(rawAcc)
	require.NoError(suite.T(), err)
	require.NoError(suite.T(), node.applyVerifiedAccusation(rawAcc, accuser))

	// Verify that rebuttal was dispatched
	require.NotEmpty(suite.T(), sentAnnounces, "Rebuttal should have sent at least one Announce message")
	rebuttalMsg := sentAnnounces[0]

	// Verify message matches the telemetry rebuttal rule:
	isRebuttal := rebuttalMsg.GetIsRebuttal() && rebuttalMsg.GetOwnNote() != nil
	require.True(suite.T(), isRebuttal, "Outbound message must be classified as a Rebuttal by telemetry interceptor")

	// Verify epoch was advanced in the rebuttal message
	require.Greater(suite.T(), rebuttalMsg.GetOwnNote().GetEpoch(), currentEpoch)
	require.Equal(suite.T(), node.view.SelfNote().Epoch(), rebuttalMsg.GetOwnNote().GetEpoch())
}
