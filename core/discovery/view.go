package discovery

import (
	"crypto/x509"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"math/bits"
	"sync"
	"time"

	"github.com/eika123/ifrit/crypto/pki"
	"github.com/eika123/ifrit/digestmaps"
	proto "github.com/eika123/ifrit/protobuf"
	"github.com/eika123/ifrit/reconcile"
	log "github.com/inconshreveable/log15"
)

var (
	errInvalidNeighbours  = errors.New("Neighbours are nil ?!")
	errPeerAlreadyExists  = errors.New("Peer id already exists in the full view")
	errAlreadyDeactivated = errors.New("Ring was already deactivated")
	errZeroDeactivate     = errors.New("No ring can be deactivated, maxbyz is 0")
	errNoNote             = errors.New("Note was nil.")
	errAccusedIsNil       = errors.New("Accused was nil.")
	errObsIsNil           = errors.New("Observer was nil")
	errWrongNote          = errors.New("Note does not belong to accused.")
)

func accusationRingKey(accused string, ringNum uint32) string {
	return fmt.Sprintf("%s:%d", accused, ringNum)
}

type View struct {
	viewMutex sync.RWMutex

	/// Keeps the historical view state -- this stores are never reoconciled //////////////////
	viewStore digestmaps.ReverseIndexStore[*Peer, digestmaps.DigestSymbol]
	/// Keeps the live view state -- this store is never reconciled.
	liveStore digestmaps.MutableReverseIndexStore[*Peer, digestmaps.DigestSymbol]
	//////////////////////////////////////////////////////////////////////////////////

	accusationStore reconcile.Store[*Accusation]
	noteStore       reconcile.Store[*Note]
	certStore       reconcile.Store[*pki.Certificate]

	activeAccusations digestmaps.VersionVectorMutable[string, *Accusation, digestmaps.DigestSymbol]

	activeNotes digestmaps.VersionVectorMutable[string, *Note, digestmaps.DigestSymbol]

	serviceDir *ServiceDirectory

	// maps Peer.Id to a timeout. Cannot use ReverseIndexStore because
	// timeout is not a boolean group
	timeoutMap   map[string]*timeout
	timeoutMutex sync.RWMutex

	rings *rings

	currGossipRing  uint32
	currMonitorRing uint32

	// max number of corrupt monitors this node can tolerate,
	// e.g. t in k=2t+1, where k is the number of rings,
	// so maxByz = floor((rings - 1)/2). See fireflies paper p.7.
	maxByz           uint32
	deactivatedRings uint32

	removalTimeout float64
	updateTimeout  time.Duration

	self *Peer

	cm connectionManager
	s  signer

	closer    io.Closer
	closeOnce sync.Once

	exitChan chan bool
}

type connectionManager interface {
	CloseConn(addr string)
}

// Should return a signature consisting of two components.
// For ecdsa (Elliptic Curve Digital Signature Algorithm) this is r and s.
// For ecdsa with elliptic curves using a generator G, a nonce k is chosen and a point (x, y) is generated as kG.
//
// Example for ECDSA:
// The value of r is the x-coordinate of (x, y) modulo n (where n is the order of the curve).
// The value of s binds the hash of the data to the nonce, the private key, the nonce and r.
// Together, (r, s) mathematically prove that whoever produced the signature possesses the corresponding private key for that message hash, without revealing the private key.
type signer interface {
	Sign([]byte) ([]byte, []byte, error)
}

// ViewStores supplies required pre-built reconcilable control stores and timeout settings for a View.
// All five store fields (Certs, Notes, Accusations, Services, ServiceAccs) must be non-nil.
type ViewStores struct {
	Certs          reconcile.Store[*pki.Certificate]
	Notes          reconcile.Store[*Note]
	Accusations    reconcile.Store[*Accusation]
	Services       reconcile.Store[*ServiceNote]
	ServiceAccs    reconcile.Store[*ServiceAccusation]
	Closer         io.Closer     // optional shared backing engine closer released by View.Close()
	RemovalTimeout time.Duration // defaults to 60s when <= 0
	UpdateInterval time.Duration // defaults to 10s when <= 0
}

// NewView initializes and returns a new View instance, configuring the local peer,
// multi-ring overlay topology, timeout settings, and signing an initial local note (epoch 1).
//
// Prerequisites / Expected Services:
//   - Requires initialized and valid certificate manager / certificates (cert).
//   - Requires a cryptoService / signer capable of signing protobuf Notes.
//   - Requires a connectionManager / commService to manage connection lifecycles.
//   - Requires non-nil ViewStores with all five control stores populated.
func NewView(numRings uint32, cert *x509.Certificate, cm connectionManager, s signer, vs *ViewStores) (*View, error) {
	if numRings == 0 || numRings > 32 {
		return nil, errInvalidRingNum
	}
	if vs == nil {
		return nil, errors.New("view stores are required")
	}
	if vs.Certs == nil {
		return nil, errors.New("cert store is required")
	}
	if vs.Notes == nil {
		return nil, errors.New("note store is required")
	}
	if vs.Accusations == nil {
		return nil, errors.New("accusation store is required")
	}

	var i, mask uint32

	// max tolerable corrupt nodes, i.e t in k=2t+1, where t is the max number of corrupt nodes.
	var maxByz uint32
	if numRings > 1 {
		maxByz = (numRings - 1) / 2
	}

	self, err := newPeer(cert, numRings)
	if err != nil {
		return nil, err
	}

	rings, err := createRings(self, numRings)
	if err != nil {
		return nil, err
	}

	removalTimeout := 60.0
	if vs != nil && vs.RemovalTimeout > 0 {
		removalTimeout = vs.RemovalTimeout.Seconds()
	}

	updateTimeout := 10 * time.Second
	if vs != nil && vs.UpdateInterval > 0 {
		updateTimeout = vs.UpdateInterval
	}

	peerHasher := func(p *Peer) digestmaps.DigestSymbol {
		h := fnv.New64a()
		h.Write([]byte(p.Id))
		return digestmaps.DigestSymbol(h.Sum64())
	}

	// historical peer records on this node -- this store is never reconciled
	viewStore, err := digestmaps.NewDigestSet(peerHasher)
	if err != nil {
		return nil, err
	}

	// never reconciled
	liveStore, err := digestmaps.NewMutableDigestSet(peerHasher)
	if err != nil {
		return nil, err
	}

	accusationStore := vs.Accusations
	noteStore := vs.Notes
	certStore := vs.Certs

	if cert != nil && len(cert.Raw) > 0 {
		if _, _, err := certStore.Insert(pki.CertificateFromX509(cert)); err != nil {
			return nil, fmt.Errorf("insert self certificate: %w", err)
		}
	}

	activeNotes := digestmaps.NewVersionVectorMutable(
		func(n *Note) string { return n.id },
		func(item digestmaps.VersionedItem[*Note]) digestmaps.DigestSymbol {
			return digestmaps.MustDefaultHasher[*Note]()(item.Item)
		},
	)

	activeAccusations := digestmaps.NewVersionVectorMutable(
		func(a *Accusation) string { return accusationRingKey(a.accused, a.ringNum) },
		func(item digestmaps.VersionedItem[*Accusation]) digestmaps.DigestSymbol {
			return digestmaps.MustDefaultHasher[*Accusation]()(item.Item)
		},
	)

	serviceDir, err := NewServiceDirectory(self, numRings, vs.Services, vs.ServiceAccs)
	if err != nil {
		return nil, err
	}

	v := &View{
		rings:             rings,
		viewStore:         viewStore,
		liveStore:         liveStore,
		accusationStore:   accusationStore,
		activeAccusations: activeAccusations,
		noteStore:         noteStore,
		activeNotes:       activeNotes,
		certStore:         certStore,
		serviceDir:        serviceDir,
		timeoutMap:        make(map[string]*timeout),
		maxByz:            maxByz,
		currGossipRing:    1,
		currMonitorRing:   1,
		self:              self,
		cm:                cm,
		closer:            vs.Closer,
		exitChan:          make(chan bool, 1),
		s:                 s,

		removalTimeout: removalTimeout,
		updateTimeout:  updateTimeout,
	}

	for i = 0; i < numRings; i++ {
		mask = setBit(mask, i)
	}

	// Preserve or monotonically advance our self note across restarts when noteStore is persistent.
	var highestSelfNote *Note
	if err := noteStore.ForEach(func(n *Note) error {
		if n != nil && n.id == self.Id {
			if highestSelfNote == nil || n.epoch > highestSelfNote.epoch {
				highestSelfNote = n
			}
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("scan persisted self notes: %w", err)
	}

	if highestSelfNote != nil && highestSelfNote.HasSignature() && validMask(highestSelfNote.mask, numRings, maxByz) == nil {
		v.deactivatedRings = numRings - uint32(bits.OnesCount32(highestSelfNote.mask))
		v.activeNotes.AddItem(digestmaps.VersionedItem[*Note]{
			Item:    highestSelfNote,
			Version: highestSelfNote.epoch,
		})
	} else {
		nextEpoch := uint64(1)
		if highestSelfNote != nil {
			nextEpoch = highestSelfNote.epoch + 1
		}
		localNote := &Note{
			epoch: nextEpoch,
			mask:  mask,
			id:    self.Id,
		}
		if err = v.signLocalNote(localNote); err != nil {
			return nil, err
		}
	}

	return v, nil
}

// Close releases any persistent storage engine attached via ViewStores.Closer.
// Call only after all background view, gossip, monitor, and gRPC goroutines have stopped.
func (v *View) Close() error {
	var closeErr error
	v.closeOnce.Do(func() {
		if v.closer != nil {
			closeErr = v.closer.Close()
		}
	})
	return closeErr
}

// Start begins the periodic timeout checking routine, which monitors accused peers
// and evicts them from the live view and rings when their suspicion timeout expires.
//
// Prerequisites / Expected Services:
//   - Typically spawned as a background goroutine during node startup (e.g. Node.Start).
//   - The connectionManager must be active to handle connection closures on evicted peers.
//   - Accusations must be continuously populated into View by gossip / failure detection services.
func (v *View) Start() {
	for {
		select {
		case <-v.exitChan:
			log.Info("Stopping view update")
			return
		case <-time.After(v.updateTimeout):
			v.checkTimeouts()
		}
	}
}

// Stop signals the timeout checker loop started in Start to terminate.
//
// Prerequisites / Expected Services:
//   - Called during node teardown (e.g. Node.Stop). Start must have been called, or exitChan will simply close.
func (v *View) Stop() {
	close(v.exitChan)
}

// NumRings returns the total number of rings configured in the view topology.
//
// Prerequisites / Expected Services:
//   - View must be initialized via NewView.
func (v *View) NumRings() uint32 {
	return v.rings.numRings
}

// Self returns the local node's Peer representation.
//
// Prerequisites / Expected Services:
//   - View must be initialized via NewView with valid local peer certificate and identity.
func (v *View) Self() *Peer {
	return v.self
}

// hashId computes the deterministic 64-bit digest for a peer ID string.
func (v *View) hashId(id string) digestmaps.DigestSymbol {
	h := fnv.New64a()
	h.Write([]byte(id))
	return digestmaps.DigestSymbol(h.Sum64())
}

// Peer returns the Peer with the given ID from the full view, or nil if not present.
func (v *View) Peer(id string) *Peer {
	p, found, err := v.viewStore.Contains(&Peer{Id: id})
	if err != nil {
		log.Error("viewStore.Contains failed", "id", id, "err", err)
		return nil
	}
	if found && p.Id == id {
		return p
	}
	return nil
}

// Full returns a slice of all known peers in the full view.
func (v *View) Full() []*Peer {
	peers, err := digestmaps.Collect(v.viewStore)
	if err != nil {
		log.Error("viewStore collect failed", "err", err)
		return nil
	}
	return peers
}

// Exists reports whether a peer with the specified ID exists in the full view.
func (v *View) Exists(id string) bool {
	return v.Peer(id) != nil
}

// Live returns a slice of all currently active/live peers.
//
// Prerequisites / Expected Services:
//   - Peers must have been inserted into the live view (e.g. initial contacts or validated gossip notes).
//   - Used by application services, failure detectors, or visualizers to query active cluster membership.
func (v *View) Live() []*Peer {
	peers, err := digestmaps.Collect(v.liveStore)
	if err != nil {
		log.Error("liveStore collect failed", "err", err)
		return nil
	}
	return peers
}

// AddFull registers a new peer in the full view map using their ID and certificate.
// Returns an error if the peer already exists or if peer initialization fails.
//
// Prerequisites / Expected Services:
//   - Certificate validation (CA validation, TLS verification) should be performed before calling.
//   - Called during gossip/state exchange when discovering previously unknown certificates.
func (v *View) AddFull(id string, cert *x509.Certificate) error {
	v.viewMutex.Lock()
	defer v.viewMutex.Unlock()

	existing, found, err := v.viewStore.Contains(&Peer{Id: id})
	if err != nil {
		return fmt.Errorf("check peer in full view: %w", err)
	}
	if found && existing.Id == id {
		log.Error("Tried to add peer twice to full view")
		return errPeerAlreadyExists
	}

	p, err := newPeer(cert, v.rings.numRings)
	if err != nil {
		log.Error(err.Error())
		return err
	}

	if v.certStore != nil && cert != nil && len(cert.Raw) > 0 {
		if _, _, err := v.certStore.Insert(pki.CertificateFromX509(cert)); err != nil {
			return fmt.Errorf("insert peer certificate: %w", err)
		}
	}
	if _, _, err := v.viewStore.Insert(p); err != nil {
		return fmt.Errorf("insert peer into full view: %w", err)
	}

	return nil
}

// Fingerprint returns the commutative XOR fingerprint of the view,
// combining the note store fingerprint and certificate store fingerprint (XOR).
// Panics if v, noteStore, or certStore is nil (i.e. View was not constructed via NewView).
func (v *View) Fingerprint() digestmaps.DigestSymbol {
	return v.noteStore.Fingerprint().XOR(v.certStore.Fingerprint())
}

// ServiceDirectory returns the Service Discovery Plane managed alongside this View.
func (v *View) ServiceDirectory() *ServiceDirectory {
	return v.serviceDir
}

// ServiceStore returns the Tier 1 reconcilable store for ServiceNotes.
func (v *View) ServiceStore() reconcile.Store[*ServiceNote] {
	if v.serviceDir == nil {
		return nil
	}
	return v.serviceDir.ServiceStore()
}

// ServiceAccusationStore returns the Tier 1 reconcilable store for ServiceAccusations.
func (v *View) ServiceAccusationStore() reconcile.Store[*ServiceAccusation] {
	if v.serviceDir == nil {
		return nil
	}
	return v.serviceDir.ServiceAccusationStore()
}

// ServiceFingerprint returns the combined XOR fingerprint of ServiceDirectory (ifrit/services ^ ifrit/service_accs).
func (v *View) ServiceFingerprint() digestmaps.DigestSymbol {
	if v.serviceDir == nil {
		return 0
	}
	return v.serviceDir.Fingerprint()
}

// NoteFingerprint returns the commutative XOR fingerprint of all peer notes in the view (including self).
// Panics if v or noteStore is nil (i.e. View was not constructed via NewView).
func (v *View) NoteFingerprint() digestmaps.DigestSymbol {
	return v.noteStore.Fingerprint()
}

// CertStore returns the underlying reconcilable store backing peer certificates.
func (v *View) CertStore() reconcile.Store[*pki.Certificate] {
	return v.certStore
}

// CertFingerprint returns the commutative XOR fingerprint of all peer certificates in the view (including self).
// Panics if v or certStore is nil (i.e. View was not constructed via NewView).
func (v *View) CertFingerprint() digestmaps.DigestSymbol {
	return v.certStore.Fingerprint()
}

// CertDigests returns the digests of all certificates currently in the cert store.
// Panics if v or certStore is nil (i.e. View was not constructed via NewView).
func (v *View) CertDigests() ([]digestmaps.DigestSymbol, error) {
	return v.certStore.DigestsCopy()
}

// CertByDigest retrieves a Certificate by its digest symbol from the cert store.
// Panics if v or certStore is nil (i.e. View was not constructed via NewView).
func (v *View) CertByDigest(d digestmaps.DigestSymbol) (*pki.Certificate, bool, error) {
	return v.certStore.GetByDigest(d)
}

// CertsByDigests retrieves multiple Certificates by their digests from the cert store in a single operation.
// Panics if v or certStore is nil (i.e. View was not constructed via NewView).
func (v *View) CertsByDigests(digests []digestmaps.DigestSymbol) ([]*pki.Certificate, bool, error) {
	return v.certStore.GetByDigests(digests)
}

// NoteStore returns the underlying reconcilable store backing peer notes.
func (v *View) NoteStore() reconcile.Store[*Note] {
	return v.noteStore
}

// NoteDigests returns the digests of all notes currently contributing to the view fingerprint.
// Panics if v or noteStore is nil (i.e. View was not constructed via NewView).
func (v *View) NoteDigests() ([]digestmaps.DigestSymbol, error) {
	return v.noteStore.DigestsCopy()
}

// NoteByDigest retrieves a Note by its digest symbol from the note store.
// Panics if v or noteStore is nil (i.e. View was not constructed via NewView).
func (v *View) NoteByDigest(d digestmaps.DigestSymbol) (*Note, bool, error) {
	return v.noteStore.GetByDigest(d)
}

// NotesByDigests retrieves multiple Notes by their digests from the note store in a single operation.
// Panics if v or noteStore is nil (i.e. View was not constructed via NewView).
func (v *View) NotesByDigests(digests []digestmaps.DigestSymbol) ([]*Note, bool, error) {
	return v.noteStore.GetByDigests(digests)
}

// HasNote checks if an active note with the given ID and an equal or newer epoch exists in the view.
func (v *View) HasNote(id string, epoch uint64) bool {
	if v.activeNotes == nil {
		return false
	}
	entry, found := v.activeNotes.GetOne(id)
	return found && entry.Version >= epoch
}

// Note returns the stored note matching (id, epoch), or nil if absent.
func (v *View) Note(id string, epoch uint64) *Note {
	if v.noteStore == nil {
		return nil
	}
	var matched *Note
	if err := v.noteStore.ForEach(func(n *Note) error {
		if n.id == id && n.epoch == epoch {
			matched = n
			return digestmaps.ErrStopIteration
		}
		return nil
	}); err != nil {
		log.Error("noteStore.ForEach failed", "id", id, "epoch", epoch, "err", err)
		return nil
	}
	return matched
}

// ActiveNote returns the latest active note for the specified peer ID.
func (v *View) ActiveNote(id string) (*Note, bool) {
	if v.activeNotes == nil {
		return nil, false
	}
	entry, found := v.activeNotes.GetOne(id)
	if !found {
		return nil, false
	}
	return entry.Item, true
}

// SelfNote returns the local node's current active note.
func (v *View) SelfNote() *Note {
	if v.self == nil {
		return nil
	}
	n, _ := v.ActiveNote(v.self.Id)
	return n
}

// ActiveNotes returns all currently active notes in the indirection layer.
func (v *View) ActiveNotes() []*Note {
	if v.activeNotes == nil {
		return nil
	}
	items := v.activeNotes.Elements()
	notes := make([]*Note, 0, len(items))
	for _, item := range items {
		notes = append(notes, item.Item)
	}
	return notes
}

// PromoteNote advances the active note for a peer in the version vector indirection layer
// and prunes active accusations that targeted older epochs.
// Returns true if the note advanced the peer's active epoch.
func (v *View) PromoteNote(n *Note) bool {
	if n == nil || v.activeNotes == nil {
		return false
	}
	_, advanced := v.activeNotes.AddItem(digestmaps.VersionedItem[*Note]{
		Item:    n,
		Version: n.epoch,
	})
	if advanced {
		v.pruneActiveAccusations(n.id, n.epoch)
	}
	return advanced
}

// PromoteAccusation records an active accusation in the version vector indirection layer.
// Returns true if the accusation was added or advanced the active accusation epoch for the ring.
func (v *View) PromoteAccusation(a *Accusation) bool {
	if a == nil || v.activeAccusations == nil {
		return false
	}
	if activeNote, ok := v.ActiveNote(a.accused); ok && a.epoch < activeNote.epoch {
		return false
	}
	_, advanced := v.activeAccusations.AddItem(digestmaps.VersionedItem[*Accusation]{
		Item:    a,
		Version: a.epoch,
	})
	return advanced
}

// ActiveNoteFingerprint returns the XOR fingerprint of the active notes version vector.
func (v *View) ActiveNoteFingerprint() digestmaps.DigestSymbol {
	if v.activeNotes == nil {
		return 0
	}
	return v.activeNotes.Fingerprint()
}

func (v *View) recordNote(n *Note) (digestmaps.DigestSymbol, bool, error) {
	if n == nil {
		return 0, false, nil
	}
	d, inserted, err := v.noteStore.Insert(n)
	if err != nil {
		return 0, false, fmt.Errorf("insert note: %w", err)
	}

	if v.activeNotes != nil {
		v.activeNotes.AddItem(digestmaps.VersionedItem[*Note]{
			Item:    n,
			Version: n.epoch,
		})
	}

	return d, inserted, nil
}

// NoteEpochs returns a copy of all recorded epochs for the given peer ID.
func (v *View) NoteEpochs(id string) []uint64 {
	if v.noteStore == nil {
		return nil
	}
	var epochs []uint64
	if err := v.noteStore.ForEach(func(n *Note) error {
		if n.id == id {
			epochs = append(epochs, n.epoch)
		}
		return nil
	}); err != nil {
		log.Error("noteStore.ForEach failed", "id", id, "err", err)
		return nil
	}
	return epochs
}

// RecordedEpochs returns a deep copy of the map of all peer IDs to their recorded note epochs.
func (v *View) RecordedEpochs() map[string][]uint64 {
	if v.noteStore == nil {
		return nil
	}
	result := make(map[string][]uint64)
	if err := v.noteStore.ForEach(func(n *Note) error {
		result[n.id] = append(result[n.id], n.epoch)
		return nil
	}); err != nil {
		log.Error("noteStore.ForEach failed", "err", err)
		return nil
	}
	return result
}

// AddNote records a verified note into both the view's active indirection layer and the grow-only Note store.
func (v *View) AddNote(p *Peer, mask uint32, epoch uint64, r, s []byte) (bool, error) {
	if p == nil {
		return false, errors.New("peer is nil")
	}
	n := &Note{
		id:    p.Id,
		mask:  mask,
		epoch: epoch,
		signature: &signature{
			r: r,
			s: s,
		},
	}
	if _, _, err := v.noteStore.Insert(n); err != nil {
		return false, fmt.Errorf("insert note: %w", err)
	}
	advanced := v.PromoteNote(n)
	return advanced, nil
}

// ViewStore returns the underlying ReverseIndexStore backing the full view.
func (v *View) ViewStore() digestmaps.ReverseIndexStore[*Peer, digestmaps.DigestSymbol] {
	return v.viewStore
}

// LiveStore returns the underlying MutableReverseIndexStore backing the live view.
func (v *View) LiveStore() digestmaps.MutableReverseIndexStore[*Peer, digestmaps.DigestSymbol] {
	return v.liveStore
}

// LiveSubsetOfView reports whether every peer in liveStore is also present in viewStore.
// This enforces the invariant that live members are always a subset of admitted members.
func (v *View) LiveSubsetOfView() bool {
	subset := true
	if err := v.liveStore.ForEach(func(p *Peer) error {
		if !v.Exists(p.Id) {
			subset = false
			return digestmaps.ErrStopIteration
		}
		return nil
	}); err != nil {
		log.Error("liveStore.ForEach failed", "err", err)
		return false
	}
	return subset
}

// MyNeighbours returns all distinct neighbours (predecessors and successors) across all active rings.
//
// Prerequisites / Expected Services:
//   - Used by gossip protocols and failure detectors to discover which nodes to monitor/probe.
func (v *View) MyNeighbours() []*Peer {
	v.viewMutex.RLock()
	defer v.viewMutex.RUnlock()

	return v.rings.allMyNeighbours()
}

// GossipPartners returns the ring neighbours for the current gossip ring and
// advances the gossip ring index round-robin for the next call.
//
// Prerequisites / Expected Services:
//   - Expected to be called by the periodic gossip loop (Node.gossipLoop) on each gossip round.
func (v *View) GossipPartners() []*Peer {
	v.viewMutex.Lock()
	defer v.viewMutex.Unlock()
	defer v.incrementGossipRing()

	return v.rings.myRingNeighbours(v.currGossipRing)
}

// MonitorTarget returns the successor peer to monitor on the current monitoring ring,
// along with the ring number, and advances the monitor ring index round-robin.
//
// Prerequisites / Expected Services:
//   - Expected to be called by the periodic failure detector / monitoring loop (Node.monitorLoop).
//   - The failure detector service (PingService / commService) will probe the returned peer.
func (v *View) MonitorTarget() (*Peer, uint32) {
	v.viewMutex.Lock()
	defer v.viewMutex.Unlock()

	ringNum := v.currMonitorRing
	defer v.incrementMonitorRing()

	return v.rings.myRingSuccessor(v.currMonitorRing), ringNum
}

// AddLive inserts a peer into the live store and places them into the ring structures,
// closing connections to any peers that are no longer direct ring neighbours.
//
// Prerequisites / Expected Services:
//   - Peer must have been validated (valid certificate and fresh signed Note) before adding to live view.
//   - connectionManager (commService) must be initialized to close connections to displaced ring neighbours.
func (v *View) AddLive(p *Peer) {
	v.viewMutex.Lock()

	existing, found, err := v.liveStore.Contains(p)
	if err != nil {
		v.viewMutex.Unlock()
		log.Error("liveStore.Contains failed", "addr", p.Addr, "err", err)
		return
	}
	if found && existing.Id == p.Id {
		v.viewMutex.Unlock()
		log.Error("Tried to add peer twice to live store", "addr", p.Addr)
		return
	}

	if _, _, err := v.liveStore.Insert(p); err != nil {
		v.viewMutex.Unlock()
		log.Error("liveStore.Insert failed", "addr", p.Addr, "err", err)
		return
	}

	old := v.rings.add(p)
	v.viewMutex.Unlock()

	if v.serviceDir != nil {
		v.serviceDir.OnPeerLive(p)
	}

	for _, addr := range old {
		v.cm.CloseConn(addr)
	}
}

// MyRingNeighbours returns the successor and predecessor peers for the local node on a specific ring.
//
// Prerequisites / Expected Services:
//   - Ring number must be in range [1, numRings].
//   - Used during accusation validation to verify monitoring relationships.
func (v *View) MyRingNeighbours(ringNum uint32) (*Peer, *Peer) {
	v.viewMutex.RLock()
	defer v.viewMutex.RUnlock()

	return v.rings.myRingSuccessor(ringNum), v.rings.myRingPredecessor(ringNum)
}

// RemoveLive removes a peer from the live store and ring structures, closing any active connection to them.
//
// Prerequisites / Expected Services:
//   - connectionManager (commService) must be initialized to close the open transport connection to the removed peer.
//   - Called when a suspicion timeout expires (Start / checkTimeouts) or on explicit eviction.
func (v *View) RemoveLive(p *Peer) {
	if p == nil {
		return
	}

	v.viewMutex.Lock()
	peer, ok, err := v.liveStore.Contains(p)
	if err != nil {
		v.viewMutex.Unlock()
		log.Error("liveStore.Contains failed", "err", err)
		return
	}
	if !ok || peer.Id != p.Id {
		v.viewMutex.Unlock()
		log.Debug("Tried to remove non-existing peer from live view.")
		return
	}

	if _, err := v.liveStore.Remove(peer); err != nil {
		v.viewMutex.Unlock()
		log.Error("liveStore.Remove failed", "addr", peer.Addr, "err", err)
		return
	}
	v.rings.remove(peer)
	v.viewMutex.Unlock()

	if v.serviceDir != nil {
		v.serviceDir.OnPeerDead(peer)
	}

	v.cm.CloseConn(peer.Addr)

	log.Debug("Removed livePeer", "addr", peer.Addr)
}

// RemoveLiveId removes a peer from the live store by their ID string.
func (v *View) RemoveLiveId(id string) {
	v.RemoveLive(&Peer{Id: id})
}

// StartTimer begins or updates a suspicion timeout timer for an accused peer based on a received accusation.
//
// Prerequisites / Expected Services:
//   - Accusation signature and observer predecessor relationship must be validated by the accusation handler beforehand.
//   - View.Start() background timeout checker must be running to eventually evict timed-out accused peers.
func (v *View) StartTimer(accused *Peer, n *Note, observer *Peer) error {
	v.timeoutMutex.Lock()
	defer v.timeoutMutex.Unlock()

	var newTimeout *timeout

	if accused == nil {
		return errAccusedIsNil
	}

	if n == nil {
		return errNoNote
	}

	if observer == nil {
		return errObsIsNil
	}

	if n.id != accused.Id {
		return errWrongNote
	}

	if t, ok := v.timeoutMap[accused.Id]; ok {
		if t.lastNote.epoch < n.epoch {
			newTimeout = &timeout{
				observer:  observer,
				timeStamp: t.timeStamp,
				lastNote:  n,
				accused:   accused,
			}
		} else {
			return nil
		}
	} else {
		newTimeout = &timeout{
			observer:  observer,
			timeStamp: time.Now(),
			lastNote:  n,
			accused:   accused,
		}
	}

	v.timeoutMap[accused.Id] = newTimeout

	log.Debug("Started timer", "addr", accused.Addr)

	return nil
}

// HasTimer checks whether an active suspicion timer exists for the given peer.
//
// Prerequisites / Expected Services:
//   - Used during gossip and note evaluation to check if an accused peer currently has a pending timeout.
func (v *View) HasTimer(p *Peer) bool {
	if p == nil {
		return false
	}
	v.timeoutMutex.RLock()
	defer v.timeoutMutex.RUnlock()

	_, ok := v.timeoutMap[p.Id]
	return ok
}

// HasTimerId checks whether an active suspicion timer exists for the given peer ID string.
func (v *View) HasTimerId(id string) bool {
	return v.HasTimer(&Peer{Id: id})
}

// DeleteTimeout removes the active suspicion timer for the specified peer.
//
// Prerequisites / Expected Services:
//   - Called when a valid rebuttal Note is received or when a peer is evicted after timeout expiration.
func (v *View) DeleteTimeout(p *Peer) {
	if p == nil {
		return
	}
	v.timeoutMutex.Lock()
	defer v.timeoutMutex.Unlock()

	delete(v.timeoutMap, p.Id)
}

// DeleteTimeoutId removes the active suspicion timer for the specified peer ID string.
func (v *View) DeleteTimeoutId(id string) {
	v.DeleteTimeout(&Peer{Id: id})
}

func (v *View) allTimeouts() []*timeout {
	v.timeoutMutex.RLock()
	defer v.timeoutMutex.RUnlock()

	ret := make([]*timeout, 0, len(v.timeoutMap))

	for _, t := range v.timeoutMap {
		ret = append(ret, t)
	}

	return ret
}

func (v *View) checkTimeouts() {
	timeouts := v.allTimeouts()
	if numTimeouts := len(timeouts); numTimeouts > 0 {
		log.Debug("Have timeouts", "amount", numTimeouts)
	}

	for _, t := range timeouts {
		if time.Since(t.timeStamp).Seconds() > v.removalTimeout {
			log.Debug("Timeout expired, removing from live", "addr", t.accused.Addr)
			v.RemoveLive(t.accused)
			v.DeleteTimeout(t.accused)
		}
	}

	if v.serviceDir != nil {
		v.serviceDir.CheckTimeouts(time.Now(), v.removalTimeout)
	}
}

// ShouldRebuttal verifies if an accusation against the local node targets the current or a newer epoch.
// If valid (epoch >= local epoch), it advances the node's epoch beyond the accusation (epoch + 1),
// deactivates the accused ring if allowed, signs a new Note, and returns true.
//
// Prerequisites / Expected Services:
//   - The cryptoService / signer must be active to sign the newly created rebuttal Note.
//   - Invoked by accusation handling logic when an incoming accusation targets the local node.
//   - If true is returned, the caller is expected to trigger an immediate rebuttal broadcast via the protocol service.
func (v *View) ShouldRebuttal(epoch uint64, ringNum uint32) bool {
	currNote := v.SelfNote()
	if currNote == nil {
		return false
	}

	if epoch >= currNote.epoch {
		newMask := currNote.mask

		mask, err := v.deactivateRing(ringNum)
		if err != nil {
			log.Error(err.Error())
		} else {
			newMask = mask
		}

		newNote := &Note{
			id:    v.self.Id,
			epoch: epoch + 1,
			mask:  newMask,
		}

		err = v.signLocalNote(newNote)
		if err != nil {
			log.Error(err.Error())
		}

		v.pruneActiveAccusations(v.self.Id, newNote.epoch)
		return true
	}
	return false
}

// IsRebuttal reports whether note is a strictly newer note for peer that
// supersedes at least one active accusation against peer in this view.
func (v *View) IsRebuttal(peer *Peer, note *Note) bool {
	if peer == nil || note == nil {
		return false
	}
	if v.HasNote(peer.Id, note.Epoch()) {
		return false
	}
	for _, acc := range v.ActiveAccusationsForPeer(peer) {
		if note.Epoch() > acc.Epoch() {
			return true
		}
	}
	return false
}

// ShouldBeNeighbour reports whether a peer with the given ID should be a direct neighbour of the local node on any ring.
//
// Prerequisites / Expected Services:
//   - Used by incoming gossip RPC handlers (e.g. Spread) to verify whether incoming gossip from a sender should be accepted and merged.
func (v *View) ShouldBeNeighbour(id string) bool {
	v.viewMutex.RLock()
	defer v.viewMutex.RUnlock()

	return v.rings.shouldBeMyNeighbour(id)
}

// FindNeighbours returns all neighbours of the given peer ID across all rings.
//
// Prerequisites / Expected Services:
//   - Used during peer placement checks and diagnostic/visualizer services.
func (v *View) FindNeighbours(id string) []*Peer {
	v.viewMutex.RLock()
	defer v.viewMutex.RUnlock()

	return v.rings.findNeighbours(id)
}

// ValidAccuser checks whether the accuser peer is the valid predecessor of the accused peer on the specified ring.
//
// Prerequisites / Expected Services:
//   - Used by accusation validation handlers (Node.evalAccusation) to verify accusation legitimacy before accepting.
func (v *View) ValidAccuser(accused, accuser *Peer, ringNum uint32) bool {
	v.viewMutex.RLock()
	defer v.viewMutex.RUnlock()

	return v.rings.isPredecessor(accused, accuser, ringNum)
}

// IsAlive checks whether a peer with the given ID or peer object currently exists in the live store.
// Performs a collision check comparing the stored peer's ID with the provided peer's ID.
func (v *View) IsAlive(peer *Peer) bool {
	if peer == nil {
		return false
	}
	p, found, err := v.liveStore.Contains(peer)
	if err != nil {
		log.Error("liveStore.Contains failed", "id", peer.Id, "err", err)
		return false
	}
	return found && p.Id == peer.Id
}

// IsAliveId checks whether a peer with the given ID string currently exists in the live store.
func (v *View) IsAliveId(id string) bool {
	return v.IsAlive(&Peer{Id: id})
}

func (v *View) incrementGossipRing() {
	v.currGossipRing = ((v.currGossipRing + 1) % (v.rings.numRings + 1))
	if v.currGossipRing == 0 {
		v.currGossipRing = 1
	}
}

func (v *View) incrementMonitorRing() {
	v.currMonitorRing = ((v.currMonitorRing + 1) % (v.rings.numRings + 1))
	if v.currMonitorRing == 0 {
		v.currMonitorRing = 1
	}
}

func (v *View) selfNote() *proto.Note {
	if n := v.SelfNote(); n != nil {
		return n.ToPbMsg()
	}
	return nil
}

// ValidMask checks whether a ring bitmask does not deactivate more rings than allowed by Byzantine fault tolerance limits.
//
// Prerequisites / Expected Services:
//   - Used by note evaluation handlers (Node.evalNote) when receiving gossip to validate peer note masks against Byzantine thresholds.
func (v *View) ValidMask(mask uint32) bool {
	err := validMask(mask, v.rings.numRings, v.maxByz)
	if err != nil {
		log.Error(err.Error())
		return false
	}

	return true
}

func (v *View) deactivateRing(ringNumber uint32) (uint32, error) {
	var idx uint32

	if v.maxByz == 0 {
		return 0, errZeroDeactivate
	}

	ringIdx := ringNumber - 1

	maxIdx := v.rings.numRings - 1

	// removed dead condition: || ringNumber < 0
	if ringIdx > maxIdx {
		return 0, errNonExistingRing
	}

	currNote := v.SelfNote()
	if currNote == nil {
		return 0, errNoNote
	}
	currMask := currNote.mask
	if active := hasBit(currMask, ringIdx); !active {
		return 0, errAlreadyDeactivated
	}

	if v.deactivatedRings == v.maxByz {
		for idx = 0; idx <= maxIdx; idx++ {
			if idx != ringIdx && !hasBit(currMask, idx) {
				break
			}
		}
		currMask = setBit(currMask, idx)
	} else {
		v.deactivatedRings++
	}

	return clearBit(currMask, ringIdx), nil
}

func (v *View) signLocalNote(n *Note) error {
	bytes, err := n.UnsignedBytes()
	if err != nil {
		return err
	}

	r, s, err := v.s.Sign(bytes)
	if err != nil {
		return err
	}

	n.signature = &signature{
		r: r,
		s: s,
	}

	if _, _, err := v.recordNote(n); err != nil {
		return err
	}

	return nil
}

func validMask(mask, numRings, maxByz uint32) error {
	if numRings == 0 || numRings > 32 || (numRings < 32 && (mask>>numRings) != 0) {
		return errInvalidMaskLength
	}

	active := bits.OnesCount32(mask)
	disabled := int(numRings) - active

	if disabled > int(maxByz) {
		return errTooManyDeactivatedRings
	}

	return nil
}

func setBit(n uint32, pos uint32) uint32 {
	n |= (1 << pos)
	return n
}

func clearBit(n uint32, pos uint32) uint32 {
	mask := uint32(^(1 << pos))
	n &= mask
	return n
}

func hasBit(n uint32, pos uint32) bool {
	val := n & (1 << pos)
	return (val > 0)
}

// AccusationStore returns the underlying ReverseIndexStore for accusations.
func (v *View) AccusationStore() reconcile.Store[*Accusation] {
	return v.accusationStore
}

// AccusationFingerprint returns the XOR fingerprint representing the entire accusation set.
func (v *View) AccusationFingerprint() digestmaps.DigestSymbol {
	return v.accusationStore.Fingerprint()
}

// Accusations returns all accusations currently stored in the view.
func (v *View) Accusations() []*Accusation {
	accs, err := digestmaps.Collect(v.accusationStore)
	if err != nil {
		log.Error("accusationStore collect failed", "err", err)
		return nil
	}
	return accs
}

// HasAccusation checks if an exact accusation exists matching (accused, accuser, ringNum, epoch).
func (v *View) HasAccusation(accused, accuser string, ringNum uint32, epoch uint64) bool {
	dummy := &Accusation{
		accused: accused,
		accuser: accuser,
		ringNum: ringNum,
		epoch:   epoch,
	}
	stored, ok, err := v.accusationStore.Contains(dummy)
	if err != nil {
		log.Error("accusationStore.Contains failed", "err", err)
		return false
	}
	return ok && stored.Equal(accused, accuser, ringNum, epoch)
}

// HasActiveAccusation checks if an active accusation exists for accused on ringNum with version >= epoch.
func (v *View) HasActiveAccusation(accused string, ringNum uint32, epoch uint64) bool {
	if v.activeAccusations == nil {
		return false
	}
	key := accusationRingKey(accused, ringNum)
	entry, found := v.activeAccusations.GetOne(key)
	return found && entry.Version >= epoch
}

// Accusation returns the stored accusation matching (accused, accuser, ringNum, epoch), or nil if absent.
func (v *View) Accusation(accused, accuser string, ringNum uint32, epoch uint64) *Accusation {
	dummy := &Accusation{
		accused: accused,
		accuser: accuser,
		ringNum: ringNum,
		epoch:   epoch,
	}
	stored, ok, err := v.accusationStore.Contains(dummy)
	if err != nil {
		log.Error("accusationStore.Contains failed", "err", err)
		return nil
	}
	if ok && stored.Equal(accused, accuser, ringNum, epoch) {
		return stored
	}
	return nil
}

func (v *View) pruneActiveAccusations(accusedId string, rebuttalEpoch uint64) {
	if v.activeAccusations == nil {
		return
	}

	for r := uint32(1); r <= v.rings.numRings; r++ {
		key := accusationRingKey(accusedId, r)
		if entry, found := v.activeAccusations.GetOne(key); found && entry.Version < rebuttalEpoch {
			v.activeAccusations.Remove(key)
		}
	}
}

// AccusationsForPeer returns all accusations (historic and active) against the given accused peer ID.
func (v *View) AccusationsForPeer(accusedId string) []*Accusation {
	var accs []*Accusation
	if err := v.accusationStore.ForEach(func(a *Accusation) error {
		if a.accused == accusedId {
			accs = append(accs, a)
		}
		return nil
	}); err != nil {
		log.Error("accusationStore.ForEach failed", "accused", accusedId, "err", err)
		return nil
	}
	return accs
}

// ActiveAccusationsForPeer returns accusations against peer p whose epoch is greater than or equal
// to the peer's current note epoch (i.e. not superseded by a rebuttal note).
func (v *View) ActiveAccusationsForPeer(p *Peer) []*Accusation {
	if p == nil || v.activeAccusations == nil {
		return nil
	}

	note, hasNote := v.ActiveNote(p.Id)
	var accs []*Accusation
	for r := uint32(1); r <= v.rings.numRings; r++ {
		key := accusationRingKey(p.Id, r)
		if entry, found := v.activeAccusations.GetOne(key); found {
			if hasNote && note != nil && entry.Version < note.epoch {
				continue
			}
			accs = append(accs, entry.Item)
		}
	}
	return accs
}

// IsAccused returns true if peer p has at least one active accusation whose epoch is >= current note epoch.
func (v *View) IsAccused(p *Peer) bool {
	if p == nil || v.activeAccusations == nil {
		return false
	}

	note, hasNote := v.ActiveNote(p.Id)
	for r := uint32(1); r <= v.rings.numRings; r++ {
		key := accusationRingKey(p.Id, r)
		if entry, found := v.activeAccusations.GetOne(key); found {
			if !hasNote || note == nil || entry.Version >= note.epoch {
				return true
			}
		}
	}
	return false
}

// RingAccusation returns the most recent active accusation against accusedId on ring ringNum.
func (v *View) RingAccusation(accusedId string, ringNum uint32) *Accusation {
	if v.activeAccusations == nil {
		return nil
	}

	key := accusationRingKey(accusedId, ringNum)
	entry, found := v.activeAccusations.GetOne(key)
	if !found {
		return nil
	}

	if activeNote, ok := v.ActiveNote(accusedId); ok && entry.Version < activeNote.epoch {
		return nil
	}

	return entry.Item
}

// ActiveAccusationFingerprint returns the XOR fingerprint of the active accusations version vector.
func (v *View) ActiveAccusationFingerprint() digestmaps.DigestSymbol {
	if v.activeAccusations == nil {
		return 0
	}
	return v.activeAccusations.Fingerprint()
}

// CreateAccusation creates and signs a new accusation targeting an accused peer and note on ringNum,
// inserting it into the grow-only accusationStore.
func (v *View) CreateAccusation(accused *Peer, accusedNote *Note, ringNum uint32, sign signer) error {
	if accused == nil || accusedNote == nil {
		return errAccusedIsNil
	}
	if ringNum == 0 || ringNum > v.rings.numRings {
		return errInvalidRing
	}

	if v.HasAccusation(accused.Id, v.self.Id, ringNum, accusedNote.epoch) {
		return ErrAccAlreadyExists
	}

	acc := &Accusation{
		accused: accused.Id,
		accuser: v.self.Id,
		epoch:   accusedNote.epoch,
		ringNum: ringNum,
	}

	b, err := acc.UnsignedBytes()
	if err != nil {
		return err
	}

	r, s, err := sign.Sign(b)
	if err != nil {
		return err
	}

	acc.signature = &signature{
		r: r,
		s: s,
	}

	if _, _, err := v.accusationStore.Insert(acc); err != nil {
		return fmt.Errorf("insert accusation: %w", err)
	}
	v.PromoteAccusation(acc)
	log.Debug("Added accusation to view", "accused", accused.Addr, "ring", acc.ringNum, "epoch", acc.epoch)
	return nil
}

func (v *View) AddAccusation(accused, accuser string, epoch uint64, ringNum uint32, r, s []byte) error {
	if ringNum == 0 || ringNum > v.rings.numRings {
		return errInvalidRing
	}
	if r == nil || s == nil {
		return errAccuserSign
	}
	if accused == "" {
		return errAccusedId
	}
	if accuser == "" {
		return errAccuserId
	}

	a := &Accusation{
		accused: accused,
		accuser: accuser,
		epoch:   epoch,
		ringNum: ringNum,
		signature: &signature{
			r: r,
			s: s,
		},
	}

	if _, _, err := v.accusationStore.Insert(a); err != nil {
		return fmt.Errorf("insert accusation: %w", err)
	}
	v.PromoteAccusation(a)
	log.Debug("Added accusation to view", "accused", accused, "accuser", accuser, "ring", ringNum, "epoch", epoch)
	return nil
}

/*

########## METHODS ONLY USED FOR TESTING BELOW THIS LINE ##########

*/

// ONLY for testing
func (v *View) RemoveTestFull(id string) error {
	v.viewMutex.Lock()
	defer v.viewMutex.Unlock()

	p, ok, err := v.viewStore.Contains(&Peer{Id: id})
	if err != nil {
		return err
	}
	if ok && p.Id == id {
		if _, err := mustMutableStore("viewStore", v.viewStore).Remove(p); err != nil {
			return err
		}
		if p.cert != nil && len(p.cert.Raw) > 0 {
			if _, err := mustMutableStore("certStore", v.certStore).Remove(pki.CertificateFromX509(p.cert)); err != nil {
				return err
			}
		}
		if v.activeNotes != nil {
			v.activeNotes.Remove(id)
		}
		mutableNotes := mustMutableStore("noteStore", v.noteStore)
		notes, err := digestmaps.Collect(v.noteStore)
		if err != nil {
			return err
		}
		for _, n := range notes {
			if n.id == id {
				if _, err := mutableNotes.Remove(n); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// ONLY for testing
func (v *View) ClearTestNote(p *Peer) {
	if p == nil {
		return
	}
	if v.activeNotes != nil {
		v.activeNotes.Remove(p.Id)
	}
	if v.noteStore != nil {
		mutableNotes := mustMutableStore("noteStore", v.noteStore)
		notes, err := digestmaps.Collect(v.noteStore)
		if err != nil {
			log.Error("ClearTestNote collect failed", "err", err)
			return
		}
		for _, n := range notes {
			if n.id == p.Id {
				if _, err := mutableNotes.Remove(n); err != nil {
					log.Error("ClearTestNote remove failed", "err", err)
				}
			}
		}
	}
}

func mustMutableStore[T any, S digestmaps.Symbol[S]](name string, store digestmaps.ReverseIndexStore[T, S]) digestmaps.MutableReverseIndexStore[T, S] {
	m, ok := store.(digestmaps.MutableReverseIndexStore[T, S])
	if !ok {
		panic(fmt.Sprintf("%s does not implement MutableReverseIndexStore", name))
	}
	return m
}
