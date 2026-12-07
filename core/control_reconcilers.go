package core

import (
	"context"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/eika123/ifrit/core/discovery"
	"github.com/eika123/ifrit/digestmaps"
	"github.com/eika123/ifrit/digestmaps/pebblekv"
	pb "github.com/eika123/ifrit/protobuf"
	"github.com/eika123/ifrit/reconcile"
	"github.com/eika123/ifrit/reconcile/naive"
	"github.com/eika123/ifrit/reconcile/ratelessIBLT"
	"github.com/golang/protobuf/proto"
	log "github.com/inconshreveable/log15"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	storeIDCerts       = "ifrit/certs"
	storeIDNotes       = "ifrit/notes"
	storeIDAccs        = "ifrit/accs"
	storeIDServices    = "ifrit/services"
	storeIDServiceAccs = "ifrit/service_accs"
	storeIDData        = "ifrit/data"
	serviceStorePrefix = "service/"
)

// ControlReconcilerHooks defines injectable validation and application hooks for
// control store reconciliation.
type ControlReconcilerHooks struct {
	CertDetector reconcile.TamperDetector[*discovery.Certificate]
	CertApplier  reconcile.ItemApplier[*discovery.Certificate]

	NoteDetector reconcile.TamperDetector[*discovery.Note]
	NoteApplier  reconcile.ItemApplier[*discovery.Note]

	AccDetector reconcile.TamperDetector[*discovery.Accusation]
	AccApplier  reconcile.ItemApplier[*discovery.Accusation]

	ServiceDetector reconcile.TamperDetector[*discovery.ServiceNote]
	ServiceApplier  reconcile.ItemApplier[*discovery.ServiceNote]

	ServiceAccDetector reconcile.TamperDetector[*discovery.ServiceAccusation]
	ServiceAccApplier  reconcile.ItemApplier[*discovery.ServiceAccusation]
}

// --- Protobuf ItemCodecs for control items ---

type certCodec struct{}

func (certCodec) Encode(c *discovery.Certificate) ([]byte, error) {
	if c == nil {
		return nil, errors.New("cannot encode nil certificate")
	}
	return proto.Marshal(c.ToPbMsg())
}

func (certCodec) Decode(data []byte) (*discovery.Certificate, error) {
	var msg pb.Certificate
	if err := proto.Unmarshal(data, &msg); err != nil {
		return nil, err
	}
	return discovery.CertificateFromPb(&msg), nil
}

type noteCodec struct{}

func (noteCodec) Encode(n *discovery.Note) ([]byte, error) {
	if n == nil {
		return nil, errors.New("cannot encode nil note")
	}
	return proto.Marshal(n.ToPbMsg())
}

func (noteCodec) Decode(data []byte) (*discovery.Note, error) {
	var msg pb.Note
	if err := proto.Unmarshal(data, &msg); err != nil {
		return nil, err
	}
	return discovery.NoteFromPb(&msg), nil
}

type accusationCodec struct{}

func (accusationCodec) Encode(a *discovery.Accusation) ([]byte, error) {
	if a == nil {
		return nil, errors.New("cannot encode nil accusation")
	}
	return proto.Marshal(a.ToPbMsg())
}

func (accusationCodec) Decode(data []byte) (*discovery.Accusation, error) {
	var msg pb.Accusation
	if err := proto.Unmarshal(data, &msg); err != nil {
		return nil, err
	}
	return discovery.AccusationFromPb(&msg), nil
}

type serviceNoteCodec struct{}

func (serviceNoteCodec) Encode(n *discovery.ServiceNote) ([]byte, error) {
	if n == nil {
		return nil, discovery.ErrNilServiceNote
	}
	return n.MarshalBinary()
}

func (serviceNoteCodec) Decode(data []byte) (*discovery.ServiceNote, error) {
	return discovery.UnmarshalServiceNote(data)
}

type serviceAccusationCodec struct{}

func (serviceAccusationCodec) Encode(a *discovery.ServiceAccusation) ([]byte, error) {
	if a == nil {
		return nil, discovery.ErrNilServiceAccusation
	}
	return a.MarshalBinary()
}

func (serviceAccusationCodec) Decode(data []byte) (*discovery.ServiceAccusation, error) {
	return discovery.UnmarshalServiceAccusation(data)
}

// SyncConfig defines streaming transfer limits and timeouts.
type SyncConfig struct {
	MaxItemBytes int64         // Maximum byte size of a single item (default 64 MB; <= 0 disables limit)
	Timeout      time.Duration // Timeout for a reconciliation session (default 30s)
}

// DefaultSyncConfig returns standard reconciliation streaming parameters.
func DefaultSyncConfig() SyncConfig {
	return SyncConfig{
		MaxItemBytes: 1024 * 1024 * 64,
		Timeout:      30 * time.Second,
	}
}

// SyncConfig returns the node's active streaming configuration.
func (n *Node) SyncConfig() SyncConfig {
	return n.syncConfig
}

func isNaiveStrategy(strategy string) bool {
	s := strings.ToLower(strings.TrimSpace(strategy))
	return s == "naive" || s == naive.ProtocolName
}

func wrapControlStore[T any](
	base digestmaps.ReverseIndexStore[T, digestmaps.DigestSymbol],
	useNaive bool,
) (reconcile.Store[T], error) {
	if useNaive {
		return naive.WrapStore(base), nil
	}
	return ratelessIBLT.WrapStore(base)
}

func newControlViewStores(cfg Options) (*discovery.ViewStores, error) {
	useNaive := isNaiveStrategy(cfg.ReconciliationStrategy)

	if cfg.ControlStoreDir != "" {
		syncMode, err := digestmaps.ParseSyncMode(cfg.ControlStoreSyncMode, digestmaps.SyncAlways)
		if err != nil {
			return nil, fmt.Errorf("control store sync mode: %w", err)
		}
		factory := cfg.ControlEngineFactory
		if factory == nil {
			factory = pebblekv.OpenDir
		}
		eng, err := factory(cfg.ControlStoreDir, pebblekv.DefaultValueSeparationMinSize)
		if err != nil {
			return nil, fmt.Errorf("open control kv engine %q: %w", cfg.ControlStoreDir, err)
		}
		closeOnErr := func() {
			if closeErr := eng.Close(); closeErr != nil {
				log.Warn("failed to close control kv engine during rollback", "err", closeErr)
			}
		}

		certsKV, err := digestmaps.NewPersistentStore(digestmaps.PersistentStoreConfig[*discovery.Certificate]{
			Engine:             eng,
			Namespace:          "certs",
			Hasher:             digestmaps.MustDefaultHasher[*discovery.Certificate](),
			Codec:              certCodec{},
			SyncMode:           syncMode,
			CloseEngineOnClose: false,
		})
		if err != nil {
			closeOnErr()
			return nil, fmt.Errorf("open certs persistent store: %w", err)
		}
		notesKV, err := digestmaps.NewPersistentStore(digestmaps.PersistentStoreConfig[*discovery.Note]{
			Engine:             eng,
			Namespace:          "notes",
			Hasher:             digestmaps.MustDefaultHasher[*discovery.Note](),
			Codec:              noteCodec{},
			SyncMode:           syncMode,
			CloseEngineOnClose: false,
		})
		if err != nil {
			closeOnErr()
			return nil, fmt.Errorf("open notes persistent store: %w", err)
		}
		accsKV, err := digestmaps.NewPersistentStore(digestmaps.PersistentStoreConfig[*discovery.Accusation]{
			Engine:             eng,
			Namespace:          "accs",
			Hasher:             digestmaps.MustDefaultHasher[*discovery.Accusation](),
			Codec:              accusationCodec{},
			SyncMode:           syncMode,
			CloseEngineOnClose: false,
		})
		if err != nil {
			closeOnErr()
			return nil, fmt.Errorf("open accusations persistent store: %w", err)
		}
		servicesKV, err := digestmaps.NewPersistentStore(digestmaps.PersistentStoreConfig[*discovery.ServiceNote]{
			Engine:             eng,
			Namespace:          "services",
			Hasher:             digestmaps.MustDefaultHasher[*discovery.ServiceNote](),
			Codec:              serviceNoteCodec{},
			SyncMode:           syncMode,
			CloseEngineOnClose: false,
		})
		if err != nil {
			closeOnErr()
			return nil, fmt.Errorf("open services persistent store: %w", err)
		}
		serviceAccsKV, err := digestmaps.NewPersistentStore(digestmaps.PersistentStoreConfig[*discovery.ServiceAccusation]{
			Engine:             eng,
			Namespace:          "service_accs",
			Hasher:             digestmaps.MustDefaultHasher[*discovery.ServiceAccusation](),
			Codec:              serviceAccusationCodec{},
			SyncMode:           syncMode,
			CloseEngineOnClose: false,
		})
		if err != nil {
			closeOnErr()
			return nil, fmt.Errorf("open service accusations persistent store: %w", err)
		}

		certs, err := wrapControlStore[*discovery.Certificate](certsKV, useNaive)
		if err != nil {
			closeOnErr()
			return nil, err
		}
		notes, err := wrapControlStore[*discovery.Note](notesKV, useNaive)
		if err != nil {
			closeOnErr()
			return nil, err
		}
		accs, err := wrapControlStore[*discovery.Accusation](accsKV, useNaive)
		if err != nil {
			closeOnErr()
			return nil, err
		}
		services, err := wrapControlStore[*discovery.ServiceNote](servicesKV, useNaive)
		if err != nil {
			closeOnErr()
			return nil, err
		}
		serviceAccs, err := wrapControlStore[*discovery.ServiceAccusation](serviceAccsKV, useNaive)
		if err != nil {
			closeOnErr()
			return nil, err
		}

		return &discovery.ViewStores{
			Certs:       certs,
			Notes:       notes,
			Accusations: accs,
			Services:    services,
			ServiceAccs: serviceAccs,
			Closer:      eng,
		}, nil
	}

	if useNaive {
		certs, err := naive.NewReconcilableStore(digestmaps.MustDefaultHasher[*discovery.Certificate]())
		if err != nil {
			return nil, err
		}
		notes, err := naive.NewReconcilableStore(digestmaps.MustDefaultHasher[*discovery.Note]())
		if err != nil {
			return nil, err
		}
		accs, err := naive.NewReconcilableStore(digestmaps.MustDefaultHasher[*discovery.Accusation]())
		if err != nil {
			return nil, err
		}
		services, err := naive.NewReconcilableStore(digestmaps.MustDefaultHasher[*discovery.ServiceNote]())
		if err != nil {
			return nil, err
		}
		serviceAccs, err := naive.NewReconcilableStore(digestmaps.MustDefaultHasher[*discovery.ServiceAccusation]())
		if err != nil {
			return nil, err
		}
		return &discovery.ViewStores{
			Certs:       certs,
			Notes:       notes,
			Accusations: accs,
			Services:    services,
			ServiceAccs: serviceAccs,
		}, nil
	}

	certs, err := ratelessIBLT.NewReconcilableStore(digestmaps.MustDefaultHasher[*discovery.Certificate]())
	if err != nil {
		return nil, err
	}
	notes, err := ratelessIBLT.NewReconcilableStore(digestmaps.MustDefaultHasher[*discovery.Note]())
	if err != nil {
		return nil, err
	}
	accs, err := ratelessIBLT.NewReconcilableStore(digestmaps.MustDefaultHasher[*discovery.Accusation]())
	if err != nil {
		return nil, err
	}
	services, err := ratelessIBLT.NewReconcilableStore(digestmaps.MustDefaultHasher[*discovery.ServiceNote]())
	if err != nil {
		return nil, err
	}
	serviceAccs, err := ratelessIBLT.NewReconcilableStore(digestmaps.MustDefaultHasher[*discovery.ServiceAccusation]())
	if err != nil {
		return nil, err
	}
	return &discovery.ViewStores{
		Certs:       certs,
		Notes:       notes,
		Accusations: accs,
		Services:    services,
		ServiceAccs: serviceAccs,
	}, nil
}

func (n *Node) inboundStreamGuard() reconcile.StreamGuard {
	return func(ctx context.Context, next func() error) error {
		if n == nil || n.peerGate == nil {
			return next()
		}
		cert, err := n.validateCtx(ctx)
		if err != nil {
			// Unauthenticated caller: let inner PeerAuthenticator handle error/telemetry.
			return next()
		}
		remoteID := string(cert.SubjectKeyId)
		if n.view == nil || n.view.Peer(remoteID) == nil {
			// Unrecognized peer (e.g. cold bootstrap before admission): let inner PeerAuthenticator handle PermissionDenied.
			return next()
		}
		selfID := ""
		if n.self != nil {
			selfID = n.self.Id
		}
		if err := n.peerGate.TryAquireInbound(selfID, remoteID); err != nil {
			return status.Errorf(codes.Aborted, "reconciliation session busy: %v", err)
		}
		defer n.peerGate.ReleaseInbound(remoteID)
		return next()
	}
}

func (n *Node) initControlReconcilers(hooks ControlReconcilerHooks) error {
	ribltNeg := ratelessIBLT.NewNegotiator()
	naiveNeg := naive.NewNegotiator()
	reg, err := reconcile.NewRegistry(ribltNeg, naiveNeg)
	if err != nil {
		return err
	}
	n.reconcileRegistry = reg
	if isNaiveStrategy(n.reconciliationStrategy) {
		n.defaultNegotiator = naiveNeg
	} else {
		n.defaultNegotiator = ribltNeg
	}
	n.reconcileMux = reconcile.NewMux(n.inboundStreamGuard())
	if err := n.rebuildControlReconcilers(hooks); err != nil {
		return err
	}
	n.reconcileMux.Register(n.comm)
	return nil
}

func (n *Node) reconcilerConnProvider() reconcile.ConnProvider {
	return func(_ context.Context, addr string) (grpc.ClientConnInterface, error) {
		return n.comm.ClientConn(addr)
	}
}

func (n *Node) reconcilerPeerAuth() reconcile.PeerAuthenticator {
	return func(ctx context.Context) error {
		cert, err := n.validateCtx(ctx)
		if err != nil {
			return status.Errorf(codes.Unauthenticated, "invalid caller cert: %v", err)
		}
		remoteID := string(cert.SubjectKeyId)
		if n.view.Peer(remoteID) == nil {
			return status.Errorf(codes.PermissionDenied, "caller not recognized in view: %x", remoteID)
		}
		return nil
	}
}

func buildControlReconciler[T any](
	n *Node,
	store reconcile.Store[T],
	storeID string,
	codec reconcile.ItemCodec[T],
	detector reconcile.TamperDetector[T],
	applier reconcile.ItemApplier[T],
) (reconcile.StoreReconciler, error) {
	if store == nil {
		return nil, nil
	}
	if detector == nil {
		detector = reconcile.AcceptAll[T]()
	}
	syncCfg := n.SyncConfig()
	eng, err := reconcile.NewEngine(store, reconcile.Config[T]{
		Negotiator:   n.defaultNegotiator,
		Registry:     n.reconcileRegistry,
		Codec:        codec,
		ConnProvider: n.reconcilerConnProvider(),
		Auth:         n.reconcilerPeerAuth(),
		Detector:     detector,
		Applier:      applier,
		MaxItemBytes: syncCfg.MaxItemBytes,
		Timeout:      syncCfg.Timeout,
		StoreID:      storeID,
	})
	if err != nil {
		return nil, err
	}
	if n.reconcileMux != nil {
		if err := n.reconcileMux.ReplaceStore(storeID, eng); err != nil {
			return nil, err
		}
	}
	return eng, nil
}

func (n *Node) rebuildControlReconcilers(hooks ControlReconcilerHooks) error {
	var err error
	n.certReconciler, err = buildControlReconciler(n, n.view.CertStore(), storeIDCerts, certCodec{}, hooks.CertDetector, hooks.CertApplier)
	if err != nil {
		return err
	}
	n.noteReconciler, err = buildControlReconciler(n, n.view.NoteStore(), storeIDNotes, noteCodec{}, hooks.NoteDetector, hooks.NoteApplier)
	if err != nil {
		return err
	}
	n.accReconciler, err = buildControlReconciler(n, n.view.AccusationStore(), storeIDAccs, accusationCodec{}, hooks.AccDetector, hooks.AccApplier)
	if err != nil {
		return err
	}
	if hooks.ServiceApplier == nil {
		defaults := n.defaultControlReconcilerHooks()
		hooks.ServiceDetector = defaults.ServiceDetector
		hooks.ServiceApplier = defaults.ServiceApplier
	}
	if hooks.ServiceAccApplier == nil {
		defaults := n.defaultControlReconcilerHooks()
		hooks.ServiceAccDetector = defaults.ServiceAccDetector
		hooks.ServiceAccApplier = defaults.ServiceAccApplier
	}
	n.serviceReconciler, err = buildControlReconciler(n, n.view.ServiceStore(), storeIDServices, serviceNoteCodec{}, hooks.ServiceDetector, hooks.ServiceApplier)
	if err != nil {
		return err
	}
	n.serviceAccReconciler, err = buildControlReconciler(n, n.view.ServiceAccusationStore(), storeIDServiceAccs, serviceAccusationCodec{}, hooks.ServiceAccDetector, hooks.ServiceAccApplier)
	return err
}

func (n *Node) registerStoreReconciler(rec reconcile.StoreReconciler, fingerprintFn func() []byte) {
	n.dataReconcilerMutex.Lock()
	n.dataStoreReconciler = rec
	n.dataStoreFP = fingerprintFn
	n.dataReconcilerMutex.Unlock()
	if n.reconcileMux != nil && rec != nil {
		if err := n.reconcileMux.ReplaceStore(storeIDData, rec); err != nil {
			log.Error("failed to bind data store reconciler", "err", err)
		}
	}
}

// reconcileControlStores runs control store reconciliation strictly sequentially in
// causal dependency order: certs -> notes -> accusations.
func (n *Node) reconcileControlStores(ctx context.Context, addr string) (certFP, noteFP, accFP []byte, err error) {
	if n.certReconciler != nil {
		sum, err := n.certReconciler.ReconcileWithPeer(ctx, addr)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("reconcile certs: %w", err)
		}
		certFP = sum.RemoteFingerprint
	}
	if n.noteReconciler != nil {
		sum, err := n.noteReconciler.ReconcileWithPeer(ctx, addr)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("reconcile notes: %w", err)
		}
		noteFP = sum.RemoteFingerprint
	}
	if n.accReconciler != nil {
		sum, err := n.accReconciler.ReconcileWithPeer(ctx, addr)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("reconcile accusations: %w", err)
		}
		accFP = sum.RemoteFingerprint
	}
	return certFP, noteFP, accFP, nil
}

// reconcileServiceDiscoveryStores runs Service Discovery reconciliation sequentially:
// ifrit/services -> ifrit/service_accs, returning the combined remote serviceFP.
func (n *Node) reconcileServiceDiscoveryStores(ctx context.Context, addr string) ([]byte, error) {
	var annFP, accFP []byte
	if n.serviceReconciler != nil {
		sum, err := n.serviceReconciler.ReconcileWithPeer(ctx, addr)
		if err != nil {
			return nil, fmt.Errorf("reconcile services: %w", err)
		}
		annFP = sum.RemoteFingerprint
	}
	if n.serviceAccReconciler != nil {
		sum, err := n.serviceAccReconciler.ReconcileWithPeer(ctx, addr)
		if err != nil {
			return nil, fmt.Errorf("reconcile service accusations: %w", err)
		}
		accFP = sum.RemoteFingerprint
	}
	return xorFingerprintBytes(annFP, accFP), nil
}

// reconcilePeerStores executes sequential host control reconciliation (certs -> notes -> accusations),
// followed by service discovery reconciliation (ifrit/services -> ifrit/service_accs) when divergent,
// concurrently with built-in data store reconciliation (ifrit/data).
// Fingerprints for each plane are updated independently so ifrit/data errors never block
// Fireflies membership or service discovery convergence (Audit R5).
func (n *Node) reconcilePeerStores(ctx context.Context, peer *discovery.Peer) error {
	if peer == nil {
		return errors.New("reconcilePeerStores: peer cannot be nil")
	}

	dataDiff, accDiff, viewDiff, serviceDiff := n.DivergentSets(peer)
	runHostCtrl := viewDiff || accDiff

	n.dataReconcilerMutex.RLock()
	dataRec := n.dataStoreReconciler
	n.dataReconcilerMutex.RUnlock()

	var (
		wg        sync.WaitGroup
		ctrlErr   error
		svcErr    error
		dataErr   error
		certFP    []byte
		noteFP    []byte
		accFP     []byte
		serviceFP []byte
		dataFP    []byte
	)

	wg.Go(func() {
		if runHostCtrl {
			certFP, noteFP, accFP, ctrlErr = n.reconcileControlStores(ctx, peer.Addr)
			if ctrlErr != nil {
				return
			}
		}
		if serviceDiff {
			serviceFP, svcErr = n.reconcileServiceDiscoveryStores(ctx, peer.Addr)
		}
	})

	if dataRec != nil && dataDiff {
		wg.Go(func() {
			sum, err := dataRec.ReconcileWithPeer(ctx, peer.Addr)
			dataErr = err
			dataFP = sum.RemoteFingerprint
		})
	}

	wg.Wait()

	if runHostCtrl && ctrlErr == nil {
		viewFP := xorFingerprintBytes(certFP, noteFP)
		peer.SetFingerprints(nil, accFP, viewFP, nil)
	}
	if serviceDiff && svcErr == nil && len(serviceFP) > 0 {
		peer.SetFingerprintServices(serviceFP)
	}
	if dataRec != nil && dataErr == nil && len(dataFP) > 0 {
		peer.SetFingerprintData(dataFP)
	}

	return errors.Join(ctrlErr, svcErr, dataErr)
}

func xorFingerprintBytes(a, b []byte) []byte {
	if len(a) != 8 || len(b) != 8 {
		return nil
	}
	va := binary.BigEndian.Uint64(a)
	vb := binary.BigEndian.Uint64(b)
	var out [8]byte
	binary.BigEndian.PutUint64(out[:], va^vb)
	return out[:]
}

func storeFingerprintFn[T any](store digestmaps.ReverseIndexStore[T, digestmaps.DigestSymbol]) func() []byte {
	return func() []byte {
		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], uint64(store.Fingerprint()))
		return buf[:]
	}
}

// RegisterReconcilableDataStore binds a ReverseIndexStore[T] and reconcile.ItemCodec[T]
// as the node's application data store for StoreReconciler gossip.
// If store implements reconcile.Store[T], its declared Negotiator is used for outbound
// reconciliation; otherwise the node's default Negotiator is used. Inbound streams accept
// any Negotiator registered in the node's protocol registry.
func RegisterReconcilableDataStore[T any](
	n *Node,
	store digestmaps.ReverseIndexStore[T, digestmaps.DigestSymbol],
	codec reconcile.ItemCodec[T],
) {
	if n == nil || store == nil {
		return
	}
	if codec == nil {
		codec = reconcile.DefaultItemCodec[T]()
	}
	neg := n.defaultNegotiator
	if rs, ok := store.(reconcile.Store[T]); ok && rs.Negotiator() != nil {
		neg = rs.Negotiator()
	}
	syncCfg := n.SyncConfig()
	eng, err := reconcile.NewEngine(store, reconcile.Config[T]{
		Negotiator:   neg,
		Registry:     n.reconcileRegistry,
		Codec:        codec,
		ConnProvider: n.reconcilerConnProvider(),
		Auth:         n.reconcilerPeerAuth(),
		Detector:     reconcile.AcceptAll[T](),
		Applier: func(_ context.Context, item T) error {
			_, _, err := store.Insert(item)
			return err
		},
		MaxItemBytes: syncCfg.MaxItemBytes,
		Timeout:      syncCfg.Timeout,
		StoreID:      storeIDData,
	})
	if err != nil {
		log.Error("failed to create data store reconciler", "err", err)
		return
	}
	n.registerStoreReconciler(eng, storeFingerprintFn(store))
}

// --- TamperDetector + ItemApplier hooks wired to evalXYZ ---

type certControlDetector struct {
	node *Node
}

func (d certControlDetector) ValidateItem(_ context.Context, item *discovery.Certificate) error {
	_, err := d.node.validateCertItem(item)
	return err
}

func (certControlDetector) OnMisbehavior(_ context.Context, err error, _ []byte) {
	log.Debug("Control cert reconciliation misbehavior", "err", err)
}

type noteControlDetector struct {
	node *Node
}

func (d noteControlDetector) ValidateItem(_ context.Context, item *discovery.Note) error {
	_, err := d.node.validateNote(item)
	return err
}

func (noteControlDetector) OnMisbehavior(_ context.Context, err error, _ []byte) {
	log.Debug("Control note reconciliation misbehavior", "err", err)
}

type accControlDetector struct {
	node *Node
}

func (d accControlDetector) ValidateItem(_ context.Context, item *discovery.Accusation) error {
	_, err := d.node.validateAccusation(item)
	return err
}

func (accControlDetector) OnMisbehavior(_ context.Context, err error, _ []byte) {
	log.Debug("Control accusation reconciliation misbehavior", "err", err)
}

type serviceControlDetector struct {
	node *Node
}

func (d serviceControlDetector) ValidateItem(_ context.Context, item *discovery.ServiceNote) error {
	return d.node.validateServiceNote(item)
}

func (serviceControlDetector) OnMisbehavior(_ context.Context, err error, _ []byte) {
	log.Debug("Control service note reconciliation misbehavior", "err", err)
}

type serviceAccControlDetector struct {
	node *Node
}

func (d serviceAccControlDetector) ValidateItem(_ context.Context, item *discovery.ServiceAccusation) error {
	return d.node.validateServiceAccusation(item)
}

func (serviceAccControlDetector) OnMisbehavior(_ context.Context, err error, _ []byte) {
	log.Debug("Control service accusation reconciliation misbehavior", "err", err)
}

func (n *Node) defaultControlReconcilerHooks() ControlReconcilerHooks {
	return ControlReconcilerHooks{
		CertDetector: certControlDetector{node: n},
		CertApplier: func(_ context.Context, item *discovery.Certificate) error {
			if item == nil || len(item.Raw()) == 0 {
				return errNilCert
			}
			cert, err := x509.ParseCertificate(item.Raw())
			if err != nil {
				return err
			}
			if n.self != nil && n.self.Id == string(cert.SubjectKeyId) {
				return fmt.Errorf("%w: self certificate", reconcile.ErrIgnore)
			}
			return n.applyVerifiedCert(item, cert)
		},
		NoteDetector: noteControlDetector{node: n},
		NoteApplier: func(_ context.Context, item *discovery.Note) error {
			if item == nil {
				return errors.New("nil note")
			}
			if n.self != nil && n.self.Id == item.Id() {
				return fmt.Errorf("%w: self note", reconcile.ErrIgnore)
			}
			peer := n.view.Peer(item.Id())
			if peer == nil {
				return errNoPeer
			}
			if n.view.IsRebuttal(peer, item) && n.AdversarialPolicy().shouldDropIncomingRebuttal(peer, item) {
				log.Debug("Adversary: dropped incoming reconciled rebuttal", "peer", peer.Id, "epoch", item.Epoch())
				return fmt.Errorf("%w: adversary dropped incoming rebuttal", reconcile.ErrIgnore)
			}
			err := n.applyVerifiedNote(item, peer)
			if errors.Is(err, errOldNote) {
				return fmt.Errorf("%w: %w", reconcile.ErrIgnore, err)
			}
			return err
		},
		AccDetector: accControlDetector{node: n},
		AccApplier: func(_ context.Context, item *discovery.Accusation) error {
			if item == nil {
				return errors.New("nil accusation")
			}
			accuserID := item.Accuser()
			var accuser *discovery.Peer
			if n.self != nil && accuserID == n.self.Id {
				accuser = n.self
			} else {
				accuser = n.view.Peer(accuserID)
			}
			if accuser == nil {
				return errNoPeer
			}

			err := n.applyVerifiedAccusation(item, accuser)
			if errors.Is(err, errAccAlreadyExists) ||
				errors.Is(err, errInvalidEpoch) ||
				errors.Is(err, errInvalidAccuser) ||
				errors.Is(err, errDisabledRing) ||
				errors.Is(err, errInvalidSelfAccusation) {
				log.Debug(err.Error(), "ringNum", item.RingNum(), "epoch", item.Epoch())
				return fmt.Errorf("%w: %w", reconcile.ErrIgnore, err)
			}
			return err
		},
		ServiceDetector: serviceControlDetector{node: n},
		ServiceApplier: func(_ context.Context, item *discovery.ServiceNote) error {
			if item == nil {
				return discovery.ErrNilServiceNote
			}
			if n.self != nil && n.self.Id == item.Id() {
				return fmt.Errorf("%w: self service note", reconcile.ErrIgnore)
			}
			if n.view.ServiceStore() != nil {
				if _, _, err := n.view.ServiceStore().Insert(item); err != nil {
					return fmt.Errorf("insert service note: %w", err)
				}
			}
			if n.view.ServiceDirectory() != nil {
				if promoted := n.view.ServiceDirectory().PromoteServiceNote(item, n.livePeerLookup); promoted {
					n.promotePendingServiceAccusationsForPeer(item.Id())
				} else {
					return fmt.Errorf("%w: stale service note epoch %d", reconcile.ErrIgnore, item.Epoch())
				}
			}
			return nil
		},
		ServiceAccDetector: serviceAccControlDetector{node: n},
		ServiceAccApplier: func(_ context.Context, item *discovery.ServiceAccusation) error {
			if item == nil {
				return discovery.ErrNilServiceAccusation
			}
			if n.view.ServiceAccusationStore() != nil {
				if _, _, err := n.view.ServiceAccusationStore().Insert(item); err != nil {
					return fmt.Errorf("insert service accusation: %w", err)
				}
			}
			if n.view.ServiceDirectory() == nil {
				return nil
			}
			isSelf, err := n.view.ServiceDirectory().ValidateAndPromoteAccusation(item, n.livePeerLookup)
			if err != nil {
				if errors.Is(err, discovery.ErrServiceAccAlreadyExists) ||
					errors.Is(err, discovery.ErrInvalidServiceVersion) ||
					errors.Is(err, discovery.ErrInvalidServiceAccuser) ||
					errors.Is(err, discovery.ErrServiceNotHosted) {
					return fmt.Errorf("%w: %w", reconcile.ErrIgnore, err)
				}
				return err
			}
			if isSelf {
				if _, _, rebErr := n.view.ServiceDirectory().ShouldRebutService(n.cs, item.ServiceID(), item.ServiceVersion()); rebErr != nil {
					log.Error("failed to rebut service accusation", "service", item.ServiceID(), "err", rebErr)
				}
			}
			return nil
		},
	}
}

func (n *Node) syncTimeoutContext() (context.Context, context.CancelFunc) {
	baseCtx := n.syncCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	timeout := n.SyncConfig().Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return context.WithTimeout(baseCtx, timeout)
}

func (n *Node) reconcileBootstrapControl(addr string) error {
	ctx, cancel := n.syncTimeoutContext()
	defer cancel()
	_, _, _, err := n.reconcileControlStores(ctx, addr)
	return err
}

func (n *Node) announceToPeer(addr string, target ...*discovery.Peer) error {
	msg := &pb.AnnounceRequest{}
	if n.view != nil {
		if selfNote := n.view.SelfNote(); selfNote != nil {
			msg.OwnNote = selfNote.ToPbMsg()
		}
	}
	if adv := n.AdversarialPolicy(); adv != nil && adv.OnAnnounceOut != nil {
		var p *discovery.Peer
		if len(target) > 0 {
			p = target[0]
		}
		adv.OnAnnounceOut(p, msg)
	}

	reply, err := n.announce(n.syncCtx, addr, msg)
	if err != nil {
		return err
	}
	if accs := reply.GetAccusations(); len(accs) > 0 {
		n.mergeAccusations(accs)
	}
	return nil
}

func grpcStatusCode(err error) (codes.Code, bool) {
	if err == nil {
		return codes.OK, false
	}
	var se interface{ GRPCStatus() *status.Status }
	if !errors.As(err, &se) {
		return codes.OK, false
	}
	return se.GRPCStatus().Code(), true
}

func isReconcilerAuthErr(err error) bool {
	code, ok := grpcStatusCode(err)
	return ok && (code == codes.PermissionDenied || code == codes.Unauthenticated)
}

func isReconcilerAbortedErr(err error) bool {
	code, ok := grpcStatusCode(err)
	return ok && code == codes.Aborted
}

func (n *Node) gossipWithStoreReconcilers() {
	neighbours := n.view.GossipPartners()
	var wg sync.WaitGroup

	for _, peer := range neighbours {
		if !n.IsDivergent(peer) {
			continue
		}

		if n.peerGate != nil && !n.peerGate.TryAquireOutbound(peer.Id) {
			continue
		}

		wg.Add(1)
		go func(p *discovery.Peer) {
			defer wg.Done()
			if n.peerGate != nil {
				defer n.peerGate.ReleaseOutbound(p.Id)
			}

			ctx, cancel := n.syncTimeoutContext()
			defer cancel()

			err := n.reconcilePeerStores(ctx, p)
			if err != nil && isReconcilerAuthErr(err) {
				if admitErr := n.announceToPeer(p.Addr, p); admitErr != nil {
					log.Debug("Thin Spread re-admission failed", "addr", p.Addr, "err", admitErr)
					return
				}
				err = n.reconcilePeerStores(ctx, p)
			}
			if isReconcilerAbortedErr(err) {
				log.Debug("Outbound reconciliation aborted by peer tie-breaker", "addr", p.Addr)
				return
			}
			if err != nil {
				log.Error("Peer store reconciliation failed", "addr", p.Addr, "err", err)
			}
		}(peer)
	}

	wg.Wait()
}
