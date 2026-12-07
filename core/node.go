package core

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/eika123/ifrit/core/discovery"
	pb "github.com/eika123/ifrit/protobuf"
	"github.com/eika123/ifrit/reconcile"
	log "github.com/inconshreveable/log15"
	"google.golang.org/grpc"
)

var (
	errNoId         = errors.New("No id present in received certificate")
	errNoData       = errors.New("Gossip data has zero length")
	errNoCaAddr     = errors.New("No ca addr set in config with use_ca enabled")
	errNoEntryAddrs = errors.New("No entry_addrs set in config with use_ca disabled")
)

// ErrAlreadyStarted is returned when attempting to register a gRPC service
// on a Node after Start() has been called (gRPC-Go forbids RegisterService after Serve).
var ErrAlreadyStarted = errors.New("cannot register gRPC service after Node.Start")

// ErrGRPCServiceAlreadyRegistered is returned by RegisterGRPCService when a
// gRPC service with the same ServiceName is already mounted on the Node.
var ErrGRPCServiceAlreadyRegistered = errors.New("gRPC service already registered on Node")

// ErrControlStoreCAMismatch is returned by NewNode when a persisted ControlStoreDir
// contains peer certificates signed by a different Certificate Authority than the
// node's current CA (which would otherwise leave untrusted records in Tier-1 stores
// and cause unending reconciliation failures).
var ErrControlStoreCAMismatch = errors.New("persisted control store contains certificates signed by a different CA")

type Node struct {
	view *discovery.View
	self *discovery.Peer

	adversary      *AdversarialPolicy
	adversaryMutex sync.RWMutex

	wg       *sync.WaitGroup
	exitChan chan bool

	exitFlag  bool
	exitMutex sync.RWMutex

	// startedChan is closed once Start() has initialized all background workers (gossipLoop, monitorLoop, etc.).
	// This prevents a data race where Stop() could call wg.Wait() concurrently with Start() calling wg.Add(2).
	startedChan            chan struct{}
	startCalled            bool
	registeredGRPCServices map[string]any
	startMutex             sync.Mutex

	viewUpdateTimeout time.Duration

	gossipTimeout      time.Duration
	gossipTimeoutMutex sync.RWMutex

	ringsPingedPerInterval int
	monitorTimeout         time.Duration
	nodeDeadTimeout        float64

	services *serviceRegistry

	reconciliationStrategy string
	dataStoreReconciler    reconcile.StoreReconciler
	dataStoreFP            func() []byte
	dataReconcilerMutex    sync.RWMutex

	certReconciler       reconcile.StoreReconciler
	noteReconciler       reconcile.StoreReconciler
	accReconciler        reconcile.StoreReconciler
	serviceReconciler    reconcile.StoreReconciler
	serviceAccReconciler reconcile.StoreReconciler
	reconcileRegistry    *reconcile.Registry
	defaultNegotiator    reconcile.Negotiator
	reconcileMux         *reconcile.Mux

	peerGate *PeerGate

	syncConfig SyncConfig
	syncCtx    context.Context
	syncCancel context.CancelFunc

	entryAddrs []string

	fd *failureDetector

	comm      commService
	cs        signer
	idCatalog NodeIdentityCatalog

	// testutils is nil in production and only populated by unit tests.
	testutils *nodeTestutils

	useViz bool
	viz    *viz
}

type nodeTestutils struct {
	announceFn func(context.Context, string, *pb.AnnounceRequest) (*pb.AnnounceResponse, error)
	verifyFn   func(data, r, s []byte, pub *ecdsa.PublicKey) bool
}

type commService interface {
	grpc.ServiceRegistrar
	ClientConn(string) (grpc.ClientConnInterface, error)
	CloseConn(string)
	Addr() string
	Start()
	Stop()
}

type tlsConfigProvider interface {
	ServerTLSConfig() *tls.Config
	ClientTLSConfig() *tls.Config
}

type NodeIdentityCatalog interface {
	Certificate() *x509.Certificate
	CaCertificate() *x509.Certificate
	NumRings() uint32
	ContactList() []*x509.Certificate
	Trusted() bool
}

type signer interface {
	Sign([]byte) ([]byte, []byte, error)
}

func NewNode(comm commService, ps pingService, idCatalog NodeIdentityCatalog, cs signer, opts ...Options) (*Node, error) {
	cfg := DefaultOptions()
	if len(opts) > 0 {
		cfg = opts[0].withDefaults()
	}

	viewStores, err := newControlViewStores(cfg)
	if err != nil {
		log.Error(err.Error())
		return nil, err
	}
	viewStores.RemovalTimeout = cfg.RemovalTimeout
	viewStores.UpdateInterval = cfg.ViewUpdateInterval

	v, err := discovery.NewView(idCatalog.NumRings(), idCatalog.Certificate(), comm, cs, viewStores)
	if err != nil {
		if viewStores.Closer != nil {
			if closeErr := viewStores.Closer.Close(); closeErr != nil {
				log.Warn("failed to close control store after NewView error", "err", closeErr)
			}
		}
		log.Error(err.Error())
		return nil, err
	}
	closeViewOnErr := func() {
		if closeErr := v.Close(); closeErr != nil {
			log.Warn("failed to close view during NewNode rollback", "err", closeErr)
		}
	}

	perInterval := cfg.PingsPerInterval
	if rings := int(v.NumRings()); perInterval > rings {
		perInterval = rings
	}
	log.Info(fmt.Sprintf("running with %d pings per interval", perInterval))

	n := &Node{
		exitChan:               make(chan bool, 1),
		startedChan:            make(chan struct{}),
		wg:                     &sync.WaitGroup{},
		gossipTimeout:          cfg.GossipInterval,
		monitorTimeout:         cfg.MonitorInterval,
		entryAddrs:             append([]string(nil), cfg.EntryAddrs...),
		ringsPingedPerInterval: perInterval,

		idCatalog: idCatalog,
		cs:        cs,
		comm:      comm,
		self:      v.Self(),
		view:      v,

		// NB! consider moving msgHandlers and streamHandlers into serviceStores
		services: newServiceRegistry(),

		reconciliationStrategy: cfg.ReconciliationStrategy,
		peerGate:               NewPeerGate(),
		syncConfig:             cfg.SyncConfig,

		// Visualizer specific
		useViz: cfg.UseViz,
	}

	if ps == nil {
		udpSrv, err := newPingServer(cs, cfg.UDPConn, cfg.PingTimeout, n.Fingerprints)
		if err != nil {
			closeViewOnErr()
			return nil, err
		}
		ps = udpSrv
	}
	n.fd = newFd(ps, cfg.PingLimit)

	syncCtx, syncCancel := context.WithCancel(context.Background())
	n.syncCtx = syncCtx
	n.syncCancel = syncCancel

	if n.useViz {
		viz, err := newViz(n, cfg.VizAddr, cfg.VizUpdateInterval, idCatalog.Trusted())
		if err != nil {
			closeViewOnErr()
			return nil, err
		}
		n.viz = viz
	}

	pb.RegisterFirefliesServer(n.comm, &firefliesRPCServer{node: n})
	if err := n.initControlReconcilers(n.defaultControlReconcilerHooks()); err != nil {
		closeViewOnErr()
		return nil, err
	}

	// Hydrate in-memory Tier-2 state (viewStore, liveStore, activeNotes, activeAccusations,
	// ServiceDirectory) from persisted Tier-1 control stores in causal dependency order.
	if err := n.hydrateFromControlStores(); err != nil {
		closeViewOnErr()
		return nil, fmt.Errorf("hydrate control stores: %w", err)
	}

	if n.idCatalog.CaCertificate() != nil {
		for _, c := range n.idCatalog.ContactList() {
			if n.self.Id == string(c.SubjectKeyId) {
				continue
			}
			if err := n.validateCertificate(c); err != nil {
				log.Error("Invalid contact certificate", "err", err)
				continue
			}
			err := n.evalValidCertificate(c)
			if err != nil {
				log.Error(err.Error())
			}
		}

		// We add all our initial contacts to the live view without notes
		// to ensure that we have someone to gossip with at startup.
		liveStore := n.view.LiveStore()
		for _, p := range n.view.Full() {
			if liveStore != nil && liveStore.ContainsDigest(liveStore.Digest(p)) {
				continue
			}
			n.view.AddLive(p)
		}
	}

	return n, nil
}

// hydrateFromControlStores replays any persisted Tier-1 control store items into
// Tier-2 in-memory views and ServiceDirectory in strict causal order:
// certs -> notes -> accusations -> services -> service_accs.
func (n *Node) hydrateFromControlStores() error {
	if n.view == nil {
		return nil
	}

	// 1. Certificates -> viewStore + rings
	if certStore := n.view.CertStore(); certStore != nil {
		var certs []*discovery.Certificate
		if err := certStore.ForEach(func(item *discovery.Certificate) error {
			certs = append(certs, item)
			return nil
		}); err != nil {
			return fmt.Errorf("scan persisted certs: %w", err)
		}
		for _, item := range certs {
			cert, err := n.validateCertItem(item)
			if err != nil {
				if _, ok := errors.AsType[x509.UnknownAuthorityError](err); ok {
					return fmt.Errorf("%w: %v (reuse the original CA/certs or clear ControlStoreDir)", ErrControlStoreCAMismatch, err)
				}
				log.Debug("hydrate: skipping invalid persisted cert", "err", err)
				continue
			}
			if cert == nil || n.view.Exists(string(cert.SubjectKeyId)) {
				continue
			}
			if err := n.evalValidCertificate(cert); err != nil {
				log.Debug("hydrate: failed to apply persisted cert", "err", err)
			}
		}
	}

	// 2. Notes -> activeNotes + liveStore (sorted by epoch ascending)
	if noteStore := n.view.NoteStore(); noteStore != nil {
		var notes []*discovery.Note
		if err := noteStore.ForEach(func(item *discovery.Note) error {
			if item != nil && (n.self == nil || item.Id() != n.self.Id) {
				notes = append(notes, item)
			}
			return nil
		}); err != nil {
			return fmt.Errorf("scan persisted notes: %w", err)
		}
		slices.SortFunc(notes, func(a, b *discovery.Note) int {
			return cmp.Compare(a.Epoch(), b.Epoch())
		})
		for _, note := range notes {
			peer, err := n.validateNote(note)
			if err != nil || peer == nil {
				continue
			}
			if err := n.applyVerifiedNote(note, peer); err != nil && !errors.Is(err, errOldNote) {
				log.Debug("hydrate: failed to apply persisted note", "peer", peer.Id, "epoch", note.Epoch(), "err", err)
			}
		}
	}

	// 3. Accusations -> activeAccusations + timers (sorted by epoch ascending)
	if accStore := n.view.AccusationStore(); accStore != nil {
		var accs []*discovery.Accusation
		if err := accStore.ForEach(func(item *discovery.Accusation) error {
			if item != nil {
				accs = append(accs, item)
			}
			return nil
		}); err != nil {
			return fmt.Errorf("scan persisted accusations: %w", err)
		}
		slices.SortFunc(accs, func(a, b *discovery.Accusation) int {
			return cmp.Compare(a.Epoch(), b.Epoch())
		})
		for _, acc := range accs {
			accuser, err := n.validateAccusation(acc)
			if err != nil || accuser == nil {
				continue
			}
			if err := n.applyVerifiedAccusation(acc, accuser); err != nil {
				if !errors.Is(err, errAccAlreadyExists) &&
					!errors.Is(err, errInvalidEpoch) &&
					!errors.Is(err, errInvalidAccuser) &&
					!errors.Is(err, errDisabledRing) &&
					!errors.Is(err, errInvalidSelfAccusation) {
					log.Debug("hydrate: failed to apply persisted accusation", "err", err)
				}
			}
		}
	}

	// 4. ServiceNotes -> ServiceDirectory (sorted by epoch ascending)
	if svcStore := n.view.ServiceStore(); svcStore != nil && n.view.ServiceDirectory() != nil {
		var svcNotes []*discovery.ServiceNote
		if err := svcStore.ForEach(func(item *discovery.ServiceNote) error {
			if item != nil {
				svcNotes = append(svcNotes, item)
			}
			return nil
		}); err != nil {
			return fmt.Errorf("scan persisted service notes: %w", err)
		}
		slices.SortFunc(svcNotes, func(a, b *discovery.ServiceNote) int {
			return cmp.Compare(a.Epoch(), b.Epoch())
		})
		for _, sn := range svcNotes {
			if n.self != nil && sn.Id() == n.self.Id {
				r, s := sn.Signature()
				if len(r) == 0 || len(s) == 0 || !n.verify(sn.UnsignedBytes(), r, s, n.self.PublicKey()) {
					continue
				}
			} else if err := n.validateServiceNote(sn); err != nil {
				continue
			}
			n.view.ServiceDirectory().PromoteServiceNote(sn, n.livePeerLookup)
		}
	}

	// 5. ServiceAccusations -> ServiceDirectory (sorted by serviceVersion ascending)
	if svcAccStore := n.view.ServiceAccusationStore(); svcAccStore != nil && n.view.ServiceDirectory() != nil {
		var svcAccs []*discovery.ServiceAccusation
		if err := svcAccStore.ForEach(func(item *discovery.ServiceAccusation) error {
			if item != nil {
				svcAccs = append(svcAccs, item)
			}
			return nil
		}); err != nil {
			return fmt.Errorf("scan persisted service accusations: %w", err)
		}
		slices.SortFunc(svcAccs, func(a, b *discovery.ServiceAccusation) int {
			return cmp.Compare(a.ServiceVersion(), b.ServiceVersion())
		})
		for _, sa := range svcAccs {
			if err := n.validateServiceAccusation(sa); err != nil {
				continue
			}
			if _, err := n.view.ServiceDirectory().ValidateAndPromoteAccusation(sa, n.livePeerLookup); err != nil {
				if !errors.Is(err, discovery.ErrServiceAccAlreadyExists) &&
					!errors.Is(err, discovery.ErrInvalidServiceVersion) &&
					!errors.Is(err, discovery.ErrInvalidServiceAccuser) &&
					!errors.Is(err, discovery.ErrServiceNotHosted) {
					log.Debug("hydrate: failed to apply persisted service accusation", "err", err)
				}
			}
		}
	}

	return nil
}

// isStopped safely reports whether teardown has already been initiated on this node.
func (n *Node) isStopped() bool {
	n.exitMutex.RLock()
	defer n.exitMutex.RUnlock()
	return n.exitFlag
}

// isStopping atomically sets exitFlag and closes exitChan on the first call.
// Returns true if the node was already stopping.
func (n *Node) isStopping() bool {
	n.exitMutex.Lock()
	defer n.exitMutex.Unlock()

	if n.exitFlag {
		return true
	}

	n.exitFlag = true
	close(n.exitChan)
	if n.syncCancel != nil {
		n.syncCancel()
	}

	return false
}

func (n *Node) Stop() {
	if n.isStopping() {
		return
	}

	// Concurrency guard: If Start() was invoked in a background goroutine, wait until
	// background workers have completed registration (n.wg.Add(2)) and closed startedChan.
	// This guarantees that n.wg.Wait() below never executes concurrently with n.wg.Add(2).
	n.startMutex.Lock()
	started := n.startCalled
	n.startMutex.Unlock()

	if started {
		<-n.startedChan
	}

	if n.useViz && n.viz != nil {
		n.viz.stop()
	}

	if n.view != nil {
		n.view.Stop()
	}
	if n.fd != nil {
		n.fd.stop()
	}

	if n.wg != nil {
		n.wg.Wait()
	}

	if n.comm != nil {
		n.comm.Stop()
	}

	if n.view != nil {
		if err := n.view.Close(); err != nil {
			log.Error("failed to close view control stores", "err", err)
		}
	}
}

// RegisterGRPCService mounts a custom gRPC service on the node's shared mTLS
// gRPC server. Must be called before Start() (returns ErrAlreadyStarted after,
// or ErrGRPCServiceAlreadyRegistered if desc.ServiceName is already mounted).
func (n *Node) RegisterGRPCService(desc *grpc.ServiceDesc, impl any) error {
	if desc == nil {
		return errors.New("gRPC service descriptor cannot be nil")
	}
	n.startMutex.Lock()
	defer n.startMutex.Unlock()
	if _, exists := n.registeredGRPCServices[desc.ServiceName]; exists {
		return ErrGRPCServiceAlreadyRegistered
	}
	if n.startCalled {
		return ErrAlreadyStarted
	}
	if n.registeredGRPCServices == nil {
		n.registeredGRPCServices = make(map[string]any)
	}
	n.comm.RegisterService(desc, impl)
	n.registeredGRPCServices[desc.ServiceName] = impl
	return nil
}

// EnsureGRPCService returns the previously registered implementation for
// desc.ServiceName if present; otherwise it invokes factory(), mounts the
// resulting implementation on the shared mTLS gRPC server (before Start()),
// and caches it. Safe to call after Start() when the service is already mounted.
func (n *Node) EnsureGRPCService(desc *grpc.ServiceDesc, factory func() (any, error)) (any, error) {
	if desc == nil {
		return nil, errors.New("gRPC service descriptor cannot be nil")
	}
	n.startMutex.Lock()
	defer n.startMutex.Unlock()

	if existing, ok := n.registeredGRPCServices[desc.ServiceName]; ok {
		return existing, nil
	}
	if n.startCalled {
		return nil, ErrAlreadyStarted
	}
	impl, err := factory()
	if err != nil {
		return nil, err
	}
	if n.registeredGRPCServices == nil {
		n.registeredGRPCServices = make(map[string]any)
	}
	n.comm.RegisterService(desc, impl)
	n.registeredGRPCServices[desc.ServiceName] = impl
	return impl, nil
}

// ServerTLSConfig returns a cloned mTLS server tls.Config if the underlying comm supports it.
func (n *Node) ServerTLSConfig() *tls.Config {
	if n == nil || n.comm == nil {
		return nil
	}
	if tp, ok := n.comm.(tlsConfigProvider); ok {
		return tp.ServerTLSConfig()
	}
	return nil
}

// ClientTLSConfig returns a cloned mTLS client tls.Config if the underlying comm supports it.
func (n *Node) ClientTLSConfig() *tls.Config {
	if n == nil || n.comm == nil {
		return nil
	}
	if tp, ok := n.comm.(tlsConfigProvider); ok {
		return tp.ClientTLSConfig()
	}
	return nil
}

// ValidatePeerCtx extracts and verifies the mTLS client certificate from an
// incoming gRPC context against the node's identity catalog (CA or self-signed).
func (n *Node) ValidatePeerCtx(ctx context.Context) (*x509.Certificate, error) {
	return n.validateCtx(ctx)
}

func (n *Node) Start() {
	n.startMutex.Lock()
	// If Stop() was already called before Start() began, abort immediately to avoid spawning orphaned goroutines.
	if n.isStopped() {
		n.startMutex.Unlock()
		return
	}
	n.startCalled = true
	n.startMutex.Unlock()

	log.Info("Started Node")

	go n.fd.start()
	go n.comm.Start()
	go n.view.Start()

	n.wg.Add(2)
	go n.gossipLoop()
	go n.monitorLoop()

	if n.useViz {
		n.viz.start()
	}

	// Signal to Stop() that all background workers have completed n.wg registration.
	close(n.startedChan)

	// With no ca we need to contact existing hosts.
	// TODO retry if we fail to contact them?
	if n.idCatalog.CaCertificate() == nil {
		for _, addr := range n.entryAddrs {
			// Fast exit check so we don't attempt network dials if Stop() was requested.
			select {
			case <-n.exitChan:
				log.Info("Exiting node")
				return
			default:
			}
			if err := n.announceToPeer(addr); err != nil {
				log.Error(err.Error(), "addr", addr)
				continue
			}
			if err := n.reconcileBootstrapControl(addr); err != nil {
				log.Error("Bootstrap control reconciliation failed", "addr", addr, "err", err)
			}
		}
	}

	// Block until Stop() is called by the owner/consumer.
	// Note: We deliberately do NOT call n.Stop() here on exit because n.exitChan is ONLY
	// closed by n.Stop(). Calling n.Stop() here would race with the caller's ongoing teardown.
	<-n.exitChan
	log.Info("Exiting node")
}

// //////////  Communication: Messages and Streaming //////////////////////////
func (n *Node) IdToAddr(id []byte) (string, error) {
	peer := n.view.Peer(string(id))
	if peer == nil {
		return "", errors.New("Could not find peer with specified id")
	}

	return peer.Addr, nil
}

/////////////////////////////////////////////////////////

// //////////////////////  Visibility //////////////////////////
func (n *Node) LiveMembers() []string {
	live := n.view.Live()

	ret := make([]string, 0, len(live))

	for _, peer := range n.view.Live() {
		ret = append(ret, peer.Addr)
	}

	return ret
}

func (n *Node) HttpAddr() string {
	return n.self.HttpAddr
}

func (n *Node) Id() string {
	return n.self.Id
}

func (n *Node) Addr() string {
	return n.comm.Addr()
}

///////////////////////////////////////////////////////////////
