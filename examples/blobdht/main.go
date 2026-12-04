package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/eika123/ifrit"
	"github.com/eika123/ifrit/crypto/cauth"
	"github.com/eika123/ifrit/digestmaps"
	"github.com/eika123/ifrit/services"
	"github.com/eika123/ifrit/services/blobdht"
)

// loadSavedNodePorts checks whether certDir contains a persisted node identity
// (key.pem + self-*.pem) and extracts the TCP/UDP ports baked into Subject.Locality.
func loadSavedNodePorts(certDir string) (tcpPort, udpPort int, exists bool, err error) {
	if _, statErr := os.Stat(filepath.Join(certDir, "key.pem")); statErr != nil {
		if os.IsNotExist(statErr) {
			return 0, 0, false, nil
		}
		return 0, 0, false, statErr
	}
	matches, err := filepath.Glob(filepath.Join(certDir, "self-*.pem"))
	if err != nil {
		return 0, 0, false, err
	}
	if len(matches) == 0 {
		return 0, 0, false, nil
	}
	raw, err := os.ReadFile(matches[0])
	if err != nil {
		return 0, 0, false, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return 0, 0, false, fmt.Errorf("decode PEM in %q", matches[0])
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return 0, 0, false, fmt.Errorf("parse cert %q: %w", matches[0], err)
	}
	if len(cert.Subject.Locality) < 2 {
		return 0, 0, false, fmt.Errorf("cert %q missing TCP/UDP locality addresses", matches[0])
	}
	_, tcpStr, err := net.SplitHostPort(cert.Subject.Locality[0])
	if err != nil {
		return 0, 0, false, fmt.Errorf("parse TCP addr %q: %w", cert.Subject.Locality[0], err)
	}
	_, udpStr, err := net.SplitHostPort(cert.Subject.Locality[1])
	if err != nil {
		return 0, 0, false, fmt.Errorf("parse UDP addr %q: %w", cert.Subject.Locality[1], err)
	}
	tcpPort, err = strconv.Atoi(tcpStr)
	if err != nil {
		return 0, 0, false, err
	}
	udpPort, err = strconv.Atoi(udpStr)
	if err != nil {
		return 0, 0, false, err
	}
	return tcpPort, udpPort, true, nil
}

// parseByteSize parses byte counts given as plain integers ("134217728") or with
// binary/decimal suffixes ("128MiB", "4GiB", "512KiB", "1M", "4G", "500MB", "4GB").
func parseByteSize(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, fmt.Errorf("empty byte size")
	}
	upper := strings.ToUpper(s)
	suffixes := []struct {
		suffix string
		mult   int64
	}{
		{"TIB", 1 << 40},
		{"GIB", 1 << 30},
		{"MIB", 1 << 20},
		{"KIB", 1 << 10},
		{"TB", 1_000_000_000_000},
		{"GB", 1_000_000_000},
		{"MB", 1_000_000},
		{"KB", 1_000},
		{"T", 1 << 40},
		{"G", 1 << 30},
		{"M", 1 << 20},
		{"K", 1 << 10},
		{"B", 1},
	}
	for _, entry := range suffixes {
		if strings.HasSuffix(upper, entry.suffix) {
			numPart := strings.TrimSpace(s[:len(s)-len(entry.suffix)])
			n, err := strconv.ParseInt(numPart, 10, 64)
			if err != nil || n <= 0 {
				return 0, fmt.Errorf("invalid byte size %q", raw)
			}
			return n * entry.mult, nil
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid byte size %q (examples: 134217728, 128MiB, 4GiB)", raw)
	}
	return n, nil
}

func main() {
	var (
		nodes          = flag.Int("nodes", 4, "number of local Fireflies + BlobDHT nodes to launch")
		partitions     = flag.Uint64("partitions", 2, "number of hash partitions")
		grpcServers    = flag.Int("grpc-servers", 2, "dedicated data-plane gRPC servers per node (S)")
		connsPerServer = flag.Int("conns-per-server", 2, "parallel TCP/HTTP2 connections per remote server (C)")
		chunkSizeStr   = flag.String("chunk-size", "1MiB", "chunk size (e.g. 1MiB, 1048576)")
		faultMode      = flag.String("fault-mode", "cft", "default fault tolerance mode: cft or bft")
		byzProb        = flag.Float64("byz-prob", blobdht.DefaultByzantineProb, "assumed per-node Byzantine probability f")
		maxFailProb    = flag.Float64("max-fail-prob", blobdht.DefaultMaxSampleFailProb, "max tolerated BFT sample-majority failure probability")
		httpBasePort   = flag.Int("http-base-port", 8080, "starting HTTP gateway port (node i listens on base+i)")
		serviceID      = flag.String("service-id", "blob", "Fireflies service identifier")
		dataDir        = flag.String("data-dir", "", "optional persistent storage root directory (empty = in-memory)")
		chunkSync      = flag.String("chunk-sync", "never", "chunk store sync mode: never or always")
		manifestSync   = flag.String("manifest-sync", "always", "manifest store sync mode: always or never")
		controlSync    = flag.String("control-sync", "always", "Fireflies control store sync mode: always or never")
		stagingMemStr  = flag.String("staging-max-mem", "128MiB", "staging cache RAM ceiling per node (e.g. 128MiB, 4GiB, or bytes)")
		stagingDiskStr = flag.String("staging-max-disk", "2GiB", "staging cache disk-spill ceiling per node when -data-dir is set (e.g. 2GiB, 8GiB)")
	)
	flag.Parse()

	if flag.NArg() > 0 {
		log.Fatalf("unexpected positional arguments %v (did you forget a leading '-' on a flag such as -data-dir or -staging-max-mem?)", flag.Args())
	}

	chunkSize, err := parseByteSize(*chunkSizeStr)
	if err != nil {
		log.Fatalf("invalid -chunk-size: %v", err)
	}
	stagingMaxMem, err := parseByteSize(*stagingMemStr)
	if err != nil {
		log.Fatalf("invalid -staging-max-mem: %v", err)
	}
	stagingMaxDisk, err := parseByteSize(*stagingDiskStr)
	if err != nil {
		log.Fatalf("invalid -staging-max-disk: %v", err)
	}

	stagingDiskExplicit := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "staging-max-disk" {
			stagingDiskExplicit = true
		}
	})
	if stagingDiskExplicit && *dataDir == "" {
		log.Printf("WARNING: -staging-max-disk=%s ignored because -data-dir is empty (running in RAM-only mode)", *stagingDiskStr)
	}

	mode, err := blobdht.ParseFaultToleranceMode(*faultMode)
	if err != nil {
		log.Fatalf("invalid -fault-mode: %v", err)
	}
	chunkSyncMode, err := digestmaps.ParseSyncMode(*chunkSync, digestmaps.SyncNever)
	if err != nil {
		log.Fatalf("invalid -chunk-sync: %v", err)
	}
	manifestSyncMode, err := digestmaps.ParseSyncMode(*manifestSync, digestmaps.SyncAlways)
	if err != nil {
		log.Fatalf("invalid -manifest-sync: %v", err)
	}
	if _, err := digestmaps.ParseSyncMode(*controlSync, digestmaps.SyncAlways); err != nil {
		log.Fatalf("invalid -control-sync: %v", err)
	}

	if *dataDir != "" {
		log.Printf("Storage config: dataDir=%s stagingMaxMem=%dB stagingMaxDisk=%dB chunkSync=%s manifestSync=%s controlSync=%s",
			*dataDir, stagingMaxMem, stagingMaxDisk, chunkSyncMode, manifestSyncMode, *controlSync)
	} else {
		log.Printf("Storage config: in-memory (disk spill disabled; pass -data-dir to enable persistence/spill) stagingMaxMem=%dB",
			stagingMaxMem)
	}

	var (
		caDir     string
		cleanupCA bool
	)
	if *dataDir != "" {
		caDir = filepath.Join(*dataDir, "ca")
		if err := os.MkdirAll(caDir, 0o755); err != nil {
			log.Fatalf("create CA dir %q: %v", caDir, err)
		}
	} else {
		var err error
		caDir, err = os.MkdirTemp("", "ifrit-blobdht-ca-*")
		if err != nil {
			log.Fatalf("create temp CA dir: %v", err)
		}
		cleanupCA = true
	}
	defer func() {
		if cleanupCA {
			_ = os.RemoveAll(caDir)
		}
	}()

	var ca *cauth.Ca
	if _, statErr := os.Stat(filepath.Join(caDir, "key.pem")); statErr == nil {
		ca, err = cauth.LoadCa(caDir, 5, 3)
		if err != nil {
			log.Fatalf("load persisted CA from %q: %v", caDir, err)
		}
		log.Printf("Loaded persisted CA from %s", caDir)
	} else {
		ca, err = cauth.NewCa(caDir)
		if err != nil {
			log.Fatalf("init CA: %v", err)
		}
		if err := ca.NewGroup(3, 5); err != nil {
			log.Fatalf("new CA group: %v", err)
		}
		if err := ca.SavePrivateKey(); err != nil {
			log.Fatalf("save CA key: %v", err)
		}
		if err := ca.SaveCertificate(); err != nil {
			log.Fatalf("save CA cert: %v", err)
		}
	}

	caLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatalf("reserve CA port: %v", err)
	}
	caPort := caLis.Addr().(*net.TCPAddr).Port
	_ = caLis.Close()
	go ca.Start("127.0.0.1", strconv.Itoa(caPort))
	defer ca.Shutdown()
	caAddr := fmt.Sprintf("127.0.0.1:%d", caPort)

	for range 50 {
		conn, dialErr := net.DialTimeout("tcp", caAddr, 100*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	clients := make([]*ifrit.Client, 0, *nodes)
	svcs := make([]*blobdht.Service, 0, *nodes)
	tempDirs := make([]string, 0, *nodes)
	defer func() {
		for _, s := range svcs {
			_ = s.Close()
		}
		for _, c := range clients {
			c.Stop()
		}
		for _, d := range tempDirs {
			_ = os.RemoveAll(d)
		}
	}()

	nodeAddrs := make([]string, 0, *nodes)
	for i := range *nodes {
		var (
			certDir        string
			nodeControlDir string
			nodeBlobDir    string
			isNewNode      = true
			tcpPort        int
			udpPort        int
		)
		if *dataDir != "" {
			nodeRoot := filepath.Join(*dataDir, fmt.Sprintf("node-%d", i))
			certDir = filepath.Join(nodeRoot, "certs")
			nodeControlDir = filepath.Join(nodeRoot, "control")
			nodeBlobDir = filepath.Join(nodeRoot, "blobdht")

			savedTCP, savedUDP, exists, portErr := loadSavedNodePorts(certDir)
			if portErr != nil {
				log.Fatalf("load saved certs for node %d from %q: %v", i, certDir, portErr)
			}
			if exists {
				isNewNode = false
				tcpPort = savedTCP
				udpPort = savedUDP
			}
		} else {
			var err error
			certDir, err = os.MkdirTemp("", fmt.Sprintf("ifrit-blobdht-node%d-*", i))
			if err != nil {
				log.Fatalf("create node cert dir: %v", err)
			}
			tempDirs = append(tempDirs, certDir)
		}

		var entryAddrs []string
		if !isNewNode && len(nodeAddrs) > 0 {
			entryAddrs = append([]string(nil), nodeAddrs...)
		}

		c, err := ifrit.NewClient(&ifrit.Config{
			New:                  isNewNode,
			TCPPort:              tcpPort,
			UDPPort:              udpPort,
			Hostname:             "127.0.0.1",
			CertPath:             certDir,
			CAAddr:               caAddr,
			EntryAddrs:           entryAddrs,
			GossipInterval:       300 * time.Millisecond,
			MonitorInterval:      500 * time.Millisecond,
			ViewUpdateInterval:   500 * time.Millisecond,
			PingTimeout:          250 * time.Millisecond,
			PingLimit:            3,
			RemovalTimeout:       2 * time.Second,
			ControlStoreDir:      nodeControlDir,
			ControlStoreSyncMode: *controlSync,
		})
		if err != nil {
			log.Fatalf("new client %d: %v", i, err)
		}
		if *dataDir != "" && isNewNode {
			if err := c.SavePrivateKey(); err != nil {
				log.Fatalf("save private key for node %d: %v", i, err)
			}
			if err := c.SaveCertificate(); err != nil {
				log.Fatalf("save certificate for node %d: %v", i, err)
			}
		}
		nodeAddrs = append(nodeAddrs, c.Self().Addr)
		clients = append(clients, c)

		blobOpts := []blobdht.Option{
			blobdht.WithPartitions(*partitions),
			blobdht.WithChunkSize(uint32(chunkSize)),
			blobdht.WithFaultTolerance(mode),
			blobdht.WithBFTPolicy(blobdht.BFTPolicy{
				ByzantineProb:        *byzProb,
				MaxSampleFailureProb: *maxFailProb,
			}),
			blobdht.WithStaging(stagingMaxMem, blobdht.DefaultStagingTTL),
			blobdht.WithChunkSyncMode(chunkSyncMode),
			blobdht.WithManifestSyncMode(manifestSyncMode),
			blobdht.WithDataPlane(services.DataPlaneConfig{
				GRPCServers:    *grpcServers,
				ConnsPerServer: *connsPerServer,
			}),
		}
		if nodeBlobDir != "" {
			blobOpts = append(blobOpts,
				blobdht.WithDataDir(nodeBlobDir),
				blobdht.WithStagingSpill(filepath.Join(nodeBlobDir, *serviceID, "staging"), stagingMaxDisk),
			)
		}

		svc, err := blobdht.Open(c, *serviceID, blobOpts...)
		if err != nil {
			log.Fatalf("open blobdht on node %d: %v", i, err)
		}
		svcs = append(svcs, svc)

		httpPort := *httpBasePort + i
		go func(nodeIdx, port int, s *blobdht.Service) {
			if err := s.ServeHTTP(port); err != nil {
				log.Printf("node %d HTTP server stopped: %v", nodeIdx, err)
			}
		}(i, httpPort, svc)

		go c.Start()
		log.Printf("node %d started: partition=%d dataAddrs=%v http=http://127.0.0.1:%d",
			i, svc.Partition(), svc.DataAddrs(), httpPort)
	}

	readyCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for i, s := range svcs {
		if err := s.WaitReady(readyCtx); err != nil {
			log.Printf("node %d still bootstrapping: %+v", i, s.Readiness())
		} else {
			st := s.Readiness()
			log.Printf("node %d READY: live=%d/%d partitions=%d/%d sampleK=%d",
				i, st.LiveMembers, st.MinMembers, st.PopulatedPartitions, st.TotalPartitions, st.SampleK)
		}
	}

	fmt.Println("\nBlobDHT cluster running. Example commands:")
	fmt.Printf("  Upload:  curl -T sample.mp4 http://127.0.0.1:%d/user1-bucket/movies/sample.mp4\n", *httpBasePort)
	fmt.Printf("  Browse:  http://127.0.0.1:%d/user1-bucket/\n", *httpBasePort+1)
	fmt.Printf("  VLC:     vlc http://127.0.0.1:%d/user1-bucket/movies/sample.mp4\n", *httpBasePort+1)
	fmt.Printf("  Health:  curl http://127.0.0.1:%d/_health\n", *httpBasePort)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh
	log.Println("Shutting down BlobDHT cluster...")
}
