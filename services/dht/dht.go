package dht

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"slices"
	"sync"

	"github.com/eika123/ifrit/digestmaps"
	"github.com/eika123/ifrit/reconcile/ratelessIBLT"
	"github.com/eika123/ifrit/services"
)

var (
	errNoLivePeerFound = errors.New("No live peer found")
)

// Item is a replicated key-value entry stored in the DHT.
// type Item[K comparable, T any] = digestmaps.Item[K, T]
type Item = digestmaps.Item[string, []byte]

type PeerAddr struct {
	peerID    string
	hostname  string
	httpPort  int
	grpcPort  int
	serviceID string
}

// enables easy use of the digestmaps.DefaultHasher --> digestmaps.Digestsymbol
func (p PeerAddr) ID() string {
	return fmt.Sprintf("%s:%d--%s", p.hostname, p.httpPort, p.serviceID)
}

func (service *Service) hashPeerInfo(peerInfo PeerAddr) digestmaps.DigestSymbol {
	return service.hasher(peerInfo)
}

func hashItem(item Item) digestmaps.DigestSymbol {
	h := sha256.New()
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(item.Key)))
	_, _ = h.Write(lenBuf[:])
	_, _ = h.Write([]byte(item.Key))
	_, _ = h.Write(item.Value)
	sum := h.Sum(nil)
	return digestmaps.DigestSymbol(binary.BigEndian.Uint64(sum[:8]))
}

type selfInfo struct {
	partition uint64
	addr      PeerAddr
}

// Service is a replicated DHT service running on top of an Ifrit services.Endpoint,
// owning its replicated store(s) directly.
type Service struct {
	*services.Endpoint
	partitions     uint64
	items          *ratelessIBLT.KeyedReconcilableStore[string, []byte]
	secondaryIndex map[string][]digestmaps.DigestSymbol

	// table of partition number --> peer
	partitionToMembers map[uint64][]PeerAddr

	self selfInfo

	//hasher digestmaps.DefaultHasher[PeerAddr]
	hasher digestmaps.Hasher[PeerAddr, digestmaps.DigestSymbol]

	mu sync.RWMutex
}

func (service *Service) choosePartition(digest digestmaps.DigestSymbol) uint64 {
	if service.partitions <= 1 {
		return 0
	}
	return uint64(digest) % service.partitions
}

// returns a clone of the secondary index digests
func (service *Service) secondaryIndexDigests(key string) []digestmaps.DigestSymbol {
	service.mu.RLock()
	defer service.mu.RUnlock()
	return slices.Clone(service.secondaryIndex[key])
}

func (service *Service) localPartitionMapLen(prt uint64) uint64 {
	service.mu.RLock()
	defer service.mu.RUnlock()
	return uint64(len(service.partitionToMembers[prt]))

}

func (service *Service) findPartitionMember(prt uint64) (PeerAddr, error) {
	var zero PeerAddr
	if prt == service.self.partition {
		return service.self.addr, nil
	}

	// "load balancing" to other peers by random lookup -- I.e
	// a node that knows about several peers in a partition will route
	// traffic evenly to each peer

	l := service.localPartitionMapLen(prt)

	// if l < 1 + [(allMembers / partitions) / 3],
	// populate more members into service.partitionToMembers[prt]
	allMembersAddr := service.MemberAddrs()
	p := int(service.partitions)
	m := len(allMembersAddr)
	if p > 0 && l < uint64(1+(m/p)/3) {
		_ = service.populatePartitionToPeerMap()
	}
	l = service.localPartitionMapLen(prt)

	if l == 0 {
		return zero, errNoLivePeerFound
	}

	peerIdx := rand.Uint64() % l

	service.mu.RLock()
	candidate := service.partitionToMembers[prt][peerIdx]
	service.mu.RUnlock()

	if service.IsLiveMember(candidate.peerID) {
		return candidate, nil
	}

	// populate the partition -> candidate map, and try all candidates
	service.populatePartitionToPeerMap()

	service.mu.RLock()
	defer service.mu.RUnlock()
	for _, cand := range service.partitionToMembers[prt] {
		if service.IsLiveMember(cand.peerID) {
			return cand, nil
		}
	}
	return zero, errNoLivePeerFound
}

func (service *Service) choosePeerPartition(addr PeerAddr) uint64 {
	return uint64(service.hashPeerInfo(addr)) % service.partitions
}

func (service *Service) addPeerToPartionIndex(addr PeerAddr) {
	if service.partitionToMembers == nil {
		service.partitionToMembers = make(map[uint64][]PeerAddr)
	}
	p := service.choosePeerPartition(addr)
	if slices.ContainsFunc(service.partitionToMembers[p], func(existing PeerAddr) bool {
		if addr.peerID != "" && existing.peerID != "" {
			return existing.peerID == addr.peerID
		}
		return existing == addr
	}) {
		return
	}
	service.partitionToMembers[p] = append(service.partitionToMembers[p], addr)
}

func (service *Service) addHashToSecondaryIndex(key string, digest digestmaps.DigestSymbol) bool {
	service.mu.Lock()
	defer service.mu.Unlock()

	if service.secondaryIndex == nil {
		service.secondaryIndex = make(map[string][]digestmaps.DigestSymbol)
	}
	if slices.Contains(service.secondaryIndex[key], digest) {
		return false
	}
	service.secondaryIndex[key] = append(service.secondaryIndex[key], digest)
	return true
}
