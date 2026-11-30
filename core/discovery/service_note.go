package discovery

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/eika123/ifrit/digestmaps"
	pb "github.com/eika123/ifrit/protobuf"
	"google.golang.org/protobuf/proto"
)

const (
	// MaxServiceIDLength is the maximum permitted byte length of a service identifier.
	MaxServiceIDLength = 64

	// MaxServicesPerNote caps the number of hosted services in a single ServiceNote
	// to bound wire payloads and memory consumption against Byzantine peers.
	MaxServicesPerNote = 128

	// MaxDataAddrsPerService caps the number of dedicated data-plane server addresses
	// advertised per service entry to bound wire payloads against Byzantine peers.
	MaxDataAddrsPerService = 16

	// MaxDataAddrLength caps the byte length of a single data-plane host:port string.
	MaxDataAddrLength = 256
)

var deterministicProtoMarshal = proto.MarshalOptions{Deterministic: true}

var (
	ErrInvalidServiceID     = errors.New("invalid service id: must match [a-z0-9._-]{1,64}")
	ErrTooManyServices      = errors.New("service note exceeds maximum service count")
	ErrTooManyDataAddrs     = errors.New("service entry exceeds maximum data address count")
	ErrInvalidDataAddr      = errors.New("invalid service data address")
	ErrMalformedServiceNote = errors.New("malformed service note binary payload")
	ErrNilServiceNote       = errors.New("service note is nil")
)

// ValidateServiceID checks that serviceID is non-empty, at most 64 bytes, and contains
// only lowercase ASCII letters, digits, '.', '_', or '-'.
func ValidateServiceID(serviceID string) error {
	if len(serviceID) == 0 || len(serviceID) > MaxServiceIDLength {
		return fmt.Errorf("%w: %q", ErrInvalidServiceID, serviceID)
	}
	for i := range len(serviceID) {
		c := serviceID[i]
		valid := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if !valid {
			return fmt.Errorf("%w: %q", ErrInvalidServiceID, serviceID)
		}
	}
	return nil
}

// ValidateDataAddr checks that addr is a valid host:port string with a port in 1..65535
// and length <= MaxDataAddrLength, containing no ASCII whitespace or control characters.
// Uses net.SplitHostPort (rather than netip.ParseAddrPort) so DNS hostnames such as
// Docker service names remain valid alongside IPv4 and bracketed IPv6 literals.
func ValidateDataAddr(addr string) error {
	if len(addr) == 0 || len(addr) > MaxDataAddrLength {
		return fmt.Errorf("%w: %q", ErrInvalidDataAddr, addr)
	}
	if strings.ContainsFunc(addr, func(r rune) bool { return r <= 0x20 || r >= 0x7f }) {
		return fmt.Errorf("%w: invalid character in %q", ErrInvalidDataAddr, addr)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return fmt.Errorf("%w: %q", ErrInvalidDataAddr, addr)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return fmt.Errorf("%w: invalid port in %q", ErrInvalidDataAddr, addr)
	}
	return nil
}

// CanonicalizeDataAddrs validates, deduplicates, sorts, and defensively clones addrs.
// Returns nil, nil when addrs is empty.
func CanonicalizeDataAddrs(addrs []string) ([]string, error) {
	if len(addrs) == 0 {
		return nil, nil
	}
	if len(addrs) > MaxDataAddrsPerService {
		return nil, fmt.Errorf("%w: %d > %d", ErrTooManyDataAddrs, len(addrs), MaxDataAddrsPerService)
	}
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		if err := ValidateDataAddr(a); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	slices.Sort(out)
	out = slices.Compact(out)
	return out, nil
}

// ServiceEntry identifies a hosted service and its optional dedicated data-plane
// gRPC server addresses (host:port). Empty DataAddrs means the service shares the
// host's Fireflies control gRPC address.
type ServiceEntry struct {
	ID        string
	DataAddrs []string
}

func serviceKeyExtractor(entry ServiceEntry) string {
	return entry.ID
}

func serviceEntryHasher(vi digestmaps.VersionedItem[ServiceEntry]) digestmaps.DigestSymbol {
	h := sha256.New()
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(len(vi.Item.ID)))
	h.Write(buf[:])
	h.Write([]byte(vi.Item.ID))
	binary.BigEndian.PutUint64(buf[:], vi.Version)
	h.Write(buf[:])

	addrs := canonicalSliceNoErr(vi.Item.DataAddrs)
	binary.BigEndian.PutUint64(buf[:], uint64(len(addrs)))
	h.Write(buf[:])
	for _, a := range addrs {
		binary.BigEndian.PutUint64(buf[:], uint64(len(a)))
		h.Write(buf[:])
		h.Write([]byte(a))
	}
	sum := h.Sum(nil)
	return digestmaps.DigestSymbol(binary.BigEndian.Uint64(sum[:8]))
}

func canonicalSliceNoErr(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	cp := slices.Clone(in)
	slices.Sort(cp)
	return slices.Compact(cp)
}

// NewServiceVector returns an empty immutable version vector for a node's hosted services.
func NewServiceVector() digestmaps.VersionVectorImmutable[string, ServiceEntry, digestmaps.DigestSymbol] {
	return digestmaps.NewVersionVectorImmutable(
		serviceKeyExtractor,
		serviceEntryHasher,
	)
}

// ServiceNote is a signed, epoch-versioned snapshot of all third-party services
// hosted by a peer, wrapping a VersionVectorImmutable mapping serviceID -> (ServiceEntry, version).
// It is the Service Discovery counterpart to Fireflies' host Note.
type ServiceNote struct {
	id        string
	services  digestmaps.VersionVectorImmutable[string, ServiceEntry, digestmaps.DigestSymbol]
	signature *signature
}

// NewSignedServiceNote creates and ECDSA-signs a ServiceNote for peer id.
func NewSignedServiceNote(
	id string,
	services digestmaps.VersionVectorImmutable[string, ServiceEntry, digestmaps.DigestSymbol],
	s signer,
) (*ServiceNote, error) {
	if id == "" {
		return nil, errPeerId
	}
	if services == nil {
		services = NewServiceVector()
	}
	if services.Size() > MaxServicesPerNote {
		return nil, ErrTooManyServices
	}
	if s == nil {
		return nil, errNoPrivKey
	}

	// Validate and defensively clone all entries so caller mutations cannot corrupt signed bytes.
	elems := digestmaps.OrderedElements(services, serviceKeyExtractor)
	cleanItems := make([]digestmaps.VersionedItem[ServiceEntry], 0, len(elems))
	for _, elem := range elems {
		if err := ValidateServiceID(elem.Item.ID); err != nil {
			return nil, err
		}
		canonAddrs, err := CanonicalizeDataAddrs(elem.Item.DataAddrs)
		if err != nil {
			return nil, err
		}
		cleanItems = append(cleanItems, digestmaps.VersionedItem[ServiceEntry]{
			Item:    ServiceEntry{ID: elem.Item.ID, DataAddrs: canonAddrs},
			Version: elem.Version,
		})
	}
	cleanVV := digestmaps.NewVersionVectorImmutableSnapshot(
		services.Epoch(),
		serviceKeyExtractor,
		serviceEntryHasher,
		cleanItems...,
	)

	note := &ServiceNote{
		id:       id,
		services: cleanVV,
	}
	r, sigS, err := s.Sign(note.UnsignedBytes())
	if err != nil {
		return nil, fmt.Errorf("sign service note: %w", err)
	}
	note.signature = &signature{r: r, s: sigS}
	return note, nil
}

func (n *ServiceNote) Id() string {
	if n == nil {
		return ""
	}
	return n.id
}

func (n *ServiceNote) Epoch() uint64 {
	if n == nil || n.services == nil {
		return 0
	}
	return n.services.Epoch()
}

func (n *ServiceNote) HasService(serviceID string) bool {
	if n == nil || n.services == nil {
		return false
	}
	return n.services.ContainsKey(serviceID)
}

func (n *ServiceNote) ServiceVersion(serviceID string) (uint64, bool) {
	if n == nil || n.services == nil {
		return 0, false
	}
	entry, ok := n.services.GetOne(serviceID)
	if !ok {
		return 0, false
	}
	return entry.Version, true
}

// DataAddrs returns a defensive copy of the dedicated data-plane addresses
// advertised for serviceID, or nil if none were advertised.
func (n *ServiceNote) DataAddrs(serviceID string) []string {
	if n == nil || n.services == nil {
		return nil
	}
	entry, ok := n.services.GetOne(serviceID)
	if !ok || len(entry.Item.DataAddrs) == 0 {
		return nil
	}
	return slices.Clone(entry.Item.DataAddrs)
}

func (n *ServiceNote) Services() map[string]uint64 {
	if n == nil || n.services == nil {
		return nil
	}
	return n.services.Versions()
}

func (n *ServiceNote) Vector() digestmaps.VersionVectorImmutable[string, ServiceEntry, digestmaps.DigestSymbol] {
	if n == nil {
		return nil
	}
	return n.services
}

func (n *ServiceNote) Signature() (r, s []byte) {
	if n == nil || n.signature == nil {
		return nil, nil
	}
	return n.signature.r, n.signature.s
}

// toUnsignedPb constructs the canonical sorted unsigned protobuf representation of n.
func (n *ServiceNote) toUnsignedPb() *pb.ServiceNote {
	ordered := digestmaps.OrderedElements(n.services, serviceKeyExtractor)
	entries := make([]*pb.ServiceEntry, 0, len(ordered))
	for _, entry := range ordered {
		entries = append(entries, &pb.ServiceEntry{
			Id:        entry.Item.ID,
			Version:   entry.Version,
			DataAddrs: canonicalSliceNoErr(entry.Item.DataAddrs),
		})
	}
	return &pb.ServiceNote{
		Id:       []byte(n.id),
		Epoch:    n.Epoch(),
		Services: entries,
	}
}

// ToPbMsg converts n to its protobuf wire representation (including signature if present).
func (n *ServiceNote) ToPbMsg() *pb.ServiceNote {
	if n == nil {
		return nil
	}
	msg := n.toUnsignedPb()
	if n.signature != nil {
		msg.Signature = &pb.Signature{
			R: n.signature.r,
			S: n.signature.s,
		}
	}
	return msg
}

// ServiceNoteFromPb validates and converts a protobuf ServiceNote into an internal *ServiceNote,
// reconstructing its VersionVectorImmutable with exact wire epoch and fingerprint.
func ServiceNoteFromPb(pbNote *pb.ServiceNote) (*ServiceNote, error) {
	if pbNote == nil {
		return nil, ErrNilServiceNote
	}
	if len(pbNote.GetId()) == 0 {
		return nil, fmt.Errorf("%w: empty peer id", ErrMalformedServiceNote)
	}
	pbServices := pbNote.GetServices()
	if len(pbServices) > MaxServicesPerNote {
		return nil, fmt.Errorf("%w: count %d > %d", ErrTooManyServices, len(pbServices), MaxServicesPerNote)
	}

	items := make([]digestmaps.VersionedItem[ServiceEntry], 0, len(pbServices))
	for _, entry := range pbServices {
		svcID := entry.GetId()
		if err := ValidateServiceID(svcID); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrMalformedServiceNote, err)
		}
		if len(entry.GetDataAddrs()) > MaxDataAddrsPerService {
			return nil, fmt.Errorf("%w: %d > %d", ErrTooManyDataAddrs, len(entry.GetDataAddrs()), MaxDataAddrsPerService)
		}
		canonAddrs, err := CanonicalizeDataAddrs(entry.GetDataAddrs())
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrMalformedServiceNote, err)
		}
		items = append(items, digestmaps.VersionedItem[ServiceEntry]{
			Item:    ServiceEntry{ID: svcID, DataAddrs: canonAddrs},
			Version: entry.GetVersion(),
		})
	}

	vv := digestmaps.NewVersionVectorImmutableSnapshot(
		pbNote.GetEpoch(),
		serviceKeyExtractor,
		serviceEntryHasher,
		items...,
	)
	var sig *signature
	if pbSig := pbNote.GetSignature(); pbSig != nil && (len(pbSig.GetR()) > 0 || len(pbSig.GetS()) > 0) {
		sig = &signature{r: pbSig.GetR(), s: pbSig.GetS()}
	}
	return &ServiceNote{
		id:        string(pbNote.GetId()),
		services:  vv,
		signature: sig,
	}, nil
}

// UnsignedBytes returns the canonical deterministic protobuf representation of
// (id, epoch, sorted (serviceID, serviceVersion, canonical DataAddrs) entries)
// used for both ECDSA signing and CryptographicIdentity SHA-256 hashing.
func (n *ServiceNote) UnsignedBytes() []byte {
	if n == nil {
		return nil
	}
	b, err := deterministicProtoMarshal.Marshal(n.toUnsignedPb())
	if err != nil {
		return nil
	}
	return b
}

// CryptographicIdentity returns the canonical unsigned payload bytes so
// digestmaps.DefaultHasher hashes (id, epoch, canonical entries) with SHA-256
// rather than relying on the linear 64-bit XOR vector fingerprint.
func (n *ServiceNote) CryptographicIdentity() []byte {
	return n.UnsignedBytes()
}

// MarshalBinary encodes the signed ServiceNote as protobuf bytes for reconcile.ItemCodec transfer.
func (n *ServiceNote) MarshalBinary() ([]byte, error) {
	if n == nil {
		return nil, ErrNilServiceNote
	}
	return deterministicProtoMarshal.Marshal(n.ToPbMsg())
}

// UnmarshalServiceNote decodes a protobuf-encoded ServiceNote and reconstructs
// its underlying VersionVectorImmutable with exact wire epoch and fingerprint.
func UnmarshalServiceNote(data []byte) (*ServiceNote, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("%w: empty payload", ErrMalformedServiceNote)
	}
	var pbNote pb.ServiceNote
	if err := proto.Unmarshal(data, &pbNote); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedServiceNote, err)
	}
	return ServiceNoteFromPb(&pbNote)
}
