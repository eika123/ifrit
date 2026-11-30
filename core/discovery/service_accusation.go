package discovery

import (
	"errors"
	"fmt"

	pb "github.com/eika123/ifrit/protobuf"
	"google.golang.org/protobuf/proto"
)

var (
	ErrMalformedServiceAccusation = errors.New("malformed service accusation binary payload")
	ErrNilServiceAccusation       = errors.New("service accusation is nil")
	ErrServiceAccAlreadyExists    = errors.New("service accusation already exists")
	ErrInvalidServiceVersion      = errors.New("service accusation version does not match active service version")
	ErrInvalidServiceAccuser      = errors.New("accuser is not predecessor of accused on given service super-overlay ring")
	ErrServiceNotHosted           = errors.New("peer does not host the specified service")
)

// ServiceAccusation is a signed accusation targeting a specific third-party service instance
// (accused, serviceID, serviceVersion) on ringNum of that service's RingSuperOverlay.
// Targeting the per-service Version inside ServiceNote's VersionVectorImmutable
// ensures unrelated services changing on accused never cancel an active accusation.
type ServiceAccusation struct {
	ringNum        uint32
	serviceVersion uint64
	serviceID      string
	accuser        string
	accused        string
	*signature
}

// NewSignedServiceAccusation creates and ECDSA-signs a ServiceAccusation.
func NewSignedServiceAccusation(
	accused, accuser, serviceID string,
	serviceVersion uint64,
	ringNum uint32,
	s signer,
) (*ServiceAccusation, error) {
	if err := ValidateServiceID(serviceID); err != nil {
		return nil, err
	}
	if accused == "" || accuser == "" {
		return nil, errAccusedId
	}
	if s == nil {
		return nil, errNoPrivKey
	}

	acc := &ServiceAccusation{
		ringNum:        ringNum,
		serviceVersion: serviceVersion,
		serviceID:      serviceID,
		accuser:        accuser,
		accused:        accused,
	}
	r, sigS, err := s.Sign(acc.UnsignedBytes())
	if err != nil {
		return nil, fmt.Errorf("sign service accusation: %w", err)
	}
	acc.signature = &signature{r: r, s: sigS}
	return acc, nil
}

func (a *ServiceAccusation) RingNum() uint32 {
	if a == nil {
		return 0
	}
	return a.ringNum
}

func (a *ServiceAccusation) ServiceVersion() uint64 {
	if a == nil {
		return 0
	}
	return a.serviceVersion
}

func (a *ServiceAccusation) ServiceID() string {
	if a == nil {
		return ""
	}
	return a.serviceID
}

func (a *ServiceAccusation) Accuser() string {
	if a == nil {
		return ""
	}
	return a.accuser
}

func (a *ServiceAccusation) Accused() string {
	if a == nil {
		return ""
	}
	return a.accused
}

func (a *ServiceAccusation) Signature() (r, s []byte) {
	if a == nil || a.signature == nil {
		return nil, nil
	}
	return a.signature.r, a.signature.s
}

func (a *ServiceAccusation) toUnsignedPb() *pb.ServiceAccusation {
	return &pb.ServiceAccusation{
		RingNum:        a.ringNum,
		ServiceVersion: a.serviceVersion,
		ServiceId:      a.serviceID,
		Accuser:        []byte(a.accuser),
		Accused:        []byte(a.accused),
	}
}

// ToPbMsg converts a to its protobuf wire representation (including signature if present).
func (a *ServiceAccusation) ToPbMsg() *pb.ServiceAccusation {
	if a == nil {
		return nil
	}
	msg := a.toUnsignedPb()
	if a.signature != nil {
		msg.Signature = &pb.Signature{
			R: a.signature.r,
			S: a.signature.s,
		}
	}
	return msg
}

// ServiceAccusationFromPb validates and converts a protobuf ServiceAccusation into an internal *ServiceAccusation.
func ServiceAccusationFromPb(pbAcc *pb.ServiceAccusation) (*ServiceAccusation, error) {
	if pbAcc == nil {
		return nil, ErrNilServiceAccusation
	}
	serviceID := pbAcc.GetServiceId()
	if err := ValidateServiceID(serviceID); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedServiceAccusation, err)
	}
	if len(pbAcc.GetAccuser()) == 0 || len(pbAcc.GetAccused()) == 0 {
		return nil, fmt.Errorf("%w: missing accuser or accused", ErrMalformedServiceAccusation)
	}
	var sig *signature
	if pbSig := pbAcc.GetSignature(); pbSig != nil && (len(pbSig.GetR()) > 0 || len(pbSig.GetS()) > 0) {
		sig = &signature{r: pbSig.GetR(), s: pbSig.GetS()}
	}
	return &ServiceAccusation{
		ringNum:        pbAcc.GetRingNum(),
		serviceVersion: pbAcc.GetServiceVersion(),
		serviceID:      serviceID,
		accuser:        string(pbAcc.GetAccuser()),
		accused:        string(pbAcc.GetAccused()),
		signature:      sig,
	}, nil
}

// UnsignedBytes returns the canonical deterministic protobuf representation signed by ECDSA
// and hashed by CryptographicIdentity.
func (a *ServiceAccusation) UnsignedBytes() []byte {
	if a == nil {
		return nil
	}
	b, err := deterministicProtoMarshal.Marshal(a.toUnsignedPb())
	if err != nil {
		return nil
	}
	return b
}

func (a *ServiceAccusation) CryptographicIdentity() []byte {
	return a.UnsignedBytes()
}

// MarshalBinary encodes the signed ServiceAccusation as protobuf bytes for reconcile.ItemCodec transfer.
func (a *ServiceAccusation) MarshalBinary() ([]byte, error) {
	if a == nil {
		return nil, ErrNilServiceAccusation
	}
	return deterministicProtoMarshal.Marshal(a.ToPbMsg())
}

// UnmarshalServiceAccusation decodes a protobuf-encoded ServiceAccusation.
func UnmarshalServiceAccusation(data []byte) (*ServiceAccusation, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("%w: empty payload", ErrMalformedServiceAccusation)
	}
	var pbAcc pb.ServiceAccusation
	if err := proto.Unmarshal(data, &pbAcc); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedServiceAccusation, err)
	}
	return ServiceAccusationFromPb(&pbAcc)
}
