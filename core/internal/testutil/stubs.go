package testutil

import (
	"crypto/ecdsa"
	"crypto/x509"
	"sync"
	"time"

	"github.com/eika123/ifrit/crypto"
	pb "github.com/eika123/ifrit/protobuf"
	"google.golang.org/grpc"
)

// TODO we need to decide upon stubs or not stubs etc, not just copy stuff, this is really ugly
type CryptoStub struct {
	priv *ecdsa.PrivateKey
}

func NewCryptoStub(priv *ecdsa.PrivateKey) *CryptoStub {
	return &CryptoStub{priv: priv}
}

func (cs *CryptoStub) Priv() *ecdsa.PrivateKey {
	return cs.priv
}

func (cs *CryptoStub) Sign(data []byte) ([]byte, []byte, error) {
	return crypto.Sign(cs.priv, data)
}

type CmStub struct {
	cert   *x509.Certificate
	caCert *x509.Certificate
}

func NewCmStub(cert, caCert *x509.Certificate) *CmStub {
	return &CmStub{cert: cert, caCert: caCert}
}

func (cm *CmStub) Certificate() *x509.Certificate {
	return cm.cert
}

func (cm *CmStub) CaCertificate() *x509.Certificate {
	return cm.caCert
}

func (cm *CmStub) ContactList() []*x509.Certificate {
	return nil
}

func (cm *CmStub) NumRings() uint32 {
	return 32
}

func (cm *CmStub) Trusted() bool {
	return false
}

/////

type PingStub struct {
	PongReply  *pb.Pong
	Err        error
	CustomPong func(p *pb.Ping) (*pb.Pong, error)
}

func (ps *PingStub) Pause(t time.Duration) {
}

func (ps *PingStub) Start() {
}

func (ps *PingStub) Stop() {
}

func (ps *PingStub) Ping(addr string, m *pb.Ping) (*pb.Pong, error) {
	if ps.CustomPong != nil {
		return ps.CustomPong(m)
	}
	if ps.Err != nil {
		return nil, ps.Err
	}
	if ps.PongReply != nil {
		return ps.PongReply, nil
	}
	return &pb.Pong{}, nil
}

type CommStub struct {
	mu      sync.Mutex
	started bool
	stopped bool
}

func (cs *CommStub) IsStarted() bool {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	return cs.started
}

func (cs *CommStub) IsStopped() bool {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	return cs.stopped
}

func (cs *CommStub) RegisterService(*grpc.ServiceDesc, any) {
}

func (cs *CommStub) ClientConn(string) (grpc.ClientConnInterface, error) {
	return nil, nil
}

func (cs *CommStub) CloseConn(addr string) {
}

func (cs *CommStub) Addr() string {
	return "addr"
}

func (cs *CommStub) Start() {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	cs.started = true
}

func (cs *CommStub) Stop() {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	cs.stopped = true
}
