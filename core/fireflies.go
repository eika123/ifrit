package core

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"time"

	"github.com/eika123/ifrit/core/discovery"
	"github.com/eika123/ifrit/crypto"
	pb "github.com/eika123/ifrit/protobuf"
	"github.com/golang/protobuf/proto"
	log "github.com/inconshreveable/log15"
)

// Fingerprints returns the current 8-byte store fingerprints for UDP Pong replies.
func (n *Node) Fingerprints() Fingerprints {
	return Fingerprints{
		Data:        n.FingerprintData(),
		Accusations: n.AccusationFingerprintBytes(),
		View:        n.ViewFingerprintBytes(),
		Services:    n.ServiceFingerprintBytes(),
	}
}

var (
	errDead                 = errors.New("Peer is dead")
	errInvalidPongSignature = errors.New("Invalid signature on pong message")
)

// /////////////// Fireflies ring maintenance //////////////////////////////
func (n *Node) rebuttal() {
	neighbours := n.view.GossipPartners()

	selfNote := n.view.SelfNote()
	if selfNote == nil {
		return
	}
	noteMsg := selfNote.ToPbMsg()

	baseMsg := &pb.AnnounceRequest{
		OwnNote:    noteMsg,
		IsRebuttal: true,
	}

	adv := n.AdversarialPolicy()

	for _, peer := range neighbours {
		msg, suppress := adv.shouldSuppressRebuttal(peer, baseMsg)
		if suppress || msg == nil {
			log.Debug("Adversary: suppressed rebuttal to peer", "addr", peer.Addr)
			continue
		}

		_, err := n.announce(n.syncCtx, peer.Addr, msg)
		if err != nil {
			log.Error(err.Error(), "addr", peer.Addr)
			continue
		}
	}
}

func (n *Node) gossip() {
	n.gossipWithStoreReconcilers()
	n.reconcileServiceStores()
}

func (n *Node) monitor() {
	adv := n.AdversarialPolicy()

	// Fireflies protocol: ping one successor per ring,
	// up to ringsPingedPerInterval in total.
	for i := 1; i <= n.ringsPingedPerInterval; i++ {
		peer, ringNum := n.view.MonitorTarget()
		if peer == nil {
			continue
		}

		err := n.fd.probe(peer)
		if err == errDead {
			log.Debug("Monitor --> Successor dead, accusing", "succ", peer.Addr, "ringNum", ringNum)
			peerNote, found := n.view.ActiveNote(peer.Id)

			// Will always have note for a peer in our liveView, except when the peer stems
			// from the initial contact list of the CA, if it's dead
			// we should remove it to ensure it doesn't stay in our liveView.
			// Not possible to accuse a peer without a note.
			if !found || peerNote == nil {
				n.view.RemoveLive(peer)
				log.Debug("Monitor -- Removing live peer due to not having note and being accused",
					"addr", peer.Addr)
				continue
			}

			if adv.shouldSuppressAccusation(peer, ringNum) {
				log.Debug("Adversary: suppressed accusation against peer", "addr", peer.Addr, "ringNum", ringNum)
				continue
			}

			err := n.view.CreateAccusation(peer, peerNote, ringNum, n.cs)
			if err == discovery.ErrAccAlreadyExists || err == nil {
				live := n.view.IsAlive(peer)
				if exists := n.view.HasTimer(peer); !exists && live {
					n.view.StartTimer(peer, peerNote, n.self)
				}
			} else {
				log.Error(err.Error())
			}
		}

		if err == errInvalidPongSignature {
			log.Debug("Monitor -- Invalid pong signature, successor is malicious (or this implementation is just buggy!)", "succ", peer.Addr)
		}

		if err != nil && err != errInvalidPongSignature {
			log.Error(err.Error(), "Monitor -- successor peer addr:", peer.Addr)
		}
	}
}

func (n *Node) gossipLoop() {
	defer n.wg.Done()

	for {
		select {
		case <-n.exitChan:
			log.Info("Exiting gossiping")
			return
		case <-time.After(n.getGossipTimeout()):
			n.gossip()
		}
	}
}

func (n *Node) monitorLoop() {
	defer n.wg.Done()

	for {
		select {
		case <-n.exitChan:
			log.Info("Stopping monitoring")
			return
		case <-time.After(n.monitorTimeout):
			n.monitor()
		}
	}
}

// fireflies describes a way to estimate round-trip-times, packet loss etc.
// This can be used for that
func (n *Node) setGossipTimeout(timeout int) {
	n.gossipTimeoutMutex.Lock()
	defer n.gossipTimeoutMutex.Unlock()

	n.gossipTimeout = (time.Duration(timeout) * time.Second)
}

func (n *Node) getGossipTimeout() time.Duration {
	n.gossipTimeoutMutex.RLock()
	defer n.gossipTimeoutMutex.RUnlock()

	return n.gossipTimeout
}

///////////////////////////////////////////////////////////////////////////

// /////////////////// Failure detector module /////////////////////////////
type failureDetector struct {
	ps             pingService
	maxFailedPings uint32
}

type pingService interface {
	Pause(time.Duration)
	Ping(string, *pb.Ping) (*pb.Pong, error)
	Start()
	Stop()
}

func newFd(ps pingService, maxPing uint32) *failureDetector {
	return &failureDetector{
		ps:             ps,
		maxFailedPings: maxPing,
	}
}

func (fd *failureDetector) stopServing(d time.Duration) {
	fd.ps.Pause(d)
}

func (fd *failureDetector) validPong(pong *pb.Pong, pingMsg *pb.Ping, dest *discovery.Peer) bool {
	sign := pong.GetSignature()
	if sign == nil || !bytes.Equal(pong.GetNonce(), pingMsg.GetNonce()) {
		return false
	}

	content := PongContent(pong.GetNonce(), pong.GetFingerprintData(), pong.GetFingerprintAccusations(), pong.GetFingerprintView(), pong.GetFingerprintServices())
	return crypto.Verify(content, sign.GetR(), sign.GetS(), dest.PublicKey())
}

func (fd *failureDetector) probe(dest *discovery.Peer) error {
	msg := &pb.Ping{
		Nonce: genNonce(),
	}

	pong, err := fd.ps.Ping(dest.PingAddr, msg)
	if err != nil {
		dest.IncrementPingCount()
		if dest.NumPing() >= fd.maxFailedPings {
			return errDead
		}

		return err
	}

	if !fd.validPong(pong, msg, dest) {
		dest.IncrementPingCount()
		if dest.NumPing() >= fd.maxFailedPings {
			return errDead
		}
		return errInvalidPongSignature
	}

	dest.ResetPingCount()
	dest.SetFingerprints(
		pong.GetFingerprintData(),
		pong.GetFingerprintAccusations(),
		pong.GetFingerprintView(),
		pong.GetFingerprintServices(),
	)

	return nil
}

func (fd *failureDetector) start() {
	fd.ps.Start()
}

func (fd *failureDetector) stop() {
	fd.ps.Stop()
}

func genNonce() []byte {
	nonce := make([]byte, 32)
	rand.Read(nonce)
	return nonce
}

///////////////////////////////////////////////////////////////////////

// udpBufferSize defines the maximum UDP receive buffer size for ping/pong datagrams.
// Set to 4096 bytes to accommodate large P-521 ECDSA signatures, nonces, and framed fingerprints
// without risking packet truncation.
const udpBufferSize = 4096

// Fingerprints bundles the four 8-byte store fingerprints piggybacked on UDP Pong replies.
type Fingerprints struct {
	Data        []byte
	Accusations []byte
	View        []byte
	Services    []byte
}

type pingServer struct {
	conn *net.UDPConn

	exitChan  chan bool
	pauseChan chan time.Duration

	signer
	timeout time.Duration

	fpProvider func() Fingerprints
}

func newPingServer(s signer, conn *net.UDPConn, timeout time.Duration, fpProvider func() Fingerprints) (*pingServer, error) {
	if timeout <= 0 {
		timeout = time.Second * 5
	}
	return &pingServer{
		conn:      conn,
		exitChan:  make(chan bool, 1),
		pauseChan: make(chan time.Duration, 1),
		signer:    s,
		timeout:   timeout,

		// smack on from node.Fingerprint() or mock in tests
		fpProvider: fpProvider,
	}, nil
}

func (us *pingServer) Ping(addr string, p *pb.Ping) (*pb.Pong, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}

	c, err := net.DialUDP("udp", nil, udpAddr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(us.timeout))

	data, err := proto.Marshal(p)
	if err != nil {
		return nil, err
	}

	_, err = c.Write(data)
	if err != nil {
		return nil, err
	}

	bytes := make([]byte, udpBufferSize)

	n, err := c.Read(bytes)
	if err != nil {
		return nil, err
	}

	pong := &pb.Pong{}

	err = proto.Unmarshal(bytes[:n], pong)
	if err != nil {
		return nil, err
	}

	return pong, nil
}

func (us *pingServer) Start() {
	bytes := make([]byte, udpBufferSize)
	for {
		select {
		case d := <-us.pauseChan:
			time.Sleep(d)
		case <-us.exitChan:
			return
		default:
			n, addr, err := us.conn.ReadFrom(bytes)
			if err != nil {
				log.Error(err.Error())
				continue
			}

			var ping pb.Ping
			if err := proto.Unmarshal(bytes[:n], &ping); err != nil {
				log.Error("failed to unmarshal ping", "err", err)
				continue
			}

			fps := us.getFingerprints()
			content := PongContent(ping.GetNonce(), fps.Data, fps.Accusations, fps.View, fps.Services)
			r, s, err := us.Sign(content)
			if err != nil {
				log.Error(err.Error())
				continue
			}

			pong := &pb.Pong{
				Nonce: ping.GetNonce(),
				Signature: &pb.Signature{
					R: r,
					S: s,
				},
				FingerprintData:        fps.Data,
				FingerprintAccusations: fps.Accusations,
				FingerprintView:        fps.View,
				FingerprintServices:    fps.Services,
			}

			resp, err := proto.Marshal(pong)
			if err != nil {
				log.Error(err.Error())
				continue
			}

			us.conn.SetWriteDeadline(time.Now().Add(time.Second * 3))
			_, err = us.conn.WriteTo(resp, addr)
			if err != nil {
				log.Error(err.Error())
				continue
			}
		}
	}
}

func (us *pingServer) getFingerprints() Fingerprints {
	if us.fpProvider != nil {
		return us.fpProvider()
	}
	return Fingerprints{}
}

func (us *pingServer) Pause(d time.Duration) {
	us.pauseChan <- d
}

func (us *pingServer) Stop() {
	close(us.exitChan)
	us.conn.Close()
}

func appendFramed(dst []byte, field []byte) []byte {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(field)))
	dst = append(dst, lenBuf[:]...)
	return append(dst, field...)
}

// PongContent returns the canonical serialized semantic content of a Pong message
// (nonce, fingerprint_data, fingerprint_accusations, fingerprint_view, and fingerprint_services)
// using length-prefixed framing to prevent field-boundary shifting attacks.
func PongContent(nonce []byte, fpData []byte, fpAcc []byte, fpView []byte, fpServices []byte) []byte {
	totalLen := 4*5 + len(nonce) + len(fpData) + len(fpAcc) + len(fpView) + len(fpServices)
	content := make([]byte, 0, totalLen)
	content = appendFramed(content, nonce)
	content = appendFramed(content, fpData)
	content = appendFramed(content, fpAcc)
	content = appendFramed(content, fpView)
	content = appendFramed(content, fpServices)
	return content
}
