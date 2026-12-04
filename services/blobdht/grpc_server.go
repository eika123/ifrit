package blobdht

import (
	"context"
	"errors"

	"github.com/eika123/ifrit/digestmaps"
	"io"
	"sync"

	"github.com/eika123/ifrit/services"
	blobdhtpb "github.com/eika123/ifrit/services/blobdht/proto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const blobServiceIDMetadataKey = "blobdht-service-id"

// blobRPCMux multiplexes inbound BlobDHT gRPC calls by "blobdht-service-id" metadata
// so multiple independent blobdht services can share one Host or one services.DataPlane.
type blobRPCMux struct {
	blobdhtpb.UnimplementedBlobDHTServer
	mu       sync.RWMutex
	services map[string]*Service
}

func ensureBlobRPCMux(th services.TransportHost) (*blobRPCMux, error) {
	inst, err := th.EnsureGRPCService(&blobdhtpb.BlobDHT_ServiceDesc, func() (any, error) {
		return &blobRPCMux{
			services: make(map[string]*Service),
		}, nil
	})
	if err != nil {
		return nil, err
	}
	mux, ok := inst.(*blobRPCMux)
	if !ok {
		return nil, errors.New("blobdht: unexpected gRPC service instance mounted for BlobDHT")
	}
	return mux, nil
}

func (m *blobRPCMux) register(serviceID string, s *Service) {
	m.mu.Lock()
	m.services[serviceID] = s
	m.mu.Unlock()
}

func (m *blobRPCMux) unregister(serviceID string) {
	m.mu.Lock()
	delete(m.services, serviceID)
	m.mu.Unlock()
}

// resolveService looks up the target *Service from the incoming "blobdht-service-id" gRPC metadata.
func (m *blobRPCMux) resolveService(ctx context.Context) (*Service, error) {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return nil, status.Error(codes.InvalidArgument, "missing blobdht-service-id metadata")
	}
	vals := md.Get(blobServiceIDMetadataKey)
	if len(vals) == 0 || vals[0] == "" {
		return nil, status.Error(codes.InvalidArgument, "missing blobdht-service-id metadata")
	}
	m.mu.RLock()
	svc, found := m.services[vals[0]]
	m.mu.RUnlock()
	if !found || svc == nil {
		return nil, status.Errorf(codes.NotFound, "unknown blobdht service %q", vals[0])
	}
	return svc, nil
}

func withBlobServiceMetadata(ctx context.Context, serviceID string) context.Context {
	return metadata.AppendToOutgoingContext(ctx, blobServiceIDMetadataKey, serviceID)
}

func (m *blobRPCMux) GetManifestDigest(ctx context.Context, req *blobdhtpb.GetManifestRequest) (*blobdhtpb.GetManifestDigestResponse, error) {
	svc, err := m.resolveService(ctx)
	if err != nil {
		return nil, err
	}
	digest, version, ok, err := svc.manifests.GetDigest(req.GetBucket(), req.GetKey())
	if err != nil {
		return nil, status.Errorf(codes.Internal, "get manifest digest: %v", err)
	}
	if !ok {
		return &blobdhtpb.GetManifestDigestResponse{Found: false}, nil
	}
	return &blobdhtpb.GetManifestDigestResponse{
		Found:          true,
		ManifestDigest: digest[:],
		Version:        version,
	}, nil
}

func (m *blobRPCMux) GetManifest(ctx context.Context, req *blobdhtpb.GetManifestRequest) (*blobdhtpb.GetManifestResponse, error) {
	svc, err := m.resolveService(ctx)
	if err != nil {
		return nil, err
	}
	manifest, _, ok, err := svc.manifests.Get(req.GetBucket(), req.GetKey())
	if err != nil {
		return nil, status.Errorf(codes.Internal, "get manifest: %v", err)
	}
	if !ok {
		return &blobdhtpb.GetManifestResponse{Found: false}, nil
	}
	return &blobdhtpb.GetManifestResponse{
		Found:    true,
		Manifest: manifest,
	}, nil
}

func (m *blobRPCMux) HasChunks(ctx context.Context, req *blobdhtpb.HasChunksRequest) (*blobdhtpb.HasChunksResponse, error) {
	svc, err := m.resolveService(ctx)
	if err != nil {
		return nil, err
	}
	digests := req.GetChunkDigests()
	present := make([]bool, len(digests))
	for i, raw := range digests {
		d, ok := digestmaps.DigestFromBytes(raw)
		if !ok {
			continue
		}
		present[i] = svc.HasLocalCommittedChunk(d) || svc.staging.Has(d)
	}
	return &blobdhtpb.HasChunksResponse{Present: present}, nil
}

func (m *blobRPCMux) PutChunks(stream blobdhtpb.BlobDHT_PutChunksServer) error {
	svc, err := m.resolveService(stream.Context())
	if err != nil {
		return err
	}
	for {
		chunk, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		stageErr := svc.stageIncomingChunk(chunk)
		ack := &blobdhtpb.PutChunkAck{
			Digest: chunk.GetDigest(),
			Ok:     stageErr == nil,
		}
		if stageErr != nil {
			st := status.Convert(stageErr)
			ack.Error = st.Message()
			ack.GrpcCode = uint32(st.Code())
		}
		if sendErr := stream.Send(ack); sendErr != nil {
			return sendErr
		}
	}
}

func (s *Service) stageIncomingChunk(chunk *blobdhtpb.Chunk) error {
	if chunk == nil {
		return status.Errorf(codes.InvalidArgument, "chunk digest must be %d bytes", digestmaps.DigestSize)
	}
	d, ok := digestmaps.DigestFromBytes(chunk.GetDigest())
	if !ok {
		return status.Errorf(codes.InvalidArgument, "chunk digest must be %d bytes", digestmaps.DigestSize)
	}
	if uint32(len(chunk.GetData())) > s.cfg.MaxChunkBytes {
		return status.Errorf(codes.ResourceExhausted, "chunk exceeds max size %d", s.cfg.MaxChunkBytes)
	}
	if ChunkPartition(d, s.cfg.Partitions) != s.selfPartition {
		return status.Errorf(codes.FailedPrecondition, "chunk belongs to partition %d, not %d",
			ChunkPartition(d, s.cfg.Partitions), s.selfPartition)
	}
	if s.HasLocalCommittedChunk(d) {
		return nil // already committed (deduplicated)
	}
	if err := s.staging.Put(d, chunk.GetData()); err != nil {
		if errors.Is(err, ErrDigestMismatch) {
			return status.Error(codes.InvalidArgument, err.Error())
		}
		if errors.Is(err, ErrStagingFull) {
			return status.Error(codes.ResourceExhausted, err.Error())
		}
		return status.Error(codes.Internal, err.Error())
	}
	return nil
}

// CommitChunks handles the ingest gateway's fast-path commit hint after the
// object's Manifest is published, promoting matching Partition-local chunks
// from the TTL staging cache into the durable intra-partition ratelessIBLT
// store ahead of global Manifest gossip convergence.
func (m *blobRPCMux) CommitChunks(ctx context.Context, req *blobdhtpb.CommitChunksRequest) (*blobdhtpb.CommitChunksResponse, error) {
	svc, err := m.resolveService(ctx)
	if err != nil {
		return nil, err
	}
	promoted := svc.promoteDigests(req.GetChunkDigests())
	return &blobdhtpb.CommitChunksResponse{Promoted: promoted}, nil
}

func (m *blobRPCMux) StreamChunks(stream blobdhtpb.BlobDHT_StreamChunksServer) error {
	svc, err := m.resolveService(stream.Context())
	if err != nil {
		return err
	}
	for {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		raw := req.GetChunkDigest()
		d, ok := digestmaps.DigestFromBytes(raw)
		if !ok {
			if sendErr := stream.Send(&blobdhtpb.ChunkFrame{ChunkDigest: raw, Found: false}); sendErr != nil {
				return sendErr
			}
			continue
		}
		data, ok := svc.getLocalCommittedChunk(d)
		if !ok {
			data, ok = svc.staging.Get(d)
		}
		if !ok {
			if sendErr := stream.Send(&blobdhtpb.ChunkFrame{ChunkDigest: raw, Found: false}); sendErr != nil {
				return sendErr
			}
			continue
		}
		if sendErr := stream.Send(&blobdhtpb.ChunkFrame{
			ChunkDigest: raw,
			Found:       true,
			Chunk: &blobdhtpb.Chunk{
				Digest: raw,
				Data:   data,
			},
		}); sendErr != nil {
			return sendErr
		}
	}
}
