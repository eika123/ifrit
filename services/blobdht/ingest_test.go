package blobdht

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eika123/ifrit/core/discovery"
	"github.com/eika123/ifrit/digestmaps"
	blobdhtpb "github.com/eika123/ifrit/services/blobdht/proto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type fakePutChunksClient struct {
	grpc.ClientStream
	ctx        context.Context
	onSend     func(*blobdhtpb.Chunk) error
	onRecv     func(last *blobdhtpb.Chunk) (*blobdhtpb.PutChunkAck, error)
	lastChunk  *blobdhtpb.Chunk
	sendClosed atomic.Bool
}

func (f *fakePutChunksClient) Send(c *blobdhtpb.Chunk) error {
	f.lastChunk = c
	if f.onSend != nil {
		return f.onSend(c)
	}
	return nil
}

func (f *fakePutChunksClient) Recv() (*blobdhtpb.PutChunkAck, error) {
	if f.onRecv != nil {
		return f.onRecv(f.lastChunk)
	}
	return &blobdhtpb.PutChunkAck{
		Digest: f.lastChunk.GetDigest(),
		Ok:     true,
	}, nil
}

func (f *fakePutChunksClient) CloseSend() error {
	f.sendClosed.Store(true)
	return nil
}

func (f *fakePutChunksClient) Context() context.Context {
	return f.ctx
}

func TestIngestStreamPool_ReusesStreamAndPreservesOnNegativeAck(t *testing.T) {
	var opens atomic.Int32
	var rejectNext atomic.Bool
	var sendZeroCode atomic.Bool

	pool := &ingestStreamPool{
		uploadCtx:  context.Background(),
		rpcTimeout: time.Second,
		idle:       make(map[string][]*putChunkStream),
		openStream: func(streamCtx context.Context, _ string) (blobdhtpb.BlobDHT_PutChunksClient, error) {
			opens.Add(1)
			return &fakePutChunksClient{
				ctx: streamCtx,
				onRecv: func(last *blobdhtpb.Chunk) (*blobdhtpb.PutChunkAck, error) {
					if rejectNext.Load() {
						code := uint32(codes.ResourceExhausted)
						if sendZeroCode.Load() {
							code = uint32(codes.OK)
						}
						return &blobdhtpb.PutChunkAck{
							Digest:   last.GetDigest(),
							Ok:       false,
							Error:    "staging full",
							GrpcCode: code,
						}, nil
					}
					return &blobdhtpb.PutChunkAck{Digest: last.GetDigest(), Ok: true}, nil
				},
			}, nil
		},
	}
	defer pool.close()

	peer := discovery.PeerInfo{Addr: "127.0.0.1:9001"}
	data := []byte("chunk-payload")
	d := digestmaps.SumDigest(data)

	// 5 sequential sends should open exactly 1 stream and reuse it.
	for range 5 {
		require.NoError(t, pool.sendChunk(context.Background(), peer, d, data))
	}
	assert.Equal(t, int32(1), opens.Load(), "sequential sends must reuse the single pooled stream")

	// Negative PutChunkAck returns structured gRPC error and keeps the stream pooled.
	rejectNext.Store(true)
	err := pool.sendChunk(context.Background(), peer, d, data)
	require.Error(t, err)
	assert.Equal(t, codes.ResourceExhausted, status.Code(err))
	assert.Equal(t, int32(1), opens.Load())

	// Negative ack with unset GrpcCode (0 == OK) must default to codes.Internal.
	sendZeroCode.Store(true)
	err = pool.sendChunk(context.Background(), peer, d, data)
	require.Error(t, err)
	assert.Equal(t, codes.Internal, status.Code(err))

	// Subsequent healthy chunk still reuses the exact same stream.
	rejectNext.Store(false)
	require.NoError(t, pool.sendChunk(context.Background(), peer, d, data))
	assert.Equal(t, int32(1), opens.Load())
}

func TestIngestStreamPool_DiscardsOnDigestMismatch(t *testing.T) {
	var opens atomic.Int32
	var corruptAck atomic.Bool
	corruptAck.Store(true)

	pool := &ingestStreamPool{
		uploadCtx:  context.Background(),
		rpcTimeout: time.Second,
		idle:       make(map[string][]*putChunkStream),
		openStream: func(streamCtx context.Context, _ string) (blobdhtpb.BlobDHT_PutChunksClient, error) {
			opens.Add(1)
			return &fakePutChunksClient{
				ctx: streamCtx,
				onRecv: func(last *blobdhtpb.Chunk) (*blobdhtpb.PutChunkAck, error) {
					dig := append([]byte(nil), last.GetDigest()...)
					if corruptAck.Load() {
						dig[0] ^= 0xFF
					}
					return &blobdhtpb.PutChunkAck{Digest: dig, Ok: true}, nil
				},
			}, nil
		},
	}
	defer pool.close()

	peer := discovery.PeerInfo{Addr: "127.0.0.1:9002"}
	data := []byte("verify-digest")
	d := digestmaps.SumDigest(data)

	err := pool.sendChunk(context.Background(), peer, d, data)
	require.ErrorIs(t, err, ErrDigestMismatch)
	assert.Equal(t, int32(1), opens.Load())

	// Next send must open a fresh stream because the mismatched stream was discarded.
	corruptAck.Store(false)
	require.NoError(t, pool.sendChunk(context.Background(), peer, d, data))
	assert.Equal(t, int32(2), opens.Load())
}

func TestIngestStreamPool_PerChunkTimeoutDiscardsHungStream(t *testing.T) {
	var opens atomic.Int32

	pool := &ingestStreamPool{
		uploadCtx:  context.Background(),
		rpcTimeout: 40 * time.Millisecond,
		idle:       make(map[string][]*putChunkStream),
		openStream: func(streamCtx context.Context, _ string) (blobdhtpb.BlobDHT_PutChunksClient, error) {
			n := opens.Add(1)
			return &fakePutChunksClient{
				ctx: streamCtx,
				onRecv: func(last *blobdhtpb.Chunk) (*blobdhtpb.PutChunkAck, error) {
					if n == 1 {
						// First stream hangs until canceled by per-chunk RPCTimeout.
						<-streamCtx.Done()
						return nil, streamCtx.Err()
					}
					return &blobdhtpb.PutChunkAck{Digest: last.GetDigest(), Ok: true}, nil
				},
			}, nil
		},
	}
	defer pool.close()

	peer := discovery.PeerInfo{Addr: "127.0.0.1:9003"}
	data := []byte("timeout-chunk")
	d := digestmaps.SumDigest(data)

	err := pool.sendChunk(context.Background(), peer, d, data)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Equal(t, int32(1), opens.Load())

	// Pool itself remains usable and dials a fresh stream for the next chunk.
	require.NoError(t, pool.sendChunk(context.Background(), peer, d, data))
	assert.Equal(t, int32(2), opens.Load())
}

func TestIngestStreamPool_CloseDrainsAndRejectsNewAcquires(t *testing.T) {
	var fake *fakePutChunksClient
	var canceled atomic.Bool

	pool := &ingestStreamPool{
		uploadCtx:  context.Background(),
		rpcTimeout: time.Second,
		idle:       make(map[string][]*putChunkStream),
		openStream: func(streamCtx context.Context, _ string) (blobdhtpb.BlobDHT_PutChunksClient, error) {
			go func() {
				<-streamCtx.Done()
				canceled.Store(true)
			}()
			fake = &fakePutChunksClient{ctx: streamCtx}
			return fake, nil
		},
	}

	peer := discovery.PeerInfo{Addr: "127.0.0.1:9004"}
	data := []byte("close-test")
	d := digestmaps.SumDigest(data)
	require.NoError(t, pool.sendChunk(context.Background(), peer, d, data))

	pool.close()
	assert.True(t, fake.sendClosed.Load(), "close() must call CloseSend on idle streams")
	require.Eventually(t, canceled.Load, time.Second, 5*time.Millisecond, "close() must cancel stream contexts")

	err := pool.sendChunk(context.Background(), peer, d, data)
	assert.ErrorIs(t, err, context.Canceled)
}

type fragmentedReader struct {
	data    []byte
	pos     int
	maxStep int
	tailErr error
}

func (r *fragmentedReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		if r.tailErr != nil {
			return 0, r.tailErr
		}
		return 0, io.EOF
	}
	step := min(len(p), r.maxStep, len(r.data)-r.pos)
	n := copy(p, r.data[r.pos:r.pos+step])
	r.pos += n
	return n, nil
}

func TestReadFullChunk_FragmentedAndUnexpectedEOF(t *testing.T) {
	src := bytes.Repeat([]byte("abcde"), 5) // 25 bytes
	r := &fragmentedReader{data: src, maxStep: 3}

	buf := make([]byte, 10)
	n, err := readFullChunk(r, buf)
	require.NoError(t, err)
	assert.Equal(t, 10, n)
	assert.Equal(t, src[:10], buf[:n])

	n, err = readFullChunk(r, buf)
	require.NoError(t, err)
	assert.Equal(t, 10, n)
	assert.Equal(t, src[10:20], buf[:n])

	n, err = readFullChunk(r, buf)
	require.ErrorIs(t, err, io.EOF)
	assert.Equal(t, 5, n)
	assert.Equal(t, src[20:25], buf[:n])

	// Truncated stream returning io.ErrUnexpectedEOF must propagate the error.
	trunc := &fragmentedReader{data: src[:7], maxStep: 3, tailErr: io.ErrUnexpectedEOF}
	n, err = readFullChunk(trunc, buf)
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	assert.Equal(t, 7, n)
}

func TestEnqueueUploadChunks_DigestsAndSize(t *testing.T) {
	src := []byte("0123456789abcdefghijXY") // 22 bytes -> chunks of 10, 10, 2
	jobs := make(chan ingestJob, 4)

	digests, totalSize, err := enqueueUploadChunks(context.Background(), &fragmentedReader{data: src, maxStep: 4}, 10, jobs)
	require.NoError(t, err)
	close(jobs)

	assert.Equal(t, uint64(len(src)), totalSize)
	require.Len(t, digests, 3)

	var got []ingestJob
	for j := range jobs {
		got = append(got, j)
	}
	require.Len(t, got, 3)
	assert.Equal(t, src[:10], got[0].data)
	assert.Equal(t, src[10:20], got[1].data)
	assert.Equal(t, src[20:], got[2].data)
	for i, j := range got {
		assert.Equal(t, i, j.index)
		assert.Equal(t, j.digest[:], digests[i])
	}

	// Non-EOF read error must propagate cleanly.
	boom := errors.New("disk read error")
	jobs2 := make(chan ingestJob, 4)
	_, _, err = enqueueUploadChunks(context.Background(), &fragmentedReader{data: src[:5], maxStep: 5, tailErr: boom}, 10, jobs2)
	require.ErrorIs(t, err, boom)
}
