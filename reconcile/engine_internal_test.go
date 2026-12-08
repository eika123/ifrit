package reconcile

import (
	"context"
	"errors"
	"io"
	"testing"

	reconpb "github.com/eika123/ifrit/reconcile/proto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubFrameStream struct {
	frames []*reconpb.Frame
	err    error
	idx    int
}

func (s *stubFrameStream) Context() context.Context { return context.Background() }

func (s *stubFrameStream) Send(*reconpb.Frame) error { return nil }

func (s *stubFrameStream) Recv() (*reconpb.Frame, error) {
	if s.idx < len(s.frames) {
		f := s.frames[s.idx]
		s.idx++
		return f, nil
	}
	if s.err != nil {
		return nil, s.err
	}
	return nil, io.EOF
}

func negFrame(data []byte) *reconpb.Frame {
	return &reconpb.Frame{
		Payload: &reconpb.Frame_Negotiate{
			Negotiate: &reconpb.NegotiatePayload{Data: data},
		},
	}
}

func doneFrame() *reconpb.Frame {
	return &reconpb.Frame{
		Payload: &reconpb.Frame_Negotiate{
			Negotiate: &reconpb.NegotiatePayload{Done: true},
		},
	}
}

func TestDrainPeer(t *testing.T) {
	t.Run("already peerDone returns nil immediately", func(t *testing.T) {
		ns := &negotiationStream{peerDone: true}
		require.NoError(t, ns.DrainPeer(context.Background(), 10, 1024))
	})

	t.Run("canceled context returns ctx.Err", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		ns := newNegotiationStream(&stubFrameStream{}, DefaultMaxNegotiateFrameBytes)
		require.ErrorIs(t, ns.DrainPeer(ctx, 10, 1024), context.Canceled)
	})

	t.Run("EOF from stream returns nil", func(t *testing.T) {
		ns := newNegotiationStream(&stubFrameStream{err: io.EOF}, DefaultMaxNegotiateFrameBytes)
		require.NoError(t, ns.DrainPeer(context.Background(), 10, 1024))
	})

	t.Run("non-EOF stream error is returned", func(t *testing.T) {
		streamErr := errors.New("stream broken")
		ns := newNegotiationStream(&stubFrameStream{err: streamErr}, DefaultMaxNegotiateFrameBytes)
		require.ErrorIs(t, ns.DrainPeer(context.Background(), 10, 1024), streamErr)
	})

	t.Run("drains frames until Done barrier", func(t *testing.T) {
		ns := newNegotiationStream(&stubFrameStream{
			frames: []*reconpb.Frame{
				negFrame([]byte("abc")),
				negFrame([]byte("de")),
				doneFrame(),
			},
		}, DefaultMaxNegotiateFrameBytes)
		require.NoError(t, ns.DrainPeer(context.Background(), 10, 1024))
		assert.True(t, ns.peerDone)
	})

	t.Run("exceeding maxFrames returns ErrSessionLimitExceeded", func(t *testing.T) {
		ns := newNegotiationStream(&stubFrameStream{
			frames: []*reconpb.Frame{
				negFrame([]byte("a")),
				negFrame([]byte("b")),
			},
		}, DefaultMaxNegotiateFrameBytes)
		err := ns.DrainPeer(context.Background(), 1, 1024)
		require.ErrorIs(t, err, ErrSessionLimitExceeded)
	})

	t.Run("exceeding maxBytes returns ErrSessionLimitExceeded", func(t *testing.T) {
		ns := newNegotiationStream(&stubFrameStream{
			frames: []*reconpb.Frame{
				negFrame([]byte("123456")),
			},
		}, DefaultMaxNegotiateFrameBytes)
		err := ns.DrainPeer(context.Background(), 10, 5)
		require.ErrorIs(t, err, ErrSessionLimitExceeded)
	})
}
