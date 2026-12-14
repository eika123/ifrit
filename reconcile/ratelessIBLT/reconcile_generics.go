package ratelessIBLT

// Generic RIBLT two-stage set reconciliation helpers (sketch prefix + rateless fallback).
//
// The initiator (set A) streams coded symbols to the responder (set B).
// The responder subtracts its local sketch (or feeds a rateless decoder) until
// decoding succeeds, then streams both A \ B (Requested) and B \ A (Available)
// digests back to the initiator so Phase 2 can transfer the missing items.

import (
	"fmt"
	"io"
	"slices"
	"sync"

	"github.com/eika123/ifrit/digestmaps"
	"github.com/eika123/ifrit/reconcile"
	"github.com/yangl1996/riblt"
)

const DefaultMaxSymbols = 1 << 20

// SketchStore provides O(M) sketch snapshots and fallback rateless codecs
// for a reconcilable set.
type SketchStore[S digestmaps.Symbol[S]] interface {
	SnapshotSketch() riblt.Sketch[S]
	MakeEncoder() (riblt.Encoder[S], error)
	MakeDecoder() (riblt.Decoder[S], error)
}

// ReconcileDiff holds the decoded symmetric difference (A\B and B\A) and remote fingerprint.
type ReconcileDiff[S digestmaps.Symbol[S]] struct {
	Requested         []S // A \ B: symbols caller has that responder lacks
	Available         []S // B \ A: symbols responder has that caller lacks
	RemoteFingerprint []byte
	UsedFallback      bool
}

// ReconcileClientTransport abstracts the wire stream for the reconciliation initiator.
type ReconcileClientTransport[S digestmaps.Symbol[S]] interface {
	SendCoded(batch []riblt.CodedSymbol[S]) error
	RecvResponse() (decoded bool, req, avail []S, fp []byte, eof bool, err error)
	CloseSend() error
}

// ReconcileServerTransport abstracts the wire stream for the reconciliation responder.
type ReconcileServerTransport[S digestmaps.Symbol[S]] interface {
	RecvCoded() (batch []riblt.CodedSymbol[S], eof bool, err error)
	SendNeedMore() error
	SendDiffPage(req, avail []riblt.HashedSymbol[S]) error
}

type reconcileResult[S digestmaps.Symbol[S]] struct {
	diff ReconcileDiff[S]
	err  error
}

// ReconcileClient runs the two-stage RIBLT reconciliation initiator protocol:
// streaming the precomputed sketch prefix first and falling back to full rateless
// encoding only if the responder signals that the diff exceeded sketch capacity.
func ReconcileClient[S digestmaps.Symbol[S]](
	tr ReconcileClientTransport[S],
	store SketchStore[S],
	batchSize int,
) (ReconcileDiff[S], error) {
	decodedCh := make(chan struct{})
	needMoreCh := make(chan struct{})
	doneCh := make(chan reconcileResult[S], 1)
	go receiveReconcileResponses(tr, decodedCh, needMoreCh, doneCh)

	sketch := store.SnapshotSketch()
	if len(sketch) > 0 {
		diff, fallback, err := sendSketch(tr, sketch, batchSize, decodedCh, needMoreCh, doneCh)
		if !fallback || err != nil {
			return diff, err
		}
	}

	diff, err := sendRatelessSymbols(tr, store, len(sketch), batchSize, decodedCh, doneCh)
	diff.UsedFallback = true
	return diff, err
}

func receiveReconcileResponses[S digestmaps.Symbol[S]](
	tr ReconcileClientTransport[S],
	decodedCh chan struct{},
	needMoreCh chan struct{},
	doneCh chan<- reconcileResult[S],
) {
	var decodedOnce sync.Once
	var needMoreOnce sync.Once
	var agg ReconcileDiff[S]

	for {
		decoded, req, avail, fp, eof, err := tr.RecvResponse()
		if eof {
			doneCh <- reconcileResult[S]{diff: agg}
			return
		}
		if err != nil {
			doneCh <- reconcileResult[S]{err: err}
			return
		}

		if decoded {
			decodedOnce.Do(func() { close(decodedCh) })
		} else if len(req) == 0 && len(avail) == 0 {
			needMoreOnce.Do(func() { close(needMoreCh) })
		}
		if len(fp) > 0 {
			agg.RemoteFingerprint = fp
		}
		agg.Requested = append(agg.Requested, req...)
		agg.Available = append(agg.Available, avail...)
	}
}

func sendSketch[S digestmaps.Symbol[S]](
	tr ReconcileClientTransport[S],
	sketch riblt.Sketch[S],
	batchSize int,
	decodedCh <-chan struct{},
	needMoreCh <-chan struct{},
	doneCh <-chan reconcileResult[S],
) (ReconcileDiff[S], bool, error) {
	for i := 0; i < len(sketch); i += batchSize {
		end := min(i+batchSize, len(sketch))
		if done, diff, err := sendCodedBatch(tr, sketch[i:end], doneCh); done || err != nil {
			return diff, false, err
		}
	}

	select {
	case <-decodedCh:
		_ = tr.CloseSend()
		res := <-doneCh
		return res.diff, false, res.err
	case res := <-doneCh:
		_ = tr.CloseSend()
		return res.diff, false, res.err
	case <-needMoreCh:
		return ReconcileDiff[S]{}, true, nil
	}
}

func sendRatelessSymbols[S digestmaps.Symbol[S]](
	tr ReconcileClientTransport[S],
	store SketchStore[S],
	skip int,
	batchSize int,
	decodedCh <-chan struct{},
	doneCh <-chan reconcileResult[S],
) (ReconcileDiff[S], error) {
	enc, err := store.MakeEncoder()
	if err != nil {
		return ReconcileDiff[S]{}, err
	}
	for range skip {
		enc.ProduceNextCodedSymbol()
	}

	batch := make([]riblt.CodedSymbol[S], batchSize)
	for {
		select {
		case <-decodedCh:
			_ = tr.CloseSend()
			res := <-doneCh
			return res.diff, res.err
		case res := <-doneCh:
			_ = tr.CloseSend()
			return res.diff, res.err
		default:
		}

		for i := range batchSize {
			batch[i] = enc.ProduceNextCodedSymbol()
		}
		if done, diff, err := sendCodedBatch(tr, batch, doneCh); done || err != nil {
			return diff, err
		}
	}
}

func sendCodedBatch[S digestmaps.Symbol[S]](
	tr ReconcileClientTransport[S],
	batch []riblt.CodedSymbol[S],
	doneCh <-chan reconcileResult[S],
) (bool, ReconcileDiff[S], error) {
	if err := tr.SendCoded(batch); err != nil {
		// If server closes the stream while client is sending, Send returns io.EOF;
		// read the real response or error from the Recv() goroutine.
		if err == io.EOF {
			res := <-doneCh
			return true, res.diff, res.err
		}
		return false, ReconcileDiff[S]{}, err
	}
	return false, ReconcileDiff[S]{}, nil
}

// ReconcileServer runs the responder side of the two-stage RIBLT protocol and
// returns the decoded symmetric difference (Requested = A\B, Available = B\A).
func ReconcileServer[S digestmaps.Symbol[S]](
	tr ReconcileServerTransport[S],
	store SketchStore[S],
	maxSymbols ...int,
) (ReconcileDiff[S], error) {
	symLimit := DefaultMaxSymbols
	if len(maxSymbols) > 0 && maxSymbols[0] > 0 {
		symLimit = maxSymbols[0]
	}

	localSketch := store.SnapshotSketch()
	var remoteBuffered []riblt.CodedSymbol[S]

	if len(localSketch) > 0 {
		var diff ReconcileDiff[S]
		var handled bool
		var err error
		remoteBuffered, diff, handled, err = trySketchReconcile(tr, localSketch, symLimit)
		if handled || err != nil {
			return diff, err
		}
	}

	return decodeRatelessFallback(tr, store, remoteBuffered, symLimit)
}

func trySketchReconcile[S digestmaps.Symbol[S]](
	tr ReconcileServerTransport[S],
	localSketch riblt.Sketch[S],
	maxSymbols int,
) ([]riblt.CodedSymbol[S], ReconcileDiff[S], bool, error) {
	remoteBuffered := make([]riblt.CodedSymbol[S], 0, len(localSketch))
	for len(remoteBuffered) < len(localSketch) {
		syms, eof, err := tr.RecvCoded()
		if err != nil {
			return nil, ReconcileDiff[S]{}, false, err
		}
		if len(syms) > 0 {
			if maxSymbols > 0 && len(remoteBuffered)+len(syms) > maxSymbols {
				return nil, ReconcileDiff[S]{}, false, fmt.Errorf("%w: coded symbols %d > %d", reconcile.ErrSessionLimitExceeded, len(remoteBuffered)+len(syms), maxSymbols)
			}
			remoteBuffered = append(remoteBuffered, syms...)
		}
		if eof {
			break
		}
	}

	if len(remoteBuffered) == len(localSketch) {
		diff := slices.Clone(riblt.Sketch[S](remoteBuffered))
		diff.Subtract(localSketch)
		if remote, local, ok := diff.Decode(); ok {
			if err := streamDiffPages(tr, remote, local); err != nil {
				return nil, ReconcileDiff[S]{}, true, err
			}
			return nil, buildReconcileDiff(remote, local, false), true, nil
		}
		if err := tr.SendNeedMore(); err != nil {
			return nil, ReconcileDiff[S]{}, false, err
		}
	}
	return remoteBuffered, ReconcileDiff[S]{}, false, nil
}

func decodeRatelessFallback[S digestmaps.Symbol[S]](
	tr ReconcileServerTransport[S],
	store SketchStore[S],
	remoteBuffered []riblt.CodedSymbol[S],
	maxSymbols int,
) (ReconcileDiff[S], error) {
	dec, err := store.MakeDecoder()
	if err != nil {
		return ReconcileDiff[S]{}, err
	}
	received := len(remoteBuffered)
	if maxSymbols > 0 && received > maxSymbols {
		return ReconcileDiff[S]{}, fmt.Errorf("%w: coded symbols %d > %d", reconcile.ErrSessionLimitExceeded, received, maxSymbols)
	}
	for _, cs := range remoteBuffered {
		dec.AddCodedSymbol(cs)
	}
	if len(remoteBuffered) > 0 {
		dec.TryDecode()
		if dec.Decoded() {
			remote, local := dec.Remote(), dec.Local()
			if err := streamDiffPages(tr, remote, local); err != nil {
				return ReconcileDiff[S]{}, err
			}
			return buildReconcileDiff(remote, local, true), nil
		}
	}

	for {
		syms, eof, err := tr.RecvCoded()
		if err != nil {
			return ReconcileDiff[S]{}, err
		}
		if len(syms) > 0 {
			received += len(syms)
			if maxSymbols > 0 && received > maxSymbols {
				return ReconcileDiff[S]{}, fmt.Errorf("%w: coded symbols %d > %d", reconcile.ErrSessionLimitExceeded, received, maxSymbols)
			}
			for _, cs := range syms {
				dec.AddCodedSymbol(cs)
			}
			dec.TryDecode()
			if dec.Decoded() {
				remote, local := dec.Remote(), dec.Local()
				if err := streamDiffPages(tr, remote, local); err != nil {
					return ReconcileDiff[S]{}, err
				}
				return buildReconcileDiff(remote, local, true), nil
			}
		}
		if eof {
			return ReconcileDiff[S]{}, fmt.Errorf("%w: initiator closed Phase 1 before RIBLT decoded", io.ErrUnexpectedEOF)
		}
	}
}

func buildReconcileDiff[S digestmaps.Symbol[S]](remote, local []riblt.HashedSymbol[S], fallback bool) ReconcileDiff[S] {
	diff := ReconcileDiff[S]{UsedFallback: fallback}
	if len(remote) > 0 {
		diff.Requested = make([]S, len(remote))
		for i, hs := range remote {
			diff.Requested[i] = hs.Symbol
		}
	}
	if len(local) > 0 {
		diff.Available = make([]S, len(local))
		for i, hs := range local {
			diff.Available[i] = hs.Symbol
		}
	}
	return diff
}

func streamDiffPages[S digestmaps.Symbol[S]](
	tr ReconcileServerTransport[S],
	remote, local []riblt.HashedSymbol[S],
) error {
	const digestPageSize = 4096

	if len(remote)+len(local) <= digestPageSize {
		return tr.SendDiffPage(remote, local)
	}

	for i := 0; i < len(remote); i += digestPageSize {
		end := min(i+digestPageSize, len(remote))
		if err := tr.SendDiffPage(remote[i:end], nil); err != nil {
			return err
		}
	}

	for i := 0; i < len(local); i += digestPageSize {
		end := min(i+digestPageSize, len(local))
		if err := tr.SendDiffPage(nil, local[i:end]); err != nil {
			return err
		}
	}
	return nil
}
