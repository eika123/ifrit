package blobdht

import (
	"errors"
	"fmt"
	"math"
)

const maxComputedSampleK = 10001

var (
	ErrInvalidBFTPolicy = errors.New("blobdht: invalid BFT probability policy")
)

// ByzantineMajorityProb computes the exact binomial tail probability that a sample
// of k independent nodes contains a strict majority (>= floor(k/2)+1) of faulty/Byzantine
// nodes when each node is faulty with probability f.
// Computation is performed in log-space via math.Lgamma to prevent integer overflow.
func ByzantineMajorityProb(k int, f float64) float64 {
	if k <= 0 {
		return 1
	}
	if f <= 0 {
		return 0
	}
	if f >= 1 {
		return 1
	}

	maj := k/2 + 1
	logF := math.Log(f)
	log1mF := math.Log(1 - f)
	lgK1, _ := math.Lgamma(float64(k + 1))

	var sum float64
	for j := maj; j <= k; j++ {
		lgJ1, _ := math.Lgamma(float64(j + 1))
		lgKJ1, _ := math.Lgamma(float64(k - j + 1))
		logTerm := lgK1 - lgJ1 - lgKJ1 + float64(j)*logF + float64(k-j)*log1mF
		sum += math.Exp(logTerm)
	}
	if sum > 1 {
		return 1
	}
	return sum
}

// ComputeMinSampleK returns the smallest odd sample size K >= 1 such that
// ByzantineMajorityProb(K, f) <= maxFailureProb, along with the achieved failure probability.
// Requires 0 < f < 0.5 and 0 < maxFailureProb < 1.
func ComputeMinSampleK(f, maxFailureProb float64) (k int, actualProb float64, err error) {
	if math.IsNaN(f) || math.IsInf(f, 0) || f <= 0 || f >= 0.5 {
		return 0, 0, fmt.Errorf("%w: byzantine probability f=%v must be in (0, 0.5)", ErrInvalidBFTPolicy, f)
	}
	if math.IsNaN(maxFailureProb) || math.IsInf(maxFailureProb, 0) || maxFailureProb <= 0 || maxFailureProb >= 1 {
		return 0, 0, fmt.Errorf("%w: max sample failure probability=%v must be in (0, 1)", ErrInvalidBFTPolicy, maxFailureProb)
	}

	for k = 1; k <= maxComputedSampleK; k += 2 {
		p := ByzantineMajorityProb(k, f)
		if p <= maxFailureProb {
			return k, p, nil
		}
	}
	return 0, 0, fmt.Errorf("%w: required sample K exceeds cap %d for f=%v, maxFailureProb=%v",
		ErrInvalidBFTPolicy, maxComputedSampleK, f, maxFailureProb)
}

// PartitionAllFaultyUnionBound returns the union-bound upper limit across P partitions
// that at least one partition has zero honest replicas (accounting simultaneously for
// empty partitions n_p=0 and all-faulty partitions f^(n_p) via binomial thinning):
//
//	P * (1 - (1 - f) / P)^N
func PartitionAllFaultyUnionBound(partitions uint64, clusterN int, f float64) float64 {
	if partitions == 0 || clusterN <= 0 {
		return 1
	}
	p := float64(partitions)
	base := 1.0 - (1.0-f)/p
	if base <= 0 {
		return 0
	}
	val := p * math.Pow(base, float64(clusterN))
	if val > 1 {
		return 1
	}
	return val
}

// ComputeMinClusterSize derives both the minimal odd manifest sample size K and the
// minimal cluster size N_min required to satisfy:
//  1. N_min >= K (enough distinct live peers for a K-peer manifest sample), and
//  2. If maxPartitionLossProb > 0: P * (1 - (1 - f) / P)^N_min <= maxPartitionLossProb.
func ComputeMinClusterSize(
	partitions uint64,
	f float64,
	maxSampleFailureProb float64,
	maxPartitionLossProb float64,
) (minN int, sampleK int, err error) {
	if partitions == 0 {
		return 0, 0, fmt.Errorf("%w: partitions must be >= 1", ErrInvalidBFTPolicy)
	}
	sampleK, _, err = ComputeMinSampleK(f, maxSampleFailureProb)
	if err != nil {
		return 0, 0, err
	}
	minN = sampleK

	if maxPartitionLossProb == 0 {
		return minN, sampleK, nil
	}
	if math.IsNaN(maxPartitionLossProb) || math.IsInf(maxPartitionLossProb, 0) || maxPartitionLossProb < 0 || maxPartitionLossProb >= 1 {
		return 0, 0, fmt.Errorf("%w: max partition loss probability=%v must be in [0, 1)", ErrInvalidBFTPolicy, maxPartitionLossProb)
	}

	p := float64(partitions)
	targetPerPartition := maxPartitionLossProb / p
	if targetPerPartition >= 1 {
		return minN, sampleK, nil
	}
	base := 1.0 - (1.0-f)/p
	if base <= 0 {
		return minN, sampleK, nil
	}
	nPart := int(math.Ceil(math.Log(targetPerPartition) / math.Log(base)))
	if nPart < 1 {
		nPart = 1
	}
	if nPart > minN {
		minN = nPart
	}
	return minN, sampleK, nil
}
