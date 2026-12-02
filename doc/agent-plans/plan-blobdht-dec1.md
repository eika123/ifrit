# Plan: Partitioned Fault-Tolerant Streaming Blob Store (`services/blobdht`)

## Goal Description

Build a new S3-style partitioned, fault-tolerant blob and media-streaming service (`services/blobdht`) alongside the minimal reference `services/dht` package. `blobdht` showcases Ifrit's configurable multi-server / multi-connection gRPC `services.DataPlane` (`S` dedicated gRPC servers $\times$ `C` TCP/HTTP2 connections per server), Fireflies `ServiceDirectory` sub-service overlays, and `ratelessIBLT` set reconciliation:

- **S3-style flat namespace (`<bucket>/<object-key>`):** Supports arbitrary logical paths such as `user1-bucket/movies/james-bond.mp4` and `user1-bucket/backups/all-my-files.tar` using **exactly two reconciled stores per node**:
  1. One **global `manifests` store** (`service/<svc>/manifests`) — the *only* store reconciled across partitions (all $N$ service members).
  2. One **intra-partition `chunks` store** (`service/<svc>.p<k>/chunks`) — reconciled **strictly within partition $k$** ($n_P$ members; zero inter-partition chunk reconciliation).
- **Orphan-free & Verifiable Ingest (`localStaging` $\to$ `ratelessIBLT` + Client Receipt & $K$-Peer Commit Verification):**
  - Uploads stream chunk-by-chunk into a bounded, TTL-expiring local staging cache on target partition peers and only promote into the grow-only `ratelessIBLT` partition store once the object's `Manifest` commits.
  - Every `Put` / HTTP `PUT` returns a deterministic **`UploadReceipt`** containing the `Manifest`, canonical `manifest_digest`, and explicit per-chunk `[index, byte_start, byte_end, sha256]` descriptors so an uploading client that does **not** trust the ingest gateway can:
    1. **Locally verify** that its input stream was chunked at the exact byte boundaries and hashes to the returned `manifest_digest`, and
    2. **Sample $K$ other peers** (explicitly excluding the ingest gateway) to confirm the exact `manifest_digest` propagated unmodified to a cluster quorum (detecting gateway blackholing or manifest equivocation before gossiping) and that target partitions hold the chunks.
- **Probabilistic BFT Quorum Sizing & Bootstrap Readiness Gate ($(f, \varepsilon) \to (K, N_{\min})$):**
  - **CFT mode (`ConsistencyCFT`, $K = 1$):** Reads manifests locally (0 RTT) or from 1 live peer, then streams self-verifying content-addressed chunks (`SHA-256`) across `(S, C)` data-plane lanes with automatic replica failover.
  - **Probabilistic BFT mode (`ConsistencyBFT`):** Users configure the node fault probability `ByzantineProb` ($f \in (0, 0.5)$) and their tolerated sample-majority failure bound `MaxSampleFailureProb` ($\varepsilon_{\text{sample}} \in (0, 1)$, plus optional `MaxPartitionLossProb` $\varepsilon_{\text{part}}$), enabling clean experimental sweeps. `blobdht` derives the minimal odd sample size $K$ and minimal safe cluster size $N_{\min}$.
  - **Explicit Bootstrapping Phase (Unavailable for Data Until Ready):** While the cluster is forming (live service membership $< N_{\min}$ in BFT mode, or until all $P$ partitions have $\ge 1$ live member), Fireflies membership discovery, `ServiceNote` gossip, and new node joins proceed normally, **but client data operations (`Put`, `Get`, `Stream`, HTTP `PUT`/`GET`/`HEAD`) fail closed with `ErrServiceBootstrapping` (HTTP `503 Service Unavailable`)**. Exposes `Ready()`, `Readiness()`, `WaitReady(ctx)`, and `GET /_health` for clean cluster startup orchestration.
- **Native Browser (`<video>` / `<audio>`) & VLC Streaming:** Includes an HTTP S3-compatible gateway supporting `Accept-Ranges: bytes` and `206 Partial Content` (`Range: bytes=start-end`), mapping byte offsets in $O(1)$ (`chunkIdx = offset / chunkSize`) to a bounded sliding-window parallel chunk fetcher striped across the `(S, C)` `DataPlane`.

---

## Architecture & Roadmap Overview

```mermaid
flowchart TB
    subgraph ClientLayer["External Clients & Media Players"]
        Uploader["Uploading Client (Verifies Receipt + Samples K Other Peers)"]
        VLC["VLC / Browser <video> / curl"]
    end

    subgraph GatewayNode["Ingest / Reader Gateway Node (Partition k)"]
        HTTP["S3 HTTP Gateway (PUT -> UploadReceipt / GET Range 206 / HEAD / _health)"]
        Gate["Bootstrap Readiness Gate (503 while liveN < N_min; joins always open)"]
        Coord["Coordinator (Probabilistic K-Sampler + Sliding-Window Prefetcher)"]
        GlobalEp["Global Endpoint: '<svc>' (Manifests Store - all N nodes)"]
        PartEp["Partition Endpoint: '<svc>.p<k>' (Chunks Store - ONLY Partition k)"]
        Stage["Bounded TTL Staging Cache (Uncommitted Chunks)"]
        DP["Shared services.DataPlane (S gRPC Servers x C Conns/Server)"]
    end

    subgraph Cluster["Fireflies Cluster (P Deterministic Partitions)"]
        P0["Partition 0 ('<svc>.p0' - intra-partition chunks only)"]
        P1["Partition 1 ('<svc>.p1' - intra-partition chunks only)"]
        PP["Partition P-1 ('<svc>.p{P-1}' - intra-partition chunks only)"]
    end

    Uploader -->|"1. PUT stream -> UploadReceipt"| HTTP
    Uploader -.->|"2. Sample K other peers (ETag / ManifestDigest == Receipt)"| Cluster
    VLC -->|"HTTP GET (Range)"| HTTP
    HTTP --> Gate --> Coord
    Coord -->|"Phase 1/2: K-Sample Digest & Manifest"| DP
    Coord -->|"Parallel Sliding-Window Chunk Streams (S x C lanes)"| DP
    GlobalEp ---|"ratelessIBLT (global manifests)"| Cluster
    PartEp ---|"ratelessIBLT over DataPlane (intra-partition ONLY)"| P0
    Stage -->|"Promote on Manifest Applier"| PartEp
    DP <-->|"mTLS BlobDHT + Reconcile gRPC"| P0
    DP <-->|"mTLS BlobDHT gRPC"| P1
    DP <-->|"mTLS BlobDHT gRPC"| PP
```

### Multi-Phase Roadmap & Infrastructure Dependencies

```mermaid
flowchart LR
    P0["Phase 0 (Mini-Phase): Offload services.AttachStore Reconciliation onto services.DataPlane"]
    P1["Phase 1: Immutable Streaming Blob Store (Verifiable Ingest, Bootstrap Gate, Staging->Commit, Probabilistic BFT, Range 206)"]
    DepGC["Infra Dependency A: Coordinated Epoch GC Service (Safe Compaction Across Set-Union Stores)"]
    DepDisk["Infra Dependency B: Disk-Paged / Tiered Reconcilable Store (RAM Digest Index + Cold Disk Segments)"]
    P2["Phase 2: Mutable Objects (Versioned Overwrites, Tombstone Deletes, Multipart Resumable Uploads)"]
    P3["Phase 3: Auth, Opt-In Partition Availability Certs (2PC Stamps), BAR-B Accountability & Bucket ACLs"]

    P0 --> P1
    P1 --> DepGC
    P1 --> DepDisk
    DepGC --> P2
    DepDisk --> P2
    P2 --> P3
```

---

## Threat & Probability Model ($(f, \varepsilon) \to (K, N_{\min})$)

1. **Minimal Odd Sample Size $K$ (Read & Post-Write Verification):**
   Given $f \in (0, 0.5)$ and user-chosen $\varepsilon_{\text{sample}} \in (0, 1)$, `ComputeMinSampleK(f, epsSample)` finds the smallest odd $K \ge 1$ such that:
   $$P_{\text{maj}}(K, f) = \sum_{j = \lfloor K/2 \rfloor + 1}^{K} \binom{K}{j} f^j (1 - f)^{K - j} \le \varepsilon_{\text{sample}}$$

2. **Minimal Safe Cluster Size $N_{\min}$ & Bootstrapping Phase:**
   - Requires $N \ge K$ (and $N \ge K + 1$ when excluding the ingest gateway during post-write verification).
   - When `MaxPartitionLossProb` ($\varepsilon_{\text{part}} > 0$) is set, binomial thinning gives the exact probability that partition $p$ has zero honest nodes (either empty $n_p = 0$ or all-faulty $f^{n_p}$): $\left(1 - \frac{1 - f}{P}\right)^N$, yielding:
     $$N_{\min} = \max\left(K, \; \left\lceil \frac{\ln(\varepsilon_{\text{part}} / P)}{\ln\left(1 - \frac{1 - f}{P}\right)} \right\rceil \right)$$
   - **Bootstrapping Lifecycle:** While `liveMembers < N_min` (or while any partition $p \in [0, P)$ has zero live valid members), the node remains in `Bootstrapping` state — Fireflies joins, `ServiceNote` discovery, and store reconciliation stay active so the cluster converges, while all client data APIs return `ErrServiceBootstrapping` (HTTP `503 Service Unavailable`). Once membership satisfies the threshold (and dynamically if nodes later crash below $N_{\min}$), readiness reflects live cluster state immediately.

3. **Untrusted / Byzantine Ingest Gateway Threat Model:**
   An external client uploading through a single gateway node $G$ faces three Byzantine gateway attacks, all closed by Receipt + $K$-Peer Commit Verification:
   - **Corrupt chunking / lying receipt:** $G$ alters chunk bytes or boundaries. *Caught locally* when the client recomputes `SHA-256` over each `[byte_start, byte_end)` slice of its own file and checks `ManifestDigest(receipt.Manifest)`.
   - **Manifest blackhole or equivocation:** $G$ returns the honest `Manifest` $M_{\text{honest}}$ to the client, then drops it or inserts a tampered `Manifest` $M_{\text{evil}}$ into the cluster before gossip spreads. *Caught by post-write $K$-sampling* across $K$ distinct peers **excluding $G$**: blackholing returns `ErrManifestNotPropagated`, while equivocation triggers an immediate `ErrManifestEquivocation`.
   - **Chunk withholding:** $G$ gossips $M_{\text{honest}}$ without pushing raw chunks to target partitions. *Caught by `HasChunks` verification* against live members of each touched partition.

4. **Ungrindable Partition Assignment & Anti-Spoofing:**
   - Partition `p = SHA256(certSubjectKeyID || "--" || svcID) mod P` uses the CA-minted 32-byte CSPRNG `SubjectKeyId`.
   - `blobdht` filters `LiveServiceMembers("<svc>.p<p>")` and inbound chunk reconciliation by `ExpectedPeerPartition(peer.ID, svcID, P) == p` to defeat `ServiceNote` partition spoofing.

---

## Phase 0 (Mini-Phase) — Offload Service Store Reconciliation onto `services.DataPlane`

Standalone, backwards-compatible prerequisite in `services/` so *any* service attaching a `ratelessIBLT` or `naive` store to an `*Endpoint` with a `DataPlane` automatically reconciles over that `DataPlane` (can be landed and verified cleanly before touching `services/blobdht/`).

#### [MODIFY] [codec.go](file:///home/uit-eindride/repos/master-thesis/fireflies/ifrit/reconcile/codec.go)
- Migrate the single import from deprecated `github.com/golang/protobuf/proto` to `google.golang.org/protobuf/proto` so `DefaultItemCodec` automatically marshals/unmarshals modern `protoc-gen-go` v2 `*pb.Manifest` / `*pb.Chunk` messages natively via `protoPtrCodec`.

#### [MODIFY] [store.go](file:///home/uit-eindride/repos/master-thesis/fireflies/ifrit/services/store.go)
- Add `WithStoreConnProvider[T](cp reconcile.ConnProvider) StoreOption[T]`.
- In `AttachStore`:
  - Default `ConnProvider` to `ep.ConnProvider()` (which returns `ep.host.ConnProvider()` when `(S=0, C=0)`, `C` pooled connections when `(S=0, C>=1)`, and `S × C` dedicated data-server lanes when `S >= 1`).
  - When `ep.DataPlane() != nil && len(ep.DataAddrs()) > 0` (`S >= 1`), lazily ensure a `reconcile.Mux` on `ep.DataPlane()` via `EnsureGRPCService(&reconpb.ReconcileService_ServiceDesc, ...)` and call `mux.ReplaceStore(muxStoreID, eng)` alongside `ep.RegisterStoreReconciler` (so Fireflies' periodic anti-entropy loop triggers `eng.ReconcileWithPeer` while inbound/outbound streams flow over `ep.DataPlane()`).
  - Keep `(S=0, C=0)` 100% identical to current behavior.

#### [NEW] `services/store_dataplane_test.go` (Phase 0 Test Campaign)
Dedicated unit & integration test campaign covering all topologies and edge cases:
1. **`TestAttachStore_DefaultControlPlanePathUnchanged`:** Default `(S=0, C=0)` endpoint attaches a `ratelessIBLT` store; verify items converge across peers AND a control-server stream interceptor observes `/reconcile.ReconcileService/Reconcile` with `"store-id": "service/<svc>/<store>"`.
2. **`TestAttachStore_PooledControlAddr`:** `(S=0, C=3)` endpoint (`WithConnsPerServer(3)`) publishes zero `DataAddrs` and reconciles items across peers using `DataPlane`'s pooled client connections.
3. **`TestAttachStore_DedicatedDataPlaneZeroControlHits`:** `(S=2, C=2)` endpoints reconcile items end-to-end across two nodes; verify full convergence AND assert **zero** service-store `Reconcile` streams hit either node's Fireflies control gRPC server (filtering stream metadata `"store-id"` starting with `"service/"` so Fireflies' own `control/*` reconciliations remain distinct).
4. **`TestAttachStore_SharedDataPlaneMultiServiceAndMultiStore`:** Mount two services (`svc-a`, `svc-b`) and two named stores on `svc-a` (`"store1"`, `"store2"`) onto one shared `DataPlane` (`S=1, C=2`); verify `EnsureGRPCService` reuses a single `reconcile.Mux` without registration conflicts and all stores converge independently with zero cross-store contamination.
5. **`TestAttachStore_HeterogeneousDataPlaneInterop`:** Node A `(S=2, C=2)` $\leftrightarrow$ Node B `(S=0, C=0)`; verify bidirectional item convergence in both directions.
6. **`TestAttachStore_WithStoreConnProviderOverrideAndDetector`:** Verify `WithStoreConnProvider` overrides `ep.ConnProvider()`, `WithStoreDetector` rejects tampered items identically over `DataPlane`, and `ep.Close()` shuts down the owned `DataPlane` cleanly under `-race`.

---

## Phase 1 (Detailed Implementation Plan) — Immutable Fault-Tolerant Streaming Blob Store

> [!IMPORTANT]
> Phase 1 implements write-once immutable objects (`Version = 1` included in `Manifest` from day one). Re-uploading identical content to an existing `bucket/key` is idempotent (`200 OK`); uploading different content returns `ErrObjectExists` (`409 Conflict`).

### Component 1: Wire Protocol (`services/blobdht/proto/`)

#### [NEW] `services/blobdht/proto/blobdht.proto`
```protobuf
syntax = "proto3";

package blobdhtpb;
option go_package = "github.com/eika123/ifrit/services/blobdht/proto;blobdhtpb";

message Signature {
    bytes r = 1;
    bytes s = 2;
}

message Manifest {
    string bucket = 1;
    string key = 2;                   // object path within bucket, e.g. "movies/james-bond.mp4"
    uint64 version = 3;               // fixed to 1 in Phase 1; used for overwrites/tombstones in Phase 2
    bool deleted = 4;                 // reserved for Phase 2 tombstones
    uint64 total_size = 5;
    uint32 chunk_size = 6;            // fixed byte size of all non-final chunks (default 1 MiB)
    string content_type = 7;          // e.g. "video/mp4", "application/octet-stream"
    int64 created_unix_nano = 8;
    repeated bytes chunk_digests = 9; // ordered 32-byte SHA-256 digests of each chunk
    bytes publisher_id = 10;          // ingest node's raw 32-byte Fireflies peer ID (signed in Phase 3)
    Signature signature = 11;         // reserved for Phase 3 ECDSA publisher signature
}

// Chunk is the reconciled item stored directly in ratelessIBLT.ReconcilableStore[*Chunk]
// and streamed over PutChunks/StreamChunks so reconcile.DefaultItemCodec automatically
// marshals raw binary bytes via protobuf (zero JSON/base64 overhead and zero custom codec).
message Chunk {
    bytes digest = 1; // 32-byte SHA-256
    bytes data = 2;   // raw binary chunk bytes
}

service BlobDHT {
    // Phase 1 of BFT K-sampling (read & post-write verification): returns 32-byte SHA-256 of Manifest.
    rpc GetManifestDigest (GetManifestRequest) returns (GetManifestDigestResponse);

    // Phase 2 of BFT K-sampling (or CFT K=1 remote lookup): returns full Manifest.
    rpc GetManifest (GetManifestRequest) returns (GetManifestResponse);

    // Lightweight chunk-presence probe so upload verifiers can confirm target partitions hold chunks.
    rpc HasChunks (HasChunksRequest) returns (HasChunksResponse);

    // Ingest: streams Chunks into the target partition peer's bounded TTL staging cache.
    rpc PutChunks (stream Chunk) returns (PutChunksResponse);

    // Fast-path commit hint after global Manifest insertion: promotes staged digests into ratelessIBLT.
    rpc CommitChunks (CommitChunksRequest) returns (CommitChunksResponse);

    // Playback / Read: bidirectional pipeline streaming verified chunks over (S, C) lanes.
    rpc StreamChunks (stream GetChunkRequest) returns (stream ChunkFrame);
}

message GetManifestRequest {
    string bucket = 1;
    string key = 2;
}

message GetManifestDigestResponse {
    bool found = 1;
    bytes manifest_digest = 2;
    uint64 version = 3;
}

message GetManifestResponse {
    bool found = 1;
    Manifest manifest = 2;
}

message HasChunksRequest {
    repeated bytes chunk_digests = 1;
}

message HasChunksResponse {
    repeated bool present = 1; // true if committed (or staged) locally
}

message PutChunksResponse {
    uint32 accepted = 1;
}

message CommitChunksRequest {
    repeated bytes chunk_digests = 1;
}

message CommitChunksResponse {
    uint32 promoted = 1;
}

message GetChunkRequest {
    bytes chunk_digest = 1;
}

message ChunkFrame {
    bytes chunk_digest = 1;
    bool found = 2;
    Chunk chunk = 3; // populated when found=true
}
```

---

### Component 2: Probabilistic Quorum, Partitioning, Stores & TTL Staging (`services/blobdht/`)

#### [NEW] `services/blobdht/quorum.go`
- `ByzantineMajorityProb(k int, f float64) float64`: exact log-space binomial tail via `math.Lgamma`.
- `ComputeMinSampleK(f, maxFailureProb float64) (k int, actualProb float64, err error)`
- `ComputeMinClusterSize(partitions uint64, f, maxSampleFailureProb, maxPartitionLossProb float64) (minN int, sampleK int, err error)`

#### [NEW] `services/blobdht/partition.go`
- `ExpectedPeerPartition`, `ChunkPartition`, `PartitionServiceID`, and `ValidPartitionMembers` (anti-spoofing filter).

#### [NEW] `services/blobdht/staging_cache.go`
- Thread-safe bounded `stagingCache` (`maxSizeBytes`, `ttl`, `Put`, `Get`, `Take`, background sweep).

#### [NEW] `services/blobdht/stores.go`
- **Global `manifests` store (`service/<svc>/manifests`):** Uses `ratelessIBLT.NewReconcilableStore[*pb.Manifest]` directly (NOT wrapped in `digestmaps.Item`) so `reconcile.DefaultItemCodec[*pb.Manifest]()` automatically selects `protoPtrCodec` with zero custom codec boilerplate, paired with an $O(1)$ `byKey map[string]*pb.Manifest` secondary index. Validates structural bounds on `Detector`; enforces write-once rule (deterministic lowest-digest tie-break) and triggers `svc.promoteManifestChunks(manifest)` on `Applier`.
- **Intra-partition `chunks` store (`service/<svc>.p<selfPartition>/chunks`):** Uses `ratelessIBLT.NewReconcilableStore[*pb.Chunk]` directly (paired with `byDigest map[[32]byte]*pb.Chunk`) so `reconcile.DefaultItemCodec[*pb.Chunk]()` automatically marshals raw binary chunk bytes as protobuf instead of falling back to JSON/base64 (+33% overhead!). Mounted on `partEp` (using Phase 0's `DataPlane`-backed `AttachStore`); verifies `SHA-256(chunk.Data) == chunk.Digest`, `ChunkPartition(chunk.Digest) == selfPartition`, and caller partition membership before accepting reconciled chunks.

---

### Component 3: Service Lifecycle, Bootstrap Gate, Ingest Receipt, Verifier & Streaming Reader (`services/blobdht/`)

#### [NEW] `services/blobdht/config.go` & `service.go`
- Configures `(Partitions, ChunkSize, IngestReplicaFanout, Consistency, BFTPolicy, RequireAllPartitionsPopulated, StreamConcurrency, PrefetchChunks, StagingMaxBytes, StagingTTL, DataPlane)` and manages the dual-endpoint (`<svc>` + `<svc>.p<k>`) + shared `DataPlane` lifecycle.
- **Bootstrap Readiness Gate:**
  - `Readiness() ReadinessStatus` (`Ready`, `LiveMembers`, `MinMembers`, `SampleK`, `PopulatedPartitions`, `TotalPartitions`)
  - `Ready() bool` and `WaitReady(ctx context.Context) error` (polls readiness cleanly until ready or `ctx.Done()`)
  - `checkReady(mode ConsistencyMode) error`: returns `ErrServiceBootstrapping` when `liveMembers < minMembers` (for `ConsistencyBFT`, `minMembers = minN`; for `ConsistencyCFT`, `minMembers = 1` + all partitions populated when `RequireAllPartitionsPopulated` is set). Fireflies joins and reconciliation are never blocked.

#### [NEW] `services/blobdht/ingest.go` & `verify.go`
- **`UploadReceipt` & `ChunkSpan`:** Returns `Bucket`, `Key`, `ManifestDigest`, `IngestPeerID`, `TotalSize`, `ChunkSize`, `ContentType`, ordered `Chunks []ChunkSpan{Index, ByteStart, ByteEnd, SHA256Hex, Partition}`, and `Manifest`.
- **`Put(ctx, bucket, key, contentType, r io.Reader) (*UploadReceipt, error)`:** Checks bootstrap readiness gate, streams `r` in `ChunkSize` blocks into `IngestReplicaFanout` live partition peers via `PutChunks`, commits `Manifest` into `manifests`, fires `CommitChunks` hints, and returns `*UploadReceipt`.
- **`VerifyUploadReceipt(r io.Reader, receipt *UploadReceipt, numPartitions uint64) error`:** Pure client-side verification of byte ranges, per-chunk SHA-256 hashes, partition assignments, and canonical `ManifestDigest`.
- **`VerifyClusterCommit(ctx, receipt, opts)`:** Samples $K$ distinct live peers **excluding `receipt.IngestPeerID`** with convergence retry:
  - Immediately fails with `ErrManifestEquivocation` if peers converge on a different digest.
  - Fails with `ErrManifestNotPropagated` if the gateway blackholed the manifest.
  - Optionally probes `HasChunks` across touched partitions to catch chunk withholding.

#### [NEW] `services/blobdht/reader.go`
- **`ResolveManifest(ctx, bucket, key, ReadOptions)`:** Checks bootstrap readiness gate $\to$ CFT ($K=1$) or BFT (Phase 1 parallel `GetManifestDigest` across $K$ peers $\to$ 0-RTT local check or Phase 2 voter walk over $V(D^*)$).
- **`OpenRangeReader(ctx, manifest, byteStart, byteEnd)`:** Bounded sliding-window parallel chunk fetcher (`PrefetchChunks`, `StreamConcurrency`) over `(S, C)` `DataPlane` with `SHA-256` verification and automatic partition-replica failover.

---

### Component 4: S3-Style HTTP Gateway & External Verifying `HTTPClient` (`services/blobdht/`)

#### [NEW] `services/blobdht/http_gateway.go` & `http_client.go`
- **`GET /_health`:** Returns `200 OK` (when `Ready()`) or `503 Service Unavailable` (while bootstrapping) with JSON `ReadinessStatus` — directly usable for Docker healthchecks and startup scripts.
- **`PUT /{bucket}/{key...}`:** Returns `503 Service Unavailable` while bootstrapping; otherwise streams into `svc.Put(...)`, sets `ETag` and `X-Ifrit-Ingest-Peer`, and writes JSON `UploadReceipt` (`201 Created` / `200 OK` / `409 Conflict`).
- **`HEAD /{bucket}/{key...}` & `GET /{bucket}/{key...}`:** Supports `?consistency=cft|bft`, `?local=1` (for external multi-node HTTP $K$-sampling), `?manifest=1`, and RFC 9110 `Range: bytes=start-end` $\to$ `206 Partial Content` (`416` on invalid range) for native VLC / browser `<video>` playback.
- **`GET /` & `GET /{bucket}?prefix=...`:** JSON bucket/prefix listing (+ optional HTML media browser when `Accept: text/html`).
- **`HTTPClient` (`http_client.go`):** Out-of-cluster verifying uploader that `PUT`s to one gateway, runs `VerifyUploadReceipt` locally against the input bytes, and polls `HEAD /{bucket}/{key}?local=1` across $K$ *other* gateway URLs.

---

### Component 5: Runnable Demo (`examples/blobdht/`)

#### [NEW] `examples/blobdht/main.go` & `examples/blobdht/blobdht_example_test.go`
- Multi-node launcher (`-partitions`, `-grpc-servers`, `-conns-per-server`, `-consistency`, `-byz-prob`, `-max-fail-prob`, `-http-port`) waiting on `WaitReady` before printing ready gateway URLs, plus upload/verify workflow for `curl`, Chrome `<video>`, or `vlc`.

---

## Cross-Phase Infrastructure Dependencies (Before Phase 2)

### Dependency A: Coordinated Epoch Garbage Collection Service (`services/gc` / `reconcile` Compaction)
- Coordinated epoch-cut / checkpoint watermarks `(gcEpoch, cutoffTimestamp)` across service members so honest nodes compact superseded manifests, expired tombstones, and unreferenced partition chunks simultaneously without set-union resurrection or XOR fingerprint divergence.

### Dependency B: Disk-Paged / Tiered Reconcilable Store (`digestmaps` / `reconcile`)
- Keep `ratelessIBLT` sketches, 8-byte `DigestSymbol`s, and 32-byte chunk keys in RAM ($\sim 64\text{ MiB}$ per $1\text{ TiB}$ of `1 MiB` chunks) while paging cold chunk `[]byte` payloads to content-addressed disk segment files with a bounded in-memory LRU/ARC cache.

---

## Phase 2 Plan — Mutable Objects, Tombstone Deletes & Multipart Uploads

1. **Versioned Overwrites (`PUT` on existing `bucket/key`):** Key `manifests` entries by `(bucketKey, version)` with an $O(1)$ `latestByKey` index.
2. **Tombstone Deletes (`DELETE /{bucket}/{key...}`):** Publish `Manifest{Version: prev + 1, Deleted: true}` and reclaim storage via **Dependency A (Coordinated Epoch GC)**.
3. **Resumable Multipart Uploads:** S3-style `uploadId` sessions atop `stagingCache` + `HasChunks`.

---

## Phase 3 Plan — Cryptographic Auth, Opt-In Partition Availability Certificates, BAR-B Accountability & Bucket ACLs

### 1. Publisher-Signed Manifests & Two-Layer Digest Separation
To attach randomized ECDSA signatures (both the publisher's signature and per-partition voter stamps) without breaking deterministic content addressing, client-side `VerifyUploadReceipt`, or `ratelessIBLT` XOR peeling, `Manifest` uses two distinct digests:
- **`UnsignedManifestDigest(m)` (Content Identity, Signing Target & HTTP `ETag`):**
  - Deterministically marshals a shallow copy of `m` with `signature = nil` and `partition_approvals = nil` (fields `1..10`: `bucket`, `key`, `version`, `deleted`, `total_size`, `chunk_size`, `content_type`, `created_unix_nano`, `chunk_digests`, `publisher_id`).
  - Used as:
    1. The canonical 32-byte digest signed by both the **publisher** and **every partition voter** (avoiding any circularity when voters sign before sibling partitions finish voting).
    2. The digest returned in `UploadReceipt.ManifestDigest`, HTTP `ETag`, and `GetManifestDigest` (so an external uploading client running `VerifyUploadReceipt` can still recompute the exact 32-byte digest from its own input bytes without knowing randomized ECDSA `(r, s)` nonces).
- **`hashManifest(m)` (Full-Wire Symbol for `ratelessIBLT`):**
  - Hashes the **full deterministic wire `Manifest`** (including `signature` and canonically sorted `partition_approvals`) so two distinct wire manifests (e.g., concurrent idempotent uploads carrying different voter subsets) never silently collide or cancel in `ratelessIBLT` sketch cells.
  - `manifestIndex` indexes logical objects by `(bucket, key, version)` and `UnsignedManifestDigest(m)`, treating identical `UnsignedManifestDigest`s as idempotent while retaining any distinct valid `PartitionApproval` records for auditing.

### 2. Opt-In Two-Phase Partition Availability Certificates (`PartitionApproval`) & Signature Wiring
In untrusted-gateway deployments (`WithRequirePartitionApprovals(true)`), a malicious gateway/client could otherwise stage valid chunks on Partition 0 while putting nonexistent/garbage chunk digests for Partition 1 into the `Manifest` ("cross-partition half-manifest attack"). Opt-in **Two-Phase Partition Availability Certificates** prevent any manifest from committing until a Byzantine-safe quorum of peers in *every* touched partition attests that its chunks are staged and SHA-256-verified (kept opt-in so trusted intranet/home deployments retain 1-RTT ingest).

#### Wire Schema Extensions (`services/blobdht/proto/blobdht.proto`)
```protobuf
message PartitionApproval {
    uint64 partition = 1; // target partition p in [0, P)
    bytes  signer_id = 2; // voter's raw 32-byte X.509 SubjectKeyId (peer.Id)
    Signature sig    = 3; // ECDSA over ("blobdht-approval-v1\x00" || svc || "\x00" || uint64_be(p) || UnsignedManifestDigest)
}

message Manifest {
    // ... fields 1..9 unchanged ...
    bytes publisher_id = 10;                              // raw 32-byte Fireflies peer ID of ingest publisher
    Signature signature = 11;                             // ECDSA over ("blobdht-manifest-v1\x00" || svc || "\x00" || UnsignedManifestDigest)
    repeated PartitionApproval partition_approvals = 12;  // canonically sorted by (partition ASC, signer_id ASC)
}

message ApproveManifestRequest {
    Manifest manifest = 1; // carries fields 1..11 (publisher-signed, partition_approvals empty)
}

message ApproveManifestResponse {
    PartitionApproval approval = 1;
}
```

#### Step-by-Step Voter Signature Wiring (Assemble-Then-Gossip)
```mermaid
sequenceDiagram
    participant GW as Ingest Gateway
    participant P0 as Partition 0 Peers
    participant P1 as Partition 1 Peers
    participant Store as Global manifestsStore (ratelessIBLT)

    GW->>P0: 1a. PutChunks (stream Partition-0 chunks into stagingCache)
    GW->>P1: 1b. PutChunks (stream Partition-1 chunks into stagingCache)
    Note over GW: 2. Compute D = UnsignedManifestDigest(m)<br/>Sign m.signature over ("blobdht-manifest-v1" || svc || D)
    par Request per-partition stamps
        GW->>P0: 3a. ApproveManifest(m)
        Note over P0: Verify ValidateManifest + m.signature + ACL<br/>Check all Partition-0 digests in stagingCache/chunksIdx<br/>Refresh staging TTL & sign PartitionApproval(p=0, D)
        P0-->>GW: PartitionApproval(p=0, signer_id, sig)
    and
        GW->>P1: 3b. ApproveManifest(m)
        Note over P1: Verify ValidateManifest + m.signature + ACL<br/>Check all Partition-1 digests in stagingCache/chunksIdx<br/>Refresh staging TTL & sign PartitionApproval(p=1, D)
        P1-->>GW: PartitionApproval(p=1, signer_id, sig)
    end
    Note over GW: 4. Require >= m distinct valid approvals per touched partition<br/>Sort m.partition_approvals by (partition ASC, signer_id ASC)
    GW->>Store: 5. Single-shot manifestsStore.Add(m) + CommitChunks hints
```

1. **Publisher Signs First (`m.signature`):** After streaming chunks into target partitions via `PutChunks`, the gateway populates fields `1..10`, computes `D = UnsignedManifestDigest(m)`, and attaches `m.signature` over `"blobdht-manifest-v1\x00" || service_id || "\x00" || D[:]`. Signing *before* requesting stamps lets partition peers reject unauthenticated or ACL-unauthorized `ApproveManifest` requests upfront.
2. **Partition Voters Inspect Staging & Sign (`ApproveManifest` RPC):** Each contacted peer in Partition $p \in T(m)$ (where $T(m) = \{ \text{ChunkPartition}(d, P) \mid d \in m.\text{chunk\_digests} \}$) verifies `ValidateManifest(m)`, `m.signature` (against `publisher_id`'s X.509 cert), and `selfPartition == p`, confirms that **every** Partition-$p$ chunk of `m` is present in its local `stagingCache` or `chunksIdx`, refreshes those staged entries' TTL so they cannot expire while sibling partitions finish voting, and returns `PartitionApproval{partition: p, signer_id: selfID, sig}` signed over `"blobdht-approval-v1\x00" || service_id || "\x00" || uint64_be(p) || D[:]`.
3. **Canonical Assembly & Single-Shot `manifestsStore.Add`:** Unstamped or partially stamped manifests **never** enter `manifestsStore` (avoiding $2^P$ intermediate-state bloat in the grow-only `ratelessIBLT` store). Only once the gateway collects $\ge m$ valid approvals for every $p \in T(m)$ (note: a `0`-byte blob has $T(m) = \emptyset$ and needs `0` partition approvals) does it sort `m.partition_approvals` strictly by `(partition ASC, bytes.Compare(signer_id) ASC)`, insert the single completed `Manifest` into `manifestsStore`, and fire `CommitChunks` hints.

#### View-Independent Verification & Binomial Sizing (Option 2)
- **Why View-Independent Partition Quorums (`Option 2`):** If `manifestsDetector` recomputed a view-dependent committee (`top-c` live peers), a node joining or recovering days later under a churned view could reject valid historical manifests. Instead, `manifestsDetector` accepts **any $m$ distinct valid Partition-$p$ certificates** recorded in Fireflies' grow-only `CertStore`:
  1. Check `m.partition_approvals` is strictly sorted with unique `(partition, signer_id)` pairs and bounded length.
  2. For each approval `a`, verify `a.partition` $\in T(m)$, `ExpectedPeerPartition(a.signer_id, service_id, P) == a.partition`, and `cs.Verify(approvalSignBytes, a.sig.R, a.sig.S, certStore.PublicKey(a.signer_id))`.
  3. Require count $\ge m$ for every touched partition $p \in T(m)$.
- **Dual Binomial Sizing ($(f, P, N) \to (m, N_{\min})$):**
  - **Safety against rubber-stamping:** Since CA `SubjectKeyId`s are ungrindable CSPRNG bytes, the total Byzantine count in Partition $p$ is $B_p \sim \text{Binomial}(N, f/P)$. Choosing $m$ such that $P \cdot \sum_{j=m}^{N} \binom{N}{j} (f/P)^j (1 - f/P)^{N-j} \le \varepsilon_{\text{stamp}}$ ensures at least one honest Partition-$p$ peer verified and held the chunks with probability $\ge 1 - \varepsilon_{\text{stamp}}$.
  - **Liveness & Bootstrap Gate:** Honest count in Partition $p$ is $H_p \sim \text{Binomial}(N, (1-f)/P)$. Generalize `ComputeMinClusterSize` so $P \cdot \sum_{j=0}^{m-1} \binom{N}{j} \left(\frac{1-f}{P}\right)^j \left(1 - \frac{1-f}{P}\right)^{N-j} \le \varepsilon_{\text{part}}$, and require $\ge m$ live valid members per partition in `Readiness()` (failing closed with `ErrServiceBootstrapping` rather than ever shrinking $m$ dynamically).

### 3. Tampering & Malfunction Accountability (Soft BAR-B Integration)
Because Option 2 embeds explicit `(partition, signer_id, sig)` entries rather than an anonymous counter, every replicated `Manifest` preserves a permanent, non-repudiable ledger of **affirmative (`YES`) votes** (though `NO` votes / abstentions are not recorded on the manifest). This feeds two distinct evidence tiers into the soft BAR-B `EvidenceAccumulator` ([backlog](file:///home/uit-eindride/repos/master-thesis/fireflies/ifrit/doc/backlog#L34-L54)):
1. **Hard, single-incident cryptographic proofs (third-party / CA verifiable):**
   - **Write-once equivocation:** Two publisher-signed (or voter-signed) manifests with distinct `UnsignedManifestDigest`s for the same write-once `(bucket, key, version)` form a self-contained proof of tampering/equivocation.
   - **Wrong-partition stamp:** Any signed `PartitionApproval` where `ExpectedPeerPartition(signer_id, svc, P) != partition` is standalone proof of a malfunctioning or malicious peer.
   - *(Pairwise corrupt chunk delivery:* serving `SHA-256(data) != digest` over mTLS `StreamChunks` immediately identifies the sender to the reader for local scoring / `AccusePeer`, whereas third-party CA proof of corrupt chunk delivery would require signed chunk frames.)
2. **Statistical & direct-probe BAR-B attribution (catching rubber-stamping & flaky storage):**
   - A *single* unavailable-chunk incident cannot cryptographically distinguish colluding rubber-stampers from simultaneous post-sign crashes before `ratelessIBLT` gossip completes.
   - **Direct auditor / CA probing:** Peers or the periodic CA auditor can take `Manifest.partition_approvals` and directly probe live signers `s_1..s_m` via `HasChunks` / `StreamChunks`; a live node that signed `PartitionApproval(M)` yet reports `Found: false` prior to Epoch GC is caught red-handed either rubber-stamping or running broken storage.
   - **Cross-manifest `signer_id` intersection:** Because a Byzantine cabal `{b_1, ..., b_m}` (or a node with silently failing RAM/disk) must attach its `signer_id` to *every* phantom manifest it approves, intersecting `signer_id` sets across unavailable manifests over a rolling window isolates the offending nodes for `AccusePeer` and CA certificate revocation.

### 4. Bucket Ownership & ACL Store (`service/<svc>/buckets`)
- Reconciled signed `BucketPolicy` entries enforcing per-bucket writer authorization (checked by both `manifestsDetector` and `ApproveManifest` voters), plus optional presigned HTTP URLs for external media players.

---

## Verification Plan

### Phase 0 Automated Verification
```bash
go vet ./... && go test -race -count=1 -timeout 60s ./services/...
```
Runs the full 6-test Phase 0 campaign in `services/store_dataplane_test.go` (`(0,0)` unchanged regression, `(0,3)` pooled client conns, `(2,2)` dedicated DataPlane with zero control-server service-store hits, shared DataPlane multi-service/multi-store `reconcile.Mux` reuse, `(2,2) ↔ (0,0)` heterogeneous interop, plus `WithStoreConnProvider`, `WithStoreDetector`, and clean teardown under `-race`).

### Phase 1 Automated Verification
```bash
go vet ./... && go build ./... && go test -race -count=1 -timeout 120s ./services/... ./examples/blobdht/... ./...
```
1. **Probabilistic Quorum, Cluster Sizing & Bootstrap Gate (`quorum_test.go`):** Exact `ByzantineMajorityProb`, `ComputeMinSampleK` sweeps, `ComputeMinClusterSize`, and verifying `Put` / `ResolveManifest` / HTTP `PUT`/`GET` return `ErrServiceBootstrapping` (`503`) while `liveN < N_min` (with `GET /_health` returning `503`), then transition smoothly to `200 OK` / `Ready() == true` once joining nodes reach $N_{\min}$.
2. **Partitioning & Anti-Spoofing (`partition_test.go`):** Deterministic hashing and rejection of `ServiceNote` partition spoofing.
3. **Bounded TTL Staging & Orphan Expiry (`staging_cache_test.go`):** Hash check, byte cap, atomic `Take` promotion, and crash/abort TTL cleanup with zero `ratelessIBLT` orphans.
4. **Multi-Partition Ingest, DataPlane Store Reconciliation & `(S=2, C=2)` Streaming (`blobdht_test.go`):** Strict intra-partition chunk isolation, zero chunk RPCs or chunk reconciliations on the Fireflies control server, and byte-identical streaming.
5. **Fault-Injection, Byzantine Gateway Equivocation & Read Resilience (`fault_test.go`):**
   - Gateway receipt byte-range / digest tampering caught by `VerifyUploadReceipt`.
   - Gateway blackholing (`ErrManifestNotPropagated`) and manifest equivocation (`ErrManifestEquivocation`) caught by `VerifyClusterCommit` sampling $K$ non-ingest peers.
   - Gateway chunk withholding caught by `HasChunks`.
   - Byzantine chunk bit-flipping failover (`SHA-256` mismatch) and digests-first $K$-sample read with Phase 2 liar fallback across $V(D^*)$.
6. **HTTP Gateway, `HTTPClient` Verification & RFC 9110 `Range` Playback (`http_gateway_test.go`):** End-to-end `HTTPClient` upload + receipt verification + multi-gateway `HEAD ?local=1` $K$-peer check, `206 Partial Content` MP4 tail & cross-chunk seeking, `409 Conflict`, `GET /_health`, and bucket/prefix listing.

### Phase 2 Automated Verification (Mutable Objects, Tombstones & Multipart)
1. **Versioned Overwrites & Tombstones (`versioning_test.go`):** Concurrent `PUT` version ordering, deterministic `(bucketKey, version)` tie-breaking, `DELETE` tombstone propagation, and Coordinated Epoch GC compaction without set-union resurrection or `ratelessIBLT` fingerprint divergence.
2. **Multipart Resumable Uploads (`multipart_test.go`):** Session resumption across interrupted streams via `HasChunks` + `stagingCache` promotion.

### Phase 3 Automated Verification (Auth, Partition Availability Certs & BAR-B Accountability)
1. **Two-Layer Digest & Voter Signature Wiring (`approval_signing_test.go`):**
   - Verify `UnsignedManifestDigest(m)` stays invariant across randomized ECDSA `(r, s)` re-signings and distinct `PartitionApproval` voter subsets so `VerifyUploadReceipt` and HTTP `ETag` remain deterministic for external clients.
   - Verify `hashManifest(m)` distinguishes distinct wire approval sets in `ratelessIBLT` without silent sketch-cell cancellation while `manifestIndex` treats identical `UnsignedManifestDigest`s as idempotent and retains distinct valid voter sets.
   - Verify `0`-byte objects ($T(m) = \emptyset$) commit with only a valid publisher signature (`0` partition approvals required).
2. **Generalized Binomial Quorum Sizing & Fail-Closed Partition Readiness (`quorum_approval_test.go`):**
   - Exact binomial bounds for rubber-stamp safety ($P \cdot \Pr[B_p \ge m] \le \varepsilon_{\text{stamp}}$) and honest-quorum liveness ($P \cdot \Pr[H_p < m] \le \varepsilon_{\text{part}}$).
   - Verify `Readiness()` and `Put` fail closed with `ErrServiceBootstrapping` (`503`) whenever any partition has fewer than $m$ live valid members, asserting $m$ is never dynamically shrunk when $n_p < m$.
3. **Cross-Partition Half-Manifest Attack & Assemble-Then-Gossip (`half_manifest_fault_test.go`):**
   - **Half-manifest injection blocked:** Malicious gateway/client stages valid chunks on Partition 0 and fabricates nonexistent chunk digests for Partition 1; verify honest Partition 1 peers refuse `ApproveManifest`, `manifestsDetector` rejects unstamped/half-stamped manifests (`< m` Partition-1 stamps), and Partition 0 staged chunks expire via TTL with zero committed `ratelessIBLT` orphans.
   - **Zero intermediate `ratelessIBLT` bloat & TTL pinning:** Assert `manifestsStore` grows by exactly `1` item per committed multi-partition upload (no partially stamped intermediate manifests enter gossip), and `ApproveManifest` refreshes staged chunk TTLs so slower sibling partitions do not cause premature expiry.
   - **Unauthenticated / unauthorized stamp DoS blocked:** Verify `ApproveManifest` rejects requests with missing/forged `publisher_id` signatures or unauthorized `BucketPolicy` writers before pinning staging TTLs or signing.
4. **View-Independent Historical Sync Under Churn (`approval_churn_test.go`):**
   - Commit stamped manifests, then churn membership (stop original Partition-$p$ voters and join new peers); verify late-joining / recovering nodes still validate historical manifests via Fireflies `CertStore` (`>= m` distinct valid Partition-$p$ certs) with zero false rejections.
   - Verify duplicate `(partition, signer_id)` pairs, non-canonical ordering, and forged voter signatures are rejected by `manifestsDetector`.
5. **BAR-B Tampering & Malfunction Evidence Gathering (`accountability_fault_test.go`):**
   - **Hard single-incident proofs (third-party / CA verifiable):**
     - *Write-once equivocation:* Publisher or voter signs two distinct `UnsignedManifestDigest`s for `(bucket, key, version=1)`; verify `EvidenceAccumulator` records a self-verifying `(Manifest_1, Manifest_2)` proof bundle.
     - *Wrong-partition stamp:* Malicious Partition-0 peer signs a `PartitionApproval` claiming `partition = 1`; verify `manifestsDetector` rejects the manifest and captures the standalone `(PartitionApproval, X.509 cert)` violation.
     - *Pairwise corrupt chunk delivery:* Peer serving `SHA-256(data) != digest` over mTLS `StreamChunks` triggers local misbehavior scoring / `AccusePeer` while `OpenRangeReader` fails over cleanly.
   - **Statistical & direct-probe BAR-B attribution (rubber-stamping & flaky storage):**
     - *Direct live-signer probing:* Colluding cabal `{b_1, ..., b_m}` rubber-stamps a phantom manifest (or a faulty node silently drops committed chunks before Epoch GC); verify peer/CA auditor probing `Manifest.partition_approvals` via `HasChunks` flags live signers returning `Found: false`.
     - *Rolling cross-manifest intersection:* Inject multiple phantom manifests stamped by `{b_1, ..., b_m}` alongside isolated benign crashes among honest stampers; verify rolling-window `signer_id` strike intersection isolates `{b_1, ..., b_m}` above the CA revocation threshold with zero false evictions of honest peers.

### Manual Verification
1. Launch a local cluster via `go run ./examples/blobdht` (observing `GET /_health` flip from `503` while nodes boot to `200` once ready) and upload a media file.
2. Open `http://127.0.0.1:8081/user1-bucket/movies/sample.mp4` in **VLC** or a browser `<video>` player and scrub across the timeline to verify `206 Partial Content` streaming across partitions.
