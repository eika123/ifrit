# Configurable Data-Plane gRPC Servers & Connection Pools

## Goal Description

Enable opt-in Ifrit services (starting with `services/messaging` and future blob/media streaming services) to configure their gRPC transport topology along two orthogonal axes:

1. **`GRPCServers` (`S >= 0`)**: Number of dedicated mTLS `grpc.Server` instances for the service's data plane.
   - `S = 0`: mount the service on Ifrit's shared Fireflies control-plane `grpc.Server` (current lightweight default).
   - `S >= 1`: run `S` dedicated mTLS `grpc.Server` listeners/instances isolated from the Fireflies control server, with optional bulk-streaming HTTP/2 tuning (larger flow-control windows, higher `MaxRecvMsgSize` / `MaxConcurrentStreams`, optional compression toggle) and either explicit fixed ports or ephemeral `:0` ports discovered via signed `ServiceNote`s.
2. **`ConnsPerServer` (`C >= 0`)**: Number of parallel mTLS TCP/HTTP2 `*grpc.ClientConn`s opened per remote server endpoint.
   - `S = 0, C = 0`: reuse Ifrit's shared Fireflies control-plane `*grpc.ClientConn` (lightweight baseline).
   - `S = 0, C >= 1`: open `C` dedicated data-plane TCP/HTTP2 connections per peer to the peer's existing Fireflies `Addr` (eliminates TCP head-of-line blocking against control gossip with zero extra server ports).
   - `S >= 1, C >= 1` (`C = 0` defaults to `1`): open `C` dedicated connections to each of the remote peer's `S` dedicated data servers (`S × C` parallel TCP/HTTP2 lanes per peer, selected round-robin).

### Topology Matrix

| `GRPCServers (S)` | `ConnsPerServer (C)` | Server Mount | Client Connections / Peer | Extra Data TCP Sockets / Peer |
|---|---|---|---|---|
| `0` | `0` | Shared Fireflies `grpc.Server` | Shared Fireflies control `ClientConn` | `0` (shared) |
| `0` | `C >= 1` | Shared Fireflies `grpc.Server` | `C` dedicated `ClientConn`s → `peer.Addr` | `C` |
| `S >= 1` | `C >= 1` (`0 → 1`) | `S` dedicated `grpc.Server`s | `C` `ClientConn`s → each of `S` signed `DataAddrs` | `S × C` |

### Sharing & Isolation Flexibility

Because `services.DataPlane` is a first-class reusable transport value that implements `services.TransportHost` (with the same `RegisterGRPCService` / `EnsureGRPCService` pre-`Start()` semantics as `core.Node`), applications can combine all three patterns on the same node:

1. **Shared Fireflies control server (`S = 0`):** Lightweight services mount directly on `client`'s internal control `grpc.Server` (with either `C = 0` shared control conn or `C >= 1` dedicated data conns).
2. **Private per-service data plane (`WithDataPlane(cfg)`):** A heavy service (e.g., `blobs` or `video`) spins up its own `S >= 1` dedicated `grpc.Server`s regardless of what other services use.
3. **Shared non-control data plane (`WithSharedDataPlane(dp)`):** Multiple services (e.g., `chat` + `rpc` over `Messaging`, plus a custom `Blobs` gRPC `ServiceDesc`) multiplex onto **one** shared `*services.DataPlane` (`S >= 1` servers, `C >= 1` conns/server) completely isolated from Ifrit's internal Fireflies control `grpc.Server`.
   - Because `dp` binds its `S` listeners synchronously in `NewDataPlane`, `dp.Addrs()` is known *before* each service announces itself — so every service's very first ECDSA-signed `ServiceNote` publishes `dp.Addrs()` atomically!
   - All services register their `grpc.ServiceDesc` on `dp` before `dp.Start()` (and `EnsureGRPCService` remains safe after `dp.Start()` for already-mounted descriptors like `Messaging`).

```mermaid
flowchart LR
    subgraph NodeA["Node A"]
        CTRL_A["Fireflies Control<br/>(Announce + Reconcile + ServiceNote)"]
        SVC_CHAT["chat (Messaging)"]
        SVC_BLOBS["media (Blobs)"]
        SVC_HEAVY["analytics (Private DP)"]
        CP_CTRL["Control ClientConn (1)"]
        DP_SHARED["Shared Non-Control DataPlane<br/>(S1 servers, C1 conns/server)"]
        DP_PRIV["Private DataPlane<br/>(S2 servers, C2 conns/server)"]
    end

    subgraph NodeB["Node B"]
        SRV_CTRL["Fireflies grpc.Server<br/>(internal control port)"]
        SRV_SHARED["Shared Data grpc.Server(s)<br/>(Messaging + Blobs muxed)"]
        SRV_PRIV["Analytics Data grpc.Server(s)<br/>(dedicated ports)"]
    end

    CTRL_A --> CP_CTRL --> SRV_CTRL
    SVC_CHAT --> DP_SHARED
    SVC_BLOBS --> DP_SHARED
    DP_SHARED -- "S1 × C1 conns" --> SRV_SHARED
    SVC_HEAVY --> DP_PRIV -- "S2 × C2 conns" --> SRV_PRIV
```

---

## Decisions Confirmed

> [!NOTE]
> All open design questions have been resolved with the user:
> 1. **Endpoint discovery (`ServiceNote` — Option B):** Embed optional `DataAddrs []string` per service entry directly inside `core/discovery.ServiceNote` (updating wire version `1` in place since this is greenfield), so dedicated server ports arrive atomically with `LiveMembers()` and are ECDSA-signed by the hosting peer (Byzantine-safe against spoofed endpoint ads, zero extra reconciliation store needed).
> 2. **Fixed or random ports per service:** Leave port selection to each service via `Ports []int`: any port `> 0` binds that explicit port; `0` or omitted (`Ports: nil`) binds an OS-assigned ephemeral port (`:0`) and advertises it in `ServiceNote`.
> 3. **Control-plane vs. Data-plane separation:** Keep Fireflies control on its single `ClientConn` and internal `grpc.Server`; allow lightweight services to keep sharing `(0, 0)` while encouraging heavier services to layer onto a private or shared non-control `services.DataPlane`.
> 4. **Config-driven data-plane transport defaults:** Place node-level gRPC sizing defaults (`data_plane_max_msg_bytes`, `data_plane_stream_window_bytes`, `data_plane_conn_window_bytes`, `data_plane_max_streams_per_conn`) in `ifrit_config.yaml` / `ifrit.Config` so hardware profiles (e.g., Raspberry Pi vs. desktop cluster) can tune them centrally, while individual services can still override any field via `DataPlaneConfig`.

---

## Proposed Changes

### Layer 1: `comm/` — Reusable mTLS Connection Pool & Dedicated Server Pool

Expose cloned mTLS `*tls.Config` accessors on `comm.Comm` and add two standalone transport primitives (`ConnPool` and `ServerPool`) reusing `comm`'s existing keepalive and mTLS settings.

---

#### [MODIFY] [comm.go](file:///home/uit-eindride/repos/master-thesis/fireflies/ifrit/comm/comm.go)
- Retain `serverTLS *tls.Config` and `clientTLS *tls.Config` fields on `Comm`.
- Add `ServerTLSConfig() *tls.Config` and `ClientTLSConfig() *tls.Config` returning `.Clone()` so callers can spin up dedicated mTLS servers or client pools without mutating Ifrit's control-plane TLS config.

#### [NEW] `comm/pool.go`
- Define `DataPlaneDefaults` (holding node-level transport tuning loaded from config: `MaxMsgBytes int`, `StreamWindowBytes int32`, `ConnWindowBytes int32`, `MaxStreamsPerConn uint32`; zero values preserve `grpc-go`'s built-in defaults, with no hardcoded size constants scattered in `comm/`).
- Implement `ConnPool` managing `C >= 1` parallel `*grpc.ClientConn` instances per target `addr`, selected atomically round-robin:
  - `NewConnPool(tlsCfg *tls.Config, connsPerAddr int, opts ...PoolOption) (*ConnPool, error)`
  - `PoolOption`s: `WithPoolCompression(bool)`, `WithPoolWindowSizes(streamWin, connWin int32)`, `WithPoolMaxMsgSize(int)`, `WithPoolUnaryInterceptors(...)`, `WithPoolStreamInterceptors(...)`.
  - `ClientConn(addr string) (grpc.ClientConnInterface, error)` — lazily dials `connsPerAddr` distinct `*grpc.ClientConn`s via `grpc.NewClient` (each establishing its own TCP/HTTP2 socket) and returns `conns[rr.Add(1) % uint64(len(conns))]`.
  - `ClientConnAny(addrs []string) (grpc.ClientConnInterface, error)` — distributes across `S` remote server addresses and `C` connections per server (`S × C` total parallel TCP/HTTP2 lanes) in round-robin order.
  - `CloseAddr(addr string)` and `CloseAll()`.

#### [NEW] `comm/data_server.go`
- Implement `ServerPool` managing `S >= 1` independent mTLS `*grpc.Server` + `net.Listener` instances:
  - `ListenServerPool(tlsCfg *tls.Config, bindHost, advertisedHost string, count int, ports []int, opts ...DataServerOption) (*ServerPool, error)`:
    - For each server `i ∈ [0, count)`: binds `net.JoinHostPort(bindHost, strconv.Itoa(port))` where `port = ports[i]` if `i < len(ports) && ports[i] > 0`, else `0` (OS-assigned ephemeral port).
    - Records each advertised address `net.JoinHostPort(advertisedHost, strconv.Itoa(actualPort))`.
    - Cleans up any already-bound listeners if a later `net.Listen` fails.
  - `DataServerOption`s: `WithServerWindowSizes(streamWin, connWin int32)`, `WithServerMaxRecvMsgSize(int)`, `WithServerMaxSendMsgSize(int)`, `WithServerMaxConcurrentStreams(uint32)`, `WithServerUnaryInterceptors(...)`, `WithServerStreamInterceptors(...)`.
  - Applies the same `keepalive.ServerParameters` and `keepalive.EnforcementPolicy` as [comm/server.go](file:///home/uit-eindride/repos/master-thesis/fireflies/ifrit/comm/server.go).
  - Implements `grpc.ServiceRegistrar`: `RegisterService(desc *grpc.ServiceDesc, impl any)` registers `impl` on all `S` servers.
  - `Addrs() []string`, `Start()`, and `Stop()`.

---

### Layer 2: `core/discovery/`, `core/`, `config/`, and Root `ifrit` — Signed `DataAddrs` in `ServiceNote` + TLS & Config Accessors

Extend `ServiceNote` cleanly (keeping `serviceNoteWireVersion = 1`) to carry optional per-service `DataAddrs []string`, expose them via `ServiceDataAddrs`, surface cloned TLS configs from `Node`/`Client`, and load hardware-profile data-plane defaults from `ifrit_config.yaml` / `ifrit.Config`.

---

#### [MODIFY] [service_note.go](file:///home/uit-eindride/repos/master-thesis/fireflies/ifrit/core/discovery/service_note.go)
- Keep `serviceNoteWireVersion byte = 1` (update wire layout in place).
- Add `MaxDataAddrsPerService = 16` and `MaxDataAddrLength = 256` bounds (protecting against Byzantine payload bloat).
- Introduce `ServiceEntry`:
  ```go
  // ServiceEntry identifies a hosted service and its optional dedicated data-plane
  // gRPC server addresses (host:port). Empty DataAddrs means the service shares the
  // host's Fireflies control gRPC address.
  type ServiceEntry struct {
      ID        string
      DataAddrs []string
  }
  ```
- Update `NewServiceVector()` to `digestmaps.VersionVectorImmutable[string, ServiceEntry, digestmaps.DigestSymbol]` (keyed by `entry.ID`; `serviceEntryHasher` hashes `ID`, `Version`, and canonicalized `DataAddrs`).
- Update `UnsignedBytes()` and `UnmarshalServiceNote()` to length-prefix-encode `uint32(len(entry.DataAddrs))` and each validated address string under the ECDSA signature.
- Add `(*ServiceNote).DataAddrs(serviceID string) []string` returning a cloned slice (or `nil` when empty).

#### [MODIFY] [service_directory.go](file:///home/uit-eindride/repos/master-thesis/fireflies/ifrit/core/discovery/service_directory.go)
- Keep `discovery.PeerInfo` (`{ID, Addr}`) **unchanged and comparable** (no slice field, no ambiguity on non-service-scoped calls like `Self()` or `LivePeers()`).
- Update `RegisterLocalService(s signer, serviceID string, version uint64, healthCheck func() bool, dataAddrs ...string)`:
  - Defensively clones, validates (`net.SplitHostPort`, port in `1..65535`, `<= MaxDataAddrLength`, count `<= MaxDataAddrsPerService`), deduplicates, and canonically sorts `dataAddrs`.
  - **Same-version `DataAddrs` update handling:** Because `VersionVectorImmutable.AddItem` ignores `version <= curr.Version`, if `serviceID` is already locally registered with `version <= curr.Version` and `DataAddrs` changed, auto-advance `version = curr.Version + 1` so the updated `DataAddrs` are signed and gossipped (while identical `(version <= curr.Version, same DataAddrs)` remains an idempotent no-op).
- Update `ShouldRebutService` to preserve the service's existing `DataAddrs` when bumping its version during rebuttal.
- Add `ServiceDataAddrs(serviceID, peerID string) []string` on `ServiceDirectory`, returning a defensive clone of `peerID`'s signed `DataAddrs` **only if `IsLiveMember(serviceID, peerID)` is true** (so dead or service-evicted peers never return routable data addresses).

#### [MODIFY] [node.go](file:///home/uit-eindride/repos/master-thesis/fireflies/ifrit/core/node.go), [service_multiplexer.go](file:///home/uit-eindride/repos/master-thesis/fireflies/ifrit/core/service_multiplexer.go), [client.go](file:///home/uit-eindride/repos/master-thesis/fireflies/ifrit/client.go), and [ifrit_config.example.yaml](file:///home/uit-eindride/repos/master-thesis/fireflies/ifrit/config/ifrit_config.example.yaml)
- Update `RegisterService(serviceID string, version uint64, healthCheck func() bool, dataAddrs ...string)` on `*core.Node` and `*ifrit.Client` (variadic `dataAddrs ...string`).
- Add `ServiceDataAddrs(serviceID, peerID string) []string` on `*core.Node` and `*ifrit.Client`.
- Add `ServerTLSConfig() *tls.Config` and `ClientTLSConfig() *tls.Config` on `*core.Node` (checked via an unexported `tlsConfigProvider` interface on `n.comm` so existing mock `commStub`s need no changes) and forward them on `*ifrit.Client`.
- Add data-plane transport defaults to [config/ifrit_config.example.yaml](file:///home/uit-eindride/repos/master-thesis/fireflies/ifrit/config/ifrit_config.example.yaml) and `ifrit.Config` (`DataPlaneDefaults *comm.DataPlaneDefaults`), resolved in `resolveConfig` (`data_plane_max_msg_bytes`, `data_plane_stream_window_bytes`, `data_plane_conn_window_bytes`, `data_plane_max_streams_per_conn`), and expose `(*Client).DataPlaneDefaults() comm.DataPlaneDefaults`.

---

### Layer 3: `services/` — Reusable `DataPlane` Abstraction

Provide a single reusable `services.DataPlane` implementing `services.TransportHost` that any service can either own privately or share with other non-control services.

---

#### [MODIFY] [services.go](file:///home/uit-eindride/repos/master-thesis/fireflies/ifrit/services/services.go)
- Add optional `TLSHost` interface (`ServerTLSConfig() *tls.Config`, `ClientTLSConfig() *tls.Config`) and optional `DataPlaneDefaultsHost` interface (`DataPlaneDefaults() comm.DataPlaneDefaults`).
- Update `Host.RegisterService` signature with variadic `dataAddrs ...string`, and add `ServiceDataAddrs(serviceID, peerID string) []string`.
- Add `WithDataAddrs(addrs ...string) ServiceOption` so `NewEndpoint` / `Open` publishes dedicated data-plane addresses in the node's signed `ServiceNote`.
- Add `(*Endpoint).MemberDataAddrs(peerID string) []string`.

#### [NEW] `services/dataplane.go`
- Define `DataPlaneConfig`:
  ```go
  type DataPlaneConfig struct {
      GRPCServers       int    // 0 = share Host's Fireflies gRPC server; >=1 = N dedicated servers
      ConnsPerServer    int    // 0 (when S=0) = share control ClientConn; >=1 = N pooled conns/server
      BindHost          string // optional bind host (defaults to "0.0.0.0" or self host)
      AdvertisedHost    string // optional advertised host (defaults to host part of Host.Self().Addr)
      Ports             []int  // optional explicit ports (0 or omitted => ephemeral :0)
      StreamWindowSize  int32  // optional override of node config's data_plane_stream_window_bytes
      ConnWindowSize    int32  // optional override of node config's data_plane_conn_window_bytes
      MaxMsgSize        int    // optional override of node config's data_plane_max_msg_bytes
      MaxStreamsPerConn uint32 // optional override of node config's data_plane_max_streams_per_conn
      Compression       *bool  // nil = default (false recommended for pre-compressed media)
  }
  ```
- Define `DataPlane` (implements `services.TransportHost` directly):
  - `NewDataPlane(host TransportHost, cfg DataPlaneConfig) (*DataPlane, error)`:
    - Validates `GRPCServers >= 0`, `ConnsPerServer >= 0`, `len(Ports) == 0 || len(Ports) == GRPCServers`.
    - For any zero sizing field (`MaxMsgSize`, `StreamWindowSize`, `ConnWindowSize`, `MaxStreamsPerConn`), inherits the node's configured default if `host` implements `DataPlaneDefaultsHost` (otherwise falls back to `grpc-go`'s default).
    - `S == 0 && C == 0`: zero-overhead passthrough to `host`.
    - `S == 0 && C >= 1`: builds `comm.ConnPool(clientTLS, C, ...)`.
    - `S >= 1`: normalizes `C` (`0 → 1`), binds `comm.ServerPool(serverTLS, bindHost, advHost, S, Ports, ...)` synchronously so `dp.Addrs()` is immediately ready for `ServiceNote` announcement, and builds `comm.ConnPool(clientTLS, C, ...)`.
  - `RegisterGRPCService` / `EnsureGRPCService`:
    - `S == 0`: delegates to `host`.
    - `S >= 1`: registers across all `S` servers in `serverPool` with the same pre-`Start()` guard (`core.ErrAlreadyStarted` for new descriptors after `dp.Start()`, cache hit for already-mounted descriptors like `Messaging`), enabling **multiple services to multiplex onto one shared non-control `DataPlane`**.
  - `ConnProviderForEndpoint(ep *Endpoint) reconcile.ConnProvider` (and `ConnProvider()`):
    - `S == 0, C == 0`: delegates to `host.ConnProvider()(ctx, addr)`.
    - `S == 0, C >= 1`: dials `connPool.ClientConn(addr)` (`C` dedicated conns to `peer.Addr`).
    - `S >= 1, C >= 1`:
      1. **Loopback / self-dial check:** if `addr == ep.Self().Addr`, routes directly to `connPool.ClientConnAny(dp.Addrs())` (since `ep.LiveMembers()` excludes `Self()`).
      2. **Live member resolution:** matches `addr` against `ep.LiveMembers()`; if `dataAddrs := ep.MemberDataAddrs(peer.ID); len(dataAddrs) > 0`, dials `connPool.ClientConnAny(dataAddrs)` (`S × C` lanes).
      3. **Heterogeneous `(S>=1) ↔ (S=0)` fallback:** if the matched peer is a live member (`ep.IsLiveMember(peer.ID)`) with empty `DataAddrs` (running lightweight `S = 0`), dials `connPool.ClientConn(peer.Addr)` so mixed clusters interoperate cleanly.
      4. **Direct data-addr / pre-discovery handling:** if `addr` is already one of a live member's `DataAddrs`, dials `connPool.ClientConn(addr)`; if `addr` belongs to an evicted/unknown peer, returns `ErrDataEndpointUnavailable`.
  - Idempotent `Start()` (`sync.Once`-guarded so multiple callers cannot double-serve listeners), `Addrs() []string` (defensive clone), and idempotent `Close() error` (safe even if `Start()` was never called).

```go
// Pattern 1: Multiple services sharing ONE non-control DataPlane (1 server, 2 conns/server)
dp, err := services.NewDataPlane(client, services.DataPlaneConfig{
	GRPCServers:    1,
	ConnsPerServer: 2,
})
chatEp, err := messaging.Open(client, "chat", messaging.WithSharedDataPlane(dp))
rpcEp, err  := messaging.Open(client, "rpc", messaging.WithSharedDataPlane(dp))
// A future Blobs gRPC service can mount onto the exact same dp too:
// blobsEp, err := blobs.Open(client, "media", blobs.WithSharedDataPlane(dp))
dp.Start()
go client.Start()

// Pattern 2: One heavy service owning its own dedicated DataPlane (2 servers, 2 conns each)
videoEp, err := messaging.Open(client, "video",
	messaging.WithDataPlane(services.DataPlaneConfig{
		GRPCServers:    2,
		ConnsPerServer: 2,
		Ports:          []int{9101, 9102}, // or nil for ephemeral ports
	}),
)
```

---

### Layer 4: `services/messaging/` — Opt-In Configurable Data Plane

Wire `DataPlaneConfig` and shared `*services.DataPlane` into `services/messaging` so any service using `messaging.Open` / `messaging.Attach` can choose `(S, C)` or share a non-control `DataPlane`.

---

#### [MODIFY] [messaging.go](file:///home/uit-eindride/repos/master-thesis/fireflies/ifrit/services/messaging/messaging.go) & [endpoint.go](file:///home/uit-eindride/repos/master-thesis/fireflies/ifrit/services/messaging/endpoint.go)
- Add `EndpointOption`s:
  - `WithDataPlane(cfg services.DataPlaneConfig) EndpointOption` — creates a private owned `DataPlane` for this endpoint, publishes `dp.Addrs()` in `ServiceNote` via `services.WithDataAddrs`, auto-starts it, and closes it on `Endpoint.Close()` (or immediately rolls back and closes `dp` if `Open`/`Attach` fails, e.g., invalid `serviceID`).
  - `WithSharedDataPlane(dp *services.DataPlane) EndpointOption` — mounts onto a caller-owned `DataPlane` shared across multiple services, publishes `dp.Addrs()` in `ServiceNote` via `services.WithDataAddrs`, and leaves `dp.Start()` / `dp.Close()` lifecycle to the caller.
  - Convenience `WithGRPCServers(n int)` and `WithConnsPerServer(n int)` on `EndpointOption`.
  - Reject conflicting combinations (`WithDataPlane` + `WithSharedDataPlane` on the same call) with a descriptive error.
- **Multi-plane coexistence on one `Host`:**
  - When `S == 0 && C == 0` (default): 100% unchanged `Register(host)` + `host.ConnProvider()` path.
  - When `S == 0 && C >= 1`: mounts inbound handlers on `Register(host)`, while outbound `Endpoint.Send` / `SendAsync` / `OpenStream` use `dp.ConnProviderForEndpoint(ep.Endpoint)` (`C` dedicated conns).
  - When `S >= 1` (private or shared `dp`): calls `Register(dp)` (mounting `Messaging_ServiceDesc` onto `dp`'s isolated server pool, so multiple independent private/shared `DataPlane`s and `(0, 0)` services can all coexist on the same `*ifrit.Client` with strict cross-plane handler isolation!).
- Expose `DataAddrs() []string` on `*messaging.Endpoint` for inspection and tests.

---

## Verification Plan

### Automated Tests

1. **`comm/pool_test.go` (TLS cloning, concurrency races, IPv6/mixed ports, sizing limits, and rollback):**
   - `TestComm_TLSConfigClonesAreIsolated`: verify `ServerTLSConfig()` and `ClientTLSConfig()` return non-nil clones whose mutation does not affect `Comm`'s internal TLS config, and return `nil` on a `nil` `*Comm`.
   - `TestConnPool_ValidationExactSocketsAndConcurrentColdDial`:
     - Validate errors for `tlsCfg == nil`, `connsPerAddr <= 0`, `ClientConn("")`, and `ClientConnAny(nil)` / `ClientConnAny([]string{})` (no `% 0` panic).
     - Launch `50` concurrent goroutines dialing a cold `ConnPool(connsPerAddr=3)` and assert **exactly 3** distinct TCP client source ports are opened (no thundering-herd over-dialing).
     - Verify `CloseAddr(addr)` closes sockets and transparently redials on subsequent calls, while `ClientConn` after `CloseAll()` returns `ErrPoolClosed` (no leaked post-close dials) and double `CloseAll()` is idempotent under `-race`.
   - `TestServerPool_DistributesAcrossMixedPortsIPv6AndRollback`:
     - Start `ServerPool(count=2)` with mixed `[fixedPort, 0]` ports + `ConnPool(connsPerAddr=3)`, send `30` RPCs via `ClientConnAny`, and assert **both servers** and **all `2 × 3 = 6` TCP connections** receive traffic.
     - Verify IPv6 loopback (`[::1]:0`) formatting via `net.JoinHostPort`.
     - Verify partial-bind rollback (`ports = []int{0, occupiedPort}`) closes already-bound listener #1 cleanly with zero socket leaks, and double `Start()` / double `Stop()` (including `Stop()` before `Start()`) are idempotent.
   - `TestPoolAndServer_MaxMsgSizeAndCompressionOptions`: verify `WithPoolMaxMsgSize` / `WithServerMaxRecvMsgSize` rejects oversized payloads with `codes.ResourceExhausted` and accepts them once raised; verify `WithPoolCompression(false)` and custom unary/stream interceptors.

2. **`core/discovery/service_directory_test.go` (`ServiceNote` `DataAddrs`, slice aliasing, Byzantine bounds, eviction, and rebuttals):**
   - `TestServiceNote_DataAddrsRoundTripCanonicalOrderAndAliasing`:
     - Verify `MarshalBinary` / `UnmarshalServiceNote` round-trip, canonical sorting/dedup (`["b:2", "a:1", "a:1"]` == `["a:1", "b:2"]`), ECDSA signature invalidation on 1-byte `DataAddrs` tamper, `nil` `*ServiceNote` safety, and defensive slice cloning (mutating input slice or returned `DataAddrs()` slice cannot mutate `ServiceNote`).
   - `TestServiceNote_DataAddrsMalformedAndByzantineBounds`:
     - Reject `count > MaxDataAddrsPerService`, `len(addr) > MaxDataAddrLength`, empty `""`, invalid `host:port` / out-of-range port (`0`, `70000`), and truncated/trailing wire bytes.
   - `TestServiceDirectory_DataAddrsSameVersionUpdateEvictionAndRebuttal`:
     - Verify **same-version `DataAddrs` update** (`RegisterLocalService` at v1 with new `DataAddrs` auto-bumps version to v2 so `VersionVectorImmutable` publishes it, whereas identical `DataAddrs` at v1 stays an idempotent no-op).
     - Verify `ShouldRebutService` preserves `DataAddrs` when bumping version during accusation rebuttal.
     - Verify `ServiceDataAddrs` returns `nil` after `UnregisterLocalService`, `OnPeerDead`, or service-accusation timeout eviction (`CheckTimeouts`) — never returning addresses for dead/evicted peers — and restores them if the peer re-admits at a higher version with new ephemeral `DataAddrs`.

3. **`client_dataplane_config_test.go` (node-level config defaults, negative clamping, and partial overrides):**
   - Verify `data_plane_*` keys load from YAML via `IFRIT_CONFIG`, programmatic `ifrit.Config.DataPlaneDefaults` overrides YAML, negative values clamp safely to `0`, partial per-service `DataPlaneConfig` overrides merge field-by-field (inheriting unset fields from node defaults), and explicit `Compression = false` overrides `use_compression = true`.

4. **`services/dataplane_test.go` (`DataPlane` unit tests — validation, guards, loopback, and mixed topologies):**
   - `TestDataPlane_ValidationRollbackAndIdempotentLifecycle`: validate errors on negative `S`/`C`, mismatched `len(Ports)`, and missing `TLSHost`; verify `dp.Start()` and `dp.Close()` are idempotent (including `dp.Close()` without `dp.Start()`).
   - `TestDataPlane_PreStartAndDuplicateRegistrationGuards`: verify `RegisterGRPCService` returns `core.ErrGRPCServiceAlreadyRegistered` on duplicates and `core.ErrAlreadyStarted` after `dp.Start()`, while `EnsureGRPCService` succeeds after `dp.Start()` for already-mounted descriptors and fails with `core.ErrAlreadyStarted` for new ones.
   - `TestDataPlane_ConnProviderSelfDialMixedTopologyAndEviction`: verify `(S>=1)` self-dial (`addr == ep.Self().Addr`) routes to local `dp.Addrs()`, mixed `(S>=1) ↔ (S=0)` peer fallback dials `peer.Addr`, and dialing an unknown/evicted peer returns `ErrDataEndpointUnavailable`.

5. **`services/messaging/dataplane_test.go` (options validation, multi-plane coexistence, churn, and full `(S, C)` matrix):**
   - `TestMessaging_DefaultUnchangedControlPlanePath`: dedicated regression test for `(S=0, C=0)` verifying `ep.DataAddrs()` is empty, `client.ServiceDataAddrs` is `nil`, and `Send` / `SendAsync` / `OpenStream` traverse the shared Fireflies `grpc.Server` (verified via host interceptor).
   - `TestMessaging_DataPlaneOptionsValidationRollbackAndLifecycle`:
     - Reject conflicting `WithDataPlane` + `WithSharedDataPlane` on the same call; verify failed `messaging.Open` (e.g. invalid `serviceID`) with `WithDataPlane(S=2)` rolls back and closes bound listeners with zero port leaks.
     - Owned `WithDataPlane`: auto-starts on `Open`, publishes `DataAddrs`, and `ep.Close()` stops the owned `DataPlane`.
     - Shared `WithSharedDataPlane(dp)`: caller-owned lifecycle; closing `chatEp` leaves `dp` serving `rpcEp` until `dp.Close()`.
   - `TestMessaging_CoexistingPlanesAndCrossPlaneIsolation`: run `(0, 0)` `"ctrl-chat"`, `(0, 3)` `"pooled-chat"`, private `(2, 2)` `"video"`, and shared `(1, 2)` `"shared-a"` + `"shared-b"` **simultaneously on the same pair of `*ifrit.Client` nodes**, verifying:
     - `Send`, `SendAsync`, and `OpenStream` work across all 5 endpoints, including **self-dialing** (`videoEp.Send(ctx, clientA.Addr(), ...)`).
     - Exact socket/server distribution (`3` TCP conns for `(0, 3)`; `2` servers × `2` conns = `4` TCP conns for `"video"` with **zero** `"video"` RPCs hitting the Fireflies control port).
     - Strict cross-plane handler isolation (sending `service-id: ctrl-chat` directly to `"video"`'s dedicated data port returns `codes.NotFound`).
     - **Explicit fixed ports (`Ports: []int{...}`)** bind and advertise the exact configured ports.

6. **Full regression check:**
   ```bash
   go vet ./...
   go build ./...
   go test -race -count=1 -timeout 60s ./comm/... ./core/... ./services/... ./examples/... .
   ```

### Manual Verification
- Run a throughput + control-plane isolation micro-benchmark (or Docker Compose streaming test) sweeping `(S, C)` across `(0,0)`, `(0,2)`, `(1,2)`, `(2,2)` and observe:
  - Active TCP socket count per peer (`ss -tnp`).
  - Fireflies control-plane gossip/ping stability while saturating data streams.
