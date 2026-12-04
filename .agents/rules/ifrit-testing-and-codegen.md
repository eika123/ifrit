# Ifrit Testing & Protobuf Codegen Rules

## Multi-Node Race Test Timings
- Avoid overly tight failure-detector settings in multi-node cluster test helpers (`PingTimeout <= 100ms`, `PingLimit <= 2`, `RemovalTimeout < 1s`): under parallel `just test-race` (`go test -race ./...`), CPU contention causes false UDP ping timeouts and peer eviction during `ServiceDirectory` convergence.
- Prefer race-safe margins (`PingTimeout >= 250ms`, `PingLimit >= 3`, `RemovalTimeout >= 2s`) and `>= 20s` convergence deadlines on multi-node cluster bootstrap checks.

## Protobuf Regeneration
- Regenerate `.pb.go` / `_grpc.pb.go` bindings using `just proto` (or targeted recipes like `just proto-blobdht`, `just proto-reconcile`, `just proto-gossip`); ensure `$HOME/go/bin` is on `PATH` so `protoc-gen-go` and `protoc-gen-go-grpc` are resolved.
