set dotenv-load
set dotenv-path := "config/.env"
set positional-arguments
set shell := ["bash", "-euo", "pipefail", "-c"]

export IFRIT_CONFIG_PATHS := env("IFRIT_CONFIG_PATHS", "./config:.:/var/tmp")

default:
    @just --list

[group('scans')]
scan:
    govulncheck ./...
    osv-scanner scan source --licenses -r .

[group('scans')]
security-scan-root:
    govulncheck ./...
    osv-scanner scan source .

# Does a recursive osv security scan that includes licenses
[group('scans')]
license-scan:
    osv-scanner scan source --licenses -r .

[doc('
WIP -- need to integrate this with git worktrees to easily enable diffs
Capslock scans for capabilities in dependencies, like system calls, file writes etc.
')]
[group('scans')] 
capslock:
    capslock -packages=./... -output=v -omit_paths

[group('development')]
dev-init:
    @if [ ! -f config/ifrit_config.yaml ]; then \
        cp config/ifrit_config.example.yaml config/ifrit_config.yaml; \
        echo "Created config/ifrit_config.yaml from example."; \
    else \
        echo "config/ifrit_config.yaml already exists."; \
    fi
    @if [ ! -f config/.env ]; then \
        cp config/.env.example config/.env; \
        echo "Created config/.env from example."; \
    else \
        echo "config/.env already exists."; \
    fi
    ./scripts/setup-dev.sh

[group('development')]
test *args='./...':
    go test -count=1 "$@"

[group('development')]
test-race *args='./...':
    go test -race -count=1 "$@"

[group('development')]
vet:
    go vet ./...

[group('development')]
fmt:
    go fmt ./...

[group('development')]
build:
    go build ./...

[group('development')]
tidy:
    go mod tidy
    go mod tidy -C scripts/diagrammers


[group('development')]
deprecated:
    go list -m -u all | grep -i deprecated

[doc('
Run tests with coverage (ignores testutil and protobuf packages)
Usage: just cover [exclude_examples=true] [exclude_experiments=true]
')]
[group('development')]
cover *args='':
    @trap 'rm -f coverage.out' EXIT; \
    pattern='/(testutil|protobuf|proto'; \
    for arg in "$@"; do \
        case "$arg" in \
            exclude_examples=true) pattern="$pattern|examples" ;; \
            exclude_experiments=true) pattern="$pattern|experiments" ;; \
        esac; \
    done; \
    pattern="$pattern)(/|$)"; \
    pkgs=$(go list ./... | grep -vE "$pattern"); \
    go test -count=1 -coverprofile=coverage.out $pkgs && \
    go tool cover -func=coverage.out

# Runs go fmt, vet, build, test and test -race
[group('development')]
check: fmt vet build test test-race

# Recompile all protobuf definitions
[group('protobuf')]
proto: proto-fireflies proto-reconcile proto-blobdht proto-messaging

# Recompile core Fireflies protobuf definitions
[group('protobuf')]
proto-fireflies:
    protoc --go_out=paths=source_relative:. --go-grpc_out=paths=source_relative:. protobuf/fireflies.proto

# Recompile unified set-reconciliation protobuf definitions
[group('protobuf')]
proto-reconcile:
    protoc --go_out=paths=source_relative:. --go-grpc_out=paths=source_relative:. reconcile/proto/reconcile.proto

# Recompile BlobDHT protobuf definitions
[group('protobuf')]
proto-blobdht:
    protoc --go_out=paths=source_relative:. --go-grpc_out=paths=source_relative:. services/blobdht/proto/blobdht.proto

# Recompile messaging protobuf definitions
[group('protobuf')]
proto-messaging:
    protoc --go_out=paths=source_relative:. --go-grpc_out=paths=source_relative:. services/messaging/proto/messaging.proto

[group('local')]
tui-gossip *args:
    ./scripts/run_local_gossip.sh "$@"

# Run the interactive browser visualizer
[group('local')]
tui-telemetry *args:
    ./experiments/run-visualizer.sh "$@"

alias viz := tui-telemetry

# Set up a server with a POST and GET method. Data is gossiped to the other servers
[group('local')]
local-http *args:
    ./scripts/run_local_http.sh "$@"

# Use the http server to test data convergence.
[group('local')]
local-http-test nodes='5' mode='--test':
    ./scripts/run_local_http.sh -n {{ nodes }} {{ mode }}

[group('local')]
local-streaming:
    ./scripts/run_local_streaming.sh

[doc("No args: 
run a \"default\" experiment. Can override time by passing e.g -t 30s or -t 2m,
and fresh build with passing --build. See/run experiments/run-experiment --help or just run `$ just exp-help` for more info")]
[group('experiments')]
exp *args:
    @has_script=0; \
    has_duration=0; \
    for arg in "$@"; do \
        if [[ "$arg" == *.sh ]]; then \
            has_script=1; \
        elif [[ "$arg" == -t || "$arg" == --duration || "$arg" == --duration=* ]]; then \
            has_duration=1; \
        fi; \
    done; \
    if [ "$has_script" -eq 1 ]; then \
        ./experiments/run-experiments.sh "$@"; \
    elif [ $# -eq 0 ]; then \
        ./experiments/run-experiments.sh -t 1m --loss 10 --corrupt 5 --delay 200 --jitter 50 ./experiments/gossip-experiment.sh --nodes 10 --rings 3; \
    elif [ "$has_duration" -eq 1 ]; then \
        ./experiments/run-experiments.sh "$@" --loss 10 --corrupt 5 --delay 200 --jitter 50 ./experiments/gossip-experiment.sh --nodes 10 --rings 3; \
    else \
        ./experiments/run-experiments.sh "$@" -t 1m --loss 10 --corrupt 5 --delay 200 --jitter 50 ./experiments/gossip-experiment.sh --nodes 10 --rings 3; \
    fi

[group('experiments')]
exp-help:
    ./experiments/run-experiments.sh --help

# Clean experiment output files in experiments/results/
[group('cleaning')]
clean-results:
    @if [ -d experiments/results ]; then \
        find experiments/results -mindepth 1 -delete; \
        echo "Cleaned experiments/results/"; \
    else \
        echo "experiments/results/ does not exist."; \
    fi

# Clean libpod build and runtime artifacts
[group('cleaning')]
clean-libpod:
    rm -rf libpod

# Clean local CA data and certificates in ifrit-cad/
[group('cleaning')]
clean-ca-data:
    rm -rf ifrit-cad

# Clean compiled binaries (ca, gossipContentExample, streamingExample, messagesExample, dht, blobdht)
[group('cleaning')]
clean-bin:
    rm -f ca gossipContentExample streamingExample messagesExample dht examples/dht/dht blobdht examples/blobdht/blobdht

# Clean local log files (logfile)
[group('cleaning')]
clean-logs:
    rm -f logfile

# Clean standard artifacts (experiment results, libpod, binaries, and logs)
[group('cleaning')]
clean: clean-results clean-libpod clean-bin clean-logs

# Clean all artifacts including CA data and certificates
[group('cleaning')]
clean-all: clean clean-ca-data
