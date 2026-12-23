#!/usr/bin/env bash
set -euo pipefail

# Installs development dependencies:
#   1. Protobuf code-generation tools used by `just proto` (versions pinned to match
#      the generated files currently checked into the repo).
#   2. Experiments Python and eBPF observer environments via experiments/setup.sh.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
PROTOC_GEN_GO_VERSION="v1.36.12"
PROTOC_GEN_GO_GRPC_VERSION="v1.6.2"

# Ensure 'go' is available, falling back to standard install directories.
if ! command -v go >/dev/null 2>&1; then
    for dir in "/usr/local/go/bin" "${HOME}/go/bin"; do
        if [ -d "$dir" ] && [[ ":$PATH:" != *":$dir:"* ]]; then
            export PATH="${PATH}:${dir}"
        fi
    done
fi

if ! command -v go >/dev/null 2>&1; then
    echo "[-] Error: 'go' binary not found in PATH." >&2
    exit 1
fi

install_protoc() {
    if command -v protoc >/dev/null 2>&1; then
        echo "[+] protoc already installed: $(protoc --version)"
        return
    fi

    if command -v apt-get >/dev/null 2>&1; then
        echo "[*] Installing protobuf-compiler via apt-get..."
        if [ "$(id -u)" -eq 0 ]; then
            apt-get update
            apt-get install -y protobuf-compiler
        else
            sudo apt-get update
            sudo apt-get install -y protobuf-compiler
        fi
        echo "[+] Installed: $(protoc --version)"
    else
        echo "[-] Error: 'protoc' is not installed and 'apt-get' is unavailable." >&2
        echo "    Please install protoc manually (e.g. from https://github.com/protocolbuffers/protobuf/releases)." >&2
        exit 1
    fi
}

install_go_plugins() {
    echo "[*] Installing protoc-gen-go@${PROTOC_GEN_GO_VERSION}..."
    go install "google.golang.org/protobuf/cmd/protoc-gen-go@${PROTOC_GEN_GO_VERSION}"

    echo "[*] Installing protoc-gen-go-grpc@${PROTOC_GEN_GO_GRPC_VERSION}..."
    go install "google.golang.org/grpc/cmd/protoc-gen-go-grpc@${PROTOC_GEN_GO_GRPC_VERSION}"

    local go_bin
    go_bin="$(go env GOBIN)"
    if [ -z "$go_bin" ]; then
        go_bin="$(go env GOPATH)/bin"
    fi

    if [[ ":$PATH:" != *":${go_bin}:"* ]]; then
        echo "[!] Warning: '${go_bin}' is not in your PATH."
        echo "    Add it with: export PATH=\"\${PATH}:${go_bin}\""
    else
        echo "[+] Installed plugins in ${go_bin}:"
        echo "    protoc-gen-go:      $("${go_bin}/protoc-gen-go" --version)"
        echo "    protoc-gen-go-grpc: $("${go_bin}/protoc-gen-go-grpc" --version)"
    fi
}

install_experiments() {
    local exp_setup="${REPO_ROOT}/experiments/setup.sh"
    if [ ! -x "${exp_setup}" ]; then
        echo "[-] Error: ${exp_setup} not found or not executable." >&2
        exit 1
    fi

    echo "[*] Running ${exp_setup}..."
    "${exp_setup}"
}

install_protoc
install_go_plugins
install_experiments

echo "[+] Done. Run 'just proto' to regenerate protobuf files."
