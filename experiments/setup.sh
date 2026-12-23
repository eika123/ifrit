#!/usr/bin/env bash
set -euo pipefail

# setup.sh: Prepares the experiments environment:
#   1. Ensures `uv` is available and syncs experiments/.venv from pyproject.toml / uv.lock
#      (recreating .venv if its Python interpreter link is broken).
#   2. Runs experiments/observer/setup_bpf.sh --install-deps to install eBPF dependencies,
#      generate vmlinux.h, and compile BPF Go bindings/objects.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="${SCRIPT_DIR}/.venv"
OBSERVER_SETUP="${SCRIPT_DIR}/observer/setup_bpf.sh"

for arg in "$@"; do
    case "$arg" in
        -h|--help)
            cat << 'EOF'
Usage: ./setup.sh

Prepares the experiments Python and eBPF observer environments:
  1. Checks for (or installs) uv
  2. Recreates experiments/.venv if missing or broken, then runs 'uv sync'
  3. Runs experiments/observer/setup_bpf.sh --install-deps
EOF
            exit 0
            ;;
        *)
            echo "[-] Unknown option: ${arg}" >&2
            exit 1
            ;;
    esac
done

echo "====================================================================="
echo "Ifrit Experiments Environment Setup"
echo "====================================================================="

# 1. Ensure uv is available
export PATH="${HOME}/.local/bin:${HOME}/.cargo/bin:${PATH}"
if ! command -v uv >/dev/null 2>&1; then
    echo "[*] 'uv' not found in PATH. Installing via official installer..."
    curl -LsSf https://astral.sh/uv/install.sh | sh
    export PATH="${HOME}/.local/bin:${HOME}/.cargo/bin:${PATH}"
    if ! command -v uv >/dev/null 2>&1; then
        echo "[-] Error: failed to install or locate 'uv'." >&2
        exit 1
    fi
fi
echo "[+] Using uv: $(uv --version)"

# 2. Recreate .venv if it points to a missing interpreter (e.g. after moving OS/backup)
if [ -d "${VENV_DIR}" ] && [ ! -e "${VENV_DIR}/bin/python" ]; then
    echo "[*] Removing broken virtual environment at ${VENV_DIR}..."
    rm -rf "${VENV_DIR}"
fi

echo "[*] Syncing Python environment with uv..."
uv sync --project "${SCRIPT_DIR}"
echo "[+] Python environment ready at ${VENV_DIR}."

# 3. Ensure 'go' is in PATH before calling setup_bpf.sh (which runs 'go generate')
if ! command -v go >/dev/null 2>&1; then
    for dir in "/usr/local/go/bin" "${HOME}/go/bin"; do
        if [ -d "$dir" ] && [[ ":$PATH:" != *":$dir:"* ]]; then
            export PATH="${PATH}:${dir}"
        fi
    done
fi

if ! command -v go >/dev/null 2>&1; then
    echo "[-] Error: 'go' binary not found in PATH (required by setup_bpf.sh)." >&2
    exit 1
fi

# 4. Run eBPF observer setup with automatic dependency installation
if [ ! -x "${OBSERVER_SETUP}" ]; then
    echo "[-] Error: ${OBSERVER_SETUP} not found or not executable." >&2
    exit 1
fi

echo "[*] Running ${OBSERVER_SETUP} --install-deps..."
"${OBSERVER_SETUP}" --install-deps

echo "[+] Experiments setup complete."
