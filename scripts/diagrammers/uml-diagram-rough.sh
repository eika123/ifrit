#!/usr/bin/env bash
set -euo pipefail

LAYOUT="elk"
SKETCH=true
DIRECTION="right"
NESTED=true
TYPES="Client,Node,View,ServiceDirectory,Store,Negotiator,NegotiationStream,StoreReconcilerEngine,Mux,ReverseIndexStore"
COMPACT="Client,Node,View,ServiceDirectory,ReverseIndexStore"
UNEXPORTED=false
INCLUDE_SERVICES=false

usage() {
  cat <<EOF
Usage: $(basename "$0") [OPTIONS] [PKG...]

Generate a D2 UML class/interface diagram (.d2 and .svg) from Go packages.

Options:
  -l, --layout ENGINE   D2 layout engine: dagre, elk, or tala (default: $LAYOUT)
  -d, --direction DIR   Layout direction: right, down, left, up (default: $DIRECTION)
      --types LIST      Comma-separated type names to include (default: $TYPES; empty = all exported)
      --compact LIST    Comma-separated types to truncate to relevant members (default: $COMPACT)
      --services        Also include ./services/{blobdht,dht,messaging} packages
      --unexported      Include unexported types and members
      --flat            Do not group types into package containers
      --sketch[=BOOL]   Render in sketch mode (default: $SKETCH)
  -h, --help            Show this help message
EOF
}

PKGS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    -l|--layout|--layout-engine)
      LAYOUT="$2"; shift 2 ;;
    -l=*|--layout=*|--layout-engine=*)
      LAYOUT="${1#*=}"; shift ;;
    -d|--direction)
      DIRECTION="$2"; shift 2 ;;
    -d=*|--direction=*)
      DIRECTION="${1#*=}"; shift ;;
    --types)
      TYPES="$2"; shift 2 ;;
    --types=*)
      TYPES="${1#*=}"; shift ;;
    --compact)
      COMPACT="$2"; shift 2 ;;
    --compact=*)
      COMPACT="${1#*=}"; shift ;;
    --services)
      INCLUDE_SERVICES=true; shift ;;
    --unexported)
      UNEXPORTED=true; shift ;;
    --flat)
      NESTED=false; shift ;;
    --sketch)
      SKETCH=true; shift ;;
    --sketch=*)
      SKETCH="${1#*=}"; shift ;;
    -h|--help)
      usage; exit 0 ;;
    -*)
      echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
    *)
      PKGS+=("$1"); shift ;;
  esac
done

if [[ ${#PKGS[@]} -eq 0 ]]; then
  PKGS=(. ./core ./core/discovery ./reconcile ./digestmaps)
fi
if [[ "$INCLUDE_SERVICES" == true ]]; then
  PKGS+=(./services/blobdht ./services/dht ./services/messaging)
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if ! command -v d2 >/dev/null 2>&1; then
  echo "Error: d2 is not installed. Install it from https://d2lang.com/tour/install/" >&2
  exit 1
fi
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
OUTPUT_DIR="$SCRIPT_DIR/diagrams"
OUTPUT_PATH="$OUTPUT_DIR/uml-reconcile-digestmaps.d2"

mkdir -p "$OUTPUT_DIR"

GO_ARGS=(--direction "$DIRECTION" --nested="$NESTED" --unexported="$UNEXPORTED")
if [[ -n "$TYPES" ]]; then
  GO_ARGS+=(--types "$TYPES")
fi
if [[ -n "$COMPACT" ]]; then
  GO_ARGS+=(--compact "$COMPACT")
fi

(
  cd "$REPO_ROOT"
  echo "${GO_ARGS[@]}" "${PKGS[@]}" 
  go run -C "$SCRIPT_DIR" . --dir "$REPO_ROOT" "${GO_ARGS[@]}" "${PKGS[@]}" > "$OUTPUT_PATH"
)

d2 --theme 1 --layout "$LAYOUT" --sketch="$SKETCH" "$OUTPUT_PATH"
