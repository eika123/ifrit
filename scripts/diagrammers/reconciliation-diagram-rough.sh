#!/usr/bin/env bash
set -euo pipefail

LAYOUT="elk"
SKETCH=true

# excludes reconcile/proto and protobuf
EXCLUDE_PROTO=false

usage() {
  cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Generate the membership package dependency diagram (.d2 and .svg).

Options:
  -l, --layout ENGINE   D2 layout engine: dagre, elk, or tala (default: $LAYOUT)
  -e, --excludeproto    Excludes reconcile/proto and protobuf packages
      --sketch[=BOOL]   Render in sketch mode (default: $SKETCH)
  -h, --help            Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -l|--layout|--layout-engine)
      if [[ -z "${2:-}" || "$2" == -* ]]; then
        echo "Error: $1 requires an argument." >&2
        exit 1
      fi
      LAYOUT="$2"
      shift 2
      ;;
    -l=*|--layout=*|--layout-engine=*)
      LAYOUT="${1#*=}"
      shift
      ;;
    -e|--excludeproto)
      EXCLUDE_PROTO=true
      shift
      ;;
    --sketch)
      SKETCH=true
      shift
      ;;
    --sketch=*)
      SKETCH="${1#*=}"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
OUTPUT_DIR="$SCRIPT_DIR/diagrams"
OUTPUT_PATH="$OUTPUT_DIR/reconciliation-diagram--exclude-proto=${EXCLUDE_PROTO}.d2"

mkdir -p "$OUTPUT_DIR"

EXCLUDES="services,examples,worm,experiments,bootstrap,cmd,ifrit,testutil,reconcile/naive,reconcile/ratelessIBLT,digestmaps/pebblekv,core,core/discovery"
if [[ "$EXCLUDE_PROTO" == true ]]; then
  EXCLUDES="$EXCLUDES,reconcile/proto,protobuf"
fi

(
  cd "$REPO_ROOT"
  "$SCRIPT_DIR/go-list-to-diagram.sh" \
    --exclude "$EXCLUDES" \
    > "$OUTPUT_PATH"
)

d2 --theme 1 --layout "$LAYOUT" --sketch="$SKETCH" "$OUTPUT_PATH"
