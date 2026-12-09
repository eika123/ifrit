#!/usr/bin/env bash
set -euo pipefail

LAYOUT="elk"
DIRECTION="right"
SKETCH=true
NESTED=false

# excludes reconcile/proto and protobuf
EXCLUDE_PROTO=false

usage() {
  cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Generate the membership package dependency diagram (.d2 and .svg).

Options:
  -l, --layout ENGINE   D2 layout engine: dagre, elk, or tala (default: $LAYOUT)
  -d, --direction DIR   Layout direction: right, down, left, up (default: $DIRECTION)
  -e, --excludeproto    Excludes reconcile/proto and protobuf packages
      --sketch[=BOOL]   Render in sketch mode (default: $SKETCH)
  -n, --nested          Group subpackages into nested D2 containers (default: $NESTED)
      --flat            Use flat package nodes instead of nested containers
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
    -d|--direction)
      if [[ -z "${2:-}" || "$2" == -* ]]; then
        echo "Error: $1 requires an argument." >&2
        exit 1
      fi
      DIRECTION="$2"
      shift 2
      ;;
    -d=*|--direction=*)
      DIRECTION="${1#*=}"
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
    -n|--nested)
      NESTED=true
      shift
      ;;
    --flat)
      NESTED=false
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

if ! command -v d2 >/dev/null 2>&1; then
  echo "Error: d2 is not installed. Install it from https://d2lang.com/tour/install/" >&2
  exit 1
fi
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
OUTPUT_DIR="$SCRIPT_DIR/diagrams"
OUTPUT_PATH="$OUTPUT_DIR/membership-overview--exclude-proto=${EXCLUDE_PROTO}.d2"

mkdir -p "$OUTPUT_DIR"

EXCLUDES="testutil,reconcile/naive,reconcile/ratelessIBLT,digestmaps/pebblekv"
if [[ "$EXCLUDE_PROTO" == true ]]; then
  EXCLUDES="$EXCLUDES,reconcile/proto,protobuf"
fi

DIAGRAM_ARGS=(--focus core --depth 0 --exclude "$EXCLUDES")
if [[ "$NESTED" == true ]]; then
  DIAGRAM_ARGS+=(--nested)
fi
if [[ -n "$DIRECTION" ]]; then
  DIAGRAM_ARGS+=(--direction "$DIRECTION")
fi

(
  cd "$REPO_ROOT"
  "$SCRIPT_DIR/go-list-to-diagram.sh" "${DIAGRAM_ARGS[@]}" > "$OUTPUT_PATH"
)

d2 --theme 1 --layout "$LAYOUT" --sketch="$SKETCH" "$OUTPUT_PATH"

