#!/usr/bin/env bash
set -euo pipefail

LAYOUT="elk"
DIRECTION="right"
SERVICE="blobdht"
ALL_SERVICES=("blobdht" "dht" "messaging")
SKETCH=true
NESTED=false
EXCLUDE_CRYPTO=false
HIDE_INTERNALS=false
CORE_ONLY=false
DIRECT_ONLY=false
DEPTH=""
TRED=false

# excludes reconcile/proto and protobuf
EXCLUDE_PROTO=true
# excludes services/<service>/proto
EXCLUDE_SERVICE_PROTO=false

usage() {
  cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Generate a package dependency diagram for one service alongside core membership (.d2 and .svg).

Options:
  -s, --service NAME           Service to include: ${ALL_SERVICES[*]} (default: $SERVICE)
  -l, --layout ENGINE          D2 layout engine: dagre, elk, or tala (default: $LAYOUT)
  -d, --direction DIR          Layout direction: right, down, left, up (default: $DIRECTION)
  -e, --excludeproto           Exclude reconcile/proto and protobuf packages (default: $EXCLUDE_PROTO)
      --includeproto           Include reconcile/proto and protobuf packages
      --exclude-service-proto  Exclude services/<service>/proto (default: $EXCLUDE_SERVICE_PROTO)
      --include-service-proto  Include services/<service>/proto
      --sketch[=BOOL]          Render in sketch mode (default: $SKETCH)
  -n, --nested                 Group subpackages into nested D2 containers (default: $NESTED)
      --flat                   Use flat package nodes instead of nested containers
      --exclude-crypto         Exclude crypto packages
      --hide-internals         Exclude low-level internals (crypto, comm, core/discovery, digestmaps)
      --core-only              Keep only services/<name>, services, and core (excludes internals + reconcile)
      --direct-only            Show only direct imports from services/<name> (alias for --depth 1)
      --depth N                Follow dependencies N hops from services/<name> (0 = unlimited)
      --tred                   Apply transitive reduction to remove redundant shortcut edges
  -h, --help                   Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -s|--service)
      if [[ -z "${2:-}" || "$2" == -* ]]; then
        echo "Error: $1 requires an argument." >&2
        exit 1
      fi
      SERVICE="$2"
      shift 2
      ;;
    -s=*|--service=*)
      SERVICE="${1#*=}"
      shift
      ;;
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
    --includeproto)
      EXCLUDE_PROTO=false
      shift
      ;;
    --exclude-service-proto)
      EXCLUDE_SERVICE_PROTO=true
      shift
      ;;
    --include-service-proto)
      EXCLUDE_SERVICE_PROTO=false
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
    --exclude-crypto)
      EXCLUDE_CRYPTO=true
      shift
      ;;
    --hide-internals)
      HIDE_INTERNALS=true
      shift
      ;;
    --core-only)
      CORE_ONLY=true
      shift
      ;;
    --direct-only)
      DIRECT_ONLY=true
      DEPTH=1
      shift
      ;;
    --depth)
      if [[ -z "${2:-}" || "$2" == -* ]]; then
        echo "Error: $1 requires an argument." >&2
        exit 1
      fi
      DEPTH="$2"
      shift 2
      ;;
    --depth=*)
      DEPTH="${1#*=}"
      shift
      ;;
    --tred)
      TRED=true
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
OUTPUT_PATH="$OUTPUT_DIR/service-${SERVICE}-overview.d2"

mkdir -p "$OUTPUT_DIR"

EXCLUDES="testutil,reconcile/naive,reconcile/ratelessIBLT,digestmaps/pebblekv"
for svc in "${ALL_SERVICES[@]}"; do
  if [[ "$svc" != "$SERVICE" ]]; then
    EXCLUDES="$EXCLUDES,services/$svc"
  fi
done
if [[ "$EXCLUDE_PROTO" == true ]]; then
  EXCLUDES="$EXCLUDES,reconcile/proto,protobuf"
fi
if [[ "$EXCLUDE_SERVICE_PROTO" == true ]]; then
  EXCLUDES="$EXCLUDES,services/${SERVICE}/proto"
fi
if [[ "$EXCLUDE_CRYPTO" == true || "$HIDE_INTERNALS" == true || "$CORE_ONLY" == true ]]; then
  EXCLUDES="$EXCLUDES,crypto"
fi
if [[ "$HIDE_INTERNALS" == true || "$CORE_ONLY" == true ]]; then
  EXCLUDES="$EXCLUDES,comm,core/discovery,digestmaps"
fi
if [[ "$CORE_ONLY" == true ]]; then
  EXCLUDES="$EXCLUDES,reconcile"
fi

DIAGRAM_ARGS=(--focus "services/${SERVICE}" --depth "${DEPTH:-0}" --exclude "$EXCLUDES")
if [[ "$NESTED" == true ]]; then
  DIAGRAM_ARGS+=(--nested)
fi
if [[ -n "$DIRECTION" ]]; then
  DIAGRAM_ARGS+=(--direction "$DIRECTION")
fi
if [[ "$TRED" == true ]]; then
  DIAGRAM_ARGS+=(--tred)
fi

(
  cd "$REPO_ROOT"
  "$SCRIPT_DIR/go-list-to-diagram.sh" "${DIAGRAM_ARGS[@]}" > "$OUTPUT_PATH"
)

d2 --theme 1 --layout "$LAYOUT" --sketch="$SKETCH" "$OUTPUT_PATH"


