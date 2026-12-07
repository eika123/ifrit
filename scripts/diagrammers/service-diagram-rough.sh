#!/usr/bin/env bash
set -euo pipefail

LAYOUT="tala"
SERVICE="blobdht"
ALL_SERVICES=("blobdht" "dht" "messaging")
SKETCH=true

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
  -e, --excludeproto           Exclude reconcile/proto and protobuf packages (default: $EXCLUDE_PROTO)
      --includeproto           Include reconcile/proto and protobuf packages
      --exclude-service-proto  Exclude services/<service>/proto (default: $EXCLUDE_SERVICE_PROTO)
      --include-service-proto  Include services/<service>/proto
      --sketch[=BOOL]          Render in sketch mode (default: $SKETCH)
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
OUTPUT_PATH="$OUTPUT_DIR/service-${SERVICE}-overview.d2"

mkdir -p "$OUTPUT_DIR"

EXCLUDES="examples,worm,experiments,bootstrap,cmd,ifrit,testutil,reconcile/naive,reconcile/ratelessIBLT,digestmaps/pebblekv"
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

(
  cd "$REPO_ROOT"
  "$SCRIPT_DIR/go-list-to-diagram.sh" \
    --exclude "$EXCLUDES" \
    > "$OUTPUT_PATH"
)

d2 --theme 1 --layout "$LAYOUT" --sketch="$SKETCH" "$OUTPUT_PATH"


