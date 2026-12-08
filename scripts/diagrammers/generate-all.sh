#!/usr/bin/env bash
set -euo pipefail

SKETCH=false
COMMON_ARGS=()
SERVICE_ARGS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --sketch)
      SKETCH=true
      shift
      ;;
    --sketch=*)
      SKETCH="${1#*=}"
      shift
      ;;
    --depth)
      SERVICE_ARGS+=("$1" "${2:-}")
      shift 2
      ;;
    --depth=*|--direct-only|--exclude-crypto|--hide-internals|--core-only|--exclude-service-proto|--include-service-proto|--tred)
      SERVICE_ARGS+=("$1")
      shift
      ;;
    *)
      COMMON_ARGS+=("$1")
      shift
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

"$SCRIPT_DIR/membership-diagram-rough.sh" --sketch="$SKETCH" "${COMMON_ARGS[@]}"
"$SCRIPT_DIR/membership-diagram-rough.sh" --excludeproto --sketch="$SKETCH" "${COMMON_ARGS[@]}"

"$SCRIPT_DIR/reconciliation-diagram-rough.sh" --sketch="$SKETCH" "${COMMON_ARGS[@]}"

for svc in blobdht dht messaging; do
  "$SCRIPT_DIR/service-diagram-rough.sh" -s "$svc" --sketch="$SKETCH" "${COMMON_ARGS[@]}" "${SERVICE_ARGS[@]}"
done
