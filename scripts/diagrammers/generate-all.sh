#!/usr/bin/env bash
set -euo pipefail

SKETCH=false
ARGS=()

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
    *)
      ARGS+=("$1")
      shift
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

"$SCRIPT_DIR/membership-diagram-rough.sh" --sketch="$SKETCH" "${ARGS[@]}"
"$SCRIPT_DIR/membership-diagram-rough.sh" --excludeproto --sketch="$SKETCH" "${ARGS[@]}"

"$SCRIPT_DIR/reconciliation-diagram-rough.sh" --sketch="$SKETCH" "${ARGS[@]}"

for svc in blobdht dht messaging; do
  "$SCRIPT_DIR/service-diagram-rough.sh" -s "$svc" --sketch="$SKETCH" "${ARGS[@]}"
done
