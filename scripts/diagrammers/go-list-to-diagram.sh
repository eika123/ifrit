#!/usr/bin/env bash
set -euo pipefail

EXCLUDES=("examples" "experiments" "worm" "testutil")
CUSTOM_EXCLUDES=()


usage() {
  cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Generate a D2 package dependency diagram from 'go list -json ./...'.

Options:
  -e, --exclude PATTERN   Exclude packages matching PATTERN (repeatable or comma-separated).
                          Replaces the default excludes: ${EXCLUDES[*]}
  -h, --help              Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -e|--exclude)
      IFS=',' read -ra parts <<< "$2"
      CUSTOM_EXCLUDES+=("${parts[@]}")
      shift 2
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

if [[ ${#CUSTOM_EXCLUDES[@]} -gt 0 ]]; then
  EXCLUDES=("${CUSTOM_EXCLUDES[@]}")
fi

# Build regex: (^|/)(a|b|c)(/|$)
EXCLUDE_REGEX=""
if [[ ${#EXCLUDES[@]} -gt 0 ]]; then
  joined=$(IFS='|'; echo "${EXCLUDES[*]}")
  EXCLUDE_REGEX="(^|/)($joined)(/|\$)"
fi


go list -json ./... | jq -r --arg exclude "$EXCLUDE_REGEX" '
  def pkg_name($mod):
    if . == $mod then ($mod | split("/") | last)
    else ltrimstr($mod + "/")
    end;

  def not_excluded:
    if $exclude == "" then true
    else (test($exclude) | not)
    end;

  . as $pkg |
  $pkg.Module.Path as $mod |
  ($pkg.ImportPath | pkg_name($mod)) as $src |
  select($src | not_excluded) |
  .Imports[]? |
  select(. == $mod or startswith($mod + "/")) |
  pkg_name($mod) as $dst |
  select($dst | not_excluded) |
  "\"\($src)\" -> \"\($dst)\""
'
