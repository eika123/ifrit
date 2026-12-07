#!/usr/bin/env bash
set -euo pipefail

EXCLUDES=("examples" "experiments" "worm" "testutil")
CUSTOM_EXCLUDES=()
NESTED=false
DIRECTION=""
FOCUS=""
DEPTH=""
TRED=false

usage() {
  cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Generate a D2 package dependency diagram from 'go list -json ./...'.

Options:
  -e, --exclude PATTERN   Exclude packages matching PATTERN (repeatable or comma-separated).
                          Replaces the default excludes: ${EXCLUDES[*]}
  -n, --nested            Group subpackages into nested D2 containers (e.g. core.discovery)
  -d, --direction DIR     Set D2 layout direction: right, down, left, up
  -f, --focus PREFIX      Only include edges reachable from packages matching PREFIX
      --depth N           Max hops from --focus packages (default: 1 when --focus is set; 0 = unlimited)
      --tred              Apply transitive reduction to remove redundant shortcut edges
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
    -n|--nested)
      NESTED=true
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
    -f|--focus)
      if [[ -z "${2:-}" || "$2" == -* ]]; then
        echo "Error: $1 requires an argument." >&2
        exit 1
      fi
      FOCUS="$2"
      shift 2
      ;;
    -f=*|--focus=*)
      FOCUS="${1#*=}"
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

if [[ ${#CUSTOM_EXCLUDES[@]} -gt 0 ]]; then
  EXCLUDES=("${CUSTOM_EXCLUDES[@]}")
fi

# Build regex: (^|/)(a|b|c)(/|$)
EXCLUDE_REGEX=""
if [[ ${#EXCLUDES[@]} -gt 0 ]]; then
  joined=$(IFS='|'; echo "${EXCLUDES[*]}")
  EXCLUDE_REGEX="(^|/)($joined)(/|\$)"
fi


if [[ -n "$DIRECTION" ]]; then
  echo "direction: $DIRECTION"
  echo ""
fi

edges=$(go list -json ./... | jq -r --arg exclude "$EXCLUDE_REGEX" '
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
  "\($src)\t\($dst)"
')

if [[ -n "$FOCUS" ]]; then
  effective_depth="${DEPTH:-1}"
  edges=$(printf '%s\n' "$edges" | python3 -c '
import sys
from collections import defaultdict

focus = sys.argv[1]
max_depth = int(sys.argv[2])

all_edges = []
adj = defaultdict(list)
nodes = set()
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    u, v = line.split("\t", 1)
    all_edges.append((u, v))
    adj[u].append(v)
    nodes.add(u)
    nodes.add(v)

frontier = {n for n in nodes if n == focus or n.startswith(focus + "/")}
visited = set(frontier)
kept = []
hop = 0
while frontier and (max_depth == 0 or hop < max_depth):
    next_frontier = set()
    for u in frontier:
        for v in adj[u]:
            kept.append((u, v))
            if v not in visited:
                visited.add(v)
                next_frontier.add(v)
    frontier = next_frontier
    hop += 1

for u, v in kept:
    print(f"{u}\t{v}")
' "$FOCUS" "$effective_depth")
fi

if [[ "$TRED" == true ]]; then
  edges=$(printf '%s\n' "$edges" | python3 -c '
import sys
from collections import defaultdict

edges = []
adj = defaultdict(set)
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    u, v = line.split("\t", 1)
    edges.append((u, v))
    adj[u].add(v)

def reachable_without(start, target):
    stack = [n for n in adj[start] if n != target]
    seen = set(stack)
    while stack:
        cur = stack.pop()
        if cur == target:
            return True
        for nxt in adj[cur]:
            if nxt not in seen:
                seen.add(nxt)
                stack.append(nxt)
    return False

for u, v in edges:
    if not reachable_without(u, v):
        print(f"{u}\t{v}")
')
fi

printf '%s\n' "$edges" | awk -F'\t' -v nested="$NESTED" '
NF == 2 {
  src = $1
  dst = $2
  if (nested == "true") {
    gsub(/\//, "\".\"", src)
    gsub(/\//, "\".\"", dst)
  }
  printf "\"%s\" -> \"%s\"\n", src, dst
}'
