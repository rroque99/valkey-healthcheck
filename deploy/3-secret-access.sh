#!/usr/bin/env bash
# Step 3: allow the health check to read the Valkey credentials. Only needed for --read-secrets.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

usage() {
  cat <<'U'
Usage: 3-secret-access.sh --context NAME NAMESPACE [NAMESPACE ...]

In each namespace, finds the Secrets that Valkey instances reference (valkeySecret and
sentinelSecret) and allows reading only those, by name. Secret contents are never read or shown.
Run it again after adding an instance or changing which Secret it uses.
U
}

parse_namespaces "$@"

# Look everything up first. If any lookup fails, stop before changing anything, so that a
# temporary error can never shorten the list of Secrets that was granted earlier.
PLAN=()
for ns in "${NAMESPACES[@]}"; do
  check_binding rolebinding valkey-hc-secrets valkey-hc-secrets -n "$ns"
  found="$(valkey_instances -n "$ns")" || die "cannot list the Valkey instances in $ns (nothing was changed)"
  names="$(printf '%s\n' "$found" | python3 -c '
import json, sys
names = set()
def walk(v):
    if isinstance(v, dict):
        for key in ("valkeySecret", "sentinelSecret"):
            ref = v.get(key)
            if isinstance(ref, dict) and ref.get("name"):
                names.add(ref["name"])
        v = list(v.values())
    if isinstance(v, list):
        for x in v:
            walk(x)
for line in sys.stdin:
    if line.strip():
        for item in json.loads(line)["items"]:
            walk(item.get("spec", {}))
print(" ".join(sorted(names)))')" || die "cannot read the Valkey instances in $ns (nothing was changed)"
  PLAN+=("$names")
done

skipped="" n=0
for ns in "${NAMESPACES[@]}"; do
  names="${PLAN[$n]}"
  n=$((n + 1))
  echo "Namespace: $ns"
  if [ -z "$names" ]; then
    echo "  no Valkey instance here references a Secret; nothing granted"
    skipped="$skipped $ns"
    continue
  fi
  args=()
  for name in $names; do   # Kubernetes names contain no spaces
    echo "  Secret: $name"
    args+=("--resource-name=$name")
  done
  ensure role valkey-hc-secrets -n "$ns" --verb=get --resource=secrets "${args[@]}"
  ensure rolebinding valkey-hc-secrets -n "$ns" --role=valkey-hc-secrets --serviceaccount="$SA"
done
[ -z "$skipped" ] || die "no credentials found in:$skipped"
