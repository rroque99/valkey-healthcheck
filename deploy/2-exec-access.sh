#!/usr/bin/env bash
# Step 2: allow the health check to run Valkey commands, in the namespaces you name.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

usage() {
  cat <<'U'
Usage: 2-exec-access.sh --context NAME NAMESPACE [NAMESPACE ...]

Allows running ANY command in the pods of these namespaces. The tool only runs read-only
commands, but Kubernetes cannot enforce that. Name only namespaces that hold Valkey instances.
U
}

parse_namespaces "$@"
for ns in "${NAMESPACES[@]}"; do
  check_binding rolebinding valkey-hc-exec valkey-hc-exec -n "$ns"
done
for ns in "${NAMESPACES[@]}"; do
  echo "Namespace: $ns"
  ensure rolebinding valkey-hc-exec -n "$ns" --clusterrole=valkey-hc-exec --serviceaccount="$SA"
done
