# Shared by the numbered scripts in this folder. Not meant to be run directly.
set -euo pipefail

SA="valkey-hc:valkey-hc"   # namespace:name of the service account in rbac.yaml
CONTEXT=""
NAMESPACES=()

die() { echo "ERROR: $*" >&2; exit 1; }
k() { kubectl --context "$CONTEXT" "$@"; }

# Create or update, so every script is safe to run again.
ensure() { k create "$@" --dry-run=client -o yaml | k apply -f -; }

need_context() {
  [ -n "$CONTEXT" ] || die "--context is required. Available: $(kubectl config get-contexts -o name | tr '\n' ' ')"
  k get namespaces -o name >/dev/null || die "cannot reach cluster $CONTEXT"
  echo "Cluster: $CONTEXT"
}

need_service_account() {
  k get serviceaccount "${SA#*:}" -n "${SA%:*}" >/dev/null 2>&1 || die "run 1-read-access.sh first"
}

# check_binding KIND NAME ROLE [-n NAMESPACE]: Kubernetes cannot change the role of an existing binding,
# so find a conflict before anything is changed.
check_binding() {
  local kind="$1" name="$2" role="$3" have
  shift 3
  have="$(k get "$kind" "$name" "$@" --ignore-not-found -o 'jsonpath={.roleRef.name}')" || die "cannot read $kind $name"
  if [ -n "$have" ] && [ "$have" != "$role" ]; then
    die "$kind $name $* already points to role $have. Delete it, then run this again (nothing was changed)"
  fi
}

# Parse "--context NAME namespace [namespace ...]" and check everything before any change is made.
parse_namespaces() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --context) [ $# -ge 2 ] || die "--context needs a value"; CONTEXT="$2"; shift 2 ;;
      -h|--help) usage; exit 0 ;;
      -*) usage >&2; die "unknown option $1" ;;
      *) NAMESPACES+=("$1"); shift ;;
    esac
  done
  need_context
  if [ ${#NAMESPACES[@]} -eq 0 ]; then
    usage >&2
    local known
    known="$(valkey_namespaces)" || die "name at least one namespace (the ones with Valkey instances could not be listed)"
    echo "Namespaces with Valkey instances: $(printf '%s' "$known" | tr '\n' ' ')" >&2
    die "name at least one namespace"
  fi
  local ns missing=""
  for ns in "${NAMESPACES[@]}"; do
    k get namespace "$ns" >/dev/null 2>&1 || missing="$missing $ns"
  done
  [ -z "$missing" ] || die "namespace not found:$missing (nothing was changed)"
  need_service_account
}

# Print every Valkey instance as JSON, one list per line. Extra arguments go to kubectl get.
valkey_instances() {
  # Bash ignores "set -e" inside $(...), so every step checks its own result.
  local kinds kind list
  kinds="$(k api-resources --api-group=data.tanzu.vmware.com --no-headers -o name)" || return 1
  for kind in valkeys valkeyreplications valkeysentinels valkeyclusters; do
    if printf '%s\n' "$kinds" | grep -q "^$kind\."; then
      list="$(k get "$kind.data.tanzu.vmware.com" "$@" -o json)" || return 1
      printf '%s\n' "$list" | python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin)))' || return 1
    fi
  done
}

valkey_namespaces() {
  local all
  all="$(valkey_instances -A)" || return 1
  printf '%s\n' "$all" | python3 -c '
import json, sys
print("\n".join(sorted({i["metadata"]["namespace"] for l in sys.stdin if l.strip() for i in json.loads(l)["items"]})))'
}
