#!/usr/bin/env bash
# Step 4 (optional): kubelet data and Prometheus history.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

usage() {
  cat <<'U'
Usage: 4-optional-access.sh --context NAME [--kubelet] [--prometheus NAMESPACE [NAMESPACE ...]]

  --kubelet      CPU throttling and volume use. Grants nodes/proxy, which can also be used to
                 run commands in ANY pod in the cluster.
  --prometheus   Capacity forecasts. Allows requests to services in these namespaces.
U
}

KUBELET=false PROM=false
while [ $# -gt 0 ]; do
  case "$1" in
    --context) [ $# -ge 2 ] || die "--context needs a value"; CONTEXT="$2"; shift 2 ;;
    --kubelet) KUBELET=true; shift ;;
    --prometheus) PROM=true; shift ;;
    -h|--help) usage; exit 0 ;;
    -*) usage >&2; die "unknown option $1" ;;
    *) $PROM || die "namespace $1 must follow --prometheus"; NAMESPACES+=("$1"); shift ;;
  esac
done
$KUBELET || $PROM || { usage >&2; die "choose --kubelet, --prometheus, or both"; }
if $PROM && [ ${#NAMESPACES[@]} -eq 0 ]; then die "--prometheus needs at least one namespace"; fi
need_context
missing=""
if $PROM; then
  for ns in "${NAMESPACES[@]}"; do
    k get namespace "$ns" >/dev/null 2>&1 || missing="$missing $ns"
  done
fi
[ -z "$missing" ] || die "namespace not found:$missing (nothing was changed)"
need_service_account
if $KUBELET; then check_binding clusterrolebinding valkey-hc-kubelet valkey-hc-kubelet; fi
if $PROM; then
  for ns in "${NAMESPACES[@]}"; do
    check_binding rolebinding valkey-hc-prometheus valkey-hc-prometheus -n "$ns"
  done
fi

if $KUBELET; then
  ensure clusterrolebinding valkey-hc-kubelet --clusterrole=valkey-hc-kubelet --serviceaccount="$SA"
fi
if $PROM; then
  for ns in "${NAMESPACES[@]}"; do
    echo "Namespace: $ns"
    ensure role valkey-hc-prometheus -n "$ns" --verb=get --resource=services/proxy
    ensure rolebinding valkey-hc-prometheus -n "$ns" --role=valkey-hc-prometheus --serviceaccount="$SA"
  done
fi
