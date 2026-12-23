#!/usr/bin/env bash
# Step 1: create the valkey-hc service account and give it cluster-wide read access.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

usage() {
  cat <<'U'
Usage: 1-read-access.sh --context NAME

Applies rbac.yaml. This activates valkey-hc-read, which can read Kubernetes objects, Valkey
resources and the logs of every pod. It cannot read Secrets or run commands in pods.
U
}

while [ $# -gt 0 ]; do
  case "$1" in
    --context) [ $# -ge 2 ] || die "--context needs a value"; CONTEXT="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument $1" ;;
  esac
done
need_context
k apply -f "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/rbac.yaml"
