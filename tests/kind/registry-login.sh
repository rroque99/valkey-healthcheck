#!/usr/bin/env bash
# Log Helm in to the Broadcom registry and store the image pull secret in the
# LOCAL kind test cluster: registry-login.sh [CONTEXT]. Safe to re-run. Credentials are prompted for and are
# never written to this folder or passed on a command line.
set -euo pipefail

REGISTRY="tanzu-valkey.packages.broadcom.com"
CONTEXT="${1:-kind-valkey-hc}"
NAMESPACES="tanzu-for-valkey-on-kubernetes valkey-test"
case "$CONTEXT" in kind-*) ;; *) echo "$CONTEXT is not a kind cluster" >&2; exit 1 ;; esac
k() { kubectl --context "$CONTEXT" "$@"; }

k get nodes >/dev/null || { echo "Cannot reach cluster $CONTEXT" >&2; exit 1; }

read -r -p "Broadcom registry username: " REG_USER
read -r -s -p "Broadcom registry token (hidden): " REG_PASS; echo
[ -n "$REG_USER" ] && [ -n "$REG_PASS" ] || { echo "Username and token are required" >&2; exit 1; }

printf '%s' "$REG_PASS" | helm registry login "$REGISTRY" --username "$REG_USER" --password-stdin

for ns in $NAMESPACES; do
  k create namespace "$ns" --dry-run=client -o yaml | k apply -f - >/dev/null
  printf '%s\n%s\n' "$REG_USER" "$REG_PASS" | python3 -c '
import base64, json, sys
registry, ns = sys.argv[1:]
user, pw = sys.stdin.read().split("\n")[:2]
auth = base64.b64encode((user + ":" + pw).encode()).decode()
cfg = {"auths": {"https://%s/" % registry: {"username": user, "password": pw, "auth": auth}}}
print(json.dumps({"apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/dockerconfigjson",
  "metadata": {"name": "valkey-registry-secret", "namespace": ns},
  "stringData": {".dockerconfigjson": json.dumps(cfg)}}))' "$REGISTRY" "$ns" \
    | k apply --server-side --force-conflicts -f -
done
unset REG_USER REG_PASS
echo "Done."
