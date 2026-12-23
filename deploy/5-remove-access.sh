#!/usr/bin/env bash
# Step 5: remove the access granted by scripts 1 to 4.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

usage() {
  cat <<'U'
Usage: 5-remove-access.sh --context NAME [--yes] [NAMESPACE ...]

Without namespaces: removes all valkey-hc access from the cluster, including the service account
and any binding of the valkey-hc roles to people or groups.
With namespaces: removes every binding of these roles in those namespaces, including any made for
people or groups. The rest stays.

Lists what will be deleted and asks first. --yes skips the question.
Valkey instances, their data and their Secrets are never touched.
U
}

YES=false
while [ $# -gt 0 ]; do
  case "$1" in
    --context) [ $# -ge 2 ] || die "--context needs a value"; CONTEXT="$2"; shift 2 ;;
    --yes) YES=true; shift ;;
    -h|--help) usage; exit 0 ;;
    -*) usage >&2; die "unknown option $1" ;;
    *) NAMESPACES+=("$1"); shift ;;
  esac
done
need_context

# Prints "kind name namespace" for bindings of our roles, then for the per-namespace roles.
select_ours() {
  python3 -c '
import json, sys
ours = {"valkey-hc-" + n for n in ("read", "exec", "kubelet", "secrets", "prometheus")}
items = json.load(sys.stdin)["items"]
for i in sorted(items, key=lambda i: not i["kind"].endswith("Binding")):
    m, kind = i["metadata"], i["kind"]
    name = i["roleRef"]["name"] if kind.endswith("Binding") else m["name"]
    if name in ours:
        print(kind.lower(), m["name"], m.get("namespace", "-"))'
}

plan=""
add() { [ -z "$1" ] || plan="$plan$1"$'\n'; }

if [ ${#NAMESPACES[@]} -gt 0 ]; then
  missing=""
  for ns in "${NAMESPACES[@]}"; do
    k get namespace "$ns" >/dev/null 2>&1 || missing="$missing $ns"
  done
  [ -z "$missing" ] || die "namespace not found:$missing (nothing was changed)"
  for ns in "${NAMESPACES[@]}"; do
    found="$(k get rolebindings,roles -n "$ns" -o json | select_ours)"
    add "$found"
  done
else
  found="$(k get rolebindings,roles -A -o json | select_ours)"; add "$found"
  found="$(k get clusterrolebindings,clusterroles -o json | select_ours)"; add "$found"
  sa_ns="${SA%:*}"
  found="$(k get serviceaccount "${SA#*:}" -n "$sa_ns" --ignore-not-found -o name)"
  [ -z "$found" ] || add "serviceaccount ${SA#*:} $sa_ns"
  found="$(k get namespace "$sa_ns" --ignore-not-found -o name)"
  if [ -n "$found" ]; then
    # Deleting a namespace deletes everything in it, so look at every kind of object, and keep it
    # if anything else is there or if we cannot tell.
    others="(could not be checked)"
    if types="$(k api-resources --namespaced=true --verbs=list -o name)"; then
      types="$(printf '%s\n' "$types" | grep -vE '^(events|endpoints)(\.|$)|\.metrics\.k8s\.io$' | paste -sd, -)"
      if all="$(k get "$types" -n "$sa_ns" -o json)"; then
        others="$(printf '%s\n' "$all" | python3 -c '
import json, sys
standard = {("ConfigMap", "kube-root-ca.crt"), ("ServiceAccount", "default"), ("ServiceAccount", "valkey-hc")}
seen = set()
for i in json.load(sys.stdin)["items"]:
    m, kind = i["metadata"], i["kind"]
    role = i.get("roleRef", {}).get("name") if kind == "RoleBinding" else m["name"] if kind == "Role" else ""
    if role in {"valkey-hc-" + n for n in ("read", "exec", "kubelet", "secrets", "prometheus")}:
        continue
    if m.get("namespace") and (kind, m["name"]) not in standard:
        seen.add(kind.lower() + "/" + m["name"])
print("\n".join(sorted(seen)))')" || others="(could not be checked)"
      fi
    fi
    if [ -z "$others" ]; then
      add "namespace $sa_ns -"
    else
      echo "Keeping namespace $sa_ns, because it also contains:"
      printf '%s\n' "$others" | sed 's/^/  /'
    fi
  fi
fi

if [ -z "$plan" ]; then echo "Nothing to remove."; exit 0; fi
echo "Will delete:"
while read -r kind name ns; do
  [ -z "$kind" ] || { [ "$ns" = - ] && echo "  $kind/$name" || echo "  $kind/$name in $ns"; }
done <<<"$plan"

if ! $YES; then
  [ -t 0 ] || die "add --yes to confirm when there is no terminal (nothing was changed)"
  read -r -p "Delete these from $CONTEXT? [y/N] " answer
  case "$answer" in y|Y|yes) ;; *) echo "Nothing was changed."; exit 0 ;; esac
fi

failed=false
while read -r kind name ns; do
  [ -n "$kind" ] || continue
  if [ "$ns" = - ]; then
    k delete "$kind" "$name" --ignore-not-found </dev/null || failed=true
  else
    k delete "$kind" "$name" -n "$ns" --ignore-not-found </dev/null || failed=true
  fi
done <<<"$plan"
if $failed; then die "some items could not be deleted; see above and run this again"; fi
