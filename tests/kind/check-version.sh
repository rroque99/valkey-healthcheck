#!/usr/bin/env bash
# Test the health check against an operator version, on a local kind cluster.
# See docs/new-operator-version.md. Safe to run again: finished steps are skipped or repeated harmlessly.
set -euo pipefail

usage() {
  cat <<'U'
Usage: check-version.sh VERSION [--cluster NAME] [--previous FILE] [--save]

  VERSION          Operator chart version, such as 3.6.0
  --cluster NAME   kind cluster to use or create. Default: valkey-hc-VERSION, with dashes
  --previous FILE  Snapshot to compare with. Default: the newest earlier one in tests/fixtures
  --save           Also save the snapshot as tests/fixtures/VERSION.json

Needs Docker, kind, helm, kubectl and python3. It asks for your Broadcom registry login if the cluster
does not have it. Results go to valkey-hc-output/VERSION. The cluster is kept.
U
}
die() { echo "ERROR: $*" >&2; exit 1; }
step() { echo; echo "== $*"; }

VERSION="" CLUSTER="" PREVIOUS="" SAVE=false
while [ $# -gt 0 ]; do
  case "$1" in
    --cluster|--previous) [ $# -ge 2 ] || die "$1 needs a value"
      if [ "$1" = --cluster ]; then CLUSTER="$2"; else PREVIOUS="$2"; fi; shift 2 ;;
    --save) SAVE=true; shift ;;
    -h|--help) usage; exit 0 ;;
    -*) usage >&2; die "unknown option $1" ;;
    *) [ -z "$VERSION" ] || die "give one version"; VERSION="$1"; shift ;;
  esac
done
[ -n "$VERSION" ] || { usage >&2; die "VERSION is required"; }
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "VERSION must look like 3.6.0"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; ROOT="$HERE/../.."
FIXTURES="$ROOT/tests/fixtures"
CLUSTER="${CLUSTER:-valkey-hc-${VERSION//./-}}"
CONTEXT="kind-$CLUSTER"          # always a kind cluster, never one of your own
OUT="$ROOT/valkey-hc-output/$VERSION"
OPERATOR_NS=tanzu-for-valkey-on-kubernetes NS=valkey-test
k() { kubectl --context "$CONTEXT" "$@"; }
h() { helm --kube-context "$CONTEXT" "$@"; }

if [ -z "$PREVIOUS" ]; then
  PREVIOUS="$(python3 - "$FIXTURES" "$VERSION" <<'P'
import glob, os, sys
num = lambda v: [int(x) for x in v.split(".")]
have = [os.path.basename(p)[:-5] for p in glob.glob(sys.argv[1] + "/*.json")]
older = sorted((v for v in have if num(v) < num(sys.argv[2])), key=num) or sorted(have, key=num)
print(os.path.join(sys.argv[1], older[-1] + ".json") if older else "")
P
)"
fi
[ -f "$PREVIOUS" ] || die "no earlier snapshot to compare with: ${PREVIOUS:-none in tests/fixtures}"
for tool in docker kind helm kubectl python3; do command -v "$tool" >/dev/null || die "$tool is not installed"; done
docker info >/dev/null 2>&1 || die "Docker is not running"

# secret NAMESPACE NAME KEY=VALUE...: create once. A value of RANDOM becomes a random password. Never on a command line.
secret() {
  k get secret "$2" -n "$1" >/dev/null 2>&1 && return
  python3 -c '
import json, secrets, sys
ns, name = sys.argv[1:3]
data = {k: secrets.token_hex(16) if v == "RANDOM" else v for k, v in (a.split("=", 1) for a in sys.argv[3:])}
print(json.dumps({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": name, "namespace": ns}, "stringData": data}))' "$@" \
    | k apply -f -
}
# apply_kind FILE: apply a manifest with a Valkey version this operator offers.
apply_kind() { sed "s/valkey-9\.0\.6/$VALKEY/g" "$HERE/$1" | k apply -f -; }
# wait_state KIND NAME STATE SECONDS
wait_state() {
  local end=$((SECONDS + $4)) now=""
  while [ $SECONDS -lt $end ]; do
    now="$(k get "$1.data.tanzu.vmware.com" "$2" -n "$NS" -o 'jsonpath={.status.state}' 2>/dev/null || true)"
    [ "$now" != "$3" ] || { echo "$1 $2: $now"; return 0; }
    sleep 3
  done
  echo "WARNING: $1 $2 is '${now:-without a state}', not $3, after $4 seconds" >&2
  PROBLEMS=true
}
# in_valkey POD COMMANDS: run shell commands in a Valkey pod, logged in. The password goes through stdin.
in_valkey() {
  k get secret hc-creds -n "$NS" -o 'jsonpath={.data.password}' | python3 -c '
import base64, sys
print(base64.b64decode(sys.stdin.read()).decode())' |
    k exec -i -n "$NS" "$1" -c "${1%-*}" -- sh -c "read -r REDISCLI_AUTH; export REDISCLI_AUTH; $2"
}
PROBLEMS=false

step "Cluster $CLUSTER"
if kind get clusters 2>/dev/null | grep -qx "$CLUSTER"; then echo "exists"; else
  before="$(kubectl config current-context 2>/dev/null || true)"   # kind changes it; put it back
  kind create cluster --name "$CLUSTER" --config "$HERE/cluster.yaml" --wait 180s
  [ -z "$before" ] || kubectl config use-context "$before" >/dev/null
fi
installed="$(h list -n "$OPERATOR_NS" -o json | python3 -c '
import json, sys
print("".join(r["app_version"] for r in json.load(sys.stdin) if r["name"] == "valkey-operator"))')"
[ -z "$installed" ] || [ "$installed" = "$VERSION" ] ||
  die "$CLUSTER already runs operator $installed. Helm does not update resource definitions, so use a new cluster"

step "cert-manager, metrics-server and MinIO"
h status cert-manager -n cert-manager >/dev/null 2>&1 ||
  h upgrade --install cert-manager cert-manager --repo https://charts.jetstack.io -n cert-manager --create-namespace \
    --set crds.enabled=true --wait --timeout 5m >/dev/null
h status metrics-server -n kube-system >/dev/null 2>&1 ||
  h upgrade --install metrics-server metrics-server --repo https://kubernetes-sigs.github.io/metrics-server/ -n kube-system \
    --set 'args={--kubelet-insecure-tls}' --wait --timeout 5m >/dev/null
for ns in minio "$NS" "$OPERATOR_NS"; do k create namespace "$ns" --dry-run=client -o yaml | k apply -f - >/dev/null; done
if ! k get deployment minio -n minio >/dev/null 2>&1; then
  secret minio minio-root user=valkey-backup password=RANDOM
  k apply -f "$HERE/minio.yaml"
fi
k rollout status deployment/minio -n minio --timeout=180s
if ! k get secret s3-creds -n "$NS" >/dev/null 2>&1; then
  k get secret minio-root -n minio -o json | python3 -c '
import json, sys
d = json.load(sys.stdin)["data"]
print(json.dumps({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "s3-creds", "namespace": sys.argv[1]},
                  "data": {"accessKeyId": d["user"], "secretAccessKey": d["password"]}}))' "$NS" | k apply -f -
fi

step "Operator $VERSION"
for ns in "$NS" "$OPERATOR_NS"; do
  k get secret valkey-registry-secret -n "$ns" >/dev/null 2>&1 || {
    "$HERE/registry-login.sh" "$CONTEXT" || die "the Broadcom registry login failed. Run this again to retry"
    break
  }
done
[ "$installed" = "$VERSION" ] && echo "already installed" ||
  h upgrade --install valkey-operator oci://tanzu-valkey.packages.broadcom.com/tanzu-valkey-helm --version "$VERSION" \
    -n "$OPERATOR_NS" --wait --timeout 5m
VALKEY="$(k get valkeyversions.data.tanzu.vmware.com -A -o json | python3 -c '
import json, re, sys
names = {i["metadata"]["name"] for i in json.load(sys.stdin)["items"]}
num = lambda n: [int(x) for x in re.findall(r"\d+", n)]
print("valkey-9.0.6" if "valkey-9.0.6" in names else max((n for n in names if re.fullmatch(r"valkey-[\d.]+", n)), key=num, default=""))')"
[ -n "$VALKEY" ] || die "this operator offers no Valkey version named valkey-X.Y.Z; check: kubectl --context $CONTEXT get valkeyversions -A"
echo "Valkey version for the test instances: $VALKEY"

step "Test instances"
secret "$NS" hc-creds username=default password=RANDOM
secret "$NS" hc-sentinel-creds username=default password=RANDOM
apply_kind instances.yaml
apply_kind tls.yaml
wait_state valkeys hc-single Running 240
wait_state valkeyreplications hc-repl Running 240
wait_state valkeysentinels hc-sentinel Running 240
wait_state valkeyclusters hc-cluster Running 240
wait_state valkeys hc-tls Running 120

step "Test data"
# Without data and a save to disk, a backup succeeds with a size of 0 B.
for pod in $(k get pods -n "$NS" -o name | grep -E '/(hc-repl|hc-sentinel-data|hc-cluster)-[0-9]+$'); do
  in_valkey "${pod#pod/}" '
    if valkey-cli ROLE | head -1 | grep -q master; then
      n=0; while [ $n -lt 300 ]; do n=$((n + 1)); echo "SET key:$n value-$n"; done | valkey-cli -c >/dev/null
    fi'
done
sleep 2
for pod in $(k get pods -n "$NS" -o name | grep -E '/(hc-repl|hc-sentinel-data|hc-cluster)-[0-9]+$'); do
  echo "${pod#pod/}: $(in_valkey "${pod#pod/}" 'valkey-cli BGSAVE >/dev/null; valkey-cli DBSIZE' | tr -d '\r') keys"
done
sleep 3

step "Backups and a restore"
apply_kind backup.yaml
wait_state valkeybackups good Succeeded 180
apply_kind restore.yaml
wait_state valkeyrestores restore-test Succeeded 240
wait_state valkeyclusterbackups cluster-good Succeeded 180
wait_state valkeys hc-restored Running 120

step "Health check"
mkdir -p "$OUT"
# The comparison matches clusters by name, so give the earlier snapshot this cluster's name.
python3 - "$PREVIOUS" "$CONTEXT" "$OUT/previous.json" <<'P'
import json, os, sys
with open(sys.argv[1]) as f:
    s = json.load(f)
s["clusters"] = s["clusters"][:1]
s["clusters"][0]["name"] = sys.argv[2]
with os.fdopen(os.open(sys.argv[3], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
    json.dump(s, f)
P
code=0
(cd "$ROOT" && python3 -m valkey_hc run --context "$CONTEXT" --read-secrets --interval 15 --previous "$OUT/previous.json" -d "$OUT") || code=$?
case "$code" in 0|2) ;; *) die "the health check failed or was incomplete (exit $code)" ;; esac

step "Test passwords in the output"
k get secret hc-creds hc-sentinel-creds s3-creds -n "$NS" -o json | python3 -c '
import base64, hashlib, json, sys
found = False
files = {f: open(sys.argv[1] + "/" + f).read() for f in ("snapshot.json", "analysis.json", "report.html")}
for i in json.load(sys.stdin)["items"]:
    for key in {"password", "secretAccessKey"} & set(i["data"]):
        pw = base64.b64decode(i["data"][key])
        for f, text in files.items():
            if any(x in text for x in (pw.decode(), i["data"][key], hashlib.sha256(pw).hexdigest())):
                found = True
                print("LEAK: %s of Secret %s is in %s" % (key, i["metadata"]["name"], f))
sys.exit("Do not share or save these files." if found else print("none found"))' "$OUT"

step "Operator fields: $(basename "$PREVIOUS" .json) -> $VERSION"
python3 "$HERE/compare_fields.py" "$PREVIOUS" "$OUT/snapshot.json"

step "What the checks say, compared with $(basename "$PREVIOUS" .json)"
python3 - "$OUT/analysis.json" <<'P'
import json, sys
a = json.load(open(sys.argv[1]))
for r in a["results"]:
    if r["id"] in ("upgrade.operator", "upgrade.fields"):
        print("%s: %s" % (r["id"], "; ".join(e["text"] for e in r["evidence"]) or r["note"]))
c, n = a["comparison"], 0
new = sorted({x["instance"] for x in c["first_seen"] if x["before"] is None and x["instance"]})
new = [i for i in new if not any(x["instance"] == i and x["before"] for key in ("new", "fixed", "changed", "unverified", "first_seen") for x in c[key])]
if new:
    print("Not in the earlier snapshot, so not compared: " + ", ".join(new))
for key, name in (("new", "New problem"), ("fixed", "No longer a problem"), ("changed", "Changed"), ("first_seen", "Seen for the first time"),
                  ("unverified", "No longer checked")):
    for x in c[key]:
        if x["instance"] in new:
            continue
        n += 1
        print("%-24s %s: %s (%s -> %s)" % (name, x["instance"] or "cluster", x["title"], x["before"], x["after"]))
print("%d difference(s) to explain" % n)
P

if $SAVE && $PROBLEMS; then
  echo; echo "Not saved, because some test resources did not reach the expected state." >&2
elif $SAVE; then
  python3 -c '
import json, sys
with open(sys.argv[1]) as f: s = json.load(f)
with open(sys.argv[2], "w") as f: json.dump(s, f, separators=(",", ":"))' "$OUT/snapshot.json" "$FIXTURES/$VERSION.json"
  echo; echo "Saved tests/fixtures/$VERSION.json. Read through it before you commit it."
fi
echo
echo "Report:         valkey-hc-output/$VERSION/report.html"
echo "Delete cluster: kind delete cluster --name $CLUSTER"
! $PROBLEMS || die "some test resources did not reach the expected state; see the warnings above"
