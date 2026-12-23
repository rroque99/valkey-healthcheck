"""Discover Valkey instances in a cluster and collect a redacted snapshot."""
import base64
import datetime
import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlencode

from . import __version__, redact
from .model import EXPORTER_KEEP, is_operator

GROUP = "data.tanzu.vmware.com"
INSTANCE_KINDS = ("Valkey", "ValkeyReplication", "ValkeySentinel", "ValkeyCluster")
MARK = "@@valkey-hc@@"

# name -> API path. Secrets and ConfigMaps are deliberately absent.
KUBE_RESOURCES = {
    "nodes": "/api/v1/nodes",
    "namespaces": "/api/v1/namespaces",
    "pods": "/api/v1/pods",
    "services": "/api/v1/services",
    "pvcs": "/api/v1/persistentvolumeclaims",
    "events": "/api/v1/events",
    "statefulsets": "/apis/apps/v1/statefulsets",
    "pdbs": "/apis/policy/v1/poddisruptionbudgets",
    "networkpolicies": "/apis/networking.k8s.io/v1/networkpolicies",
    "ingresses": "/apis/networking.k8s.io/v1/ingresses",
    "storageclasses": "/apis/storage.k8s.io/v1/storageclasses",
    "validatingwebhooks": "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations",
    "mutatingwebhooks": "/apis/admissionregistration.k8s.io/v1/mutatingwebhookconfigurations",
    "certificates": "/apis/cert-manager.io/v1/certificates",
    "podmonitors": "/apis/monitoring.coreos.com/v1/podmonitors",
    "servicemonitors": "/apis/monitoring.coreos.com/v1/servicemonitors",
    "prometheusrules": "/apis/monitoring.coreos.com/v1/prometheusrules",
    "node_metrics": "/apis/metrics.k8s.io/v1beta1/nodes",
    "pod_metrics": "/apis/metrics.k8s.io/v1beta1/pods",
}

# (key, valkey-cli arguments, output is JSON). All read-only and O(1) or bounded.
DATA_COMMANDS = [
    ("info", "INFO everything", False),
    ("config", "--json CONFIG GET '*'", True),
    ("acl", "ACL LIST", False),
    ("slowlog", "--json SLOWLOG GET 128", True),
    ("latency", "--json LATENCY LATEST", True),
    ("cluster_info", "CLUSTER INFO", False),
    ("cluster_nodes", "CLUSTER NODES", False),
]
SENTINEL_COMMANDS = [
    ("info", "INFO everything", False),
    ("masters", "--json SENTINEL MASTERS", True),
]


def meta(o):
    return o.get("metadata", {})


def find_key(value, name):
    """First dict stored under `name` anywhere in a spec (field locations vary by version)."""
    if isinstance(value, dict):
        if isinstance(value.get(name), dict):
            return value[name]
        value = list(value.values())
    if isinstance(value, list):
        for v in value:
            hit = find_key(v, name)
            if hit:
                return hit
    return None


def parse_info(text):
    return dict(l.split(":", 1) for l in text.replace("\r", "").splitlines()
                if ":" in l and not l.startswith("#"))


def build_script(commands, port, tls, auth):
    """One exec runs every command. User and password are read from stdin."""
    cli = "valkey-cli --no-auth-warning -p %d" % port
    if tls:  # the certificate is only needed when the server asks clients for one
        cli += ' --tls --insecure ${VALKEY_TLS_CERT:+--cert "$VALKEY_TLS_CERT" --key "$VALKEY_TLS_CERT_KEY"}'
    lines = ["unset REDISCLI_AUTH VALKEYCLI_AUTH"]
    if auth:
        lines += ["IFS= read -r U", "IFS= read -r REDISCLI_AUTH",
                  "VALKEYCLI_AUTH=$REDISCLI_AUTH", "export REDISCLI_AUTH VALKEYCLI_AUTH"]
        cli += ' ${U:+--user "$U"}'
    for key, args, _ in commands:
        lines += ["echo '%s%s'" % (MARK, key), "%s %s 2>&1 </dev/null" % (cli, args), "echo '%send'" % MARK]
    return "\n".join(lines) + "\ntrue"


def split_output(text):
    """{key: reply}. A reply without its end marker was cut short and becomes None."""
    out, parts = {}, [p.partition("\n") for p in text.split(MARK)[1:]]
    for n, (key, _, body) in enumerate(parts):
        if key.strip() != "end":
            done = n + 1 < len(parts) and parts[n + 1][0].strip() == "end"
            out[key.strip()] = body.strip() if done else None
    return out


ERROR = re.compile(r"^\"?(\(error\)|error:|HELLO 3 failed|NOAUTH|NOPERM|WRONGPASS|DENIED|ERR |AUTH failed|"
                   r"BUSY |LOADING |MASTERDOWN |CLUSTERDOWN |MISCONF |"
                   r"Could not connect|NOQUORUM|NOGOODSLAVE|sh:|.*not found$)", re.I)


# What a good plain-text reply starts with.
SHAPE = {"info": r"# |\w+:", "acl": "user ", "cluster_info": "cluster_", "cluster_nodes": r"[0-9a-f]{40} |$"}


def valkey_query(kube, target, commands, cred):
    """Return {key: {"data": ...} | {"error": ...}}."""
    script = build_script(commands, target["port"], target["tls"], bool(cred))
    stdin = "%s\n%s\n" % cred if cred else ""
    out, err = kube.exec_sh(target["namespace"], target["pod"], target["container"], script, stdin)
    parts, result = split_output(out), {}
    for key, _, is_json in commands:
        body = parts.get(key)
        if body is None:
            result[key] = {"error": err or ("reply was cut short" if key in parts else "no output")}
        elif ERROR.match(body):
            # AUTH can succeed with a warning first; only the first line is kept.
            result[key] = {"error": redact.urls(body.splitlines()[0])[:200]}
        elif is_json:
            try:
                result[key] = {"data": json.loads(body)}
            except ValueError:
                result[key] = {"error": "unparseable reply"}
        elif not re.match(SHAPE.get(key, ""), body):
            result[key] = {"error": "unexpected reply"}
        else:
            result[key] = {"data": body}
    return result


def clean(result):
    """Redact Valkey replies."""
    for key, r in result.items():
        if "data" not in r:
            continue
        d = r["data"]
        if key.startswith("info"):
            r["data"] = parse_info(d)
        elif key == "config":
            if isinstance(d, list):
                d = dict(zip(d[::2], d[1::2]))
            r["data"] = redact.config(d)
        elif key == "acl":
            r["data"] = [redact.acl_line(l) for l in d.splitlines() if l.strip()]
        elif key == "slowlog":
            r["data"] = redact.slowlog(d)
        elif key == "masters":
            rows = [dict(zip(m[::2], m[1::2])) if isinstance(m, list) else m for m in d]
            r["data"] = redact.obj(rows)
    return result


def reduce_object(name, o):
    """Keep only the fields the checks read, for kinds that hold free text or belong to other teams."""
    base = {"metadata": {k: v for k, v in meta(o).items() if k in ("name", "namespace")}}
    if name == "events":
        return dict(base, **{k: o.get(k) for k in ("type", "reason", "count", "involvedObject", "lastTimestamp")})
    if name in ("podmonitors", "servicemonitors"):
        return dict(base, spec={k: v for k, v in (o.get("spec") or {}).items() if k in ("selector", "namespaceSelector")})
    if name == "prometheusrules":
        rules = [{"alert": r["alert"], "expr": str(r.get("expr"))} for g in (o.get("spec") or {}).get("groups") or []
                 for r in g.get("rules") or [] if r.get("alert") and re.search(r"\b(redis|valkey)_", str(r.get("expr")))]
        return dict(base, spec={"groups": [{"rules": rules}]})
    return o


# Parts copied from Kubernetes itself. Their contents are the same in every operator version.
KUBERNETES_PARTS = {"affinity", "additionalVolumes", "env", "envFrom", "initContainers", "sidecars", "volumeMounts",
                    "securityContext", "podSecurityContext", "tolerations", "topologySpreadConstraints"}


def operator_fields(openapi, kinds):
    """{kind: [field paths]} from the schemas the API server publishes. "x.*" means anything is allowed under x."""
    schemas, out = openapi["components"]["schemas"], {}

    def walk(s, path, seen, found):
        for part in s.get("allOf") or []:
            walk(part, path, seen, found)
        ref = s.get("$ref", "").rsplit("/", 1)[-1]
        if ref and ref not in seen:
            walk(schemas.get(ref) or {}, path, seen + (ref,), found)
        if s.get("x-kubernetes-preserve-unknown-fields") or s.get("additionalProperties"):
            found.add(path + ".*")
        walk(s.get("items") or {}, path, seen, found) if "items" in s else None
        for name, sub in (s.get("properties") or {}).items():
            if path or name in ("spec", "status"):
                p = path + "." + name if path else name
                found.add(p)
                if name not in KUBERNETES_PARTS:
                    walk(sub, p, seen, found)
    for s in schemas.values():
        for gvk in s.get("x-kubernetes-group-version-kind") or []:
            if gvk.get("group") == GROUP and gvk.get("kind") in kinds:
                found = set()
                walk(s, "", (), found)
                out[gvk["kind"]] = sorted(found)
    return out


def log_error(line):
    """(looks like a log line, (controller, message, error) or None) for one operator log line."""
    if line.startswith("{"):
        try:
            d = json.loads(line)
        except ValueError:
            return False, None
        lvl = str(d.get("level") or d.get("severity") or "")
        bad = lvl.lower() in ("error", "dpanic", "panic", "fatal", "critical")
        return bool(lvl), (str(d.get("controller") or ""), redact.text(d.get("msg") or d.get("message")),
                           redact.text(d.get("error"))) if bad else None
    m = re.match(r"([IWEF])\d{4} [\d:.]+\s+\d+ ([^\]]*\])?(.*)", line)  # klog
    if m:
        return True, ("", redact.text(m[3].strip()), "") if m[1] in "EF" else None
    if re.match(r"(panic|fatal error): ", line):
        return True, ("", redact.text(line), "")
    m = re.match(r"\S*\d[\d:.TZ/+ -]*\s*\[?(DEBUG|INFO|WARN|WARNING|ERROR|DPANIC|PANIC|FATAL)\]?\s+(.*)", line, re.I)
    if m:
        return True, ("", redact.text(m[2]), "") if m[1].upper() not in ("DEBUG", "INFO", "WARN", "WARNING") else None
    return False, None


class Collector:
    def __init__(self, kube, name, read_secrets=False, interval=60, workers=8, log=print,
                 prometheus=None):
        self.kube, self.name, self.log = kube, name, log
        self.read_secrets, self.interval, self.workers = read_secrets, interval, workers
        self.prometheus = prometheus
        self.errors = {}

    def pmap(self, fn, items):
        with ThreadPoolExecutor(self.workers) as ex:
            return list(ex.map(fn, items))

    def discover(self):
        """Ask the API server which Valkey kinds and versions exist."""
        groups, err = self.kube.raw_json("/apis")
        if err:
            raise RuntimeError("cannot reach cluster %s: %s" % (self.name, err))
        kinds = {}
        for g in groups.get("groups", []):
            if g["name"] != GROUP:
                continue
            first = g["preferredVersion"]["groupVersion"]
            for gv in [first] + [v["groupVersion"] for v in g.get("versions", []) if v["groupVersion"] != first]:
                res, err = self.kube.raw_json("/apis/" + gv)
                if err:
                    self.errors["discovery"] = err
                    continue
                for r in res.get("resources") or []:
                    if "/" not in r["name"] and "list" in r.get("verbs", []):
                        kinds.setdefault(r["kind"], "/apis/%s/%s" % (gv, r["name"]))
        return kinds

    def fields(self, kinds):
        """The fields this operator version has. Any logged-in user can normally read them."""
        out = {}
        for gv in sorted({p.split("/apis/")[1].rsplit("/", 1)[0] for p in kinds.values()}):
            data, err = self.kube.raw_json("/openapi/v3/apis/" + gv)
            try:
                mine = {k for k, p in kinds.items() if p.startswith("/apis/%s/" % gv)}
                got = {} if err else operator_fields(data, mine)
            except (KeyError, TypeError, AttributeError):
                got = {}
            out.update(got)
            if not got:
                self.errors["fields"] = err or "the API server published no field list for %s" % gv
        return out

    def fetch(self, item):
        name, path = item
        data, err = self.kube.raw_json(path)
        return name, (data or {}).get("items") or [], err

    def fetch_all(self, paths):
        out = {}
        for name, items, err in self.pmap(self.fetch, paths.items()):
            out[name] = redact.obj([reduce_object(name, o) for o in items])
            if err:
                self.errors[name] = err
        return out

    def targets(self, kube_objs, crs):
        """Map pods to Valkey instances by following ownerReferences."""
        owners = {}
        for o in kube_objs["statefulsets"] + [c for k in crs.values() for c in k]:
            owners[meta(o).get("uid")] = o
        instances = {meta(c)["uid"]: (kind, c) for kind in INSTANCE_KINDS for c in crs.get(kind, [])}
        found, odd = [], []
        for pod in kube_objs["pods"]:
            chain, queue, seen = [], [pod], set()
            while queue:
                refs = meta(queue.pop(0)).get("ownerReferences") or []
                for r in sorted(refs, key=lambda r: not r.get("controller")):
                    uid = r.get("uid")
                    if uid in owners and uid not in seen:
                        seen.add(uid)
                        queue.append(owners[uid])
                        if uid in instances:
                            chain.append(uid)
            if not chain:
                continue
            c = role = None
            for x in pod["spec"]["containers"]:
                ports = {p.get("containerPort") for p in x.get("ports") or []}
                role = "sentinel" if 26379 in ports else "data" if 6379 in ports else None
                if role:
                    c = x
                    break
            else:  # ports are optional in Kubernetes, so fall back to the image
                c = next((x for x in pod["spec"]["containers"] if "valkey-instances" in x.get("image", "")), None)
                role = "sentinel" if instances[chain[0]][0] == "ValkeySentinel" else "data"
            if c is None:
                odd.append(meta(pod)["name"])
                continue
            specs = [instances[u][1].get("spec", {}) for u in chain]
            found.append({
                "namespace": meta(pod)["namespace"], "pod": meta(pod)["name"], "role": role,
                "container": c["name"], "port": 26379 if role == "sentinel" else 6379,
                "tls": any(s.get("TLS") for s in specs),
                "running": pod.get("status", {}).get("phase") == "Running",
                "instances": [{"kind": instances[u][0], "name": meta(instances[u][1])["name"]}
                              for u in chain],
                "_specs": specs,
            })
        if odd:
            self.errors["mapping"] = "no Valkey container recognised in %s" % ", ".join(odd)
        return found

    def credential(self, target):
        """Read only the Secret the CR references. Held in memory, never stored."""
        field = "sentinelSecret" if target["role"] == "sentinel" else "valkeySecret"
        ref = next((r for r in (find_key(s, field) for s in target["_specs"]) if r), None)
        if not self.read_secrets:
            return None, "credentials not requested (--read-secrets)"
        if not ref or not ref.get("name"):
            return None, "no %s referenced by the instance" % field
        sec, err = self.kube.raw_json("/api/v1/namespaces/%s/secrets/%s"
                                      % (target["namespace"], ref["name"]))
        if err:
            return None, "cannot read Secret %s" % ref["name"]
        data = sec.get("data", {})
        pw = data.get(ref.get("passwordKey") or ref.get("key") or "password")
        if pw is None:
            return None, "Secret %s has no password key" % ref["name"]
        user = data.get(ref.get("userKey") or "username", "")
        try:
            user, pw = (base64.b64decode(v).decode("utf-8") for v in (user, pw))
        except ValueError:
            return None, "Secret %s is not valid UTF-8" % ref["name"]
        user, pw = user if target["role"] == "data" else "", pw[:-1] if pw.endswith("\n") else pw
        if "\n" in user + pw:
            return None, "Secret %s contains a line break, so it cannot be used to log in" % ref["name"]
        return (user, pw), None

    def safely(self, fn):
        """One unexpected reply must not cost the whole run."""
        def wrapped(x):
            try:
                return fn(x)
            except Exception as e:
                return {"error": "collection failed: %s" % type(e).__name__}
        return wrapped

    def probe(self, target):
        rec = {k: v for k, v in target.items() if k != "_specs"}
        if not target["running"]:
            rec["skipped"] = "pod is not Running"
            return rec
        anon = valkey_query(self.kube, target, [("ping", "PING", False)], None)["ping"]
        rec["unauthenticated_access"] = (True if anon.get("data") == "PONG" or "NOPERM" in anon.get("error", "") else
                                         False if re.search("NOAUTH|DENIED", anon.get("error", ""))
                                         else None)
        cred, why = self.credential(target)
        rec["auth"] = "secret" if cred else "none"
        if why:
            rec["auth_note"] = why
        sentinel = target["role"] == "sentinel"
        rec["valkey"] = clean(valkey_query(
            self.kube, target, SENTINEL_COMMANDS if sentinel else DATA_COMMANDS, cred))
        if sentinel:
            names = [m.get("name", "") for m in rec["valkey"]["masters"].get("data", [])]
            cmds = [("ckquorum " + n, "SENTINEL CKQUORUM " + n, False)
                    for n in names if re.match(r"^[\w.-]+$", n)]
            if cmds:
                rec["valkey"].update(valkey_query(self.kube, target, cmds, cred))
        rec["sampled_at"] = time.time()
        target["_cred"] = cred
        return rec

    def resample(self, pair):
        target, rec = pair
        if rec["role"] == "data" and "data" in rec.get("valkey", {}).get("info", {}):
            r = clean(valkey_query(self.kube, target, [("info", "INFO everything", False)],
                                   target.get("_cred")))
            rec["valkey"]["info_2"], rec["resampled_at"] = r["info"], time.time()

    def exporter(self, target):
        path = "/api/v1/namespaces/%s/pods/%s:9121/proxy/metrics" % (target["namespace"], target["pod"])
        text, err = self.kube.raw(path)
        if err:
            return {"error": err}
        return {"data": [
            l for l in text.splitlines()
            if re.sub(r"^(redis|valkey)_|[{ ].*", "", l) in EXPORTER_KEEP and re.match("(redis|valkey)_", l)]}

    def kubelet(self, item):
        node, pods = item
        base = "/api/v1/nodes/%s/proxy" % node
        stats, err = self.kube.raw_json(base + "/stats/summary")
        cad, cerr = self.kube.raw(base + "/metrics/cadvisor")
        keep = [l for l in cad.splitlines() if l.startswith("container_cpu_cfs_")
                and any('pod="%s"' % p in l for p in pods)]
        return node, {"volumes": [
            {"pod": p["podRef"], "volumes": p.get("volume", [])}
            for p in (stats or {}).get("pods", []) if p["podRef"]["name"] in pods],
            "throttling": keep, "errors": [e for e in (err, cerr) if e]}

    def operator_errors(self, pods):
        """Count error lines in the operator log. Only short, redacted messages are kept."""
        out = []
        for p in pods:
            ns, name = meta(p)["namespace"], meta(p)["name"]
            box = next(c["name"] for c in p["spec"]["containers"] if "valkey-operator" in c.get("image", ""))
            text, err = self.kube.raw("/api/v1/namespaces/%s/pods/%s/log?container=%s&sinceSeconds=86400"
                                      "&tailLines=5000" % (ns, name, box))
            counts, known, lines = {}, 0, [l for l in ([] if err else text.splitlines()) if l.strip()]
            for ok, key in map(log_error, lines):
                known += ok
                if key:
                    counts[key] = counts.get(key, 0) + 1
            if lines and not known:
                err = "log format not recognised"
            top = sorted(counts.items(), key=lambda kv: -kv[1])[:10]
            out.append({"namespace": ns, "pod": name, "error": err, "count": sum(counts.values()),
                        "top": [{"controller": k[0], "msg": k[1], "error": k[2], "count": n}
                                for k, n in top]})
        return out

    def history(self, namespaces):
        """Seven days of memory and volume use from Prometheus, through the API server proxy."""
        if not self.prometheus or not namespaces:
            return None
        ns, svc = self.prometheus.split("/", 1)
        base = "/api/v1/namespaces/%s/services/%s/proxy/api/v1/query_range?" % (ns, svc)
        sel = '{namespace=~"%s"}' % "|".join(sorted(namespaces))
        now, out = int(time.time()), {}
        for key, q in (("memory", "max by (namespace,pod) ({__name__=~\"(redis|valkey)_memory_used_bytes\","
                                  + sel[1:] + ")"),
                       ("volume", "max by (namespace,persistentvolumeclaim) "
                                  "(kubelet_volume_stats_used_bytes" + sel + ")")):
            data, err = self.kube.raw_json(base + urlencode(
                {"query": q, "start": now - 7 * 86400, "end": now, "step": 3600}))
            out[key] = {"error": err} if err else {"data": data.get("data", {}).get("result", [])}
        return out

    def run(self):
        kinds = self.discover()
        self.log("[%s] %d Valkey resource kinds" % (self.name, len(kinds)))
        version, err = self.kube.raw_json("/version")
        if err:
            self.errors["version"] = err
        kube_objs = self.fetch_all(KUBE_RESOURCES)
        crs = self.fetch_all(kinds)
        fields = self.fields(kinds)
        read_at = utc_now()  # ages are judged against this, not against the end of a long run
        targets = self.targets(kube_objs, crs)
        self.log("[%s] %d Valkey/Sentinel pods" % (self.name, len(targets)))
        probes = self.pmap(self.safely(self.probe), targets)
        for n, (t, rec) in enumerate(zip(targets, probes)):
            if "pod" not in rec:  # the probe itself failed
                probes[n] = dict({k: v for k, v in t.items() if k[0] != "_"}, skipped=rec["error"])
        for t, rec, exp in zip(targets, probes, self.pmap(self.safely(self.exporter), targets)):
            if t["role"] == "data":
                rec["exporter"] = exp
        by_node = {}
        names = {(t["namespace"], t["pod"]) for t in targets}
        for p in kube_objs["pods"]:
            if (meta(p)["namespace"], meta(p)["name"]) in names and p["spec"].get("nodeName"):
                by_node.setdefault(p["spec"]["nodeName"], []).append(meta(p)["name"])
        one = self.safely(self.kubelet)
        kubelet = {node: r[1] if isinstance(r, tuple) else {"volumes": [], "throttling": [], "errors": [r["error"]]}
                   for node, r in zip(by_node, self.pmap(one, by_node.items()))}
        if self.interval and any("data" in r.get("valkey", {}).get("info", {}) for r in probes):
            self.log("[%s] waiting %ss for the second sample" % (self.name, self.interval))
            time.sleep(self.interval)
            self.pmap(self.safely(self.resample), list(zip(targets, probes)))
        op_pods = [p for p in kube_objs["pods"] if is_operator(p)]
        operator = self.operator_errors(op_pods)
        history = self.history({t["namespace"] for t in targets})
        # Events and pods outside Valkey namespaces are not needed, so they are not kept.
        keep_ns = {meta(c).get("namespace") for k in crs.values() for c in k}
        keep_ns |= {meta(p)["namespace"] for p in op_pods}
        for name, items in kube_objs.items():
            if name not in ("nodes", "storageclasses", "node_metrics", "validatingwebhooks",
                            "mutatingwebhooks", "podmonitors", "servicemonitors",
                            "prometheusrules", "namespaces"):
                kube_objs[name] = [o for o in items if meta(o).get("namespace") in keep_ns]
        kube_objs["namespaces"] = [n for n in kube_objs["namespaces"] if meta(n)["name"] in keep_ns]
        return {"name": self.name, "collected_at": read_at, "kubernetes": (version or {}).get("gitVersion"),
                "kinds": sorted(kinds), "fields": fields, "custom_resources": crs, "kube": kube_objs,
                "pods": probes, "kubelet": kubelet, "operator": operator, "history": history,
                "settings": {"read_secrets": self.read_secrets, "interval": self.interval},
                 "errors": self.errors}


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def snapshot(clusters):
    now = utc_now()
    return {"schema": 1, "type": "snapshot", "tool_version": __version__, "collected_at": now, "clusters": clusters}
