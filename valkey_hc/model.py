"""Turns one cluster from a snapshot into objects the checks can query. No I/O."""
import datetime
import json
import os
import re

with open(os.path.join(os.path.dirname(__file__), "facts.json")) as f:
    FACTS = json.load(f)
T = FACTS["thresholds"]
INSTANCE_KINDS = ("Valkey", "ValkeyReplication", "ValkeySentinel", "ValkeyCluster")


class NA(Exception):
    """Raised when the data a check needs was not collected."""


def meta(o):
    return o.get("metadata", {})


class Resource(dict):
    """A custom resource (or its spec) that refuses to answer for fields this operator version does not have."""
    def __init__(self, o, kind, gone, base=""):
        super().__init__(o)
        self.kind, self.gone, self.base = kind, gone, base

    def verify(self, path):
        for g in self.gone:
            if any((self.base + path + ".").startswith(name + ".") for name in g.split("|")):
                raise NA("this operator version has no field %s.%s" % (self.kind, g))


def dig(o, path, default=None):
    if isinstance(o, Resource):
        o.verify(path)
    for k in path.split("."):
        if not isinstance(o, dict) or k not in o:
            return default
        o = o[k]
    return o


def known(o, path):
    """dig() for display and lookups: None if this operator version does not have the field."""
    try:
        return dig(o, path)
    except NA:
        return None


def is_operator(pod):
    """A long-running operator pod, not an install hook or other finished job."""
    return (any("valkey-operator" in c.get("image", "") for c in dig(pod, "spec.containers") or [])
            and dig(pod, "status.phase") != "Succeeded"
            and not any(r.get("kind") == "Job" for r in meta(pod).get("ownerReferences") or []))


UNITS = {"n": 1e-9, "u": 1e-6, "m": 1e-3, "": 1, "k": 1e3, "K": 1e3, "M": 1e6, "G": 1e9, "T": 1e12, "P": 1e15,
         "E": 1e18, "Ki": 2 ** 10, "Mi": 2 ** 20, "Gi": 2 ** 30, "Ti": 2 ** 40, "Pi": 2 ** 50, "Ei": 2 ** 60}


def quantity(v):
    m = re.match(r"^(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?\s*([A-Za-z]*)$", str(v if v is not None else ""))
    return float(m[1] + (m[2] or "")) * UNITS[m[3]] if m and m[3] in UNITS else None


def size(text):
    """Backup sizes such as '175 B' or '1.2 GiB'. None when missing."""
    m = re.match(r"^([\d.]+)\s*([KMGT]?)i?B?$", str(text or "").strip(), re.I)
    return float(m[1]) * 1024 ** " KMGT".index(m[2].upper() or " ") if m else None


def human(n):
    for u in ("B", "KiB", "MiB", "GiB"):
        if abs(n) < 1024:
            return "%.0f %s" % (n, u) if u == "B" else "%.1f %s" % (n, u)
        n /= 1024.0
    return "%.1f TiB" % n


def when(text):
    try:
        t = datetime.datetime.fromisoformat(str(text).replace("Z", "+00:00"))
        return t if t.tzinfo else t.replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return None


def selects(selector, labels):
    """Kubernetes label selector semantics. An empty selector matches everything."""
    for k, v in (selector.get("matchLabels") or {}).items():
        if labels.get(k) != v:
            return False
    for e in selector.get("matchExpressions") or []:
        has, val, op = e["key"] in labels, labels.get(e["key"]), e["operator"]
        if not {"In": val in e.get("values", []), "NotIn": val not in e.get("values", []),
                "Exists": has, "DoesNotExist": not has}[op]:
            return False
    return True


NAMES = ({n: k + 1 for k, n in enumerate("JAN FEB MAR APR MAY JUN JUL AUG SEP OCT NOV DEC".split())},
         {n: k for k, n in enumerate("SUN MON TUE WED THU FRI SAT".split())})


def cron_fires(expr, now, count=2):
    """The last `count` times a schedule fired, newest first. None if it is not understood."""
    expr = expr.strip()
    if expr.startswith("@every "):
        parts = re.findall(r"([\d.]+)(h|m|s)", expr[7:])
        step = sum(float(n) * {"h": 3600, "m": 60, "s": 1}[u] for n, u in parts)
        return [now - datetime.timedelta(seconds=step * n) for n in range(1, count + 1)] if step else None
    expr = {"@hourly": "0 * * * *", "@daily": "0 0 * * *", "@midnight": "0 0 * * *", "@weekly": "0 0 * * 0",
            "@monthly": "0 0 1 * *", "@yearly": "0 0 1 1 *", "@annually": "0 0 1 1 *"}.get(expr, expr)
    parts = [re.sub(r"^\*/1$", "*", p) for p in expr.replace("?", "*").upper().split()]
    if len(parts) != 5:
        return None
    names = ({}, {}, {}, NAMES[0], NAMES[1])
    try:
        sets = []
        for part, lo, hi, known in zip(parts, (0, 0, 1, 1, 0), (59, 23, 31, 12, 7), names):
            num = lambda x: known[x] if x in known else int(x)
            s = set()
            for item in part.split(","):
                rng, _, step = item.partition("/")
                a, b = (lo, hi) if rng == "*" else (
                    [num(x) for x in rng.split("-")] if "-" in rng else (num(rng), hi if step else num(rng)))
                if not lo <= a <= b <= hi:
                    return None
                s.update(range(a, b + 1, int(step or 1)))
            sets.append(s)
    except ValueError:
        return None
    mi, ho, dom, mon, dow = sets
    dow, hits = {d % 7 for d in dow}, []
    for back in range(5 * 366):
        day = (now - datetime.timedelta(days=back)).replace(second=0, microsecond=0)
        d, w = day.day in dom, (day.isoweekday() % 7) in dow
        if day.month not in mon or not ((d or w) if parts[2] != "*" and parts[4] != "*" else (d and w)):
            continue
        for h in sorted(ho, reverse=True):
            for m in sorted(mi, reverse=True):
                t = day.replace(hour=h, minute=m)
                if t <= now:
                    hits.append(t)
                    if len(hits) == count:
                        return hits
    return None


EXPORTER = {  # exporter metric (without prefix) -> INFO field
    "memory_used_bytes": "used_memory", "memory_used_rss_bytes": "used_memory_rss",
    "memory_max_bytes": "maxmemory", "mem_fragmentation_ratio": "mem_fragmentation_ratio",
    "connected_clients": "connected_clients", "config_maxclients": "maxclients",
    "rejected_connections_total": "rejected_connections", "evicted_keys_total": "evicted_keys",
    "keyspace_hits_total": "keyspace_hits", "keyspace_misses_total": "keyspace_misses",
    "master_repl_offset": "master_repl_offset", "connected_slaves": "connected_slaves",
    "replica_resyncs_full": "sync_full", "uptime_in_seconds": "uptime_in_seconds",
    "blocked_clients": "blocked_clients", "aof_enabled": "aof_enabled",
    "rdb_changes_since_last_save": "rdb_changes_since_last_save",
    "rdb_last_save_timestamp_seconds": "rdb_last_save_time",
}
EXPORTER_KEEP = set(EXPORTER) | {  # the only exporter metrics that are stored
    "latest_fork_seconds", "rdb_last_bgsave_status", "aof_last_write_status", "master_link_up", "instance_info",
    "commands_total", "commands_duration_seconds_total"}


def info_from_exporter(lines):
    out, calls, secs = {}, {}, {}
    for line in lines:
        m = re.match(r"(?:redis|valkey)_(\w+?)(?:\{(.*)\})? (\S+)$", line)
        if not m:
            continue
        name, labels, val = m[1], dict(re.findall(r'(\w+)="([^"]*)"', m[2] or "")), m[3]
        try:
            int(float(val))
        except (ValueError, OverflowError):
            continue  # NaN, infinity or damaged
        num = repr(float(val)) if not float(val).is_integer() else str(int(float(val)))
        if name in EXPORTER:
            out[EXPORTER[name]] = num
        elif name == "latest_fork_seconds":
            out["latest_fork_usec"] = str(int(float(val) * 1e6))
        elif name in ("rdb_last_bgsave_status", "aof_last_write_status"):
            out[name] = "ok" if float(val) else "err"
        elif name == "master_link_up":
            out["master_link_status"] = "up" if float(val) else "down"
            if labels.get("master_host"):
                out["master_host"] = labels["master_host"]
        elif name == "instance_info":
            out.update({k: labels[k] for k in ("role", "valkey_version", "maxmemory_policy") if k in labels})
        elif name == "commands_total" and "cmd" in labels:
            calls[labels["cmd"]] = float(val)
        elif name == "commands_duration_seconds_total" and "cmd" in labels:
            secs[labels["cmd"]] = float(val)
    for cmd, n in calls.items():
        out["cmdstat_" + cmd] = "calls=%d" % n + (",usec_per_call=%.2f" % (secs[cmd] * 1e6 / n) if n and cmd in secs else "")
    return out


class Pod:
    def __init__(self, rec, obj, kubelet=None):
        self.rec, self.obj, self.kubelet = rec, obj, kubelet or {}
        self.name, self.ns = rec["pod"], rec["namespace"]
        self.labels = meta(obj).get("labels") or {}
        self.node = dig(obj, "spec.nodeName")
        self.ip = dig(obj, "status.podIP")
        self.container = next((c for c in dig(obj, "spec.containers", [])
                               if c["name"] == rec["container"]), {})
        self.info = self.get("info")
        self.source = "login"
        if self.info is None and dig(rec, "exporter.data"):
            self.info, self.source = info_from_exporter(rec["exporter"]["data"]) or None, "exporter"

    def get(self, key):
        return dig(self.rec, "valkey", {}).get(key, {}).get("data")

    def why(self, key="info"):
        r = self.rec
        return (r.get("skipped") or r.get("auth_note")
                or dig(r, "valkey", {}).get(key, {}).get("error") or "not collected")

    def num(self, field, *default):
        v = (self.info or {}).get(field)
        try:
            return float(v)
        except (TypeError, ValueError):
            if default:
                return default[0]
            raise NA("%s: %s not available" % (self.name, field))

    def delta(self, field):
        """(increase, seconds) between the two samples."""
        a, b = self.get("info"), self.get("info_2")
        if not a or not b:
            raise NA("needs a login and two samples")
        if a.get("run_id") != b.get("run_id") or float(b.get("uptime_in_seconds", 0)) < float(a.get("uptime_in_seconds", 0)):
            raise NA("Valkey restarted between the two samples")
        dt = self.rec["resampled_at"] - self.rec["sampled_at"]
        if field not in a or field not in b or dt <= 0:
            raise NA("%s not available" % field)
        return max(0.0, float(b[field]) - float(a[field])), dt

    def rate(self, field):
        n, dt = self.delta(field)
        return n / dt

    @property
    def linked(self):
        return self.role == "replica" and (self.info or {}).get("master_link_status", "up") == "up"

    def stat(self, prefix):
        """{'get': {'calls': 3.0, ...}} for cmdstat_/errorstat_/latency_percentiles_usec_."""
        out = {}
        for k, v in (self.info or {}).items():
            if k.startswith(prefix):
                out[k[len(prefix):]] = {a: float(b) for a, _, b in
                                        (x.partition("=") for x in v.split(",")) if b}
        return out

    @property
    def role(self):
        r = (self.info or {}).get("role") or self.labels.get("valkey-role")
        return {"master": "primary", "slave": "replica", "replica": "replica"}.get(r)

    @property
    def limit(self):
        return quantity(dig(self.container, "resources.limits.memory"))

    @property
    def ready(self):
        return any(c["type"] == "Ready" and c["status"] == "True"
                   for c in dig(self.obj, "status.conditions", []))

    def statuses(self):
        return dig(self.obj, "status.containerStatuses", []) or []


class Instance:
    def __init__(self, cluster, kind, cr, pods):
        self.c, self.kind, self.cr = cluster, kind, cr
        self.name, self.ns = meta(cr)["name"], meta(cr)["namespace"]
        self.spec = Resource(cr.get("spec") or {}, kind, cr.gone, "spec.")
        self.data = [p for p in pods if p.rec["role"] == "data"]
        self.sentinels = [p for p in pods if p.rec["role"] == "sentinel"]
        self.pods = self.data + self.sentinels
        self.missing = []

    @property
    def data_name(self):
        """The name backups use: for a Sentinel, that of its ValkeyReplication."""
        return dig(self.spec, "valkeyReplicationConfig.name") or self.name

    def cfg(self, path):
        """Data-tier setting; ValkeySentinel keeps most of them one level down."""
        v = dig(self.spec, "valkeyReplicationConfig." + path)
        return v if v is not None else dig(self.spec, path)

    def desired(self):
        """(data pods, sentinel pods) requested by the spec."""
        if self.kind == "Valkey":
            return 1, 0
        if self.kind == "ValkeyReplication":
            return dig(self.spec, "clusterSize"), 0
        if self.kind == "ValkeySentinel":
            return dig(self.spec, "valkeyReplicationConfig.size"), dig(self.spec, "clusterSize")
        # ValkeyCluster: `replicas` is a total in 3.5.1, 3.6.0 and 3.6.1. If it were per shard, this would still be a lower bound.
        n = dig(self.spec, "valkeyClusterConfig.primaries")
        return (n + (dig(self.spec, "valkeyClusterConfig.replicas") or 0) if n else None), 0

    def unmapped(self):
        """Why pods may be missing from this instance although they exist, or None."""
        kinds = ("ValkeyReplication",) if self.kind == "ValkeySentinel" else ()
        return next(("%s: %s" % (n, self.c.errors[n][-120:]) for n in ("pods", "statefulsets", "mapping") + kinds
                     if n in self.c.errors), None)

    def require_pods(self):
        """Every pod. No pods, or a whole tier missing, can never count as a pass."""
        why = self.unmapped()
        if not self.pods:
            raise NA(why or "no pods found")
        if not self.data:
            self.missing.append(why or "no data pods found")
        if self.kind == "ValkeySentinel" and not self.sentinels:
            self.missing.append(why or "no Sentinel pods found")
        return self.pods

    def optional(self, name):
        """Objects that only part of a check needs: a failed read is remembered, not raised."""
        try:
            return self.c.need(name)
        except NA as e:
            self.missing.append(str(e))
            return []

    def with_info(self, pods=None):
        """Pods with INFO data. Pods without it are remembered so a pass becomes 'not assessed'."""
        pods = self.data if pods is None else pods
        ok = [p for p in pods if p.info]
        gaps = ["%s: %s" % (p.name, p.why()) for p in pods if not p.info]
        self.missing += gaps
        if not ok:
            raise NA(gaps[0].split(": ", 1)[1] if pods else self.unmapped() or "no pods found")
        return ok

    def with_key(self, key, pods=None):
        pods = self.data if pods is None else pods
        ok = [p for p in pods if p.get(key) is not None]
        gaps = ["%s: %s" % (p.name, p.why(key)) for p in pods if p.get(key) is None]
        self.missing += gaps
        if not ok:
            raise NA(gaps[0].split(": ", 1)[1] if pods else self.unmapped() or "no pods found")
        return ok

    def primaries(self):
        return [p for p in self.data if p.role == "primary" or self.kind == "Valkey"]

    def shards(self):
        """ValkeyCluster: [(primary Pod or None, slots, [replica Pods], unmatched replicas, address)]."""
        src = self.with_key("cluster_nodes")[0]
        rows = [l.split() for l in src.get("cluster_nodes").splitlines() if l.strip()]
        by_ip = {p.ip: p for p in self.data if p.ip}
        host = lambda r: by_ip.get(r[1].split(":")[0]) or next(
            (p for p in self.data if ",%s." % p.name in r[1]), None)
        out = []
        for r in rows:
            if "master" in r[2]:
                n = 0
                for s in r[8:]:
                    if not s.startswith("["):
                        a, _, b = s.partition("-")
                        n += int(b or a) - int(a) + 1
                reps = [host(x) for x in rows if x[3] == r[0] and "fail" not in x[2]]
                if n:
                    out.append((host(r), n, [x for x in reps if x], reps.count(None), r[1].split("@")[0]))
        return out


class Cluster:
    def __init__(self, raw, collected_at):
        self.raw, self.name = raw, raw["name"]
        self.now = when(raw.get("collected_at") or collected_at)
        self.kube, self.fields, self.kinds = raw["kube"], raw.get("fields") or {}, raw.get("kinds") or []
        self.crs = {k: [Resource(o, k, [p for p in FACTS["fields"].get(k, []) if self.has_field(k, p) is False]) for o in l]
                    for k, l in raw["custom_resources"].items()}
        self.errors = raw.get("errors", {})
        objs = {(meta(p)["namespace"], meta(p)["name"]): p for p in self.kube["pods"]}
        pods = [Pod(r, objs.get((r["namespace"], r["pod"]), {}), raw.get("kubelet")) for r in raw["pods"]]
        self.nodes = {meta(n)["name"]: n for n in self.kube["nodes"]}
        self.instances = []
        for kind in INSTANCE_KINDS:
            for cr in self.crs.get(kind, []):
                if any(r.get("kind") in INSTANCE_KINDS for r in meta(cr).get("ownerReferences") or []):
                    continue  # part of a ValkeySentinel
                mine = [p for p in pods if p.ns == meta(cr)["namespace"] and any(
                    i["kind"] == kind and i["name"] == meta(cr)["name"] for i in p.rec["instances"])]
                self.instances.append(Instance(self, kind, cr, mine))
        self.incomplete = ["%s: %s" % (n, self.errors[n][-200:]) for n in
                           ("discovery",) + INSTANCE_KINDS + ("pods", "statefulsets", "mapping") if n in self.errors]
        self.valkey_nodes = sorted({p.node for i in self.instances for p in i.pods if p.node})
        self.operator_pods = [p for p in self.kube["pods"] if is_operator(p)]

    def has_field(self, kind, path):
        """True, False, or None if the operator's fields are unknown. "a|b" needs only one of them."""
        if "|" in path:
            found = {self.has_field(kind, p) for p in path.split("|")}
            return True if True in found else None if None in found else False
        have = self.fields.get(kind)
        if not have:
            return None
        parts = path.split(".")
        if path in have:
            return True
        return None if any(".".join(parts[:n]) + ".*" in have for n in range(1, len(parts))) else False

    def cr(self, kind):
        """Custom resources of a kind. NA if they could not be read, or if this operator has no such kind."""
        for n in (kind, "discovery"):
            if n in self.errors:
                raise NA("%s could not be read: %s" % (kind, self.errors[n][-120:]))
        if self.kinds and kind not in self.kinds:
            raise NA("this operator version has no resource type %s" % kind)
        return self.crs.get(kind, [])

    def need(self, *names):
        """Objects of each kind, or NA if the API server refused or lacks them."""
        for n in names:
            if n in self.errors:
                missing = "NotFound" in self.errors[n] or "could not find" in self.errors[n]
                raise NA("%s: %s" % (n, "not installed in this cluster" if missing else self.errors[n][-120:]))
        return self.kube[names[0]] if len(names) == 1 else [self.kube[n] for n in names]

    def zone(self, node):
        return (meta(self.nodes.get(node, {})).get("labels") or {}).get("topology.kubernetes.io/zone")

    def zones(self):
        return {z for z in map(self.zone, self.nodes) if z}
