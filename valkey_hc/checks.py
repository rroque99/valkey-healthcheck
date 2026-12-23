"""The health checks. Each check is a generator that yields (status, evidence[, fix]).

status: "critical" | "warning" | "advisory" | "pass". Raise NA when data is missing.
Yield nothing when a check does not apply. A pass never hides missing data: analyze.py turns
it into "not assessed" if any pod could not be read.
"""
import re

from .model import FACTS, NA, T, cron_fires, dig, human, meta, quantity, selects, size, when

CHECKS = []
AREAS = [("ha", "High availability"), ("backup", "Backup and recovery"), ("security", "Security"),
         ("config", "Configuration"), ("performance", "Valkey performance"),
         ("kubernetes", "Kubernetes"), ("operator", "Operator"), ("upgrade", "Upgrade readiness"),
         ("observability", "Observability"), ("capacity", "Capacity")]
TANZU = ("https://techdocs.broadcom.com/us/en/vmware-tanzu/data-solutions/"
         "tanzu-for-valkey-on-kubernetes/3-6/valkey-on-kubernetes/%s.html")
VK, K8S = "https://valkey.io/topics/%s/", "https://kubernetes.io/docs/%s/"
NO, ROLL, MAYBE = "No restart", "Restarts pods", "May restart pods"
MAXMEM_FIX = ("The operator's CRDs have no maxmemory field as of 3.6.1. On each data pod run CONFIG SET "
              "maxmemory to about 60-75% of the container limit, then CONFIG REWRITE. With persistence "
              "enabled this survived a pod restart in testing; without it the setting is lost. "
              "Confirm with Broadcom support before relying on it in production.")


def check(id, title, impact, fix, restart=NO, doc="", scope="instance"):
    def deco(fn):
        CHECKS.append({"id": id, "area": id.split(".")[0], "title": title, "impact": impact, "fix": fix,
                       "restart": restart, "doc": doc, "scope": scope, "fn": fn})
        return fn
    return deco


def shown(ratio):
    """The ratio as pct() prints it. Severity is judged on this, or "25%" could be both a warning and critical."""
    return round(100 * ratio) / 100


def level(value, warn, crit=None):
    value = shown(value)
    return "critical" if crit is not None and value >= crit else "warning" if value >= warn else "pass"


def pct(x):
    return "%.0f%%" % (100 * x)


def each(i, pods, fn):
    """Run fn for every pod. A gap on one pod is remembered and never hides the next pod."""
    for p in pods:
        try:
            yield from fn(p)
        except NA as e:
            i.missing.append(str(e) if str(e).startswith(p.name) else "%s: %s" % (p.name, e))
        except (KeyError, TypeError, ValueError, IndexError) as e:
            i.missing.append("%s: unexpected data (%s)" % (p.name, type(e).__name__))


def grouped(rows):
    """[(status, text, pod)] -> one row per finding, naming every pod it applies to."""
    g = {}
    for st, text, pod in rows:
        g.setdefault((st, text), []).append(pod)
    for (st, text), pods in g.items():
        yield st, "%s: %s" % (", ".join(pods), text)


# ---------------------------------------------------------------- high availability

@check("ha.state", "Instance reports Running", "The operator has not finished building or repairing this instance.",
       "Describe the custom resource and read its events and the operator log.", doc=TANZU % "troubleshooting")
def _(i):
    s = dig(i.cr, "status.state")
    if not s:
        raise NA("the custom resource has no status")
    yield ("pass" if s == "Running" else "critical"), "status is %s" % s


@check("ha.pods", "All requested pods are ready", "Fewer copies are running than were designed for.",
       "Check pod events for scheduling, image, storage or probe failures.", doc=TANZU % "troubleshooting")
def _(i):
    for p in i.pods:
        if not p.ready:
            yield "critical", "%s is not ready" % p.name
    why = i.unmapped()
    if why:
        raise NA(why)  # so pods that seem to be missing may exist
    if not i.pods:
        yield "critical", "no Valkey pods found for this instance"
    least = "at least " if i.kind == "ValkeyCluster" else ""
    for want, have, what in zip(i.desired(), (len(i.data), len(i.sentinels)), ("data", "Sentinel")):
        if want is not None and have < want:
            yield "critical", "%d of %s%d %s pods exist" % (have, least, want, what)
    yield "pass", "%d pods ready" % sum(p.ready for p in i.pods)


@check("ha.failover", "Automatic failover is available", "If the primary is lost, writes stop until someone acts.",
       "Use ValkeySentinel or ValkeyCluster for workloads that need high availability.", "New instance",
       TANZU % "choose-deployment-type")
def _(i):
    if i.kind == "Valkey":
        yield "warning", "standalone: one pod and no replica"
    elif i.kind == "ValkeyReplication":
        yield "warning", "replication only: promoting a replica is a manual step"
    else:
        yield "pass", "%s provides automatic failover" % i.kind


@check("ha.primary", "Exactly one primary", "No primary means writes fail; two primaries means diverging data.",
       "Compare each pod's INFO replication with Sentinel's view and check for network partitions.",
       doc=VK % "sentinel")
def _(i):
    if i.kind in ("Valkey", "ValkeyCluster"):
        return
    i.require_pods()
    if not i.data or any(p.role is None for p in i.data):
        raise NA("pod roles are unknown")
    names = [p.name for p in i.primaries()]
    if dig(i.spec, "deploymentOptions.replicaOf"):
        yield ("warning", "%s acts as a primary, but the resource says this is a DR replica" % ", ".join(names)) if names else (
            "pass", "this is a DR replica of a remote primary")
        return
    yield ("pass" if len(names) == 1 else "critical"), "primary: %s" % (", ".join(names) or "none")


@check("ha.replicas", "Enough healthy replicas", "With too few replicas, one failure removes redundancy or data.",
       "Run at least two replicas and restore any broken replication link.", "Adds pods",
       VK % "replication")
def _(i):
    if i.kind not in ("ValkeyReplication", "ValkeySentinel"):
        return
    pods = i.with_info()

    def one(p):
        if p.role == "replica":
            link = p.info.get("master_link_status")
            if not link:
                raise NA("replication link state not available")
            if link != "up":
                yield "critical", "%s has lost its link to the primary" % p.name
    yield from each(i, pods, one)
    n = sum(p.role == "replica" for p in pods)
    if n < 2 and len(pods) < len(i.data):
        raise NA(i.missing[0])  # the unread pod may be a replica
    yield ("critical" if n == 0 else "warning" if n == 1 else "pass"), "%d replica(s)" % n


@check("ha.lag", "Replication is keeping up", "Writes that have not reached a replica are lost in a failover.",
       "Check replica CPU, network and large writes.", doc=VK % "replication")
def _(i):
    names, rows = {p.ip: p.name for p in i.data}, []

    def one(p):
        if p.source == "exporter" and p.num("connected_slaves", 0):
            raise NA("per-replica lag needs a login")
        for k, v in p.info.items():
            if re.match(r"slave\d+$", k):
                d = dict(x.partition("=")[::2] for x in v.split(","))
                gap, host = p.num("master_repl_offset") - float(d.get("offset", 0)), d.get("ip", k)
                bad = (d.get("state") != "online" or gap > T["lag_bytes_warning"]
                       or float(d.get("lag", 0)) > T["lag_seconds_warning"])
                yield ("warning" if bad else "pass"), "%s: %s, %s behind, last reply %ss ago" % (
                    names.get(host) or (host if host[0].isdigit() else host.split(".")[0]), d.get("state"),
                    human(max(gap, 0)), d.get("lag"))
    for r in each(i, i.with_info(), one):
        rows.append(r)
        yield r
    if not rows and not i.missing and i.kind != "Valkey":
        raise NA("no replica is connected to a primary")


@check("ha.backlog", "Replication backlog covers a short outage",
       "If a replica is away longer than the backlog covers, the primary must fork and send everything again.",
       "Raise repl-backlog-size to hold at least 60 seconds of writes. The CRDs have no field for it as of 3.6.1.",
       doc=VK % "replication")
def _(i):
    def one(p):
        if p.role == "primary" and p.num("connected_slaves", 0):
            if "repl-backlog-size" not in p.get("config"):
                raise NA("repl-backlog-size not reported")
            r, b = p.rate("master_repl_offset"), float(p.get("config")["repl-backlog-size"])
            secs = b / r if r else float("inf")
            yield ("warning" if secs < 60 else "pass"), "%s: %s backlog holds %s of writes" % (
                p.name, human(b), "over a day" if secs > 86400 else "%.0f s" % secs)
    yield from each(i, i.with_key("config"), one)


@check("ha.quorum", "Sentinels can authorize a failover",
       "Failover is impossible even though every pod may be Running.",
       "Check that the Sentinels can reach and log in to each other. Set valkeySentinelConfig.sentinelSecret, "
       "and keep the ACL under valkeyReplicationConfig, not at the top level.", ROLL, TANZU % "configure-acl")
def _(i):
    if i.kind != "ValkeySentinel":
        return
    i.require_pods()
    if not i.sentinels:
        raise NA(i.unmapped() or "no Sentinel pods found")
    unread = []
    for p in i.sentinels:
        found = False
        for k, r in dig(p.rec, "valkey", {}).items():
            if k.startswith("ckquorum"):
                text = r.get("data") or r.get("error", "")
                if text.startswith(("OK", "NOQUORUM", "NOGOODSLAVE")):  # anything else is a login or access error
                    found = True
                    yield ("pass" if text.startswith("OK") else "critical"), "%s: %s" % (p.name, text[:120])
        if not found:
            unread.append("%s: %s" % (p.name, p.why("masters")))
    i.missing += unread
    if len(unread) == len(i.sentinels):
        raise NA(unread[0].split(": ", 1)[1])


@check("ha.sentinel_view", "Sentinels agree on the real primary",
       "Clients that ask different Sentinels are sent to different, or wrong, servers.",
       "Wait for a running failover to settle, then check Sentinel logs and authentication.", doc=VK % "sentinel")
def _(i):
    if i.kind != "ValkeySentinel":
        return
    i.require_pods()
    if not i.sentinels:
        raise NA(i.unmapped() or "no Sentinel pods found")
    seen = {}
    for p in i.with_key("masters", i.sentinels):
        for m in p.get("masters"):
            seen.setdefault(m["ip"], []).append(p.name)
            if m["flags"] != "master":
                yield "critical", "%s flags the primary as %s" % (p.name, m["flags"])
    if not seen:
        yield "critical", "the Sentinels are not watching any primary"
    elif len(seen) > 1:
        yield "critical", "Sentinels disagree: %s" % "; ".join("%s says %s" % (", ".join(v), k) for k, v in seen.items())
    unknown = [p.name for p in i.data if p.role is None]
    if unknown or not i.data:
        i.missing.append("the role of %s is unknown" % (", ".join(unknown) or "every data pod"))
    for addr in seen:
        real = [p.name for p in i.primaries()]
        ok = any(addr == p.ip or addr.split(".")[0] == p.name for p in i.primaries())
        if ok or not (unknown or not i.data):
            yield ("pass" if ok else "critical"), "Sentinel says %s; pods say %s" % (
                addr.split(".")[0] if not addr[0].isdigit() else addr, ", ".join(real) or "none")


@check("ha.sentinel_config", "Sentinel count, quorum and timing",
       "Too few Sentinels or a wrong quorum blocks failover; slow detection lengthens every outage.",
       "Run 3 or 5 Sentinels with a majority quorum and a downAfterMilliseconds of 5000-15000.", ROLL,
       VK % "sentinel")
def _(i):
    if i.kind != "ValkeySentinel":
        return
    n = dig(i.spec, "clusterSize") or 0
    yield ("critical" if n < 3 else "warning" if n % 2 == 0 else "pass"), "%d Sentinels" % n
    q = int(dig(i.spec, "valkeySentinelConfig.quorum") or n // 2 + 1)
    yield ("warning" if q != n // 2 + 1 else "pass"), "quorum %d (majority is %d)" % (q, n // 2 + 1)
    ms = int(dig(i.spec, "valkeySentinelConfig.downAfterMilliseconds") or 30000)
    yield ("advisory" if ms >= 30000 or ms < 5000 else "pass"), \
        "an unplanned failover starts after %.0f s" % (ms / 1000)


@check("ha.spread", "Copies run on different nodes and zones",
       "One node or zone failure can take out several copies at once.",
       "Add required anti-affinity on kubernetes.io/hostname and topologySpreadConstraints on zone.", ROLL,
       K8S % "concepts/scheduling-eviction/topology-spread-constraints")
def _(i):
    if i.kind in ("Valkey", "ValkeyCluster"):
        return
    i.require_pods()
    i.optional("nodes")
    zones = len(i.c.zones())
    for what, pods in (("data", i.data), ("Sentinel", i.sentinels)):
        i.missing += ["%s is not scheduled" % p.name for p in pods if not p.node]
        pods = [p for p in pods if p.node]
        if len(pods) < 2:
            continue
        nodes = {}
        for p in pods:
            nodes.setdefault(p.node, []).append(p.name)
        for n, names in nodes.items():
            if len(nodes) == 1:
                yield "critical", "all %d %s pods are on node %s" % (len(names), what, n)
            elif len(names) > 1:
                yield "warning", "%s share node %s" % (", ".join(names), n)
        zs = {i.c.zone(p.node) for p in pods}
        if zones > 1 and len(zs) == 1:
            yield "warning", "all %s pods are in zone %s" % (what, zs.pop())
        elif len(nodes) == len(pods):
            yield "pass", "%d %s pods on %d nodes" % (len(pods), what, len(nodes))


@check("ha.placement_rule", "Placement is enforced, not lucky",
       "Pods that are well spread today can land on one node after the next restart.",
       "Set required podAntiAffinity or topologySpreadConstraints on the custom resource.", ROLL,
       K8S % "concepts/scheduling-eviction/assign-pod-node")
def _(i):
    if i.kind == "Valkey":
        return
    i.require_pods()

    def spreads(rule, p):
        sel = rule.get("labelSelector")  # no selector matches no pods
        return (sel is not None and selects(sel, p.labels) and i.ns in (rule.get("namespaces") or [i.ns])
                and rule.get("topologyKey") in ("kubernetes.io/hostname", "topology.kubernetes.io/zone"))
    for what, pods in (("data", i.data), ("Sentinel", i.sentinels)):
        loose = []
        for p in pods:
            s = p.obj.get("spec", {})
            rules = list(dig(s, "affinity.podAntiAffinity.requiredDuringSchedulingIgnoredDuringExecution") or [])
            rules += [c for c in s.get("topologySpreadConstraints") or [] if c.get("whenUnsatisfiable") == "DoNotSchedule"]
            if not any(spreads(r, p) for r in rules):
                loose.append(p.name)
        if len(pods) > 1:
            yield ("warning" if loose else "pass"), (
                "no hard rule keeps these %s pods apart: %s" % (what, ", ".join(loose)) if loose
                else "%s pods have a hard spreading rule" % what)


@check("ha.pdb", "PodDisruptionBudgets protect every pod",
       "Without a working budget, a node drain can evict too many pods; a budget that allows none stalls the drain.",
       "Create a budget that selects the pods. Where the operator's own budget is at fault, add a correct one "
       "and raise it with Broadcom.", doc=K8S % "tasks/run-application/configure-pdb")
def _(i):
    i.require_pods()
    pdbs = [b for b in i.c.need("pdbs") if meta(b)["namespace"] == i.ns]
    hits, sts = {}, {i.name, i.data_name}
    for b in pdbs:
        sel = dig(b, "spec.selector")  # no selector matches no pods; an empty one matches all
        mine = [p for p in i.pods if sel is not None and selects(sel, p.labels)]
        for p in mine:
            hits.setdefault(p.name, []).append(b)
        name, st = meta(b)["name"], b.get("status", {})
        if not mine:
            if name in sts and not st.get("expectedPods"):
                yield "warning", "%s matches no pods, so it protects nothing" % name
        elif not st.get("disruptionsAllowed") and all(p.ready for p in mine):
            yield "warning", ("%s allows 0 evictions while all %d of its pods are healthy; "
                              "node drains will stall" % (name, len(mine)))
        elif st.get("disruptionsAllowed", 0) >= len(mine) > 1:
            yield "warning", "%s lets all %d of its pods be evicted at once" % (name, len(mine))
        else:
            yield "pass", "%s allows %s eviction(s)" % (name, st.get("disruptionsAllowed", 0))
    if len(i.pods) > 1:
        bare = [p.name for p in i.pods if p.name not in hits]
        if bare:
            yield "warning", "no budget covers %s" % ", ".join(bare)
    for n, bs in hits.items():
        if len(bs) > 1:
            yield "warning", "%s is matched by %d budgets; Kubernetes refuses to evict it" % (n, len(bs))


@check("ha.slots", "Every hash slot is served", "Keys in uncovered slots cannot be read or written.",
       "Restore the failed shard, or finish the interrupted slot migration with valkey-cli --cluster check.",
       doc=VK % "cluster-tutorial")
def _(i):
    if i.kind != "ValkeyCluster":
        return
    views = set()

    def one(p):
        d = dict(l.split(":", 1) for l in p.get("cluster_info").replace("\r", "").splitlines() if ":" in l)
        if "cluster_state" not in d:
            raise NA("cluster state not reported")
        ok = d["cluster_state"] == "ok" and d.get("cluster_slots_ok") == "16384"
        yield ("pass" if ok else "critical"), "%s: state %s, %s of 16384 slots ok" % (
            p.name, d.get("cluster_state"), d.get("cluster_slots_ok"))
    yield from each(i, i.with_key("cluster_info"), one)
    for p in i.with_key("cluster_nodes"):
        rows = [l.split() for l in p.get("cluster_nodes").splitlines() if l.strip()]
        views.add(tuple(sorted((r[0], tuple(s for s in r[8:] if s[0] != "[")) for r in rows)))
        if any(s.startswith("[") for r in rows for s in r[8:]):
            yield "warning", "%s has slots stuck in migration" % p.name
    if len(views) > 1:
        yield "critical", "nodes disagree about the cluster layout"


@check("ha.shards", "Every shard has a replica on another node",
       "Losing an unprotected primary takes its share of the keys offline.",
       "Raise valkeyClusterConfig.replicas. On 3.5.1, 3.6.0 and 3.6.1 it behaves as the TOTAL number of replicas, not the number "
       "per shard, so use at least the number of primaries. Add required anti-affinity.", "Adds pods",
       VK % "cluster-tutorial")
def _(i):
    if i.kind != "ValkeyCluster":
        return
    shards = i.shards()
    i.optional("nodes")
    for prim, slots, reps, lost, addr in shards:
        if lost or not prim:
            i.missing.append("%s at %s could not be matched to a pod" % (
                "a replica of the primary" if prim else "the primary", addr))
        if not prim or (lost and all(r.node == prim.node for r in reps)):
            continue
        n, zone = prim.name, i.c.zone(prim.node)
        if not reps:
            yield "critical", "%s (%s of slots) has no replica" % (n, pct(slots / 16384))
        elif all(r.node == prim.node for r in reps):
            yield "critical", "%s and its replica %s share node %s" % (n, reps[0].name, prim.node)
        elif len(i.c.zones()) > 1 and not lost and all(i.c.zone(r.node) == zone for r in reps):
            yield "warning", "%s and its replicas are all in zone %s" % (n, zone)
        else:
            yield "pass", "%s has %d replica(s) elsewhere" % (n, len(reps))


@check("ha.balance", "Load is even across shards", "One hot shard limits the whole cluster.",
       "Rebalance slots, and look for hash tags that force many keys into one slot.", doc=VK % "cluster-spec")
def _(i):
    if i.kind != "ValkeyCluster":
        return
    every = i.shards()
    sh = [(s[0], s[1]) for s in every if s[0] and s[0].info]
    if len(sh) < 2:
        raise NA("shard data not available")
    if len(sh) < len(every):
        i.missing.append("%d of %d shards could not be read" % (len(every) - len(sh), len(every)))
    for what, vals, floor in (("slots", [n for _, n in sh], 0),
                              ("memory", [p.num("used_memory") for p, _ in sh], 100 * 2 ** 20)):
        hi, avg = max(vals), sum(vals) / len(vals)
        bad = hi > 1.3 * avg and hi > floor
        yield ("warning" if bad else "pass"), "largest shard holds %.1fx the average %s" % (hi / avg, what)


# ---------------------------------------------------------------- backup and recovery

@check("backup.persistence", "Data is persisted to disk",
       "A restart of all pods loses all data. Backups and version upgrades also require persistence.",
       "Enable persistence on the custom resource. AOF with everysec loses less data than RDB snapshots.", ROLL,
       TANZU % "persistence")
def _(i):
    per = i.cfg("persistence")
    if not per:
        yield "warning", "persistence is not configured"
        return
    yield "pass", "persistence: %s, %s" % (", ".join(k for k in ("rdb", "aof", "rdbAof") if per.get(k)) or "default", per.get("storageSize"))
    i.require_pods()
    claims = {meta(c)["name"]: c for c in i.c.need("pvcs") if meta(c)["namespace"] == i.ns}
    classes = {meta(s)["name"]: s for s in i.optional("storageclasses")}
    for p in i.data:
        used = [n for n in (dig(v, "persistentVolumeClaim.claimName") for v in dig(p.obj, "spec.volumes") or []) if n]
        if not used:
            i.missing.append("%s: no volume claim found" % p.name)
        for n in used:
            c = claims.get(n)
            if c is None:
                i.missing.append("volume claim %s not found" % n)
                continue
            if dig(c, "status.phase") != "Bound":
                yield "critical", "volume claim %s is %s" % (meta(c)["name"], dig(c, "status.phase"))
            sc = classes.get(dig(c, "spec.storageClassName"), {})
            if sc.get("reclaimPolicy") == "Delete" and p is i.data[0]:
                yield "advisory", "storage class %s deletes the volume when its claim is deleted" % meta(sc)["name"]
            cap = quantity(dig(c, "status.capacity.storage"))
            if cap and p.limit and cap < p.limit:
                yield "warning", "%s volume (%s) is smaller than its memory limit (%s)" % (p.name, human(cap), human(p.limit))


@check("backup.saves", "Snapshots to disk succeed", "Failed saves lose data on restart and can make Valkey refuse writes.",
       "Check free volume space and memory headroom for the fork, then the Valkey log.", doc=VK % "persistence")
def _(i):
    if not i.cfg("persistence"):
        return

    def one(p):
        aof = p.info.get("aof_enabled") == "1"
        if aof and p.info.get("aof_last_write_status", "ok") != "ok":
            yield "critical", "%s: AOF writes are failing" % p.name
        st = p.info.get("rdb_last_bgsave_status")
        if not st or (aof and "aof_last_write_status" not in p.info):
            raise NA("save status not reported")
        yield ("pass" if st == "ok" else "critical"), "%s: last save %s" % (p.name, st)
    yield from each(i, i.with_info(), one)


def finished(o):
    """When something completed, or the best substitute."""
    return when(dig(o, "status.timeCompleted")) or when(dig(o, "status.timeStarted")) or when(meta(o).get("creationTimestamp"))


BUSY = ("Pending", "Running", "WaitingForBackupsToFinish", None)


def no_backup(i, what):
    """Severity and text when a backup or schedule is missing. It is worse if the instance is meant to keep its data."""
    if i.cfg("persistence"):
        return "critical", "no %s, and this instance keeps its data on disk" % what
    return "warning", "no %s; persistence is off, so this looks like a cache" % what


def backups_of(i):
    """[(ok, time, name, note, location, busy)] newest first, one entry per logical backup. ok is None if unknown."""
    every = {meta(b)["name"]: b for b in i.c.cr("ValkeyBackup") if meta(b)["namespace"] == i.ns}
    used, out = set(), []

    def verdict(b):
        st, sz = dig(b, "status.state"), dig(b, "status.dataSize")
        if st != "Succeeded":
            return False, "status %s" % st
        return (True, sz) if size(sz) else (False, "Succeeded but size is %s" % (sz or "empty"))

    def add(b, ok, note):
        out.append((ok, finished(b), meta(b)["name"], note, dig(b, "spec.backupLocation"), dig(b, "status.state") in BUSY))
    if i.kind == "ValkeyCluster":
        for b in i.c.cr("ValkeyClusterBackup"):
            if meta(b)["namespace"] != i.ns or dig(b, "spec.valkeyCluster") != i.name:
                continue
            kids = dig(b, "status.backups") or []
            used.update(kids)
            bad = [n for ok, n in (verdict(every[k]) for k in kids if k in every) if not ok]
            gone = [k for k in kids if k not in every]
            want = max(dig(i.spec, "valkeyClusterConfig.primaries") or 1, len(kids))
            if dig(b, "status.state") != "Succeeded":
                add(b, False, "status %s" % dig(b, "status.state"))
            elif bad:
                add(b, False, "%d of %d shards: %s" % (len(bad), want, bad[0]))
            elif not kids:
                add(b, False, "no shard was backed up")
            elif len(kids) < want:  # incomplete, or complete before shards were added
                add(b, None, "it covers %d of %d shards; shards may have been added since" % (len(kids), want))
            else:
                add(b, None if gone else True, "the records of %d of %d shards cannot be read" % (len(gone), want)
                    if gone else "status Succeeded")
    for n, b in every.items():
        if n not in used and dig(b, "spec.valkeyInstance") in (i.name, i.data_name):
            if any(r.get("kind") == "ValkeyClusterBackup" for r in meta(b).get("ownerReferences") or []):
                continue  # one shard on its own is not a backup of the cluster
            add(b, *verdict(b))
    oldest = when("1970-01-01T00:00:00Z")
    return sorted(((b[0], b[1] or oldest) + b[2:] for b in out), key=lambda b: b[1], reverse=True)


def schedules_of(i):
    return [s for s in i.c.cr("ValkeyBackupSchedule") if meta(s)["namespace"] == i.ns
            and dig(s, "spec.backupSpec.valkeyInstance") in (i.name, i.data_name)]


@check("backup.schedule", "Backups run on a schedule", "Replication copies mistakes instantly. Only a backup undoes a bad delete.",
       "Create a ValkeyBackupSchedule. For Sentinel, reference the ValkeyReplication name.", doc=TANZU % "backup")
def _(i):
    s = schedules_of(i)
    if not s:
        yield no_backup(i, "backup schedule")
    for x in s:
        st = dig(x, "status.state")
        if st:
            yield ("pass" if st == "Scheduled" else "critical"), "%s: %s (%s)" % (meta(x)["name"], dig(x, "spec.schedule"), st)
        else:
            i.missing.append("schedule %s has no status yet" % meta(x)["name"])


@check("backup.recent", "A recent backup really contains data",
       "Recovery is only as good as the last usable backup. A backup can say Succeeded with nothing uploaded.",
       "Confirm the objects exist in S3 and are not empty, then fix the location or credentials and take a new backup.",
       doc=TANZU % "backup")
def _(i):
    bs, sch, day = backups_of(i), schedules_of(i), T["backup_max_age_hours_without_schedule"] * 3600
    if not bs:
        yield no_backup(i, "backup")
        return
    ago = lambda t: (i.c.now - t).total_seconds()
    limits = [] if sch else [day]
    for s in sch:
        fires = cron_fires(dig(s, "spec.schedule"), i.c.now)
        if not fires:
            i.missing.append("schedule %s is not understood" % dig(s, "spec.schedule"))
            continue
        made = when(meta(s).get("creationTimestamp"))  # a new schedule has not had two chances yet
        limits.append(max(ago(fires[1]), day) if made and fires[1] < made else ago(fires[1]))
    good = next((b for b in bs if b[0]), None)
    newest = next((b for b in bs if b[0] is not False), None)
    for b in bs[:5]:
        if b[5] and ago(b[1]) < 3600:
            continue  # still in progress
        if b[0] is None:
            i.missing.append("%s: %s" % (b[2], b[3]))
        elif not b[0] and (newest is None or b[1] >= newest[1]):
            yield "critical", "%s is not usable: %s" % (b[2], b[3])
    if good:
        text = "newest usable backup is %s (%s), %.1f h old" % (good[2], good[3], ago(good[1]) / 3600)
        late = limits and ago(good[1]) > min(limits)
        if late and newest[0] is None and ago(newest[1]) <= min(limits):
            raise NA("%s: %s" % (newest[2], newest[3]))  # it may well be good
        yield ("critical" if late else "pass"), text + (", limit %.1f h" % (min(limits) / 3600) if limits else "")
    elif newest:
        raise NA("%s: %s" % (newest[2], newest[3]))
    elif not all(b[5] and ago(b[1]) < 3600 for b in bs):
        yield "critical", "no usable backup exists"
    else:
        raise NA("the first backup is still running")


@check("backup.fresh", "Backups include recent writes",
       "A backup uploads the last file saved to disk, so a new backup can still contain old data.",
       "Save more often (persistence.rdb.entries), and run BGSAVE before an on-demand backup.", ROLL, TANZU % "backup")
def _(i):
    if not i.cfg("persistence") or not (schedules_of(i) or backups_of(i)):
        return
    pods = i.with_info()

    def one(p):
        n, age = p.num("rdb_changes_since_last_save"), i.c.now.timestamp() - p.num("rdb_last_save_time")
        yield ("warning" if n and age > 3600 else "pass"), "%s: %d unsaved changes, last save %.1f h ago" % (p.name, n, max(age, 0) / 3600)
    src = dig(i.spec, "deploymentOptions.replicaOf.host")  # on a DR replica, the pod that follows the source
    prim = [p for p in pods if p.role == "primary" or (src and p.info.get("master_host") == src)]
    if not prim and not i.missing:
        raise NA("no primary was found")
    yield from each(i, prim, one)


@check("backup.location", "Backups leave the cluster safely", "A backup stored in the same cluster is lost with it.",
       "Use S3 storage outside the cluster, over HTTPS, with a separate path for each namespace.", doc=TANZU % "backup")
def _(i):
    used = {b[4] for b in backups_of(i)} | {dig(s, "spec.backupSpec.backupLocation") for s in schedules_of(i)}
    locs = i.c.cr("ValkeyBackupLocation") if used - {None} else []
    for n in sorted(x for x in used if x):
        loc = next((l for l in locs if meta(l)["namespace"] == i.ns and meta(l)["name"] == n), None)
        if not loc:
            yield "critical", "location %s does not exist" % n
            continue
        s3 = {k: dig(loc, "spec.storage.s3." + k) for k in ("bucket", "bucketPath", "endpoint", "enableSsl")}
        ep = s3.get("endpoint") or ""
        if re.search(r"\.svc(\.|:|/|$)", ep):
            yield "warning", "%s stores backups inside this cluster" % n
        if ep.startswith("http://") or s3.get("enableSsl") is False:
            yield "warning", "%s uses unencrypted HTTP" % n
        same = [meta(l)["namespace"] for l in locs if meta(l)["namespace"] != i.ns and
                all(dig(l, "spec.storage.s3." + k) == s3.get(k) for k in ("bucket", "bucketPath", "endpoint"))]
        if same:
            yield "warning", "%s shares its path with namespace %s" % (n, ", ".join(same))
        yield "pass", "%s: bucket %s" % (n, s3.get("bucket"))


@check("backup.restore", "A restore has been tested", "Until a restore succeeds, nobody knows whether the backups work.",
       "Restore the latest backup into a throwaway instance with ValkeyRestore and compare key counts.",
       doc=TANZU % "restore")
def _(i):
    if not i.cfg("persistence"):
        return
    names = {b[2] for b in backups_of(i)}
    known = {meta(b)["name"] for k in ("ValkeyBackup", "ValkeyClusterBackup")
             if k == "ValkeyBackup" or k in i.c.kinds for b in i.c.cr(k) if meta(b)["namespace"] == i.ns}
    lost = [meta(r)["name"] for r in i.c.cr("ValkeyRestore") if meta(r)["namespace"] == i.ns
            and dig(r, "status.state") == "Succeeded" and dig(r, "spec.sourceBackup.name") not in known]
    rs = [r for r in i.c.cr("ValkeyRestore") if meta(r)["namespace"] == i.ns
          and dig(r, "spec.sourceBackup.name") in names]
    ok = [when(dig(r, "status.timeCompleted")) for r in rs if dig(r, "status.state") == "Succeeded"]
    ok = [t for t in ok if t]
    for r in rs:
        st, start = dig(r, "status.state"), when(dig(r, "status.timeStarted"))
        if any(t > finished(r) for t in ok if finished(r)):
            continue  # a later restore worked
        if st == "Failed":
            yield "critical", "restore %s failed" % meta(r)["name"]
        elif st != "Succeeded" and start and (i.c.now - start).total_seconds() > 900:
            yield "critical", "restore %s has been %s for %.0f minutes" % (
                meta(r)["name"], st, (i.c.now - start).total_seconds() / 60)
    if ok:
        days = (i.c.now - max(ok)).days
        yield ("pass" if days <= T["restore_test_max_age_days"] else "warning"), "last successful restore %d days ago" % days
    elif lost:
        raise NA("restore %s worked, but its source backup is gone, so the instance it came from is unknown" % ", ".join(lost))
    else:
        yield "warning", "no successful restore on record (only existing ValkeyRestore objects are visible)"


@check("backup.dr", "Disaster recovery copy", "Losing this cluster means restoring from the last backup.",
       "If the workload needs a recovery point of seconds, replicate to a second cluster.", "New instance",
       TANZU % "disaster-recovery-workflow")
def _(i):
    src = dig(i.spec, "deploymentOptions.replicaOf.host")
    if src:
        pods = i.with_info()
        hits = [p for p in pods if p.info.get("master_host") == src]
        for p in hits:
            up = p.info.get("master_link_status") == "up"
            yield ("pass" if up else "critical"), "%s: link to source %s" % (p.name, "up" if up else "down")
        if not hits and not i.missing:
            yield "warning", "no pod reports that it replicates from %s" % src
    elif i.kind in ("ValkeySentinel", "ValkeyCluster"):
        yield "advisory", "no replica in another cluster was found (one that is configured elsewhere is not visible here)"


# ---------------------------------------------------------------- security

@check("security.auth", "A password is required", "Anyone who can reach the port can read, change or delete everything.",
       "Set kubernetesConfig.valkeySecret, and valkeySentinelConfig.sentinelSecret for Sentinel.", ROLL,
       TANZU % "configure-acl")
def _(i):
    for p in i.require_pods():
        a = p.rec.get("unauthenticated_access")
        if a is None:
            i.missing.append("%s: %s" % (p.name, p.why()))
        else:
            yield ("critical" if a else "pass"), "%s %s without a password" % (p.name, "accepts commands" if a else "refuses commands")


@check("security.users", "Users have only the access they need",
       "If applications share the admin user, one leaked password exposes everything and no action can be traced.",
       "Create a named ACL user per application, limited by key pattern and with -@dangerous.", ROLL,
       TANZU % "configure-acl")
def _(i):
    rows, admins, others = [], [], 0
    for p in i.with_key("acl"):
        users = {}
        for l in p.get("acl"):
            # Rules inside parentheses are selectors: extra permissions, each complete in itself.
            sets = [set(re.sub(r"\([^)]*\)", "", l).split()[2:])] + [set(x.split()) for x in re.findall(r"\(([^)]*)\)", l)]
            if "on" in sets[0]:
                users[l.split()[1]] = ("nopass" in sets[0], any("+@all" in x and "~*" in x for x in sets))
        for u, (nopass, full) in users.items():
            if nopass:
                rows.append(("critical", "user %s has no password" % u, p.name))
            if full and u != "default":
                rows.append(("advisory", "user %s has full access; confirm it is for people, not applications" % u, p.name))
            elif full and len(users) > 1:
                rows.append(("advisory", "user default has full access; turn it off if nothing needs it", p.name))
            elif full:
                rows.append(("warning", "the only user is default, with full access", p.name))
            else:
                rows.append(("pass", "user %s is restricted" % u, p.name))
    yield from grouped(rows)


@check("security.tls", "Traffic is encrypted", "Passwords and data cross the network in clear text.",
       "Set spec.TLS with a certificate that covers the pod host names. Clients must switch to TLS too.", ROLL,
       TANZU % "configure-tls")
def _(i):
    tls = i.cfg("TLS")
    if not tls:
        yield "warning", "TLS is not enabled"
        return
    yield "pass", "TLS is enabled, client certificates: %s" % (i.cfg("TLS.authClients") or "no")
    name = i.cfg("TLS.secret.secretName")
    cert = next((c for c in i.c.need("certificates") if meta(c)["namespace"] == i.ns
                 and dig(c, "spec.secretName") == name), None)
    end = when(dig(cert or {}, "status.notAfter"))
    if not end:
        i.missing.append("%s: certificate expiry unknown, not managed by cert-manager" % name)
        return
    d = (end - i.c.now).days
    yield ("critical" if d < T["certificate_days_critical"] else "warning" if d < T["certificate_days_warning"] else "pass"), \
        "certificate expires in %d days" % d


def anyone(source):
    """A NetworkPolicy source that lets in every address, or every pod in every namespace."""
    if dig(source, "ipBlock.cidr") in ("0.0.0.0/0", "::/0"):
        return True
    everywhere = "namespaceSelector" in source and not any((source["namespaceSelector"] or {}).values())
    return everywhere and not any((source.get("podSelector") or {}).values())


@check("security.network", "Network access is restricted", "Any pod in the cluster can try to connect.",
       "Add a NetworkPolicy that admits only applications, monitoring and the operator namespace. Your network "
       "plugin must enforce policies.", doc=K8S % "concepts/services-networking/network-policies")
def _(i):
    i.require_pods()
    pols = [n for n in i.c.need("networkpolicies") if meta(n)["namespace"] == i.ns
            and "Ingress" in dig(n, "spec.policyTypes", ["Ingress"])]
    bare = [p.name for p in i.pods if not any(selects(dig(n, "spec.podSelector") or {}, p.labels) for n in pols)]
    if bare:
        yield "warning", "no policy limits traffic to %s" % ", ".join(bare)
    for n in pols:
        if any(selects(dig(n, "spec.podSelector") or {}, p.labels) for p in i.pods):
            opened = any(not r.get("from") or any(anyone(x) for x in r["from"]) for r in dig(n, "spec.ingress") or [])
            yield ("advisory" if opened else "pass"), "%s %s" % (meta(n)["name"], "has a rule that allows any source" if opened else "limits sources")


@check("security.exposure", "Not exposed outside the cluster", "The service can be reached from outside the cluster.",
       "Use ClusterIP, or require TLS and restrict source addresses.", MAYBE, TANZU % "accessing")
def _(i):
    out = []
    i.require_pods()
    for s in i.c.need("services"):
        if meta(s)["namespace"] == i.ns and dig(s, "spec.selector") and any(
                selects({"matchLabels": s["spec"]["selector"]}, p.labels) for p in i.pods):
            if s["spec"].get("type") in ("LoadBalancer", "NodePort"):
                out.append("%s is a %s" % (meta(s)["name"], s["spec"]["type"]))
            if s["spec"].get("externalIPs"):
                out.append("%s has external IP addresses" % meta(s)["name"])
    for o in out:
        yield ("warning" if i.cfg("TLS") else "critical"), o + ("" if i.cfg("TLS") else " without TLS")
    if not out:
        yield "pass", "no service is reachable from outside"


@check("security.pod", "Pods run with least privilege", "A compromised container could gain more access to its node.",
       "Keep enableSecurityContext on in the operator chart, and set the restricted Pod Security level on the namespace.",
       ROLL, K8S % "concepts/security/pod-security-standards")
def _(i):
    rows = []
    for p in i.require_pods():
        base, boxes = dig(p.obj, "spec.securityContext") or {}, dig(p.obj, "spec.containers") or []
        if not boxes:
            i.missing.append("%s: pod specification not collected" % p.name)
        for c in boxes:
            sc, add = c.get("securityContext") or {}, lambda st, text: rows.append((st, "container %s %s" % (c["name"], text), p.name))
            if sc.get("privileged"):
                add("critical", "is privileged")
            uid = sc.get("runAsUser", base.get("runAsUser"))
            if uid == 0 or (uid is None and not sc.get("runAsNonRoot", base.get("runAsNonRoot"))):
                add("warning", "may run as root")
            if sc.get("allowPrivilegeEscalation") is not False:
                add("advisory", "does not block privilege escalation")
            for e in c.get("env") or []:
                if e.get("value") == "<redacted>" and re.search("PASS|TOKEN|SECRET_KEY", e["name"]):
                    add("warning", "has %s as plain text in its spec" % e["name"])
    yield from grouped(rows)
    yield "pass", "security contexts checked on %d pods" % len(i.pods)


@check("security.denied", "Rejected logins and commands", "Repeated rejections can mean a misconfigured client or an intrusion attempt.",
       "Review ACL LOG on the affected pod to see which user and address were rejected.", doc=VK % "acl")
def _(i):
    kinds = ["acl_access_denied_" + k for k in ("auth", "cmd", "key", "channel")]

    def one(p):
        n, hours = sum(p.num(k, 0) for k in kinds), max(p.num("uptime_in_seconds"), 1) / 3600
        try:
            now = [p.delta(k) for k in kinds if k in p.info]
        except NA:
            now = []
        burst = sum(x for x, _ in now)
        if burst > 10:
            yield "warning", "%s: %d rejected in the last %.0f s" % (p.name, burst, now[0][1])
        yield ("warning" if n > 10 and n / hours > 5 else "pass"), "%s: %d rejected since start" % (p.name, n)
    yield from each(i, i.with_key("info"), one)


@check("security.consoles", "Web consoles are not exposed",
       "Valkey Admin has no login of its own; anyone who reaches it can manage the data.",
       "Keep consoles on ClusterIP and use kubectl port-forward or an authenticating proxy.", scope="cluster",
       doc=TANZU % "accessing")
def _(c):
    svcs = [s for s in c.need("services") if re.search("admin|commander", meta(s)["name"])
            and any({p.get("port"), p.get("targetPort")} & {8080, 8081} for p in dig(s, "spec.ports") or [])]
    names = {(meta(s)["namespace"], meta(s)["name"]) for s in svcs}
    for s in svcs:
        t = s["spec"].get("type")
        yield ("critical" if t in ("LoadBalancer", "NodePort") or s["spec"].get("externalIPs") else "pass"), "%s/%s is %s" % (
            meta(s)["namespace"], meta(s)["name"], t)
    if not svcs:
        return
    for g in c.need("ingresses"):
        for r in dig(g, "spec.rules") or []:
            for path in dig(r, "http.paths") or []:
                if (meta(g)["namespace"], dig(path, "backend.service.name")) in names:
                    yield "warning", "ingress %s publishes %s" % (meta(g)["name"], path["backend"]["service"]["name"])


# ---------------------------------------------------------------- configuration

@check("config.maxmemory", "maxmemory is set below the container limit",
       "Valkey grows until Kubernetes kills it, which causes a failover or data loss.", MAXMEM_FIX,
       doc=VK % "lru-cache")
def _(i):
    def one(p):
        m, lim = p.num("maxmemory"), p.limit
        if not m:
            yield "warning", "%s: maxmemory is unlimited%s" % (p.name, "; container limit is " + human(lim) if lim else " and there is no container limit")
        elif lim:
            r = shown(m / lim)
            yield ("critical" if r >= 1 else "warning" if r > T["maxmemory_of_limit_warning"] else "pass"), \
                "%s: maxmemory is %s of the container limit" % (p.name, pct(r))
        else:
            yield "pass", "%s: maxmemory is %s; there is no container limit" % (p.name, human(m))
    yield from each(i, i.with_info(), one)


@check("config.eviction", "Eviction policy fits the data", "The wrong policy either drops data silently or blocks writes when full.",
       "Use allkeys-lru or allkeys-lfu for caches, and noeviction for data you cannot lose.", doc=VK % "lru-cache")
def _(i):
    def one(p):
        pol = p.info.get("maxmemory_policy")
        if pol is None:
            raise NA("policy not available")
        if pol.startswith("volatile") and p.source == "exporter":
            raise NA("key counts need a login")
        dbs = [dict(x.partition("=")[::2] for x in v.split(",")) for k, v in p.info.items() if re.match(r"db\d+$", k)]
        keys, exp = (sum(int(d.get(f, 0)) for d in dbs) for f in ("keys", "expires"))
        if pol.startswith("volatile") and keys > 1000 and exp < keys * 0.1:
            yield "warning", "%s: %s can only evict keys with an expiry, and just %s have one" % (p.name, pol, pct(exp / keys))
        elif p.role == "primary":
            yield "pass", "%s: %s" % (p.name, pol)
    yield from each(i, i.with_info(), one)


@check("config.resources", "CPU and memory are sized explicitly",
       "Without requests and limits, the pod is first to be evicted and can starve its neighbours.",
       "Set resources.instance requests and limits. Give data pods at least 1 CPU; commands run on one thread.", ROLL,
       K8S % "concepts/configuration/manage-resources-containers")
def _(i):
    rows = []
    for p in i.require_pods():
        if not p.container:
            i.missing.append("%s: pod specification not collected" % p.name)
            continue
        r = p.container.get("resources") or {}
        for k in ("requests.memory", "limits.memory", "requests.cpu"):
            if not dig(r, k):
                rows.append(("warning", "no %s" % k, p.name))
        req, lim, cpu = (quantity(dig(r, k)) for k in ("requests.memory", "limits.memory", "limits.cpu"))
        if req and lim and req < lim:
            rows.append(("advisory", "reserves %s but may use %s; the difference is not guaranteed" % (human(req), human(lim)), p.name))
        if cpu and cpu < 1 and p.rec["role"] == "data":
            rows.append(("advisory", "limited to %.2g CPU" % cpu, p.name))
    yield from grouped(rows)
    yield "pass", "%d pods checked" % len(i.pods)


@check("config.deprecated", "No deprecated fields", "Deprecated fields can stop working or be rejected after an operator upgrade.",
       "Move the settings to the replacement fields before the next upgrade.", MAYBE, TANZU % "release-notes")
def _(i):
    hit = False
    for f in FACTS["deprecated_fields"]:
        if i.kind in f["kinds"] and dig(i.spec, f["path"]) is not None:
            hit = True
            yield "warning", "spec.%s: use %s" % (f["path"], f["use"])
    if not hit:
        yield "pass", "none in use"


@check("config.drift", "Running settings match the custom resource",
       "Changes made by hand can disappear at the next restart, or differ after a failover.",
       "Put the setting in the custom resource where a field exists; otherwise apply it to every pod.", MAYBE,
       TANZU % "property-reference-valkey")
def _(i):
    pods = i.with_key("config")
    want = i.cfg("maxClients")
    for p in pods:
        have = p.get("config").get("maxclients")
        if want and have and int(have) != int(want):
            yield "warning", "%s: maxclients is %s, the resource says %s" % (p.name, have, want)
    skip = {"replica-priority", "port", "tls-port"}
    for k in sorted(set().union(*[p.get("config") for p in pods]) - skip):
        vals = {}
        for p in pods:
            vals.setdefault(p.get("config").get(k), []).append(p.name)
        if len(vals) > 1:
            yield "warning", "%s differs: %s" % (k, "; ".join("%s on %s" % (v, ", ".join(n)) for v, n in vals.items()))
    yield "pass", "%d settings compared on %d pods" % (len(set().union(*[p.get("config") for p in pods])), len(pods))


@check("config.debug", "Risky commands are off", "Debug and module commands allow crashes or code execution.",
       "Set enable-debug-command and enable-module-command to no.", ROLL, VK % "security")
def _(i):
    def one(p):
        cfg = p.get("config")
        if "enable-debug-command" not in cfg:
            raise NA("enable-debug-command not reported")
        bad = [k for k in ("enable-debug-command", "enable-module-command", "enable-protected-configs") if cfg.get(k) == "yes"]
        yield ("warning" if bad else "pass"), "%s: %s" % (p.name, ", ".join(bad) or "off")
    yield from each(i, i.with_key("config"), one)


# ---------------------------------------------------------------- performance

@check("performance.memory", "Memory headroom", "Near the limit, Valkey evicts keys, refuses writes or is killed.",
       "Add memory, set expiries, or add shards.", ROLL, VK % "memory-optimization")
def _(i):
    def one(p):
        used, m, lim = p.num("used_memory"), p.num("maxmemory"), p.limit
        caps = [(v, n) for v, n in ((m, "maxmemory"), (lim, "the container limit")) if v]
        if not caps:
            raise NA("neither maxmemory nor a container limit is set")
        cap, name = min(caps)
        yield level(used / cap, T["memory_warning"], T["memory_critical"]), "%s: %s used, %s of %s" % (p.name, human(used), pct(used / cap), name)
    yield from each(i, i.with_info(), one)


@check("performance.fragmentation", "Memory fragmentation", "Memory is held but not usable for data.",
       "Enable activedefrag, or restart pods one at a time, replicas first.", doc=VK % "memory-optimization")
def _(i):
    def one(p):
        used, r = p.num("used_memory"), p.num("mem_fragmentation_ratio")
        if used < T["fragmentation_min_bytes"]:
            yield "pass", "%s: dataset too small for the ratio to matter" % p.name
        else:
            yield ("warning" if r > T["fragmentation_warning"] or r < 1 else "pass"), "%s: ratio %.2f" % (p.name, r)
    yield from each(i, i.with_info(), one)


@check("performance.hits", "Cache hit rate", "Misses send traffic to the slower system behind the cache.",
       "Review expiries, key names and memory size. Ignore this if the workload is not a cache.", doc=VK % "lru-cache")
def _(i):
    def one(p):
        h, m = p.num("keyspace_hits"), p.num("keyspace_misses")
        if h + m < T["hit_rate_min_lookups"]:
            yield "pass", "%s: too few lookups to judge" % p.name
        else:
            yield ("advisory" if h / (h + m) < T["hit_rate_warning"] else "pass"), "%s: %s since start" % (p.name, pct(h / (h + m)))
    yield from each(i, i.with_info(), one)


@check("performance.evictions", "Keys are not being evicted", "Data is dropped early because memory is full.",
       "Expected for a full cache. Otherwise add memory or expiries.", doc=VK % "lru-cache")
def _(i):
    def one(p):
        n = p.num("evicted_keys")
        try:
            r = p.rate("evicted_keys")
        except NA:
            yield ("advisory" if n else "pass"), "%s: %d evicted since start" % (p.name, n)
            return
        yield ("warning" if r else "advisory" if n else "pass"), "%s: %d evicted since start, %.1f/s now" % (p.name, n, r)
    yield from each(i, i.with_info(), one)


@check("performance.clients", "Client connections", "At the limit, new clients are refused.",
       "Find connection leaks, use pooling, then raise maxClients.", ROLL, VK % "clients")
def _(i):
    def one(p):
        r, refused = p.num("connected_clients") / max(p.num("maxclients"), 1), p.num("rejected_connections")
        yield level(r, T["clients_warning"], 0.95), "%s: %d clients, %s of the limit" % (p.name, p.num("connected_clients"), pct(r))
        try:
            n, more = p.rate("total_connections_received"), p.delta("rejected_connections")[0]
        except NA:
            n = more = 0
        if more:
            yield "critical", "%s is refusing connections now: %d during this check" % (p.name, more)
        elif refused:
            yield "warning", "%s refused %d connections since start" % (p.name, refused)
        if n > T["new_connections_per_second_warning"]:
            yield "warning", "%s: %.0f new connections/s suggests missing pooling" % (p.name, n)
    yield from each(i, i.with_info(), one)


@check("performance.commands", "No expensive commands", "Valkey runs one command at a time, so one slow command delays every client.",
       "Replace KEYS with SCAN, and read large collections in pieces.", doc=VK % "latency")
def _(i):
    def one(p):
        st, untimed = p.stat("cmdstat_"), False
        for c, d in st.items():
            base, calls = c.split("|")[0], d.get("calls", 0)
            if not calls:
                continue  # only rejected or failed
            if base in FACTS["always_bad_commands"]:
                yield "warning", "%s: %s ran %d times" % (p.name, c.upper(), calls)
            elif base in FACTS["slow_commands"]:
                untimed |= "usec_per_call" not in d
                if d.get("usec_per_call", 0) > 1000:
                    yield "warning", "%s: %s averages %.1f ms" % (p.name, c.upper(), d["usec_per_call"] / 1000)
        if untimed or not st:
            raise NA("command timings not available" if st else "command statistics not available")
        yield "pass", "%s: %d command types seen" % (p.name, len(st))
    yield from each(i, i.with_info(), one)


@check("performance.latency", "Command latency", "Clients wait longer and may time out.",
       "Look at the slow log, CPU throttling and fork times on this pod.", doc=VK % "latency")
def _(i):
    def one(p):
        calls = p.stat("cmdstat_")
        slow = [(d.get("p99", 0) / 1000, c) for c, d in p.stat("latency_percentiles_usec_").items()
                if calls.get(c, {}).get("calls", 0) >= T["p99_min_calls"]]
        ms, c = max(slow, default=(0, ""))
        yield ("warning" if ms > T["p99_ms_warning"] else "pass"), ("%s: slowest p99 is %s at %.2f ms" % (p.name, c.upper(), ms)
                                                                    if c else "%s: too little traffic to judge" % p.name)
        if p.get("latency") is None:
            raise NA("latency history: " + p.why("latency"))
        for e in p.get("latency"):
            if len(e) >= 4 and e[3] >= 100:
                yield "advisory", "%s: %s event peaked at %d ms" % (p.name, e[0], e[3])
    yield from each(i, i.with_key("info"), one)


@check("performance.slowlog", "Slow log", "These commands blocked every other client while they ran.",
       "Review the commands with the application team.", doc=VK % "latency")
def _(i):
    def one(p):
        e = [x for x in p.get("slowlog") if x["usec"] >= 10000]
        top = {}
        for x in e:
            top[x["command"]] = max(top.get(x["command"], 0), x["usec"])
        yield ("warning" if e else "pass"), "%s: %s" % (p.name, ", ".join("%s up to %.0f ms" % (c, u / 1000)
               for c, u in sorted(top.items(), key=lambda t: -t[1])[:4]) or "nothing over 10 ms")
        cfg = p.get("config") or {}
        limit = cfg.get("commandlog-execution-slower-than", cfg.get("slowlog-log-slower-than"))
        if limit is None:
            raise NA("slow log settings not available")
        limit = -1 if cfg.get("slowlog-max-len") == "0" else int(limit)
        if limit < 0 or limit > 10000:
            raise NA("the slow log is off" if limit < 0 else "the slow log only records commands over %d ms" % (limit / 1000))
    yield from each(i, i.with_key("slowlog"), one)


@check("performance.fork", "Fork time for saves", "Valkey stops serving while it forks for a save or full sync.",
       "Keep instances smaller, or add shards.", doc=VK % "latency")
def _(i):
    def one(p):
        ms = p.num("latest_fork_usec") / 1000
        yield ("warning" if ms > T["fork_ms_warning"] else "pass"), "%s: %.1f ms" % (p.name, ms)
    yield from each(i, i.with_info(), one)


@check("performance.cpu", "Main thread has spare CPU", "The main thread is the ceiling for throughput; more cores do not help.",
       "Reduce expensive commands, read from replicas, or add shards.", doc=VK % "latency")
def _(i):
    def one(p):
        r = p.rate("used_cpu_sys_main_thread") + p.rate("used_cpu_user_main_thread")
        yield level(r, T["main_thread_warning"], 0.95), "%s: main thread %s busy, %.0f commands/s" % (
            p.name, pct(r), p.rate("total_commands_processed"))
    yield from each(i, i.with_key("info"), one)


# ---------------------------------------------------------------- kubernetes

@check("kubernetes.restarts", "Containers are stable", "Restarts interrupt clients and can lose recent writes.",
       "Read the previous container log. For OOMKilled, raise the memory limit and set maxmemory.", ROLL,
       TANZU % "troubleshooting")
def _(i):
    for p in i.require_pods():
        if not p.statuses():
            i.missing.append("%s: no container status" % p.name)
        for s in p.statuses():
            term = dig(s, "lastState.terminated") or {}
            if term.get("reason") == "OOMKilled":
                end = when(term.get("finishedAt"))
                days = (i.c.now - end).days if end else 0
                yield ("critical" if days < 7 else "warning"), "%s/%s was killed for running out of memory%s" % (
                    p.name, s["name"], " %d days ago" % days if end else "")
            elif s.get("restartCount", 0) >= T["restarts_warning"]:
                yield "warning", "%s/%s restarted %d times (%s)" % (p.name, s["name"], s["restartCount"], term.get("reason", "unknown"))
    yield "pass", "%d restarts in total" % sum(s.get("restartCount", 0) for p in i.pods for s in p.statuses())


def kubelet_gap(p, otherwise):
    """Why the kubelet gave no data for this pod."""
    errors = p.kubelet.get(p.node, {}).get("errors")
    return "%s: %s" % (p.name, "kubelet not readable: " + errors[0][-100:] if errors else otherwise)


@check("kubernetes.throttling", "CPU is not throttled", "Kubernetes pauses Valkey, which shows up as random latency and false failovers.",
       "Raise or remove the CPU limit on the affected container.", ROLL,
       K8S % "concepts/configuration/manage-resources-containers")
def _(i):
    vals = {}
    for k in i.c.raw["kubelet"].values():
        for l in k["throttling"]:
            m = re.match(r"container_cpu_cfs_(throttled_periods|periods)_total\{(.*)\} (\S+)", l)
            if m:
                d = dict(re.findall(r'(\w+)="([^"]*)"', m[2]))
                vals.setdefault((d.get("namespace"), d.get("pod"), d.get("container")), {})[m[1]] = float(m[3])
    for p in i.require_pods():
        v = vals.get((p.ns, p.name, p.rec["container"]))
        if v and v.get("periods"):
            r = v.get("throttled_periods", 0) / v["periods"]
            yield level(r, T["throttled_warning"], T["throttled_critical"]), "%s: throttled in %s of periods" % (p.name, pct(r))
        elif quantity(dig(p.container, "resources.limits.cpu")):
            i.missing.append(kubelet_gap(p, "no throttling data yet"))
        else:
            yield "pass", "%s has no CPU limit" % p.name


@check("kubernetes.usage", "Container memory", "Close to its limit, the container is killed without warning.",
       "Raise the memory limit or lower maxmemory.", ROLL, K8S % "tasks/configure-pod-container/assign-memory-resource")
def _(i):
    pods = i.require_pods()
    m = {(meta(x)["namespace"], meta(x)["name"]): x for x in i.c.need("pod_metrics")}

    def one(p):
        u = next((c["usage"] for c in m.get((p.ns, p.name), {}).get("containers", []) if c["name"] == p.rec["container"]), None)
        if u is None or not p.limit:
            raise NA("no metrics yet" if u is None else "no memory limit to compare with")
        r = quantity(u["memory"]) / p.limit
        yield level(r, T["memory_warning"], T["memory_critical"]), "%s: %s of its memory limit" % (p.name, pct(r))
    yield from each(i, pods, one)


@check("kubernetes.volumes", "Volume space", "A full volume stops saves, and Valkey then refuses writes.",
       "Expand the volume if the storage class allows it, or reduce the dataset.", MAYBE,
       K8S % "concepts/storage/persistent-volumes")
def _(i):
    if not i.cfg("persistence"):
        return
    v = {(x["pod"]["namespace"], x["pod"]["name"]): [y for y in x["volumes"] if y.get("pvcRef")]
         for k in i.c.raw["kubelet"].values() for x in k["volumes"]}
    i.require_pods()
    for p in i.data:
        vs = [y for y in v.get((p.ns, p.name)) or [] if "usedBytes" in y and y.get("capacityBytes")]
        if not vs:
            i.missing.append(kubelet_gap(p, "this storage driver reports no usage"))
        for y in vs:
            r = y["usedBytes"] / y["capacityBytes"]
            yield level(r, T["volume_warning"], T["volume_critical"]), "%s: %s of %s used" % (p.name, pct(r), human(y["capacityBytes"]))


@check("kubernetes.events", "No recent warning events", "Kubernetes is reporting problems with these pods.",
       "Describe the pods named here.", doc=TANZU % "troubleshooting")
def _(i):
    names, n = {p.name for p in i.require_pods()}, {}
    for e in i.c.need("events"):
        o = e.get("involvedObject", {})
        if e.get("type") == "Warning" and o.get("name") in names and o.get("namespace") == i.ns:
            k = (e.get("reason"), o["name"])
            n[k] = n.get(k, 0) + (e.get("count") or 1)
    serious = ("FailedScheduling", "FailedMount", "FailedAttachVolume", "BackOff", "Evicted", "Failed")
    for (r, o), c in sorted(n.items(), key=lambda t: (t[0][0] not in serious, -t[1]))[:6]:
        yield ("warning" if r in serious else "advisory"), "%s: %s x%d" % (o, r, c)
    if not n:
        yield "pass", "none"


@check("kubernetes.nodes", "Nodes hosting Valkey are healthy", "An unhealthy node evicts or slows the pods on it.",
       "Move load off the node or replace it.", scope="cluster", doc=K8S % "concepts/architecture/nodes")
def _(c):
    c.need("nodes", "pods")
    if not c.valkey_nodes:
        if c.instances:
            raise NA("no Valkey pods found")
        return
    try:
        use = {meta(m)["name"]: m["usage"] for m in c.need("node_metrics")}
    except NA:
        use = {}
    for n in c.valkey_nodes:
        o = c.nodes.get(n)
        if not o:
            c.missing.append("%s: node not readable" % n)
            continue
        for x in dig(o, "status.conditions") or []:
            good = {"Ready": "True", "MemoryPressure": "False", "DiskPressure": "False", "PIDPressure": "False",
                    "NetworkUnavailable": "False"}.get(x["type"])
            if good and x["status"] != good:
                yield "critical", "%s: %s is %s" % (n, x["type"], x["status"])
        if dig(o, "spec.unschedulable"):
            yield "warning", "%s is cordoned" % n
        if n not in use:
            c.missing.append("%s: usage needs metrics-server" % n)
            continue
        for k in ("cpu", "memory"):
            r = quantity(use[n][k]) / quantity(o["status"]["allocatable"][k])
            yield level(r, T["node_warning"], 0.95), "%s: %s %s used" % (n, k, pct(r))


def tolerates(pod, taint):
    for t in dig(pod.obj, "spec.tolerations") or []:
        if t.get("effect") in (None, "", taint.get("effect")) and (
                (not t.get("key") and t.get("operator") == "Exists") or (t.get("key") == taint["key"] and (
                    t.get("operator") == "Exists" or t.get("value", "") == taint.get("value", "")))):
            return True
    return False


@check("kubernetes.capacity", "Room to replace a lost node", "Pods from a failed node stay Pending, so redundancy is not restored.",
       "Add a node, or lower requests. Note that the persistence sidecar requests 1 CPU and 1 GiB by default.",
       scope="cluster", doc=K8S % "concepts/scheduling-eviction")
def _(c):
    c.need("nodes")

    def usable(pods):
        return sum(all(t.get("effect") not in ("NoSchedule", "NoExecute") or (pods and all(tolerates(p, t) for p in pods))
                       for t in dig(o, "spec.taints") or []) for o in c.nodes.values())
    # Judge the instance with the fewest nodes, among those that need several copies.
    n, who = min([(usable(i.pods), " for " + i.name) for i in c.instances if i.kind in ("ValkeySentinel", "ValkeyCluster")],
                 default=(usable([]), ""))
    if n < 3:
        yield "warning", "only %d nodes can run pods%s; three copies cannot be kept apart" % (n, who)
    else:
        yield "pass" if n > 3 else "advisory", "%d nodes can run pods%s%s" % (
            n, who, "" if n > 3 else "; losing one leaves no separate node for a third copy")


# ---------------------------------------------------------------- operator

@check("operator.running", "Operator is healthy", "Failed pods, backups and configuration changes are not handled.",
       "Check the operator deployment, its events and its log.", scope="cluster", doc=TANZU % "troubleshooting")
def _(c):
    c.need("pods")
    if not c.operator_pods:
        raise NA("no operator pod found")
    for p in c.operator_pods:
        n = meta(p)["name"]
        if not dig(p, "status.containerStatuses"):
            yield "critical", "%s has not started (%s)" % (n, dig(p, "status.phase"))
        for s in dig(p, "status.containerStatuses") or []:
            yield ("pass" if s.get("ready") else "critical"), "%s %s" % (n, "ready" if s.get("ready") else "not ready")
            if s.get("restartCount", 0) >= T["restarts_warning"]:
                yield "warning", "%s restarted %d times" % (n, s["restartCount"])


@check("operator.errors", "Operator log is clean", "The operator is retrying something it cannot complete.",
       "Look up the message in the troubleshooting guide, or open a Broadcom support case.", scope="cluster",
       doc=TANZU % "troubleshooting")
def _(c):
    if not c.raw.get("operator"):
        raise NA("no operator log was collected")
    for o in c.raw["operator"]:
        if o["error"]:
            c.missing.append("%s: operator log not readable: %s" % (o["pod"], o["error"][-100:]))
            continue
        for t in o["top"][:5]:
            yield ("warning" if t["count"] >= 10 else "advisory"), "%dx %s: %s %s" % (t["count"], t["controller"] or "operator", t["msg"], t["error"])
        if not o["count"]:
            yield "pass", "no errors in the last 24 hours (up to 5,000 lines read)"


@check("operator.webhooks", "Admission webhooks and certificates", "With a broken webhook, no Valkey resource can be created or changed.",
       "Check the operator's certificate and cert-manager.", scope="cluster", doc=TANZU % "install-operator")
def _(c):
    hooks = [w for k in ("validatingwebhooks", "mutatingwebhooks") for w in c.need(k) if "valkey" in str(w.get("webhooks"))]
    if not hooks:
        c.missing.append("no Valkey admission webhook was found")
    for w in hooks:
        bare = [h["name"] for h in w["webhooks"] if not dig(h, "clientConfig.caBundle")]
        yield ("critical" if bare else "pass"), "%s: %s" % (meta(w)["name"], "no CA for %s" % ", ".join(bare) if bare else "CA present")
    ns = {meta(p)["namespace"] for p in c.operator_pods}
    for x in c.need("certificates"):
        if meta(x)["namespace"] in ns:
            end, renew = when(dig(x, "status.notAfter")), when(dig(x, "status.renewalTime"))
            ready = any(k["type"] == "Ready" and k["status"] == "True" for k in dig(x, "status.conditions") or [])
            d = (end - c.now).days if end else -1
            late = renew and (c.now - renew).total_seconds() > 86400
            yield ("critical" if not ready or d < T["certificate_days_critical"] else "warning" if late else "pass"), \
                "certificate %s: %s, %d days left%s" % (meta(x)["name"], "ready" if ready else "not ready", d,
                                                        ", and its renewal is overdue" if late else "")


@check("operator.images", "Companion images match the image set", "Some pods run an older exporter or backup image than intended.",
       "Restart the affected pods in a maintenance window.", ROLL, scope="cluster", doc=TANZU % "property-reference-valkey")
def _(c):
    want, n = {}, 0
    for s in c.cr("ValkeyImageSet"):
        want.update({v.rsplit(":", 1)[0]: v for v in s.get("spec", {}).values() if isinstance(v, str)})
    if not want:
        raise NA("no ValkeyImageSet found")
    for i in c.instances:
        if not i.pods:
            c.missing.append("%s: %s" % (i.name, i.unmapped() or "no pods found"))
        for p in i.pods:
            for x in dig(p.obj, "spec.containers") or []:
                w = want.get(x["image"].rsplit(":", 1)[0])
                n += bool(w)
                if w and w != x["image"]:
                    yield "warning", "%s/%s runs %s, expected %s" % (p.name, x["name"], x["image"].rsplit(":")[-1], w.rsplit(":")[-1])
    if not n:
        raise NA("no running container uses an image named in ValkeyImageSet")
    yield "pass", "%d containers compared" % n


# ---------------------------------------------------------------- upgrade readiness

def ver(s):
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", str(s))
    return tuple(int(x) for x in m.groups()) if m else None


def supported(c):
    v = sorted({ver(dig(x, "spec.version")) for x in c.cr("ValkeyVersion")} - {None})
    if not v:
        raise NA("no ValkeyVersion objects readable")
    return v


@check("upgrade.version", "Valkey version is current", "Newer patch releases contain security and stability fixes.",
       "Plan a ValkeyVersionUpgrade. The instance is unavailable while it runs, so take a backup first.",
       "Downtime", TANZU % "version-upgrade")
def _(i):
    vs, want = supported(i.c), ver(dig(i.spec, "valkeyVersion.name"))
    if not want:
        yield "warning", "no version is pinned in the custom resource"
    i.require_pods()
    run = set()
    for p in i.data:
        tag = re.search(r"valkey-(\d+\.\d+\.\d+)", p.container.get("image", ""))
        v = ver((p.info or {}).get("valkey_version")) or ver(tag and tag[1])
        if v:
            run.add(v)
        else:
            i.missing.append("%s: running version unknown" % p.name)
    for v in sorted(run):
        s = "%d.%d.%d" % v
        newer = [x for x in vs if x[:2] == v[:2] and x > v]
        if v not in vs:
            yield "critical", "%s is not in this operator's supported list" % s
        elif newer:
            yield "warning", "%s runs; %d.%d.%d is available" % ((s,) + newer[-1])
        else:
            yield "pass", "%s is the newest %d.%d release this operator offers" % ((s,) + v[:2])
        if want and v != want:
            yield "warning", "pods run %s but the resource asks for %d.%d.%d" % ((s,) + want)
    if len(run) > 1:
        yield "warning", "pods run different versions"


@check("upgrade.ready", "Ready for a version upgrade", "An upgrade started now could fail or lose data.",
       "Fix these first, then upgrade in a maintenance window.", doc=TANZU % "version-upgrade")
def _(i):
    if not i.cfg("persistence"):
        yield "warning", "persistence is off, and upgrades require it"
    bs = backups_of(i)
    if not any(b[0] for b in bs) and any(b[0] is None for b in bs):
        i.missing.append("the newest backup could not be verified")
    elif not any(b[0] for b in bs):
        yield "warning", "there is no usable backup to fall back on"
    if dig(i.cr, "status.state") != "Running":
        yield "warning", "the instance is not Running"
    ups = [u for u in i.c.cr("ValkeyVersionUpgrade") if meta(u)["namespace"] == i.ns and dig(u, "spec.valkeyInstance.name") == i.name]
    done = [finished(u) for u in ups if dig(u, "status.state") == "Succeeded" and finished(u)]
    for u in ups:
        if dig(u, "status.state") == "Failed" and not any(finished(u) and t > finished(u) for t in done):
            yield "critical", "upgrade %s failed" % meta(u)["name"]
    yield "pass", "no other blockers found"


@check("upgrade.operator", "Operator version", "This tool's version-specific advice may not fit this release.",
       "Treat version-specific advice with care, and check the release notes.", scope="cluster", doc=TANZU % "release-notes")
def _(c):
    c.need("pods")
    vs = {ver(x["image"].rsplit(":", 1)[-1]) for p in c.operator_pods for x in dig(p, "spec.containers", [])
          if "valkey-operator" in x["image"]} - {None}
    if not vs:
        raise NA("operator version not found")
    for v in vs:
        s = "%d.%d.%d" % v
        ok = s in FACTS["validated_operator_versions"]
        yield ("pass" if ok else "advisory"), "operator %s%s" % (s, "" if ok else " has not been validated with this tool")


@check("upgrade.fields", "The operator has the fields these checks read",
       "Checks that read a missing field cannot be judged, and are listed as not assessed.",
       "Use a version of this tool that supports this operator, or follow docs/new-operator-version.md.",
       scope="cluster", doc=TANZU % "release-notes")
def _(c):
    if not c.fields:
        raise NA("the operator's fields could not be read%s" % (": " + c.errors["fields"][-120:] if "fields" in c.errors else ""))
    n = 0
    for kind, paths in FACTS["fields"].items():
        if c.kinds and kind not in c.kinds:
            yield "warning", "resource type %s does not exist" % kind
            continue
        for p in paths:
            has = c.has_field(kind, p)
            n += bool(has)
            if has is None:
                c.missing.append("%s: fields unknown" % kind)
            elif not has:
                yield "warning", "%s.%s does not exist" % (kind, p)
    if n:
        yield "pass", "%d fields found" % n


# ---------------------------------------------------------------- observability

@check("observability.exporter", "Metrics are exported", "Problems are found by users instead of alerts.",
       "Enable valkeyExporter (under valkeyReplicationConfig for Sentinel).", ROLL, TANZU % "monitoring")
def _(i):
    i.require_pods()
    on = [p for p in i.data if any(q.get("containerPort") == 9121 for c in dig(p.obj, "spec.containers", []) for q in c.get("ports", []))]
    yield ("pass" if on and len(on) == len(i.data) else "warning"), "exporter on %d of %d data pods" % (len(on), len(i.data))


@check("observability.scraped", "Prometheus collects the metrics", "Metrics exist but nobody records them.",
       "Create a PodMonitor for the port named metrics.", doc=TANZU % "monitoring")
def _(i):
    i.require_pods()
    on = [p for p in i.data if any(q.get("containerPort") == 9121 for c in dig(p.obj, "spec.containers", []) for q in c.get("ports", []))]
    if not on:
        return
    pm, sm = i.c.need("podmonitors", "servicemonitors")
    svc = [s for s in i.c.need("services") if meta(s)["namespace"] == i.ns]
    def ns_ok(m):
        s = dig(m, "spec.namespaceSelector") or {}
        return s.get("any") or i.ns in s.get("matchNames", [meta(m)["namespace"]])
    hit = [meta(m)["name"] for m in pm if ns_ok(m) and any(selects(dig(m, "spec.selector") or {}, p.labels) for p in on)]
    hit += [meta(m)["name"] for m in sm if ns_ok(m) and any(
        selects(dig(m, "spec.selector") or {}, meta(s).get("labels") or {}) and dig(s, "spec.selector") and any(
            selects({"matchLabels": s["spec"]["selector"]}, p.labels) for p in on) for s in svc)]
    yield ("pass" if hit else "warning"), "matched by %s" % ", ".join(hit) if hit else "no PodMonitor or ServiceMonitor matches"


@check("observability.alerts", "Alerts exist for Valkey", "Nobody is told when a primary is down or a save fails.",
       "Add alert rules for availability, replication, memory, saves and backups.", scope="cluster", doc=TANZU % "monitoring")
def _(c):
    n = sum(1 for r in c.need("prometheusrules") for g in dig(r, "spec.groups") or [] for x in g.get("rules", [])
            if x.get("alert") and re.search(r"\b(redis|valkey)_", str(x.get("expr"))))
    yield ("pass" if n >= 5 else "warning"), "%d alert rules use Valkey metrics" % n


@check("observability.latency", "Latency monitoring is on", "Past latency spikes cannot be explained afterwards.",
       "Set latency-monitor-threshold to 100. The CRDs have no field for it as of 3.6.1.", doc=VK % "latency-monitor")
def _(i):
    def one(p):
        v = p.get("config").get("latency-monitor-threshold")
        if v is None:
            raise NA("latency-monitor-threshold not reported")
        yield ("advisory" if v == "0" else "pass"), "%s: %s" % (p.name, "off" if v == "0" else "on")
    yield from each(i, i.with_key("config"), one)


# ---------------------------------------------------------------- capacity

def slope(points):
    """Least-squares growth per second."""
    n = len(points)
    mx, my = sum(x for x, _ in points) / n, sum(y for _, y in points) / n
    d = sum((x - mx) ** 2 for x, _ in points)
    return sum((x - mx) * (y - my) for x, y in points) / d if d else 0


def forecast(i, key, label, limits):
    h = i.c.raw.get("history")
    if not h:
        raise NA("needs Prometheus history (--prometheus NAMESPACE/SERVICE:PORT)")
    if "error" in h[key]:
        raise NA("Prometheus: " + h[key]["error"][-100:])
    if not limits:
        raise NA("no limit is known to compare with")
    seen = set()
    for s in h[key]["data"]:
        n = s["metric"].get(label)
        if s["metric"].get("namespace") != i.ns or n not in limits or len(s["values"]) < 24:
            continue
        seen.add(n)
        pts = [(float(t), float(v)) for t, v in s["values"]]
        g, last = slope(pts), pts[-1][1]
        days = (limits[n] - last) / g / 86400 if g > 0 else float("inf")
        days = round(max(days, 0)) if days < 365 else days  # judge the number the report shows
        st = "critical" if days <= T["forecast_days_critical"] else "warning" if days <= T["forecast_days_warning"] else "pass"
        yield st, "%s: %s" % (n, "full in about %d days at the current rate" % days if days < 365 else "no meaningful growth")
    if not seen:
        raise NA("less than 24 hours of Prometheus history")
    i.missing += ["%s: less than 24 hours of history" % n for n in sorted(set(limits) - seen)]


@check("capacity.memory", "Memory forecast", "At the current growth rate, memory runs out.",
       "Plan more memory or shards before that date.", ROLL, VK % "memory-optimization")
def _(i):
    i.require_pods()
    lim = {p.name: min([v for v in (p.num("maxmemory", 0), p.limit) if v], default=None) for p in i.data}
    i.missing += ["%s: no memory limit" % n for n, v in lim.items() if not v]
    yield from forecast(i, "memory", "pod", {k: v for k, v in lim.items() if v})


@check("capacity.volume", "Volume forecast", "At the current growth rate, the volume fills up.",
       "Expand the volume before that date.", MAYBE, K8S % "concepts/storage/persistent-volumes")
def _(i):
    if not i.cfg("persistence"):
        return
    i.require_pods()
    claims = {dig(v, "persistentVolumeClaim.claimName") for p in i.data for v in dig(p.obj, "spec.volumes", [])} - {None}
    lim = {meta(c)["name"]: quantity(dig(c, "status.capacity.storage")) for c in i.c.need("pvcs")
           if meta(c)["namespace"] == i.ns and meta(c)["name"] in claims}
    i.missing += ["%s: size unknown" % n for n in sorted(claims) if not lim.get(n)]
    yield from forecast(i, "volume", "persistentvolumeclaim", {k: v for k, v in lim.items() if v})


# Shown instead of the check title when something is wrong.
PROBLEMS = {
    "ha.state": "Instance is not running normally", "ha.pods": "Pods are missing or not ready",
    "ha.failover": "No automatic failover", "ha.primary": "Wrong number of primaries",
    "ha.replicas": "Too few healthy replicas", "ha.lag": "Replicas are falling behind",
    "ha.backlog": "Replication backlog is too small", "ha.quorum": "Sentinels cannot authorize a failover",
    "ha.sentinel_view": "Sentinels do not agree on the primary", "ha.sentinel_config": "Sentinel settings need attention",
    "ha.spread": "Copies share a node or zone", "ha.placement_rule": "Nothing forces copies onto different nodes",
    "ha.pdb": "Disruption budgets are missing or wrong", "ha.slots": "Hash slots are not fully served",
    "ha.shards": "Shards have no safe replica", "ha.balance": "Load is uneven across shards",
    "backup.persistence": "Persistence is off or at risk", "backup.saves": "Saves to disk are failing",
    "backup.schedule": "No working backup schedule", "backup.recent": "No recent usable backup",
    "backup.fresh": "Backups may miss recent writes", "backup.location": "Backups are not stored safely",
    "backup.restore": "Restore has not been proven", "backup.dr": "No disaster recovery copy",
    "security.auth": "Commands are accepted without a password", "security.users": "Users have too much access",
    "security.tls": "Traffic is not encrypted, or the certificate is expiring",
    "security.network": "Any pod can connect", "security.exposure": "Exposed outside the cluster",
    "security.pod": "Pods have more privilege than needed", "security.denied": "Many rejected logins or commands",
    "security.consoles": "Web consoles are exposed", "config.maxmemory": "maxmemory is missing or too high",
    "config.eviction": "Eviction policy does not fit the data", "config.resources": "CPU or memory sizing needs attention",
    "config.deprecated": "Deprecated fields are in use", "config.drift": "Settings differ between pods or from the resource",
    "config.debug": "Risky commands are enabled", "performance.memory": "Memory is running out",
    "performance.fragmentation": "Memory is fragmented", "performance.hits": "Low cache hit rate",
    "performance.evictions": "Keys are being evicted", "performance.clients": "Client connections are near the limit",
    "performance.commands": "Expensive commands are in use", "performance.latency": "Commands are slow",
    "performance.slowlog": "Slow commands were logged", "performance.fork": "Forks pause the server for too long",
    "performance.cpu": "Main thread is saturated", "kubernetes.restarts": "Containers have restarted",
    "kubernetes.throttling": "CPU is being throttled", "kubernetes.usage": "Container is close to its memory limit",
    "kubernetes.volumes": "Volume is filling up", "kubernetes.events": "Recent warning events",
    "kubernetes.nodes": "Nodes hosting Valkey need attention", "kubernetes.capacity": "Little room to replace a lost node",
    "operator.running": "Operator is unhealthy", "operator.errors": "Operator is logging errors",
    "operator.webhooks": "Webhook or certificate problem", "operator.images": "Companion images are out of date",
    "upgrade.version": "Valkey version is behind", "upgrade.ready": "Not ready for a version upgrade",
    "upgrade.operator": "Operator version not validated", "upgrade.fields": "Operator fields were renamed or removed",
    "observability.exporter": "Metrics are not exported",
    "observability.scraped": "Metrics are not collected", "observability.alerts": "Alerts are missing",
    "observability.latency": "Latency monitoring is off", "capacity.memory": "Memory will run out",
    "capacity.volume": "Volume will fill up",
}
for _c in CHECKS:
    _c["problem"] = PROBLEMS[_c["id"]]
