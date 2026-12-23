"""snapshot (dict) -> analysis (dict). Pure: no cluster access, no clock."""
from . import __version__
from .checks import AREAS, CHECKS
from .model import NA, Cluster, dig, known

RANK = {"critical": 0, "warning": 1, "advisory": 2, "not_assessed": 3, "pass": 4}


def run_check(c, target):
    """Worst row wins. A pass with missing data becomes 'not assessed'."""
    rows, note = [], None
    target.missing = []
    try:
        for r in c["fn"](target):
            rows.append(r)
    except NA as e:
        note = str(e)
    except Exception as e:  # one unexpected field must not cost the whole report
        note = "this check failed to run: %s: %s" % (type(e).__name__, e)
    if not note and target.missing:
        note = "; ".join(dict.fromkeys(target.missing))
    if not rows and not note:
        return None
    status = min((r[0] for r in rows), key=RANK.get, default="not_assessed")
    if note and RANK[status] > RANK["not_assessed"]:
        status = "not_assessed"
    rows.sort(key=lambda r: RANK[r[0]])
    out = {k: c[k] for k in ("id", "area", "title", "problem", "impact", "fix", "restart", "doc")}
    out.update(status=status, evidence=[{"status": r[0], "text": r[1]} for r in rows], note=note)
    return out


def node_loss(c):
    """What happens to each instance if one node disappears right now."""
    out = []
    for node in c.valkey_nodes:
        row = {"node": node, "zone": c.zone(node), "effects": [],
               "operator": any(dig(p, "spec.nodeName") == node for p in c.operator_pods)}
        for i in c.instances:
            if not i.pods:
                row["effects"].append({"instance": i.key, "outcome": "unknown", "text": i.unmapped() or "no pods found"})
                continue
            lost = [p for p in i.pods if p.node == node]
            if not lost:
                row["effects"].append({"instance": i.key, "outcome": "none", "text": "Not affected"})
                continue
            i.missing = []
            try:
                o, t = effect(i, node)
            except NA as e:
                o, t = "unknown", str(e)
            except Exception as e:  # one odd value must not cost the whole report
                o, t = "unknown", "could not be simulated (%s)" % type(e).__name__
            row["effects"].append({"instance": i.key, "outcome": o, "text": t, "pods": [p.name for p in lost]})
        out.append(row)
    return out


def effect(i, node):
    """Only healthy survivors count: a pod that is down now cannot take over."""
    stays = lambda p: p.node != node and p.ready
    gone = lambda p: p.node == node
    if i.kind == "Valkey":
        return "outage", "Down until the pod restarts on another node"
    if i.kind == "ValkeyCluster":
        sh = i.shards()
        if not sh or any(s[0] is None for s in sh):
            raise NA("a shard's primary could not be matched to a pod")
        prim = [s for s in sh if gone(s[0])]
        dead = [s for s in prim if not any(stays(r) for r in s[2])]
        if sum(stays(s[0]) for s in sh) <= len(sh) // 2:
            return "outage", "%d of %d primaries lost or down: no majority, so no failover" % (
                len(sh) - sum(stays(s[0]) for s in sh), len(sh))
        if any(s[3] for s in dead):
            raise NA("a replica could not be matched to a pod")
        if dead:
            return "outage", "%.0f%% of the keys go offline: %s has no surviving healthy copy" % (
                100 * sum(s[1] for s in dead) / 16384, ", ".join(s[0].name for s in dead))
        return ("failover", "A replica takes over the lost shard") if prim else ("degraded", "A replica is lost; no interruption")
    prim = i.primaries()
    if not prim:
        raise NA("the current primary is unknown")
    lost_primary = any(gone(p) for p in prim)
    if i.kind == "ValkeyReplication":
        return ("outage", "Writes stop until someone promotes a replica") if lost_primary else ("degraded", "A replica is lost; writes continue")
    reps = [p for p in i.data if stays(p) and p.linked]
    # A Sentinel needs the votes of a majority of all Sentinels, including those that are down.
    total, left = max(dig(i.spec, "clusterSize") or 0, len(i.sentinels)), sum(stays(s) for s in i.sentinels)
    can = left > total / 2 and left >= int(dig(i.spec, "valkeySentinelConfig.quorum") or 2)
    if lost_primary:
        if can and reps:
            ms = int(dig(i.spec, "valkeySentinelConfig.downAfterMilliseconds") or 30000)
            return "failover", "Sentinel promotes a replica after about %.0f s" % (ms / 1000)
        if can and any(stays(p) and p.role is None for p in i.data):
            raise NA("the role of a surviving pod is unknown")
        return "outage", "The primary is lost and %s" % (
            "no healthy replica survives" if can else "only %d of %d Sentinels would be up, too few to fail over" % (left, total))
    if can and reps:
        return "degraded", "Redundancy is reduced; writes continue"
    return "exposed", "Writes continue, but failover is no longer possible"


def analyze(snap, previous=None):
    results, clusters = [], []
    for raw in snap["clusters"]:
        if "unreachable" in raw:
            clusters.append({"name": raw["name"], "unreachable": raw["unreachable"]})
            continue
        c = Cluster(raw, snap["collected_at"])
        c.missing = []
        for i in c.instances:
            twins = sum((x.ns, x.name) == (i.ns, i.name) for x in c.instances)
            i.key = "%s/%s" % (i.ns, i.name) + (" (%s)" % i.kind if twins > 1 else "")
        targets = [("cluster", c, None)] + [("instance", i, i.key) for i in c.instances]
        for scope, t, key in targets:
            for chk in CHECKS:
                if chk["scope"] == scope:
                    r = run_check(chk, t)
                    if r:
                        r.update(cluster=c.name, instance=key, kind=getattr(t, "kind", None))
                        results.append(r)
        clusters.append({
            "name": c.name, "kubernetes": raw.get("kubernetes"), "nodes": len(c.nodes),
            "settings": raw.get("settings", {}), "errors": raw.get("errors", {}),
            "incomplete": c.incomplete, "node_loss": node_loss(c),
            "instances": [{
                "key": i.key, "kind": i.kind, "state": known(i.cr, "status.state"),
                "version": known(i.spec, "valkeyVersion.name"),
                "pods": [{"name": p.name, "role": "sentinel" if p in i.sentinels else p.role, "node": p.node,
                          "zone": c.zone(p.node), "ready": p.ready,
                          "memory": p.num("used_memory", None) if p.rec["role"] == "data" else None,
                          "limit": p.limit, "source": p.source if p.info else None} for p in i.pods],
            } for i in c.instances]})
    out = {"schema": 1, "type": "analysis", "tool_version": __version__, "collected_at": snap["collected_at"], "areas": AREAS,
           "clusters": clusters, "results": results}
    if previous:
        out["comparison"] = compare(analyze(previous), out)
    return out


def compare(old, new):
    """Both snapshots are judged by today's rules, so only real changes show up."""
    readable = lambda x: {c["name"] for c in x["clusters"] if "unreachable" not in c}
    was, now = readable(old), readable(new)
    key = lambda r: (r["cluster"], r["kind"] or "", (r["instance"] or "").split(" (")[0], r["id"])
    a, b = ({key(r): r for r in x["results"] if r["cluster"] in was & now} for x in (old, new))
    bad = lambda r: r is not None and RANK[r["status"]] <= RANK["advisory"]
    out = {"previous": old["collected_at"], "new": [], "fixed": [], "changed": [], "first_seen": [], "unverified": [],
           "unchanged": 0, "no_baseline": sorted(now - was), "not_seen": sorted(was - now)}
    for k in sorted(set(a) | set(b)):
        o, n = a.get(k), b.get(k)
        item = {"cluster": k[0], "instance": (n or o)["instance"], "title": (n or o)["problem" if bad(n) or bad(o) else "title"],
                "before": o and o["status"], "after": n and n["status"]}
        if bad(n) and not bad(o):  # only a check that passed before can have become a new problem
            out["new" if o and o["status"] == "pass" else "first_seen"].append(item)
        elif bad(o) and not bad(n):
            out["fixed" if n and n["status"] == "pass" else "unverified"].append(item)
        elif bad(o) and o["status"] != n["status"]:
            out["changed"].append(item)
        elif bad(o):
            out["unchanged"] += 1
        elif o and n and o["status"] == "pass" and n["status"] == "not_assessed":
            out["unverified"].append(item)
    return out
