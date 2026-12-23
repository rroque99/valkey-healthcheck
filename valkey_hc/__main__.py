"""Read-only health check for Tanzu for Valkey on Kubernetes.

Stages: collect -> snapshot.json -> analyze -> analysis.json -> report -> report.html
Only `collect` (and `run`, which does all three) contacts a cluster.
"""
import argparse
import json
import os
import re
import sys

from .analyze import analyze
from .collect import Collector, snapshot
from .kube import Kubectl
from .model import INSTANCE_KINDS
from .report import render


INVENTORY = {"discovery", "pods", "statefulsets", "mapping"} | set(INSTANCE_KINDS)


def log(m):
    print(m, file=sys.stderr)


def write(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    log("wrote %s" % path)


def load(path, kind):
    """Read a snapshot or an analysis, and explain what is wrong if it is neither."""
    try:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
    except OSError as e:
        raise Usage("cannot read %s: %s" % (path, e.strerror))
    except ValueError:
        raise Usage("%s is not valid JSON" % path)
    if not isinstance(d, dict) or d.get("schema") != 1:
        raise Usage("%s was not made by this version of the tool" % path)
    found = d.get("type") or ("analysis" if "results" in d else "snapshot")
    if found not in ("analysis", "snapshot") or not isinstance(d.get("clusters"), list):
        raise Usage("%s is not a snapshot or an analysis" % path)
    if found != kind:
        raise Usage("%s is %s file; this needs %s file" % (path, *(
            {"analysis": "an analysis", "snapshot": "a snapshot"}[k] for k in (found, kind))))
    return d


class Usage(Exception):
    """A mistake in the options or input files."""


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(3, "%s: error: %s\n" % (self.prog, message))


def check_options(a):
    """Find mistakes before collecting, not after."""
    if getattr(a, "interval", 0) < 0:
        raise Usage("--interval cannot be negative")
    if getattr(a, "prometheus", None) and not re.match(r"^[a-z0-9.-]+/[a-z0-9.-]+(:[a-z0-9-]+)?$", a.prometheus):
        raise Usage("--prometheus must look like NAMESPACE/SERVICE:PORT")
    try:
        if a.cmd == "run":
            os.makedirs(a.directory, exist_ok=True)
        folder = a.directory if a.cmd == "run" else os.path.dirname(a.output) or "."
        if not os.access(folder, os.W_OK):
            raise Usage("cannot write to %s" % folder)
        for f in [a.output] if a.cmd != "run" else [
                os.path.join(folder, n) for n in ("snapshot.json", "analysis.json", "report.html")]:
            if os.path.isdir(f) or (os.path.exists(f) and not os.access(f, os.W_OK)):
                raise Usage("cannot write to %s" % f)
    except OSError as e:
        raise Usage("cannot create %s: %s" % (a.directory, e.strerror))


def collect(a):
    clusters = []
    names = a.context or [Kubectl(None, a.kubeconfig).current_context() or None]
    for ctx in dict.fromkeys(names):
        name = ctx or "current-context"
        try:
            clusters.append(Collector(Kubectl(ctx, a.kubeconfig), name, a.read_secrets, a.interval,
                                      log=log, prometheus=a.prometheus).run())
        except Exception as e:  # one cluster must not cost the others; only our own messages are shown
            why = str(e) if isinstance(e, RuntimeError) else "collection stopped unexpectedly (%s)" % type(e).__name__
            log("ERROR %s: %s" % (name, why))
            clusters.append({"name": name, "unreachable": why})
    return snapshot(clusters)


def partial(clusters):
    """True if instances may be missing because something could not be read."""
    return any("unreachable" in c or INVENTORY & set(c.get("errors", {})) for c in clusters)


def main(argv=None):
    try:
        return stages(argv)
    except Usage as e:
        log("ERROR %s" % e)
        return 3


def stages(argv):
    ap = Parser(prog="valkey-hc", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    src = argparse.ArgumentParser(add_help=False)
    src.add_argument("--context", action="append", help="kubeconfig context; repeat for more clusters")
    src.add_argument("--kubeconfig")
    src.add_argument("--read-secrets", action="store_true",
                     help="log in using the credential Secrets each instance references")
    src.add_argument("--interval", type=int, default=60, help="seconds between samples (0 = one sample)")
    src.add_argument("--prometheus", metavar="NAMESPACE/SERVICE:PORT", help="read 7 days of history for forecasts")
    prev = argparse.ArgumentParser(add_help=False)
    prev.add_argument("--previous", help="an earlier snapshot to compare with")
    p = sub.add_parser("collect", parents=[src], help="cluster -> snapshot.json")
    p.add_argument("-o", "--output", default="snapshot.json")
    p = sub.add_parser("analyze", parents=[prev], help="snapshot.json -> analysis.json (offline)")
    p.add_argument("snapshot")
    p.add_argument("-o", "--output", default="analysis.json")
    p = sub.add_parser("report", help="analysis.json -> report.html (offline)")
    p.add_argument("analysis")
    p.add_argument("-o", "--output", default="report.html")
    p = sub.add_parser("run", parents=[src, prev], help="all three stages")
    p.add_argument("-d", "--directory", default="valkey-hc-output")
    a = ap.parse_args(argv)
    check_options(a)

    if a.cmd == "report":
        write(a.output, render(load(a.analysis, "analysis")))
        return 0
    before = load(a.previous, "snapshot") if getattr(a, "previous", None) else None
    if a.cmd == "analyze":
        result = analyze(load(a.snapshot, "snapshot"), before)
        write(a.output, json.dumps(result, indent=1))
    else:
        snap = collect(a)
        if a.cmd == "collect":
            write(a.output, json.dumps(snap, indent=1))
            return 1 if partial(snap["clusters"]) else 0
        path = lambda n: os.path.join(a.directory, n)
        write(path("snapshot.json"), json.dumps(snap, indent=1))
        result = analyze(snap, before)
        write(path("analysis.json"), json.dumps(result, indent=1))
        write(path("report.html"), render(result))
    count = lambda s: sum(r["status"] == s for r in result["results"])
    log("%d critical, %d warnings, %d not assessed" % (count("critical"), count("warning"), count("not_assessed")))
    missing = partial(result["clusters"])
    if missing:
        log("WARNING the inventory is incomplete: Valkey instances may be missing. See the top of the report.")
    return 2 if count("critical") else 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
