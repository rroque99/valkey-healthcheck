"""analysis (dict) -> one self-contained HTML file. No network, no external assets."""
import base64
import hashlib
import json
from html import escape

from .model import human

STATUS = {"critical": ("Critical", "✕"), "warning": ("Warning", "!"), "advisory": ("Advisory", "i"),
          "not_assessed": ("Not assessed", "?"), "pass": ("Pass", "✓")}
ORDER = list(STATUS)
OUTCOME = {"outage": ("critical", "Outage"), "exposed": ("warning", "No failover"), "failover": ("advisory", "Failover"),
           "degraded": ("advisory", "Degraded"), "none": ("pass", "Not affected"), "unknown": ("not_assessed", "Unknown")}

CSS = """
:root{--bg:#f6f6f5;--card:#fff;--ink:#191919;--ink2:#666;--line:#e7e7e7;--bar:#257de0;--track:#e7e7e7;
--critical:#dc3c3d;--warning:#fbb315;--advisory:#257de0;--not_assessed:#8a8a8a;--pass:#0aac23}
@media(prefers-color-scheme:dark){:root{--bg:#111;--card:#191919;--ink:#efefef;--ink2:#9c9c9c;--line:#303030;
--bar:#338ced;--track:#303030;--advisory:#338ced}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1280px;margin:0 auto;padding:32px 20px 64px}h1{font-size:26px;margin:0}h2{font-size:19px;margin:40px 0 12px}
h1,h2,h3,.card{overflow-wrap:anywhere}.filters select{max-width:100%}h3{font-size:16px;margin:0}p{margin:6px 0}.sub{color:var(--ink2)}a{color:inherit}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:16px;margin:0 0 12px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin:20px 0}
.tiles .card{margin:0}.tiles b{display:block;font-size:28px;line-height:1.2}
.s{display:inline-flex;align-items:center;gap:6px;white-space:nowrap;font-size:13px}
.s i{width:18px;height:18px;border-radius:50%;display:inline-grid;place-items:center;font:700 11px/1 system-ui;color:#fff;background:var(--c)}
.critical{--c:var(--critical)}.warning{--c:var(--warning)}.advisory{--c:var(--advisory)}.not_assessed{--c:var(--not_assessed)}.pass{--c:var(--pass)}
.s.warning i{color:#0b0b0b}
.wrap{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;padding:8px 7px;border-bottom:1px solid var(--line);vertical-align:top}
th{overflow-wrap:normal;color:var(--ink2);font-weight:500;font-size:13px}tr:last-child td{border-bottom:0}td:first-child{min-width:150px}td.n{overflow-wrap:anywhere}
.f{border-left:4px solid var(--c)}.f header{display:flex;gap:12px;align-items:baseline;flex-wrap:wrap;justify-content:space-between}
dl{display:grid;grid-template-columns:110px 1fr;gap:4px 12px;margin:10px 0 0}dt{color:var(--ink2);font-size:13px;padding-top:1px}dd{margin:0;overflow-wrap:anywhere}
ul{margin:4px 0;padding-left:18px}ol{padding-left:22px}li{margin:3px 0}details>summary{cursor:pointer;padding:4px 0}
.filters{display:flex;gap:8px;flex-wrap:wrap;margin:0 0 12px}.filters select,.filters input{font:inherit;color:inherit;background:var(--card);border:1px solid var(--line);border-radius:6px;padding:6px 10px}
.filters button{font:inherit;color:inherit;background:none;border:0;text-decoration:underline;cursor:pointer;padding:6px 4px}
a.go{text-decoration:none}a.go strong,a.go .s span{text-decoration:underline;text-decoration-color:var(--ink2);text-underline-offset:3px}
a.go:hover strong,a.go:hover .s span{text-decoration-color:currentColor;text-decoration-thickness:2px}
article.f{scroll-margin-top:110px}[id^="r-"],[id^="p-"]{scroll-margin-top:60px}
article.f:target,details:target{outline:2px solid var(--bar);outline-offset:2px}.e:target,.e.hit{box-shadow:-3px 0 var(--bar);background:var(--track)}.e{padding:0 6px}.w{overflow-wrap:normal}
.meter{display:inline-block;width:90px;height:8px;border-radius:4px;background:var(--track);overflow:hidden;vertical-align:middle;margin-right:8px}
.meter span{display:block;height:100%;background:var(--bar);border-radius:0 4px 4px 0}[hidden]{display:none!important}
@media(max-width:600px){dl{grid-template-columns:1fr}}
@page{size:landscape;margin:10mm}
@media print{body{background:#fff}main{max-width:none;padding:0}.filters{display:none}article.card{break-inside:avoid}.wrap{overflow:visible}tr{break-inside:avoid}table{font-size:11px}.s{font-size:11px;gap:3px}th,td{padding:5px 4px}td:first-child{min-width:0}}
"""
JS = """
(function(){addEventListener('beforeprint',function(){document.querySelectorAll('details').forEach(function(d){d.open=true})});
function all(x){return document.querySelectorAll(x)}
function show(){var t=document.getElementById(location.hash.slice(1)),d=t&&t.closest('details');if(d&&!d.open){d.open=true;t.scrollIntoView()}}
addEventListener('hashchange',show);show();
all('a.go').forEach(function(l){l.addEventListener('click',function(){
var t=document.getElementById(l.hash.slice(1)),d=t.closest('details');if(d)d.open=true;
all('.e').forEach(function(x){x.classList.toggle('hit',!!d&&x.closest('details')===d&&!!l.dataset.i&&x.dataset.i===l.dataset.i&&x.dataset.a===l.dataset.a)});
if(s&&!d){s.value=q.value='';i.value=l.dataset.i||'';a.value=l.dataset.a||'';go()}})});
var s=document.getElementById('fs'),i=document.getElementById('fi'),a=document.getElementById('fa'),q=document.getElementById('fq');if(!s)return;
function has(t,w){return t.toLowerCase().indexOf(w)>=0}
function go(){var n=0,w=q.value.toLowerCase();document.querySelectorAll('article.f').forEach(function(c){
var about=[].map.call(c.querySelectorAll('header,dd:not(.found)'),function(x){return x.textContent}).join(' '),any=has(about,w),k=0;
c.querySelectorAll('[data-ks]').forEach(function(r){
var ok=(!s.value||r.dataset.s===s.value)&&(!i.value||JSON.parse(r.dataset.ks).indexOf(i.value)>=0)&&(any||has(r.textContent,w));
r.hidden=!ok;if(ok)k++});if(a.value&&c.dataset.a!==a.value)k=0;c.hidden=!k;if(k)n++});
document.getElementById('fc').hidden=!(s.value||i.value||a.value||w);
document.getElementById('fn').hidden=n>0}
s.onchange=i.onchange=a.onchange=q.oninput=go;
document.getElementById('fc').onclick=function(){s.value=i.value=a.value=q.value='';go()}})();
"""


def e(x):
    return escape(str(x if x is not None else "–"), quote=True)


def badge(status, label=None):
    name, icon = STATUS[status]
    return '<span class="s %s"><i aria-hidden="true">%s</i><span>%s</span></span>' % (status, icon, e(label or name))


def link(target, html, who="", area=""):
    data = ' data-i="%s" data-a="%s"' % (e(who), e(area)) if who else ""
    return '<a class="go" href="#%s"%s>%s</a>' % (e(target), data, html)


def table(head, rows):
    return '<div class="card wrap"><table><thead><tr>%s</tr></thead><tbody>%s</tbody></table></div>' % (
        "".join("<th>%s</th>" % e(h) for h in head),
        "".join("<tr>%s</tr>" % "".join('<td class="n">%s</td>' % c for c in r) for r in rows))


def worst(results):
    return min((r["status"] for r in results), key=ORDER.index, default=None)


def label(r, many):
    who = r["instance"] or "Whole cluster"
    return "%s: %s" % (r["cluster"], who) if many else who


def groups(a):
    """One finding per check, listing every affected instance."""
    g = {}
    for r in a["results"]:
        if r["status"] in ("critical", "warning", "advisory"):
            g.setdefault(r["id"], []).append(r)
    order = lambda rs: (ORDER.index(worst(rs)), -sum(r["status"] == worst(rs) for r in rs),
                        [k for k, _ in a["areas"]].index(rs[0]["area"]))
    return sorted(g.values(), key=order)


def finding(rs, areas, many):
    r0, st = rs[0], worst(rs)
    # Instances with the same evidence share one entry.
    same = {}
    for r in sorted(rs, key=lambda r: ORDER.index(r["status"])):
        ev = [x["text"] for x in r["evidence"] if x["status"] in ("critical", "warning", "advisory")]
        ev += ["Partly assessed: %s" % r["note"]] if r["note"] else []
        same.setdefault((r["status"], tuple(ev)), []).append(label(r, many))
    who = []
    for (s, ev), names in same.items():
        ks = ", ".join('<strong data-k="%s">%s</strong>' % (e(k), e(k)) for k in names)
        who.append('<div data-ks="%s" data-s="%s">%s %s<ul>%s</ul></div>' % (e(json.dumps(names)), s, badge(s), ks, "".join("<li>%s</li>" % e(t) for t in ev)))
    return ('<article id="f-%s" data-a="%s" class="card f %s"><header><h3>%s</h3><span class="sub">%s</span></header>'
            "<dl><dt>Found</dt><dd class='found'>%s</dd><dt>Why it matters</dt><dd>%s</dd><dt>What to do</dt><dd>%s</dd>"
            '<dt>Disruption</dt><dd>%s</dd><dt>Reference</dt><dd><a href="%s" rel="noreferrer">%s</a></dd></dl></article>') % (
        e(r0["id"]), e(r0["area"]), st, e(r0["problem"]), e(areas[r0["area"]]), "".join(who),
        e(r0["impact"]), e(r0["fix"]), e(r0["restart"]), e(r0["doc"]), e(r0["doc"].split("//")[-1].split("/")[0]))


def render(a):
    areas, res = dict(a["areas"]), a["results"]
    live = [c for c in a["clusters"] if "unreachable" not in c]
    many = len(a["clusters"]) > 1
    n = {s: sum(r["status"] == s for r in res) for s in ORDER}
    insts = [(c, i) for c in live for i in c["instances"]]
    gs = groups(a)
    entry = {id(r): "r-%d" % k for k, r in enumerate(res)}  # ids of the entries under "Not assessed" and "Passed checks"
    h = ["<header><h1>Tanzu Valkey health check</h1><p class='sub'>%s · %d instance(s) in %d cluster(s) · collected %s</p></header>" % (
        e(", ".join(c["name"] for c in a["clusters"])), len(insts), len(a["clusters"]), e(a["collected_at"].replace("T", " ").replace("+00:00", " UTC")))]
    for c in a["clusters"]:
        if "unreachable" in c:
            h.append('<div class="card">%s <strong>%s could not be checked.</strong> %s</div>' % (badge("critical"), e(c["name"]), e(c["unreachable"])))
    for c in live:
        lost = c.get("incomplete") or []
        if lost:
            h.append('<div class="card">%s <strong>%s: Valkey instances or pods may be missing from this report.</strong> '
                     "The inventory could not be read completely, usually because of missing permissions.<ul>%s</ul></div>" % (
                         badge("critical"), e(c["name"]), "".join("<li>%s</li>" % e(x) for x in lost)))
        rest = {k: v for k, v in c.get("errors", {}).items() if not any(x.startswith(k + ":") for x in lost)
                and "NotFound" not in v and "could not find" not in v}
        if rest:
            h.append('<div class="card">%s <strong>%s: some data could not be read.</strong> Checks that need it are not assessed.'
                     "<details><summary>%d request(s) failed</summary><ul>%s</ul></details></div>" % (
                         badge("not_assessed"), e(c["name"]), len(rest), "".join("<li>%s: %s</li>" % (e(k), e(v[-200:])) for k, v in sorted(rest.items()))))
    if live and not insts and not any(c.get("incomplete") for c in live):
        h.append('<div class="card">No Valkey instances were found.</div>')
    h.append('<div class="tiles">%s</div>' % "".join('<div class="card"><b>%d</b>%s</div>' % (n[s], badge(s)) for s in ORDER))
    h.append("<p class='sub'>Each count is one check on one instance or cluster. “Not assessed” means the data was unavailable, not that the check passed.</p>")

    crit = [g for g in gs if worst(g) == "critical"]
    top = crit or gs[:5]
    if top:
        h.append("<h2>%s</h2><div class='card'><ol>" % ("Fix these first" if crit else "Most important findings"))
        for g in top[:10]:
            w = [r for r in g if r["status"] == worst(g)]
            ev = next(x["text"] for x in w[0]["evidence"] if x["status"] == w[0]["status"])
            more = " and %d more" % (len(w) - 1) if len(w) > 1 else ""
            h.append("<li>%s – %s%s: %s<br><span class='sub'>%s</span></li>" % (
                link("f-" + w[0]["id"], "<strong>%s</strong>" % e(w[0]["problem"])), e(label(w[0], many)), more, e(ev), e(w[0]["impact"])))
        h.append("</ol></div>")

    cmp_ = a.get("comparison")
    if cmp_:
        h.append("<h2>Since the previous run</h2><p class='sub'>Compared with %s, using the same checks for both.</p>" % e(cmp_["previous"]))
        rows = []
        for names, text in ((cmp_.get("no_baseline"), "There is no earlier data to compare with for: %s."),
                            (cmp_.get("not_seen"), "Not in this run, although an earlier one covered it: %s.")):
            if names:
                h.append("<p>%s</p>" % e(text % ", ".join(names)))
        for key, name in (("new", "New"), ("changed", "Changed"), ("fixed", "Fixed"), ("first_seen", "Seen for the first time"),
                          ("unverified", "No longer checked")):
            for x in cmp_.get(key, []):
                show = lambda s: badge(s) if s else "–"
                rows.append((e(name), e(label(x, many) if x["instance"] or many else x["cluster"]), e(x["title"]), show(x["before"]), show(x["after"])))
        h.append(table(("Change", "Where", "Check", "Before", "Now"), rows) if rows else "")
        h.append("<p>%d finding(s) unchanged.</p>" % cmp_["unchanged"])

    if insts:
        h.append("<h2>Instances at a glance</h2>")
        rows = []
        for num, (c, i) in enumerate(insts):
            mine = [r for r in res if r["cluster"] == c["name"] and r["instance"] == i["key"]]
            cells = []
            for k in areas:
                here = [r for r in mine if r["area"] == k]
                if k == "operator":
                    continue
                if not here:
                    cells.append("–")
                    continue
                w = next(r for r in here if r["status"] == worst(here))
                # Findings have a card per check. The other checks have an entry in a table further down.
                ids = {r["id"] for r in here if r["status"] == w["status"]}
                problem = w["status"] not in ("pass", "not_assessed")
                card = next((g[0]["id"] for g in gs if problem and g[0]["id"] in ids), None)
                cells.append(link("f-" + card if card else entry[id(w)], badge(w["status"]), label(w, many), k))
            rows.append(["%s<br><span class='sub'>%s%s</span>" % (link("p-%d" % num, "<strong>%s</strong>" % e(i["key"])), e(i["kind"]), " · " + e(c["name"]) if many else "")]
                        + cells)
        h.append(table(["Instance"] + [v for k, v in a["areas"] if k != "operator"], rows))

    for c in live:
        if c["node_loss"]:
            h.append("<h2>If one node fails%s</h2><p class='sub'>Simulated from current pod placement and roles. Nothing was shut down.</p>" % (" – " + e(c["name"]) if many else ""))
            rows = []
            for nd in c["node_loss"]:
                fx = "".join("<p>%s <strong>%s</strong> – %s</p>" % (badge(*OUTCOME[x["outcome"]]), e(x["instance"]), e(x["text"]))
                             for x in sorted(nd["effects"], key=lambda x: list(OUTCOME).index(x["outcome"])) if x["outcome"] != "none") or "No Valkey impact"
                rows.append(("<strong>%s</strong><br><span class='sub'>%s</span>" % (e(nd["node"]), e(nd["zone"] or "no zone label")),
                             fx + ("<p class='sub'>The Valkey operator also runs here.</p>" if nd["operator"] else "")))
            h.append(table(("Node lost", "Effect"), rows))

    h.append("<h2>Findings</h2>")
    if gs:
        opts = lambda xs: "".join('<option value="%s">%s</option>' % (e(v), e(t)) for v, t in xs)
        who = sorted({label(r, many) for g in gs for r in g})
        h.append('<div class="filters"><select id="fs" aria-label="Severity"><option value="">All severities</option>%s</select>'
                 '<select id="fa" aria-label="Area"><option value="">All areas</option>%s</select>'
                 '<select id="fi" aria-label="Instance"><option value="">All instances</option>%s</select>'
                 '<input id="fq" type="search" placeholder="Search findings" aria-label="Search findings">'
                 '<button id="fc" type="button" hidden>Clear filters</button></div>' % (
                     opts((s, STATUS[s][0]) for s in ORDER[:3]),
                     opts((k, v) for k, v in a["areas"] if any(g[0]["area"] == k for g in gs)), opts((w, w) for w in who)))
        h += [finding(g, areas, many) for g in gs]
        h.append('<p id="fn" hidden>No findings match these filters.</p>')
    elif res:
        h.append('<div class="card">No problems found in the checks that could run.</div>')
    else:
        h.append('<div class="card">Nothing could be checked.</div>')

    if insts:
        h.append("<h2>Pods</h2>")
        for num, (c, i) in enumerate(insts):
            rows = []
            for p in i["pods"]:
                mem = "–"
                if p["memory"] is not None:
                    mem = e(human(p["memory"]))
                    if p["limit"]:
                        r = min(p["memory"] / p["limit"], 1)
                        mem = '<span class="meter" title="%.0f%% of the container limit"><span style="width:%.0f%%"></span></span>%s of %s' % (100 * r, 100 * r, mem, e(human(p["limit"])))
                rows.append((e(p["name"]), e(p["role"] or "unknown"), badge("pass", "Ready") if p["ready"] else badge("critical", "Not ready"), e(p["node"]), e(p["zone"]), mem))
            h.append("<details id=\"p-%d\" class='card'><summary><strong>%s</strong> <span class='sub'>%s · %s · %s</span></summary>%s</details>" % (
                num, e(i["key"]), e(i["kind"]), e(i["version"] or "version not pinned"), e(i["state"] or "no status"),
                table(("Pod", "Role", "Status", "Node", "Zone", "Memory used"), rows)))

    for st, title in (("not_assessed", "Not assessed"), ("pass", "Passed checks")):
        rs = [r for r in res if r["status"] == st]
        if rs:
            by = {}
            for r in rs:
                txt = r["note"] if st == "not_assessed" else "; ".join(x["text"] for x in r["evidence"][:4])
                by.setdefault((r["title"], areas[r["area"]]), []).append(
                    '<div id="%s" class="e" data-i="%s" data-a="%s"><strong>%s</strong>: %s</div>' % (
                        entry[id(r)], e(label(r, many)), e(r["area"]), e(label(r, many)), e(txt)))
            h.append("<h2>%s</h2><details class='card'><summary>%d checks</summary>%s</details>" % (
                title, len(rs), table(("Check", "Area", "Detail"), [(e(t), '<span class="w">%s</span>' % e(ar), "".join(v)) for (t, ar), v in by.items()])))

    h.append("<h2>About this report</h2><div class='card'>")
    for c in live:
        s = c["settings"]
        h.append("<p><strong>%s</strong>: Kubernetes %s, %d nodes. Credentials %s. %s</p>" % (
            e(c["name"]), e(c["kubernetes"]), c["nodes"],
            "were read from the Secrets each instance references" if s.get("read_secrets") else "were not used, so checks that need a login are not assessed",
            "Rates come from two samples %ss apart." % e(s["interval"]) if s.get("interval") else "Only one sample was taken, so rates are not available."))
    h.append("<ul><li>This is a snapshot. It cannot show problems that were not happening at the time.</li>"
             "<li>It reports whether a restore was done; it does not test one.</li>"
             "<li>Collection was read-only. Passwords, keys and values are not stored.</li></ul>"
             "<p class='sub'>valkey-hc %s</p></div>" % e(a["tool_version"]))
    digest = base64.b64encode(hashlib.sha256(JS.encode()).digest()).decode()
    return ('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            '<meta name="color-scheme" content="light dark"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
            "style-src 'unsafe-inline'; script-src 'sha256-%s'\"><title>Tanzu Valkey health check</title><style>%s</style></head>"
            "<body><main>%s</main><script>%s</script></body></html>") % (digest, CSS, "\n".join(h), JS)
