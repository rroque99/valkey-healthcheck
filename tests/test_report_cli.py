"""The report and the command line, including bad input and incomplete collection."""
import copy
import io
import json
import os
import re
import tempfile
import unittest
from contextlib import redirect_stderr
from html import unescape
from unittest import mock

from test_analyze import Base, SNAP
from valkey_hc import __main__ as cli
from valkey_hc.analyze import analyze
from valkey_hc.report import render

DENIED = "Error from server (Forbidden): no"


class ReportTest(Base):
    def html(self, previous=None):
        return render(analyze(self.s, previous))

    def deny(self, *kinds):
        for k in kinds:
            self.c["custom_resources"][k] = []
            self.c["errors"][k] = DENIED

    def test_unreadable_inventory_is_never_no_instances(self):
        self.deny("Valkey", "ValkeyReplication", "ValkeySentinel", "ValkeyCluster")
        h = self.html()
        self.assertNotIn("No Valkey instances were found", h)
        self.assertIn("may be missing from this report", h)
        self.assertIn("Forbidden", h)

    def test_other_failed_reads_are_listed(self):
        self.c["errors"]["events"] = DENIED
        h = self.html()
        self.assertIn("could not be read", h)
        self.assertNotIn("may be missing from this report", h)
        self.assertNotIn("podmonitors: Error", h)  # simply not installed

    def test_nothing_reachable_makes_no_claims(self):
        h = render(analyze({"schema": 1, "collected_at": SNAP["collected_at"], "clusters": [{"name": "x", "unreachable": "refused"}]}))
        self.assertNotIn("No Valkey instances were found", h)
        self.assertNotIn("No problems found", h)

    def test_filter_data(self):
        self.s["clusters"].append({"name": "x", "unreachable": "refused"})
        h = self.html()
        self.assertEqual(len(re.findall(r'class="card f ', h)), len(re.findall(r'<article [^>]*class="card f ', h)))
        rows = re.findall(r'data-ks="([^"]*)" data-s="(\w+)"', h)
        self.assertTrue(rows)
        for names, status in rows:
            self.assertIsInstance(json.loads(unescape(names)), list)
            self.assertIn(status, ("critical", "warning", "advisory"))

    def test_same_name_in_two_clusters(self):
        two = copy.deepcopy(self.c)
        two["name"] = "b"
        self.s["clusters"].append(two)
        old = copy.deepcopy(self.s)
        next(p for p in two["pods"] if p["pod"] == "hc-single-0")["unauthenticated_access"] = True
        h = self.html(old)
        part = h[h.index("Since the previous run"):h.index("Instances at a glance")]
        self.assertIn("b: valkey-test/hc-single", part)

    def test_comparison_mentions_missing_baseline(self):
        old = dict(self.s, clusters=[])
        self.assertIn("no earlier data", self.html(old))

    def glance(self, a):
        """[(instance label, area, status, id the cell links to)] from the "Instances at a glance" table."""
        h = render(a)
        self.assertEqual(len(re.findall(r' id="([^"]*)"', h)), len(set(re.findall(r' id="([^"]*)"', h))), "duplicate ids")
        many, areas, out = len(a["clusters"]) > 1, [k for k, _ in a["areas"] if k != "operator"], []
        part = h[h.index("Instances at a glance"):h.index("<h2", h.index("Instances at a glance"))]
        rows = re.findall(r"<tr>(<td.*?)</tr>", part)
        insts = [(c["name"], i["key"]) for c in a["clusters"] for i in c.get("instances", [])]
        self.assertEqual(len(rows), len(insts))
        for (cluster, key), row in zip(insts, rows):
            cells = re.findall(r"<td[^>]*>(.*?)</td>", row)[1:]
            self.assertEqual(len(cells), len(areas))
            for area, cell in zip(areas, cells):
                if cell != "–":
                    m = re.match(r'<a class="go" href="#([^"]+)"', cell)
                    self.assertTrue(m, cell)
                    status = re.search(r'class="s (\w+)"', cell).group(1)
                    out.append(("%s: %s" % (cluster, key) if many else key, area, status, m.group(1)))
        return h, out

    def check_glance_links(self, a):
        h, cells = self.glance(a)
        for who, area, status, target in cells:
            if status in ("critical", "warning", "advisory"):
                card = re.search(r'<article id="%s".*?</article>' % re.escape(target), h).group(0)
                self.assertIn('data-a="%s"' % area, card)
                rows = re.findall(r'data-ks="([^"]*)" data-s="(\w+)"', card)
                self.assertTrue(any(who in json.loads(unescape(ks)) and s == status for ks, s in rows), (who, area, status))
            else:
                tag = unescape(re.search(r'<div id="%s"[^>]*>' % re.escape(target), h).group(0))
                self.assertIn('data-i="%s" data-a="%s"' % (who, area), tag)
                section = h[:h.index('id="%s"' % target)].rsplit("<h2", 1)[1]
                self.assertIn({"pass": "Passed checks", "not_assessed": "Not assessed"}[status], section)
        return {s for _, _, s, _ in cells}

    def test_glance_cells_link_to_the_finding(self):
        self.assertLessEqual({"critical", "warning", "pass", "not_assessed"}, self.check_glance_links(analyze(self.s)))

    def test_glance_links_stay_in_their_own_cluster(self):
        two = copy.deepcopy(self.c)
        two["name"] = "b"
        next(p for p in two["pods"] if p["pod"] == "hc-single-0")["unauthenticated_access"] = True
        self.s["clusters"].append(two)
        self.check_glance_links(analyze(self.s))

    def test_top_findings_link_to_their_cards(self):
        for critical in (True, False):  # "Fix these first", or "Most important findings" when nothing is critical
            a = analyze(self.s)
            if not critical:
                a["results"] = [r for r in a["results"] if r["status"] != "critical"]
            h = render(a)
            title = "Fix these first" if critical else "Most important findings"
            part = h[h.index("<h2>" + title):]
            items = re.findall(r"<li>(.*?)</li>", part[:part.index("</ol>")])
            self.assertTrue(items)
            for item in items:
                m = re.match(r'<a class="go" href="#(f-[^"]+)"><strong>(.*?)</strong></a>', item)
                self.assertTrue(m, item)
                self.assertRegex(h, r'<article id="%s"[^>]*><header><h3>%s</h3>' % (re.escape(m.group(1)), re.escape(m.group(2))))

    def test_area_names_do_not_break_inside_words(self):
        h = self.html()
        self.assertRegex(h, r"\.w\{[^}]*overflow-wrap:normal")
        for title in ("<h2>Not assessed", "<h2>Passed checks"):
            part = h[h.index(title):]
            for row in re.findall(r"<tr>(<td.*?)</tr>", part[:part.index("</details>")]):
                self.assertRegex(re.findall(r"<td[^>]*>(.*?)</td>", row)[1], r'^<span class="w">[^<]+</span>$')

    def test_glance_instance_links_to_its_pods(self):
        h = self.html()
        links = re.findall(r'<a class="go" href="#(p-\d+)"><strong>([^<]+)</strong>', h)
        self.assertTrue(links)
        for target, name in links:
            self.assertRegex(h, r'<details id="%s"[^>]*><summary><strong>%s</strong>' % (target, re.escape(name)))

    def test_findings_can_be_filtered_by_area(self):
        a = analyze(self.s)
        h = render(a)
        options = re.findall(r'value="(\w+)"', re.search(r'<select id="fa".*?</select>', h).group(0))
        self.assertEqual(set(options), set(re.findall(r'<article [^>]*data-a="(\w+)"', h)))

    def test_print_and_long_names(self):
        h = self.html()
        self.assertIn("beforeprint", h)
        self.assertRegex(h, r"@media print\{[^@]*\.wrap\{overflow:visible")

    def test_older_analysis_without_new_fields(self):
        a = analyze(self.s)
        del a["type"], a["clusters"][0]["incomplete"]
        render(a)


class CliTest(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.d = d.name
        self.snap = self.file("s.json", SNAP)

    def file(self, name, data):
        p = os.path.join(self.d, name)
        with open(p, "w") as f:
            f.write(data if isinstance(data, str) else json.dumps(data))
        return p

    def go(self, *args, clusters=None):
        """(exit code, stderr). `clusters` replaces what the collector returns."""
        err = io.StringIO()
        class Fake:
            def __init__(s, kube, name, *a, **k): s.name = name
            def run(s):
                r = (clusters or {}).get(s.name)
                if isinstance(r, Exception):
                    raise r
                self.ran.append(s.name)
                return dict(copy.deepcopy(r), name=s.name)
        self.ran = []
        with mock.patch.object(cli, "Collector", Fake), redirect_stderr(err), \
                mock.patch.object(cli.Kubectl, "current_context", lambda s: "real-name"):
            try:
                code = cli.main(list(args))
            except SystemExit as e:
                code = e.code
        return code, err.getvalue()

    def out(self, name="o"):
        return os.path.join(self.d, name)

    def cluster(self, critical=True, **extra):
        c = copy.deepcopy(SNAP["clusters"][0])
        if not critical:
            c.update(custom_resources={k: [] for k in c["custom_resources"]}, pods=[])
        return dict(c, **extra)

    def test_bad_options_stop_before_collecting(self):
        self.file("plain", "x")
        for args in (["--prometheus", "svc:9090"], ["--interval", "-5"], ["-d", self.out("plain")],
                     ["--previous", self.file("a.json", analyze(SNAP))], ["--previous", self.out("nope")], ["--nonsense"]):
            code, err = self.go("run", "-d", self.out(), *args, clusters={"real-name": self.cluster()})
            self.assertEqual((code, self.ran), (3, []), args)
            self.assertNotIn("Traceback", err)
        self.assertEqual(self.go("collect", "-o", self.d, clusters={"real-name": self.cluster()})[0], 3)
        self.assertEqual(self.ran, [])
        self.assertEqual(self.go("collect", "-o", self.out("no/dir/x.json"), clusters={"real-name": self.cluster()})[0], 3)
        self.assertEqual(self.ran, [])

    def test_bad_files_get_a_short_message(self):
        for cmd, f in (("report", self.snap), ("analyze", self.file("an.json", analyze(SNAP))), ("report", self.out("missing")),
                       ("report", self.file("bad.json", "{")), ("analyze", self.file("l.json", "[]")),
                       ("analyze", self.file("e.json", {"schema": 1}))):
            code, err = self.go(cmd, f, "-o", self.out())
            self.assertEqual(code, 3, (cmd, f))
            self.assertLess(len(err), 300)

    def test_exit_codes(self):
        run = lambda c: self.go("run", "-d", self.out(), "--context", "a", clusters={"a": c})[0]
        self.assertEqual(run(self.cluster()), 2)
        self.assertEqual(run(self.cluster(False)), 0)
        self.assertEqual(run(self.cluster(False, errors={"ValkeySentinel": DENIED})), 1)
        self.assertEqual(run(RuntimeError("cannot reach cluster a")), 1)
        code, _ = self.go("run", "-d", self.out(), "--context", "a", "--context", "b",
                          clusters={"a": self.cluster(), "b": RuntimeError("x")})
        self.assertEqual(code, 2)  # critical findings win
        self.assertEqual(self.go("collect", "-o", self.out("c.json"), "--context", "a",
                                 clusters={"a": self.cluster(errors={"pods": DENIED})})[0], 1)

    def test_one_failing_cluster_keeps_the_others(self):
        self.go("run", "-d", self.out(), "--context", "a", "--context", "b",
                clusters={"a": KeyError("password=hunter2"), "b": self.cluster()})
        with open(os.path.join(self.out(), "snapshot.json")) as f:
            text = f.read()
        c = json.loads(text)["clusters"]
        self.assertIn("KeyError", c[0]["unreachable"])
        self.assertNotIn("hunter2", text)
        self.assertIn("kube", c[1])

    def test_contexts(self):
        ok = {"a": self.cluster(), "real-name": self.cluster()}
        self.go("run", "-d", self.out(), "--context", "a", "--context", "a", clusters=ok)
        self.assertEqual(self.ran, ["a"])
        self.go("run", "-d", self.out(), clusters=ok)
        self.assertEqual(self.ran, ["real-name"])

    def test_files_are_private(self):
        p = self.file("r.html", "old")
        os.chmod(p, 0o644)
        self.assertEqual(self.go("analyze", self.snap, "-o", p)[0], 2)
        self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
