"""Run against every saved operator version in tests/fixtures. See docs/new-operator-version.md."""
import copy
import glob
import json
import os
import re
import subprocess
import sys
import unittest
from unittest import mock

from valkey_hc import model
from valkey_hc.analyze import analyze
from valkey_hc.model import FACTS, INSTANCE_KINDS
from valkey_hc.report import render

HERE = os.path.dirname(os.path.abspath(__file__))
SNAPS = {}
for path in glob.glob(os.path.join(HERE, "fixtures", "*.json")):
    with open(path) as f:
        SNAPS[os.path.basename(path)[:-5]] = json.load(f)
DENIED = "Error from server (Forbidden)"
status = lambda a: {(r["id"], r["instance"]): r["status"] for r in a["results"]}


class EveryVersionTest(unittest.TestCase):
    def each(self):
        for v in sorted(SNAPS):
            with self.subTest(operator=v):
                s = copy.deepcopy(SNAPS[v])
                yield v, s, s["clusters"][0]

    def test_validated_versions_have_a_snapshot(self):
        self.assertEqual(sorted(SNAPS), sorted(FACTS["validated_operator_versions"]))

    def test_snapshot_is_from_that_version(self):
        for v, s, _ in self.each():
            r = next(r for r in analyze(s)["results"] if r["id"] == "upgrade.operator")
            self.assertEqual((r["status"], r["evidence"][0]["text"]), ("pass", "operator " + v))

    def test_all_checks_run(self):
        for _, s, _ in self.each():
            a = analyze(s)
            self.assertEqual([r for r in a["results"] if re.search("failed to run|unexpected data", r["note"] or "")], [])
            self.assertEqual({i["kind"] for i in a["clusters"][0]["instances"]}, set(INSTANCE_KINDS))
            self.assertIn("Instances at a glance", render(a))

    def test_two_severities_never_have_the_same_text(self):
        """Otherwise one card calls the same thing critical for one instance and a warning for another."""
        for _, s, _ in self.each():
            seen, a = {}, analyze(s)
            names = sorted((p["name"] for i in a["clusters"][0]["instances"] for p in i["pods"]), key=len, reverse=True)
            for r in a["results"]:
                for x in r["evidence"]:
                    if x["status"] in ("critical", "warning", "advisory"):
                        text = re.sub("|".join(map(re.escape, names)), "POD", x["text"])
                        self.assertEqual(seen.setdefault((r["id"], text), x["status"]), x["status"], (r["id"], x["text"]))

    def test_pods_match_what_was_requested(self):
        """Notices if a size field changes meaning, such as ValkeyCluster replicas becoming a number per shard."""
        for _, s, _ in self.each():
            for i in model.Cluster(s["clusters"][0], s["collected_at"]).instances:
                self.assertEqual((len(i.data), len(i.sentinels)), i.desired(), i.name)

    def test_every_field_the_checks_read_is_listed(self):
        """facts.json must name each operator field a check reads, or a renamed one would go unnoticed."""
        old = {(k, "spec." + f["path"]) for f in FACTS["deprecated_fields"] for k in f["kinds"]}
        for _, s, c in self.each():
            read = set()
            with mock.patch.object(model.Resource, "verify", lambda o, path: read.add((o.kind, o.base + path))):
                analyze(s)
            self.assertGreater(len(read), 40)
            self.assertEqual({(k, p) for k, p in read - old if p in c["fields"][k] and p not in "|".join(FACTS["fields"].get(k, [])).split("|")}, set())

    def test_no_field_is_missing(self):
        for _, s, _ in self.each():
            self.assertEqual(status(analyze(s))[("upgrade.fields", None)], "pass")

    def test_missing_field_is_never_guessed(self):
        """Remove each field in turn. Nothing may pass or alarm that did not before, and the report must say so."""
        for _, s, c in self.each():
            base = status(analyze(s))
            for kind, paths in FACTS["fields"].items():
                for p in paths:
                    c["fields"] = dict(SNAPS[_]["clusters"][0]["fields"])
                    names = p.split("|")
                    c["fields"][kind] = [x for x in c["fields"][kind] if not any((x + ".").startswith(n + ".") for n in names)]
                    c["custom_resources"] = copy.deepcopy(SNAPS[_]["clusters"][0]["custom_resources"])
                    for o in c["custom_resources"][kind]:
                        for n in names:
                            *up, last = n.split(".")
                            (model.dig(o, ".".join(up)) or {}).pop(last, None)
                    a = analyze(s)
                    r = next(r for r in a["results"] if r["id"] == "upgrade.fields")
                    self.assertEqual(r["status"], "warning")
                    self.assertIn("%s.%s" % (kind, p), json.dumps(r["evidence"]))
                    for k, st in status(a).items():
                        if k[0] != "upgrade.fields" and st in ("critical", "warning", "pass"):
                            self.assertEqual(st, base.get(k), (kind, p, k))

    def test_renamed_field_works_on_both_versions(self):
        """An entry "new|old" is satisfied by either name, and missing only without both."""
        for _, s, c in self.each():
            both = dict(FACTS["fields"], Valkey=["spec.newName|spec.persistence"])
            with mock.patch.dict(FACTS, fields=both):
                for have, want in ((["spec.persistence"], "pass"), (["spec.newName"], "pass"), (["spec.other"], "warning")):
                    c["fields"]["Valkey"] = have
                    self.assertEqual(status(analyze(s))[("upgrade.fields", None)], want, have)
                    i = model.Cluster(c, s["collected_at"]).instances[0]
                    if want == "pass":
                        i.cfg("persistence"), i.cfg("newName")
                    else:
                        self.assertRaises(model.NA, i.cfg, "persistence")
                        self.assertRaises(model.NA, i.cfg, "newName")

    def test_missing_resource_type(self):
        for _, s, c in self.each():
            c["kinds"].remove("ValkeyBackup"), c["custom_resources"].pop("ValkeyBackup")
            a = analyze(s)
            self.assertEqual(status(a)[("upgrade.fields", None)], "warning")
            self.assertEqual({st for k, st in status(a).items() if k[0] == "backup.recent"}, {"not_assessed"})

    def test_unknown_fields_are_not_a_pass(self):
        for _, s, c in self.each():
            fields = c.pop("fields")  # snapshot from an older version of the tool
            self.assertEqual(status(analyze(s))[("upgrade.fields", None)], "not_assessed")
            c["fields"] = dict(fields, Valkey=["spec", "spec.*", "status", "status.*"])  # no schema published
            self.assertEqual(status(analyze(s))[("upgrade.fields", None)], "not_assessed")
            c["fields"], c["errors"]["fields"] = {}, DENIED
            self.assertEqual(status(analyze(s))[("upgrade.fields", None)], "not_assessed")

    def test_failed_reads_never_create_a_pass_or_an_alarm(self):
        for v, s, c in self.each():
            base, orig = status(analyze(s)), SNAPS[v]["clusters"][0]
            for part in ("kube", "custom_resources"):
                for name in orig[part]:
                    c.update(copy.deepcopy(orig))
                    c[part][name], c["errors"][name] = [], DENIED
                    if name in ("pods", "statefulsets"):
                        c["pods"] = []
                    for k, st in status(analyze(s)).items():
                        if st in ("critical", "pass"):
                            self.assertEqual(st, base.get(k), (name, k))


class CompareFieldsTest(unittest.TestCase):
    def test_shows_added_and_removed_fields(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            files = []
            for n, fields in enumerate(({"Valkey": ["spec", "spec.persistence", "spec.persistence.size", "spec.old"], "Gone": ["spec"]},
                                        {"Valkey": ["spec", "spec.new", "spec.new.a"], "Fresh": ["spec"]})):
                files.append(os.path.join(d, "%d.json" % n))
                with open(files[-1], "w") as f:
                    json.dump({"clusters": [{"fields": fields}]}, f)
            out = subprocess.run([sys.executable, os.path.join(HERE, "kind", "compare_fields.py")] + files,
                                 stdout=subprocess.PIPE, check=True).stdout.decode().splitlines()
            same = subprocess.run([sys.executable, os.path.join(HERE, "kind", "compare_fields.py"), files[0], files[0]],
                                  stdout=subprocess.PIPE, check=True).stdout.decode()
        self.assertEqual(out, ["+ Fresh (new resource type)", "- Gone (resource type removed)", "+ Valkey.spec.new",
                               "- Valkey.spec.old", "- Valkey.spec.persistence   <-- the checks read this"])
        self.assertIn("No differences", same)


class CheckVersionScriptTest(unittest.TestCase):
    def test_mistakes_stop_before_anything_runs(self):
        for args in ([], ["latest"], ["3.6"], ["3.6.0", "--what"], ["3.6.0", "--cluster"], ["3.6.0", "3.7.0"],
                     ["3.6.0", "--previous", "/no/such/file"]):
            r = subprocess.run(["bash", os.path.join(HERE, "kind", "check-version.sh")] + args, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertEqual((r.returncode, b"ERROR: " in r.stderr, b"== " in r.stdout), (1, True, False), args)


if __name__ == "__main__":
    unittest.main()
