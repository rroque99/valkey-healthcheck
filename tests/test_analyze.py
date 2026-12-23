"""Break a real snapshot in one way at a time and confirm the right check notices."""
import copy
import json
import os
import re
import unittest

from valkey_hc.analyze import analyze
from valkey_hc.checks import CHECKS
from valkey_hc.model import cron_fires, selects, size, when
from valkey_hc.report import render

with open(os.path.join(os.path.dirname(__file__), "fixtures", "3.5.1.json")) as f:
    SNAP = json.load(f)


class Base(unittest.TestCase):
    def setUp(self):
        self.s = copy.deepcopy(SNAP)
        self.c = self.s["clusters"][0]

    def pod(self, name):
        return next(p for p in self.c["pods"] if p["pod"] == name)

    def obj(self, name):
        return next(p for p in self.c["kube"]["pods"] if p["metadata"]["name"] == name)

    def cr(self, kind, name):
        return next(o for o in self.c["custom_resources"][kind] if o["metadata"]["name"] == name)

    def result(self, check, inst):
        a = analyze(self.s)
        return next((r for r in a["results"] if r["id"] == check and (r["instance"] or "").endswith(inst or "")), None)

    def expect(self, check, inst, status, text=""):
        r = self.result(check, inst)
        self.assertEqual(r["status"], status, r)
        self.assertIn(text, json.dumps(r["evidence"]) + str(r["note"]))


class ScenarioTest(Base):
    def test_every_check_runs_without_internal_errors(self):
        bad = [r for r in analyze(self.s)["results"] if re.search("failed to run|unexpected data", r["note"] or "")]
        self.assertEqual(bad, [])
        self.assertEqual({i["kind"] for i in analyze(self.s)["clusters"][0]["instances"]},
                         {"Valkey", "ValkeyReplication", "ValkeySentinel", "ValkeyCluster"})

    def test_real_findings(self):
        self.expect("ha.shards", "hc-cluster", "critical", "no replica")
        self.expect("ha.pdb", "hc-sentinel", "warning", "matches no pods")
        self.expect("ha.quorum", "hc-sentinel", "pass")

    def test_lost_quorum(self):
        v = self.pod("hc-sentinel-sentinel-1")["valkey"]
        v["ckquorum valkey-server"] = {"error": "NOQUORUM 1 usable Sentinels."}
        self.expect("ha.quorum", "hc-sentinel", "critical", "NOQUORUM")

    def test_split_brain(self):
        self.pod("hc-sentinel-data-1")["valkey"]["info"]["data"]["role"] = "master"
        self.expect("ha.primary", "hc-sentinel", "critical")

    def test_replica_link_down(self):
        i = self.pod("hc-sentinel-data-1")["valkey"]["info"]["data"]
        i.update(role="slave", master_link_status="down")
        self.expect("ha.replicas", "hc-sentinel", "critical", "lost its link")

    def test_slots_missing(self):
        v = self.pod("hc-cluster-0")["valkey"]
        v["cluster_info"]["data"] = "cluster_state:fail\ncluster_slots_ok:10923"
        self.expect("ha.slots", "hc-cluster", "critical", "10923")

    def test_empty_backup_is_critical_although_succeeded(self):
        for b in self.c["custom_resources"]["ValkeyBackup"]:
            b["status"].update(state="Succeeded", dataSize="")
        self.expect("backup.recent", "hc-sentinel", "critical", "size is empty")

    def test_backup_in_progress_is_not_a_failure(self):
        new = copy.deepcopy(self.cr("ValkeyBackup", "sentinel-data"))
        new["metadata"].update(name="now", creationTimestamp=self.s["collected_at"])
        new["status"] = {"state": "Running"}
        self.c["custom_resources"]["ValkeyBackup"].append(new)
        self.expect("backup.recent", "hc-sentinel", "pass")

    def test_old_backup(self):
        self.s["collected_at"] = "2027-02-01T00:00:00+00:00"
        self.expect("backup.recent", "hc-sentinel", "critical", "newest usable backup")

    def test_unsaved_changes(self):
        i = self.pod("hc-sentinel-data-0")["valkey"]["info"]["data"]
        i.update(role="master", rdb_changes_since_last_save="50", rdb_last_save_time="1700000000")
        self.expect("backup.fresh", "hc-sentinel", "warning", "50 unsaved")

    def test_open_access(self):
        self.pod("hc-single-0")["unauthenticated_access"] = True
        self.expect("security.auth", "hc-single", "critical")

    def test_exposed_service(self):
        s = next(s for s in self.c["kube"]["services"] if s["metadata"]["name"] == "hc-single-headless")
        s["spec"]["type"] = "LoadBalancer"
        self.expect("security.exposure", "hc-single", "critical", "without TLS")

    def test_expiring_certificate(self):
        self.cr("Valkey", "hc-single")["spec"]["TLS"] = {"secret": {"secretName": "t"}}
        self.c["kube"]["certificates"].append({"metadata": {"name": "t", "namespace": "valkey-test"},
            "spec": {"secretName": "t"}, "status": {"notAfter": "2026-12-25T00:00:00Z"}})
        self.expect("security.tls", "hc-single", "critical", "expires in")

    def test_maxmemory_above_limit(self):
        self.pod("hc-single-0")["valkey"]["info"]["data"]["maxmemory"] = str(10 ** 10)
        self.expect("config.maxmemory", "hc-single", "critical")

    def test_top_level_sentinel_acl(self):
        self.cr("ValkeySentinel", "hc-sentinel")["spec"]["acl"] = {"secret": {"secretName": "x"}}
        self.expect("config.deprecated", "hc-sentinel", "warning", "quorum")

    def test_oom_kill(self):
        self.obj("hc-single-0")["status"]["containerStatuses"][0]["lastState"] = {"terminated": {"reason": "OOMKilled"}}
        self.expect("kubernetes.restarts", "hc-single", "critical", "out of memory")

    def test_keys_command(self):
        self.pod("hc-single-0")["valkey"]["info"]["data"]["cmdstat_keys"] = "calls=3,usec=9,usec_per_call=3.0"
        self.expect("performance.commands", "hc-single", "warning", "KEYS ran 3 times")

    def test_unsupported_version(self):
        self.pod("hc-single-0")["valkey"]["info"]["data"]["valkey_version"] = "6.0.0"
        self.expect("upgrade.version", "hc-single", "critical", "6.0.0")

    def test_forecast(self):
        end = int(when(self.s["collected_at"]).timestamp())
        vals = [[end - 3600 * (100 - n), str(n * 2 ** 20)] for n in range(100)]
        self.c["history"] = {"volume": {"data": []}, "memory": {"data": [
            {"metric": {"namespace": "valkey-test", "pod": "hc-single-0"}, "values": vals}]}}
        self.expect("capacity.memory", "hc-single", "critical", "full in about 7 days")


class HonestyTest(Base):
    def test_no_login_never_passes_login_checks(self):
        for p in self.c["pods"]:
            p.pop("exporter", None)
            p["valkey"] = {k: {"error": "NOAUTH"} for k in p["valkey"]}
        res = {(r["id"], r["instance"]): r["status"] for r in analyze(self.s)["results"]}
        for (check, inst), st in res.items():
            if check in ("ha.quorum", "ha.slots", "ha.shards", "security.users", "performance.memory", "config.drift"):
                self.assertEqual(st, "not_assessed", (check, inst))

    def test_one_unreadable_pod_blocks_a_pass(self):
        self.pod("hc-sentinel-data-2")["valkey"]["acl"] = {"error": "NOPERM"}
        self.pod("hc-sentinel-data-2")["valkey"]["config"] = {"error": "NOPERM"}
        self.expect("config.debug", "hc-sentinel", "not_assessed", "hc-sentinel-data-2")

    def test_exporter_fills_in_without_login(self):
        for n in ("hc-repl-0", "hc-repl-1"):
            self.pod(n)["valkey"] = {"info": {"error": "NOAUTH"}}
        self.expect("performance.memory", "hc-repl", "pass", "used")

    def test_exporter_only_gaps_are_reported(self):
        for n in ("hc-repl-0", "hc-repl-1"):
            self.pod(n)["valkey"] = {"info": {"error": "NOAUTH"}}
            self.pod(n)["exporter"]["data"] = [l.replace("noeviction", "volatile-lru") for l in self.pod(n)["exporter"]["data"]]
        self.expect("ha.lag", "hc-repl", "not_assessed", "needs a login")
        self.expect("config.eviction", "hc-repl", "not_assessed", "need a login")

    def test_forbidden_kind_is_not_assessed(self):
        self.c["errors"]["networkpolicies"] = "forbidden"
        self.expect("security.network", "hc-single", "not_assessed", "forbidden")


class ReportTest(Base):
    def test_every_check_has_problem_text_and_doc(self):
        for c in CHECKS:
            self.assertTrue(c["problem"] and c["fix"] and c["impact"] and c["doc"].startswith("https://"), c["id"])
        self.assertEqual(len({c["id"] for c in CHECKS}), len(CHECKS))

    def test_readme_documents_every_check(self):
        with open(os.path.join(os.path.dirname(__file__), "..", "README.md"), encoding="utf-8") as f:
            documented = re.findall(r"^\| `([a-z]+\.[a-z_]+)` \|", f.read(), re.M)
        self.assertEqual(sorted(documented), sorted(c["id"] for c in CHECKS))

    def test_cluster_text_is_escaped(self):
        self.cr("Valkey", "hc-single")["status"]["state"] = "<script>alert(1)</script>"
        h = render(analyze(self.s))
        self.assertNotIn("<script>alert", h)
        self.assertEqual(h.count("<script"), 1)

    def test_self_contained(self):
        h = render(analyze(self.s))
        self.assertFalse(re.search(r'(src|@import|url\()\s*=?\s*["\']?https?:', h))

    def test_unreachable_and_empty(self):
        s = {"schema": 1, "collected_at": "2026-12-22T00:00:00+00:00", "clusters": [{"name": "x", "unreachable": "refused"}]}
        self.assertIn("could not be checked", render(analyze(s)))

    def test_comparison(self):
        old = copy.deepcopy(self.s)
        self.pod("hc-single-0")["unauthenticated_access"] = True
        cmp_ = analyze(self.s, old)["comparison"]
        self.assertEqual([x["title"] for x in cmp_["new"]], ["Commands are accepted without a password"])
        self.assertEqual(cmp_["fixed"], [])
        back = analyze(old, self.s)["comparison"]
        self.assertEqual(len(back["fixed"]), 1)


class ModelTest(unittest.TestCase):
    def test_helpers(self):
        now = when("2026-12-22T23:20:00Z")
        self.assertEqual([t.hour for t in cron_fires("0 */6 * * *", now)], [18, 12])
        self.assertIsNone(cron_fires("nonsense", now))
        self.assertEqual((size("0 B"), size(""), size("4.1 Ki")), (0.0, None, 4.1 * 1024))
        self.assertTrue(selects({}, {"a": "b"}))
        self.assertFalse(selects({"matchExpressions": [{"key": "a", "operator": "DoesNotExist"}]}, {"a": "b"}))


if __name__ == "__main__":
    unittest.main()
