"""Missing, partial and unusual data. A gap must never become a pass, a false alarm or silence."""
import copy
import datetime
import json

from test_analyze import Base, SNAP
from valkey_hc.analyze import analyze
from valkey_hc.checks import level
from valkey_hc.model import cron_fires, quantity, when

NS = "valkey-test"
DENIED = "Error from server (Forbidden)"
KINDS = ("Valkey", "ValkeyReplication", "ValkeySentinel", "ValkeyCluster")


class Faults(Base):
    def unreadable(self, name):
        for part in ("kube", "custom_resources"):
            if name in self.c[part]:
                self.c[part][name] = []
        self.c["errors"][name] = DENIED

    def info(self, pod):
        return self.pod(pod)["valkey"]["info"]["data"]

    def two_samples(self, pod, **after):
        p = self.pod(pod)
        p["valkey"]["info_2"] = {"data": dict(p["valkey"]["info"]["data"], **after)}
        p["sampled_at"], p["resampled_at"] = 1000.0, 1060.0

    def exporter_only(self, *pods):
        for n in pods:
            self.pod(n)["valkey"] = {"info": {"error": "NOAUTH"}}

    def ready(self, name, value):
        for c in self.obj(name)["status"]["conditions"]:
            if c["type"] == "Ready":
                c["status"] = str(value)

    def loss(self, inst, pod):
        node = self.obj(pod)["spec"]["nodeName"]
        for n in analyze(self.s)["clusters"][0]["node_loss"]:
            if n["node"] == node:
                return next(x for x in n["effects"] if x["instance"].endswith(inst))


class SeverityReasonTest(Faults):
    """When severity depends on the situation, the text says why."""

    def test_missing_backup_depends_on_persistence(self):
        for check in ("backup.schedule", "backup.recent"):
            self.expect(check, "hc-single", "warning", "persistence is off")
        self.expect("backup.schedule", "hc-repl", "critical", "keeps its data on disk")
        self.expect("backup.recent", "hc-restored", "critical", "keeps its data on disk")

    def test_all_copies_on_one_node(self):
        pods = ["hc-sentinel-data-%d" % n for n in range(3)]
        nodes = sorted({n["metadata"]["name"] for n in self.c["kube"]["nodes"]})
        for n, p in enumerate(pods):
            self.obj(p)["spec"]["nodeName"] = nodes[0] if n < 2 else nodes[1]
        self.expect("ha.spread", "hc-sentinel", "warning", "hc-sentinel-data-0, hc-sentinel-data-1 share node")
        self.obj(pods[2])["spec"]["nodeName"] = nodes[0]
        self.expect("ha.spread", "hc-sentinel", "critical", "all 3 data pods are on node " + nodes[0])

    def test_severity_matches_the_number_shown(self):
        self.assertEqual([level(x, 0.05, 0.25) for x in (0.044, 0.046, 0.244, 0.246, 0.25)],
                         ["pass", "warning", "warning", "critical", "critical"])
        for limit_share, status in ((0.996, "critical"), (0.804, "pass"), (0.806, "warning")):
            limit = 256 * 1024 ** 2
            self.info("hc-repl-0")["maxmemory"] = self.info("hc-repl-1")["maxmemory"] = str(int(limit * limit_share))
            self.expect("config.maxmemory", "hc-repl", status)


class UnreadableTest(Faults):
    def test_failed_reads_are_not_assessed(self):
        for kind, check, inst in (
                ("ValkeyBackup", "backup.recent", "hc-repl"), ("ValkeyBackup", "backup.fresh", "hc-repl"),
                ("ValkeyBackup", "backup.location", "hc-repl"), ("ValkeyBackup", "backup.restore", "hc-repl"),
                ("ValkeyClusterBackup", "backup.recent", "hc-cluster"),
                ("ValkeyBackupSchedule", "backup.schedule", "hc-repl"), ("ValkeyBackupLocation", "backup.location", "hc-sentinel"),
                ("ValkeyRestore", "backup.restore", "hc-sentinel"), ("ValkeyVersion", "upgrade.version", "hc-repl"),
                ("ValkeyImageSet", "operator.images", ""), ("ValkeyBackup", "upgrade.ready", "hc-sentinel"),
                ("pods", "ha.pods", "hc-repl"), ("statefulsets", "ha.pods", "hc-repl"),
                ("ValkeyReplication", "ha.pods", "hc-sentinel"), ("nodes", "ha.spread", "hc-sentinel"),
                ("nodes", "kubernetes.capacity", ""), ("nodes", "kubernetes.nodes", ""), ("pods", "operator.running", ""),
                ("storageclasses", "backup.persistence", "hc-restored"), ("certificates", "operator.webhooks", ""),
                ("services", "observability.scraped", "hc-repl"), ("pvcs", "backup.persistence", "hc-repl")):
            self.setUp()
            if kind == "pods":
                self.c["pods"] = []
            if kind == "statefulsets":
                self.c["pods"] = []
            if kind == "ValkeyReplication":
                self.c["pods"] = [p for p in self.c["pods"] if p["role"] == "sentinel"]
            if kind == "services":
                self.c["errors"].pop("podmonitors", None), self.c["errors"].pop("servicemonitors", None)
            self.unreadable(kind)
            r = self.result(check, inst)
            self.assertIsNotNone(r, (kind, check))
            self.assertEqual(r["status"], "not_assessed", (kind, check, r["evidence"], r["note"]))

    def test_no_failed_read_ever_creates_a_pass_or_an_alarm(self):
        """Fail every list in turn: no check may improve, and none may become a new critical."""
        base = {(r["id"], r["instance"]): r["status"] for r in analyze(SNAP)["results"]}
        for name in list(SNAP["clusters"][0]["kube"]) + list(SNAP["clusters"][0]["custom_resources"]):
            self.setUp()
            self.unreadable(name)
            if name in ("pods", "statefulsets"):
                self.c["pods"] = []
            a = analyze(self.s)
            for r in a["results"]:
                was = base.get((r["id"], r["instance"]))
                if r["status"] in ("critical", "pass"):
                    self.assertEqual(r["status"], was, (name, r["id"], r["instance"], r["evidence"]))
            if name not in KINDS:
                self.assertEqual(set(base) - {(r["id"], r["instance"]) for r in a["results"]}, set(), name)

    def test_incomplete_inventory_is_flagged(self):
        self.assertEqual(analyze(self.s)["clusters"][0]["incomplete"], [])
        for n in KINDS + ("discovery", "pods", "statefulsets", "mapping"):
            self.setUp()
            self.unreadable(n)
            self.assertEqual(len(analyze(self.s)["clusters"][0]["incomplete"]), 1, n)

    def test_no_pods_is_not_a_pass(self):
        self.c["pods"] = []
        for r in analyze(self.s)["results"]:
            if r["id"] in ("security.pod", "security.exposure", "kubernetes.restarts", "kubernetes.events", "operator.images",
                           "security.auth", "security.network", "ha.spread", "ha.placement_rule", "config.resources",
                           "kubernetes.throttling", "kubernetes.usage", "ha.quorum", "ha.sentinel_view"):
                self.assertEqual(r["status"], "not_assessed", r["id"])
        self.assertIsNotNone(self.result("ha.quorum", "hc-sentinel"))
        self.assertIsNone(self.result("ha.quorum", "hc-repl"))
        self.expect("ha.pods", "hc-repl", "critical")

    def test_no_sentinel_pods(self):
        self.c["pods"] = [p for p in self.c["pods"] if p["role"] == "data"]
        self.expect("ha.quorum", "hc-sentinel", "not_assessed")
        self.expect("security.auth", "hc-sentinel", "not_assessed")

    def test_one_bad_pod_does_not_hide_another(self):
        del self.info("hc-repl-0")["used_memory"]
        self.info("hc-repl-1")["used_memory"] = str(255 * 2 ** 20)
        self.expect("performance.memory", "hc-repl", "critical", "hc-repl-0")

    def test_volume_without_usage(self):
        for k in self.c["kubelet"].values():
            k["volumes"] = []
        node = next(iter(self.c["kubelet"].values()))
        node["volumes"] = [{"pod": {"namespace": NS, "name": "hc-repl-0"}, "volumes": [{"pvcRef": {"name": "v"}, "capacityBytes": 5}]},
                           {"pod": {"namespace": NS, "name": "hc-repl-1"}, "volumes": [{"pvcRef": {"name": "v"}, "capacityBytes": 100, "usedBytes": 95}]}]
        self.expect("kubernetes.volumes", "hc-repl", "critical", "hc-repl-0")


class AvailabilityTest(Faults):
    def test_cluster_missing_a_pod(self):
        self.c["pods"] = [p for p in self.c["pods"] if p["pod"] != "hc-cluster-3"]
        self.expect("ha.pods", "hc-cluster", "critical", "3 of at least 4")

    def test_unreadable_replica_is_not_zero_replicas(self):
        p = self.pod("hc-repl-1")
        p["valkey"] = {"info": {"error": "NOAUTH"}}
        p.pop("exporter")
        self.expect("ha.replicas", "hc-repl", "not_assessed")

    def test_sentinel_view_with_unknown_roles(self):
        for n in range(3):
            self.pod("hc-sentinel-data-%d" % n)["valkey"] = {"info": {"error": "x"}}
            self.obj("hc-sentinel-data-%d" % n)["metadata"]["labels"].pop("valkey-role", None)
        self.expect("ha.sentinel_view", "hc-sentinel", "not_assessed")

    def test_unscheduled_pods_do_not_share_a_node(self):
        for n in range(3):
            self.obj("hc-sentinel-data-%d" % n)["spec"].pop("nodeName")
        self.expect("ha.spread", "hc-sentinel", "not_assessed")

    def test_placement_rule_must_apply_to_these_pods(self):
        def rule(labels, key="kubernetes.io/hostname"):
            for n in ("hc-repl-0", "hc-repl-1"):
                self.obj(n)["spec"]["affinity"] = {"podAntiAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": [
                    {"labelSelector": labels, "topologyKey": key}]}}
        rule({"matchLabels": {"app": "unrelated"}})
        self.expect("ha.placement_rule", "hc-repl", "warning")
        rule({"matchLabels": {"app": self.obj("hc-repl-0")["metadata"]["labels"]["app"]}}, "made.up/key")
        self.expect("ha.placement_rule", "hc-repl", "warning")
        rule({"matchLabels": {"app": self.obj("hc-repl-0")["metadata"]["labels"]["app"]}})
        self.expect("ha.placement_rule", "hc-repl", "pass")

    def test_budget_edge_cases(self):
        def budget(spec, allowed):
            self.c["kube"]["pdbs"] = [{"metadata": {"name": "b", "namespace": NS}, "spec": spec,
                                       "status": {"disruptionsAllowed": allowed, "expectedPods": 2}}]
        budget({"maxUnavailable": 1}, 1)
        self.expect("ha.pdb", "hc-repl", "warning", "no budget covers")
        sel = {"matchLabels": {"app": self.obj("hc-repl-0")["metadata"]["labels"]["app"]}}
        budget({"maxUnavailable": "100%", "selector": sel}, 2)
        self.expect("ha.pdb", "hc-repl", "warning", "all 2")
        budget({"maxUnavailable": 1, "selector": sel}, 1)
        self.expect("ha.pdb", "hc-repl", "pass")

    def test_odd_pod_elsewhere_does_not_hide_an_unready_pod(self):
        self.c["errors"]["mapping"] = "no Valkey container recognised in other-pod"
        self.expect("ha.pods", "hc-repl", "not_assessed")
        self.ready("hc-repl-1", False)
        self.expect("ha.pods", "hc-repl", "critical", "hc-repl-1 is not ready")

    def test_unread_sentinels_give_the_real_reason(self):
        self.c["pods"] = [p for p in self.c["pods"] if p["role"] == "sentinel"]
        for p in self.c["pods"]:
            p["valkey"] = {"masters": {"error": "NOAUTH"}}
        self.expect("ha.sentinel_view", "hc-sentinel", "not_assessed", "NOAUTH")

    def test_unmapped_shard_member(self):
        self.obj("hc-cluster-0")["status"].pop("podIP")
        r = self.result("ha.shards", "hc-cluster")
        self.assertNotIn("unknown primary", json.dumps(r["evidence"]))
        self.assertIn("could not be matched", r["note"])
        self.assertEqual(self.loss("hc-cluster", "hc-cluster-0")["outcome"], "unknown")

    def test_lag_names_the_replica_and_never_vanishes(self):
        self.assertNotIn('"10:', json.dumps(self.result("ha.lag", "hc-repl")["evidence"]))
        self.expect("ha.lag", "hc-repl", "pass", "hc-repl-1")
        for k in [k for k in self.info("hc-repl-0") if k.startswith("slave")]:
            del self.info("hc-repl-0")[k]
        self.expect("ha.lag", "hc-repl", "not_assessed")

    def test_dr_replica_that_is_really_a_primary(self):
        self.cr("ValkeyReplication", "hc-repl")["spec"]["deploymentOptions"] = {"replicaOf": {"host": "dc1"}}
        self.expect("ha.primary", "hc-repl", "warning")
        self.expect("backup.dr", "hc-repl", "warning", "dc1")

    def test_restart_between_samples_is_not_a_rate(self):
        self.two_samples("hc-single-0", run_id="other", used_cpu_user_main_thread="1")
        self.expect("performance.cpu", "hc-single", "not_assessed", "restarted")
        self.two_samples("hc-single-0", uptime_in_seconds="1")
        self.expect("performance.cpu", "hc-single", "not_assessed", "restarted")


class NodeLossTest(Faults):
    def primary(self):
        return next(p["pod"] for p in self.c["pods"] if p["pod"].startswith("hc-sentinel-data")
                    and p["valkey"]["info"]["data"]["role"] == "master")

    def test_healthy_primary_fails_over(self):
        self.assertEqual(self.loss("hc-sentinel", self.primary())["outcome"], "failover")

    def test_unhealthy_replicas_cannot_take_over(self):
        prim = self.primary()
        for n in range(3):
            name = "hc-sentinel-data-%d" % n
            if name != prim:
                self.ready(name, False)
        self.assertEqual(self.loss("hc-sentinel", prim)["outcome"], "outage")
        self.setUp()
        for n in range(3):
            if "hc-sentinel-data-%d" % n != prim:
                self.info("hc-sentinel-data-%d" % n)["master_link_status"] = "down"
        self.assertEqual(self.loss("hc-sentinel", prim)["outcome"], "outage")

    def test_unready_sentinels_do_not_vote(self):
        self.ready("hc-sentinel-sentinel-1", False)
        self.ready("hc-sentinel-sentinel-2", False)
        self.assertEqual(self.loss("hc-sentinel", self.primary())["outcome"], "outage")

    def test_unknown_roles_are_not_an_outage(self):
        prim = self.primary()
        for n in range(3):
            if "hc-sentinel-data-%d" % n != prim:
                self.pod("hc-sentinel-data-%d" % n)["valkey"] = {"info": {"error": "x"}}
                self.obj("hc-sentinel-data-%d" % n)["metadata"]["labels"].pop("valkey-role", None)
        self.assertEqual(self.loss("hc-sentinel", prim)["outcome"], "unknown")

    def test_majority_counts_missing_sentinels(self):
        self.cr("ValkeySentinel", "hc-sentinel")["spec"]["clusterSize"] = 5
        self.assertEqual(self.loss("hc-sentinel", self.primary())["outcome"], "outage")

    def test_odd_values_do_not_stop_the_report(self):
        self.cr("ValkeySentinel", "hc-sentinel")["spec"].setdefault("valkeySentinelConfig", {})["downAfterMilliseconds"] = "30s"
        self.assertEqual(self.loss("hc-sentinel", self.primary())["outcome"], "unknown")
        self.setUp()
        self.pod("hc-cluster-0")["valkey"]["cluster_nodes"]["data"] = "garbage"
        analyze(self.s)

    def test_instance_without_pods_is_unknown(self):
        self.c["pods"] = [p for p in self.c["pods"] if not p["pod"].startswith("hc-repl")]
        self.assertEqual(self.loss("hc-repl", "hc-single-0")["outcome"], "unknown")


class BackupTest(Faults):
    def cluster_backup(self, name, status, created=None):
        b = copy.deepcopy(self.cr("ValkeyClusterBackup", "cluster-data"))
        b["metadata"].update(name=name, creationTimestamp=created or self.s["collected_at"])
        b["status"] = status
        self.c["custom_resources"]["ValkeyClusterBackup"].append(b)

    def test_running_cluster_backup_is_not_a_failure(self):
        self.cluster_backup("now", {"state": "Running"})
        self.expect("backup.recent", "hc-cluster", "pass")

    def test_old_failure_without_completion_time(self):
        self.cluster_backup("old", {"state": "Failed"}, "2025-01-01T00:00:00Z")
        self.expect("backup.recent", "hc-cluster", "pass")

    def test_succeeded_without_completion_time(self):
        self.cr("ValkeyClusterBackup", "cluster-data")["status"].pop("timeCompleted")
        self.expect("backup.recent", "hc-cluster", "pass")

    def test_missing_shard_records(self):
        cr = self.c["custom_resources"]
        cr["ValkeyBackup"] = [b for b in cr["ValkeyBackup"] if not b["metadata"]["name"].startswith("cluster-data")]
        self.expect("backup.recent", "hc-cluster", "not_assessed", "cannot be read")
        self.setUp()
        del self.cr("ValkeyClusterBackup", "cluster-data")["status"]["backups"][1:]
        self.expect("backup.recent", "hc-cluster", "not_assessed", "1 of 3 shards")
        self.cr("ValkeyClusterBackup", "cluster-data")["status"]["backups"] = []
        self.expect("backup.recent", "hc-cluster", "critical", "no shard")

    def test_adding_shards_does_not_condemn_older_backups(self):
        self.cr("ValkeyCluster", "hc-cluster")["spec"]["valkeyClusterConfig"]["primaries"] = 6
        self.expect("backup.recent", "hc-cluster", "not_assessed", "3 of 6 shards")

    def test_newer_backup_that_cannot_be_verified(self):
        self.s["collected_at"] = "2026-12-24T23:24:00+00:00"
        self.cluster_backup("newer", {"state": "Succeeded", "backups": ["a", "b", "c"], "timeCompleted": "2026-12-24T20:00:00Z"})
        self.expect("backup.recent", "hc-cluster", "not_assessed", "newer")

    def test_restore_whose_source_is_gone(self):
        r = self.cr("ValkeyRestore", "restore-test")
        src = r["spec"]["sourceBackup"]["name"]
        cr = self.c["custom_resources"]
        cr["ValkeyBackup"] = [b for b in cr["ValkeyBackup"] if b["metadata"]["name"] != src]
        self.expect("backup.restore", "hc-sentinel", "not_assessed", "restore-test")

    def test_fresh_on_a_dr_replica(self):
        self.cr("ValkeyReplication", "hc-repl")["spec"]["deploymentOptions"] = {"replicaOf": {"host": "dc1"}}
        self.info("hc-repl-0").update(role="slave", master_host="dc1", master_link_status="up", rdb_changes_since_last_save="0")
        self.expect("backup.fresh", "hc-repl", "pass")

    def schedule(self, *crons):
        base = self.c["custom_resources"]["ValkeyBackupSchedule"][0]
        out = []
        for n, x in enumerate(crons):
            s = copy.deepcopy(base)
            s["metadata"].update(name="s%d" % n, creationTimestamp="2025-01-01T00:00:00Z")
            s["spec"]["schedule"] = x
            out.append(s)
        self.c["custom_resources"]["ValkeyBackupSchedule"] = out

    def at(self, now, backup):
        self.s["collected_at"] = now
        for b in self.c["custom_resources"]["ValkeyBackup"]:
            b["status"]["timeCompleted"] = b["metadata"]["creationTimestamp"] = backup

    def test_age_limit_follows_the_schedule(self):
        monday, friday = "2026-12-21T01:00:00+00:00", "2026-12-18T02:01:00Z"
        for cron, now, backup, want in (
                ("0 2 * * 1-5", monday, friday, "pass"), ("0 2 * * 1-5", monday, "2026-12-16T02:01:00Z", "critical"),
                ("0 2 * * SUN", "2026-12-24T01:00:00+00:00", "2026-12-20T02:01:00Z", "pass"),
                ("@every 168h", "2026-12-24T01:00:00+00:00", "2026-12-20T02:01:00Z", "pass"),
                ("nonsense", monday, friday, "not_assessed")):
            self.setUp()
            self.schedule(cron)
            self.at(now, backup)
            self.assertEqual(self.result("backup.recent", "hc-sentinel")["status"], want, cron)

    def test_strictest_schedule_counts(self):
        self.schedule("*/30 * * * *", "0 2 * * 0")
        self.at("2026-12-22T12:00:00+00:00", "2026-12-14T12:00:00Z")
        self.expect("backup.recent", "hc-sentinel", "critical")

    def test_schedule_without_status(self):
        self.c["custom_resources"]["ValkeyBackupSchedule"][0].pop("status")
        self.expect("backup.schedule", "hc-sentinel", "not_assessed")

    def test_missing_save_status(self):
        del self.info("hc-repl-0")["rdb_last_bgsave_status"]
        self.expect("backup.saves", "hc-repl", "not_assessed")

    def test_exporter_reports_failed_aof(self):
        self.exporter_only("hc-repl-0", "hc-repl-1")
        d = self.pod("hc-repl-0")["exporter"]["data"]
        d[:] = [l for l in d if "aof_enabled" not in l and "aof_last_write_status" not in l]
        d += ["redis_aof_enabled 1", "redis_aof_last_write_status 0"]
        self.expect("backup.saves", "hc-repl", "critical", "AOF")

    def test_missing_volume_claims(self):
        self.c["kube"]["pvcs"] = []
        self.expect("backup.persistence", "hc-restored", "not_assessed", "not found")

    def test_failure_followed_by_success(self):
        old = copy.deepcopy(self.cr("ValkeyRestore", "restore-test"))
        old["metadata"]["name"] = "old"
        old["status"] = {"state": "Failed", "timeStarted": "2026-12-01T00:00:00Z", "timeCompleted": "2026-12-01T00:01:00Z"}
        src = old["spec"]["sourceBackup"]["name"]
        self.c["custom_resources"]["ValkeyRestore"].append(old)
        inst = "hc-sentinel" if src in ("good", "sentinel-data") else "hc-repl"
        self.expect("backup.restore", inst, "pass")
        old["status"]["timeStarted"] = old["status"]["timeCompleted"] = "2026-12-22T23:59:00Z"
        self.expect("backup.restore", inst, "critical")

    def test_upgrade_failure_followed_by_success(self):
        up = lambda n, st, t: {"metadata": {"name": n, "namespace": NS, "creationTimestamp": t},
                               "spec": {"valkeyInstance": {"name": "hc-repl"}}, "status": {"state": st}}
        cr = self.c["custom_resources"]
        cr["ValkeyVersionUpgrade"] = [up("a", "Failed", "2026-12-01T00:00:00Z")]
        self.expect("upgrade.ready", "hc-repl", "critical")
        cr["ValkeyVersionUpgrade"].append(up("b", "Succeeded", "2026-12-02T00:00:00Z"))
        self.assertNotEqual(self.result("upgrade.ready", "hc-repl")["status"], "critical")


class SecurityTest(Faults):
    def test_user_without_password_on_a_later_pod(self):
        self.pod("hc-repl-1")["valkey"]["acl"] = {"data": ["user app on nopass ~* &* +@all"]}
        self.expect("security.users", "hc-repl", "critical", "hc-repl-1")

    def test_full_access_through_a_selector_and_default(self):
        for n in ("hc-repl-0", "hc-repl-1"):
            self.pod(n)["valkey"]["acl"] = {"data": ["user default on #<hash> ~* &* +@all", "user app on #<hash> ~a +@read",
                                                     "user bot on #<hash> resetchannels -@all (~* &* +@all)"]}
        self.expect("security.users", "hc-repl", "advisory", "user bot has full access")
        self.expect("security.users", "hc-repl", "advisory", "user default has full access")

    def test_open_network_rules(self):
        labels = self.obj("hc-single-0")["metadata"]["labels"]
        for src, want in (({"ipBlock": {"cidr": "0.0.0.0/0"}}, "advisory"), ({"namespaceSelector": {}}, "advisory"),
                          ({"namespaceSelector": {}, "podSelector": {"matchLabels": {"a": "b"}}}, "pass"),
                          ({"ipBlock": {"cidr": "10.0.0.0/8"}}, "pass"), ({"podSelector": {}}, "pass")):
            self.c["kube"]["networkpolicies"] = [{"metadata": {"name": "n", "namespace": NS}, "spec": {
                "podSelector": {"matchLabels": {"app": labels["app"]}}, "policyTypes": ["Ingress"], "ingress": [{"from": [src]}]}}]
            self.expect("security.network", "hc-single", want)

    def test_external_ips(self):
        s = next(s for s in self.c["kube"]["services"] if s["metadata"]["name"] == "hc-single-headless")
        s["spec"]["externalIPs"] = ["1.2.3.4"]
        self.expect("security.exposure", "hc-single", "critical", "external")

    def test_every_pod_is_inspected(self):
        box = self.obj("hc-sentinel-data-2")["spec"]["containers"][0]
        box.setdefault("securityContext", {})["privileged"] = True
        self.expect("security.pod", "hc-sentinel", "critical", "hc-sentinel-data-2")
        box["resources"] = {}
        self.expect("config.resources", "hc-sentinel", "warning", "hc-sentinel-data-2")

    def test_burst_of_denials(self):
        self.info("hc-single-0").update(uptime_in_seconds=str(90 * 86400), acl_access_denied_auth="0")
        self.two_samples("hc-single-0", acl_access_denied_auth="1000", uptime_in_seconds=str(90 * 86400 + 60))
        self.expect("security.denied", "hc-single", "warning", "1000")

    def test_console_on_port_80(self):
        self.c["kube"]["services"].append({"metadata": {"name": "valkey-admin", "namespace": NS}, "spec": {
            "type": "LoadBalancer", "ports": [{"port": 80, "targetPort": 8080}]}})
        self.expect("security.consoles", "", "critical")


class PerformanceTest(Faults):
    def test_memory_uses_the_smaller_limit(self):
        self.info("hc-single-0").update(maxmemory=str(10 ** 10), used_memory=str(250 * 2 ** 20))
        self.expect("performance.memory", "hc-single", "critical")

    def test_slow_reads_from_exporter(self):
        self.exporter_only("hc-repl-0", "hc-repl-1")
        self.pod("hc-repl-0")["exporter"]["data"] += ['redis_commands_total{cmd="hgetall"} 100',
                                                      'redis_commands_duration_seconds_total{cmd="hgetall"} 5']
        self.expect("performance.commands", "hc-repl", "warning", "HGETALL averages 50.0 ms")

    def test_rejected_keys_calls_did_not_run(self):
        self.info("hc-single-0")["cmdstat_keys"] = "calls=0,usec=0,usec_per_call=0.00,rejected_calls=4"
        self.expect("performance.commands", "hc-single", "pass")

    def test_unreadable_latency(self):
        self.pod("hc-single-0")["valkey"]["latency"] = {"error": "NOPERM"}
        self.expect("performance.latency", "hc-single", "not_assessed")

    def test_disabled_slow_log(self):
        cfg = self.pod("hc-single-0")["valkey"]["config"]["data"]
        self.pod("hc-single-0")["valkey"]["slowlog"] = {"data": []}
        cfg["slowlog-max-len"] = "0"
        self.expect("performance.slowlog", "hc-single", "not_assessed")
        cfg["slowlog-max-len"] = "128"
        for v, want in (("-1", "not_assessed"), ("5000000", "not_assessed"), ("10000", "pass")):
            for k in ("commandlog-execution-slower-than", "slowlog-log-slower-than"):
                cfg.pop(k, None)
            cfg["slowlog-log-slower-than"] = v
            self.expect("performance.slowlog", "hc-single", want)
        self.pod("hc-single-0")["valkey"]["config"] = {"error": "NOPERM"}
        self.expect("performance.slowlog", "hc-single", "not_assessed")

    def test_absent_settings_are_not_healthy_values(self):
        self.pod("hc-single-0")["valkey"]["config"]["data"] = {"maxclients": "10"}
        self.expect("config.debug", "hc-single", "not_assessed")
        self.expect("observability.latency", "hc-single", "not_assessed")
        self.two_samples("hc-single-0")
        for d in (self.info("hc-single-0"), self.pod("hc-single-0")["valkey"]["info_2"]["data"]):
            d.pop("used_cpu_user_main_thread", None)
        self.expect("performance.cpu", "hc-single", "not_assessed")

    def test_old_refused_connections(self):
        self.info("hc-single-0")["rejected_connections"] = "1"
        self.expect("performance.clients", "hc-single", "warning", "refused 1")
        self.two_samples("hc-single-0", rejected_connections="9")
        self.expect("performance.clients", "hc-single", "critical", "refusing")

    def test_evictions_without_second_sample(self):
        self.pod("hc-single-0")["valkey"].pop("info_2", None)
        self.assertNotIn("/s now", json.dumps(self.result("performance.evictions", "hc-single")["evidence"]))

    def test_forecast_needs_every_pod(self):
        end = int(when(self.s["collected_at"]).timestamp())
        vals = [[end - 3600 * (100 - n), "1000"] for n in range(100)]
        self.c["history"] = {"volume": {"data": []}, "memory": {"data": [
            {"metric": {"namespace": NS, "pod": "hc-sentinel-data-0"}, "values": vals}]}}
        self.expect("capacity.memory", "hc-sentinel", "not_assessed", "hc-sentinel-data-2")


    def test_volume_of_unknown_size(self):
        end = int(when(self.s["collected_at"]).timestamp())
        claims = [c for c in self.c["kube"]["pvcs"] if "hc-sentinel-data" in c["metadata"]["name"]]
        self.c["history"] = {"memory": {"data": []}, "volume": {"data": [{"metric": {
            "namespace": NS, "persistentvolumeclaim": c["metadata"]["name"]}, "values": [[end - 3600 * (100 - n), "1000"] for n in range(100)]} for c in claims]}}
        self.expect("capacity.volume", "hc-sentinel", "pass")
        del claims[1]["status"]["capacity"]
        self.expect("capacity.volume", "hc-sentinel", "not_assessed", claims[1]["metadata"]["name"])

    def test_odd_exporter_value(self):
        self.exporter_only("hc-repl-0", "hc-repl-1")
        self.pod("hc-repl-0")["exporter"]["data"] += ["redis_latest_fork_seconds NaN", "redis_memory_used_bytes x"]
        self.expect("performance.memory", "hc-repl", "pass")


class PlatformTest(Faults):
    def node(self):
        name = self.obj("hc-single-0")["spec"]["nodeName"]
        return next(n for n in self.c["kube"]["nodes"] if n["metadata"]["name"] == name)

    def test_custom_node_conditions(self):
        self.node()["status"]["conditions"].append({"type": "EtcdIsVoter", "status": "True"})
        self.assertNotEqual(self.result("kubernetes.nodes", "")["status"], "critical")
        self.node()["status"]["conditions"].append({"type": "DiskPressure", "status": "True"})
        self.expect("kubernetes.nodes", "", "critical", "DiskPressure")

    def test_nodes_without_metrics(self):
        name = self.node()["metadata"]["name"]
        m = self.c["kube"]["node_metrics"]
        m[:] = [x for x in m if x["metadata"]["name"] != name]
        self.expect("kubernetes.nodes", "", "not_assessed", name)
        del m[:]
        self.expect("kubernetes.nodes", "", "not_assessed")

    def test_dedicated_and_draining_nodes(self):
        nodes = self.c["kube"]["nodes"]
        for n in nodes:
            n["spec"]["taints"] = [{"key": "valkey", "value": "only", "effect": "NoSchedule"}]
        self.expect("kubernetes.capacity", "", "warning")
        for p in self.c["kube"]["pods"]:
            p["spec"]["tolerations"] = [{"key": "valkey", "operator": "Equal", "value": "only"}]
        self.assertNotEqual(self.result("kubernetes.capacity", "")["status"], "warning")
        for p in self.c["kube"]["pods"]:  # a standalone instance does not need three nodes
            if p["metadata"]["name"].startswith("hc-single"):
                p["spec"]["tolerations"] = []
        self.assertNotEqual(self.result("kubernetes.capacity", "")["status"], "warning")
        for n in nodes:
            n["spec"]["taints"] = [{"key": "x", "effect": "NoExecute"}]
        self.expect("kubernetes.capacity", "", "warning")

    def test_operator_pods(self):
        op = next(p for p in self.c["kube"]["pods"] if p["metadata"]["name"].startswith("valkey-operator"))
        job = copy.deepcopy(op)
        job["metadata"].update(name="hook", ownerReferences=[{"kind": "Job", "name": "j", "uid": "j"}])
        job["status"] = {"phase": "Succeeded", "containerStatuses": [{"name": "x", "ready": False}]}
        self.c["kube"]["pods"].append(job)
        self.expect("operator.running", "", "pass")
        op["status"] = {"phase": "Pending"}
        self.expect("operator.running", "", "critical", "Pending")

    def test_operator_log_missing(self):
        self.c["operator"] = []
        self.expect("operator.errors", "", "not_assessed")

    def test_no_webhooks_and_late_certificate(self):
        cert = next(c for c in self.c["kube"]["certificates"] if "operator" in c["metadata"]["namespace"] or True)
        cert["status"].update(notAfter="2027-01-04T00:00:00Z", renewalTime="2026-12-10T00:00:00Z")
        self.expect("operator.webhooks", "", "warning", "renewal")
        self.c["kube"]["validatingwebhooks"] = self.c["kube"]["mutatingwebhooks"] = []
        self.assertNotEqual(self.result("operator.webhooks", "")["status"], "pass")

    def test_mirrored_images_are_not_compared(self):
        for s in self.c["custom_resources"]["ValkeyImageSet"]:
            s["spec"] = {"exporter": "mirror.local/x/exporter:1"}
        self.expect("operator.images", "", "not_assessed")

    def test_version_of_every_pod(self):
        for n in ("hc-repl-0", "hc-repl-1"):
            self.pod(n)["valkey"] = {"info": {"error": "x"}}
            self.pod(n).pop("exporter")
        self.expect("upgrade.version", "hc-repl", "pass")  # falls back to the image tag
        self.obj("hc-repl-1")["spec"]["containers"][0]["image"] = "x@sha256:1"
        self.expect("upgrade.version", "hc-repl", "not_assessed", "hc-repl-1")

    def test_old_oom_kill(self):
        s = self.obj("hc-single-0")["status"]["containerStatuses"][0]
        s["lastState"] = {"terminated": {"reason": "OOMKilled", "finishedAt": "2025-12-01T00:00:00Z"}}
        self.expect("kubernetes.restarts", "hc-single", "warning", "out of memory")

    def test_no_memory_limit(self):
        for p in ("hc-single-0",):
            for c in self.obj(p)["spec"]["containers"]:
                c["resources"] = {}
        self.expect("kubernetes.usage", "hc-single", "not_assessed", "no memory limit")

    def test_rare_serious_event_is_kept(self):
        ev = lambda r, n: {"type": "Warning", "reason": r, "count": n, "involvedObject": {"name": "hc-single-0", "namespace": NS}}
        self.c["kube"]["events"] = [ev("Noise%d" % n, 50) for n in range(8)] + [ev("FailedMount", 1)]
        self.expect("kubernetes.events", "hc-single", "warning", "FailedMount")


class ComparisonTest(Faults):
    def diff(self, old):
        return analyze(self.s, old)["comparison"]

    def test_newly_assessed_is_not_new(self):
        old = copy.deepcopy(self.s)
        next(p for p in old["clusters"][0]["pods"] if p["pod"] == "hc-single-0")["unauthenticated_access"] = None
        self.pod("hc-single-0")["unauthenticated_access"] = True
        d = self.diff(old)
        self.assertEqual((d["new"], len(d["first_seen"])), ([], 1))

    def test_lost_coverage_is_listed(self):
        old = copy.deepcopy(self.s)
        self.pod("hc-single-0")["unauthenticated_access"] = None
        self.assertEqual([(x["before"], x["after"]) for x in self.diff(old)["unverified"]], [("pass", "not_assessed")])

    def test_cluster_without_a_baseline(self):
        old = dict(self.s, clusters=[{"name": self.c["name"], "unreachable": "x"}])
        d = self.diff(old)
        self.assertEqual((d["new"], d["first_seen"], d["no_baseline"]), ([], [], [self.c["name"]]))

    def test_same_name_different_kind(self):
        for part, key in (("Valkey", "hc-single"),):
            self.cr(part, key)["metadata"]["name"] = "hc-repl"
        for p in self.c["pods"]:
            for i in p["instances"]:
                if i["name"] == "hc-single":
                    i["name"] = "hc-repl"
        a = analyze(self.s)
        keys = [i["key"] for i in a["clusters"][0]["instances"]]
        self.assertEqual(len(set(keys)), len(keys))
        bad = sum(r["status"] in ("critical", "warning", "advisory") for r in a["results"])
        self.assertEqual(analyze(self.s, copy.deepcopy(self.s))["comparison"]["unchanged"], bad)


class HelperTest(Faults):
    def test_quantities(self):
        self.assertEqual([quantity(x) for x in ("1e9", "1E", "2Pi", "1.5Gi", "500m", "x")],
                         [1e9, 1e18, 2 * 2 ** 50, 1.5 * 2 ** 30, 0.5, None])

    def test_cron(self):
        now = when("2026-12-21T01:00:00Z")
        d = lambda *a: datetime.datetime(*a, tzinfo=datetime.timezone.utc)
        self.assertEqual(cron_fires("0 2 * * MON-FRI", now), [d(2026, 12, 18, 2), d(2026, 12, 17, 2)])
        self.assertEqual(cron_fires("0 0 1 JAN *", now), [d(2026, 1, 1), d(2025, 1, 1)])
        self.assertEqual(cron_fires("@every 1h30m", now)[1], d(2026, 12, 20, 22))
        self.assertIsNone(cron_fires("0 0 * * FOO", now))
        self.assertEqual(cron_fires("0 2 */1 * 1", now), [d(2026, 12, 14, 2), d(2026, 12, 7, 2)])

    def test_cluster_time_wins(self):
        self.c["collected_at"] = "2026-12-22T23:24:57+00:00"
        self.s["collected_at"] = "2027-02-01T00:00:00+00:00"
        self.expect("backup.recent", "hc-sentinel", "pass")


if __name__ == "__main__":
    import unittest
    unittest.main()
