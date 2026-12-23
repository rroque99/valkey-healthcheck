"""Failures, odd input and secrets in unexpected places. Uses a fake kubectl and valkey-cli on PATH."""
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from test_collect import PW, FakeKube, b64, own, pod, run
from valkey_hc import redact
from valkey_hc.collect import (DATA_COMMANDS, GROUP, Collector, build_script, split_output, valkey_query)
from valkey_hc.kube import Kubectl
from valkey_hc.model import EXPORTER

TARGET = {"namespace": "ns", "pod": "p", "container": "c", "port": 6379, "tls": False}


def tool(directory, name, body):
    path = os.path.join(directory, name)
    with open(path, "w") as f:
        f.write("#!/bin/sh\n" + body)
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)


class Failing(FakeKube):
    """A FakeKube where paths containing one of `bad` return an error."""
    def __init__(self, *bad):
        super().__init__()
        self.bad = bad

    def raw_json(self, path):
        if any(path.endswith(b) for b in self.bad):
            return None, "Error from server (Forbidden)"
        return super().raw_json(path)


class RedactionTest(unittest.TestCase):
    def gone(self, o):
        self.assertNotIn(PW, json.dumps(redact.obj(o)))

    def test_annotations_are_dropped(self):
        self.gone({"metadata": {"annotations": {"kapp.k14s.io/original": '{"value":"%s"}' % PW}}})

    def test_container_arguments_and_probes(self):
        self.gone({"containers": [{"args": ["--redis.password=" + PW], "command": ["cli", "-a", PW],
                                   "livenessProbe": {"exec": {"command": ["cli", "-a", PW]},
                                                     "httpGet": {"httpHeaders": [{"name": "Authorization", "value": PW}]}}}]})

    def test_sensitive_field_names(self):
        for k in ("password", "adminPassword", "passphrase", "secretKey", "apiKey", "api_key", "accessKey",
                  "secretAccessKey", "token", "authToken", "clientSecretKey", "credential", "pwd", "adminPass", "redisPass", "auth-pass"):
            self.gone({k: PW})
            self.gone({k: [PW]})
        self.gone({"passwords": [PW]})

    def test_references_are_kept(self):
        o = {"passwordKey": "pw", "userKey": "u", "valkeySecret": {"name": "cred"}, "secretName": "t",
             "secret": "s3-creds", "automountServiceAccountToken": False}
        self.assertEqual(redact.obj(o), o)

    def test_url_credentials(self):
        self.gone({"endpoint": "https://key:%s@s3.example" % PW, "list": ["redis://u:p@%s@h" % PW]})
        self.assertEqual(redact.obj({"e": "https://s3.example/a@b"}), {"e": "https://s3.example/a@b"})

    def test_free_text(self):
        for t in ("redis://u:%s@h", "Authorization: Bearer %s", "password is %s", 'password="two %s"', "credential=%s",
                  "secretAccessKey=%s", "ACL SETUSER a on >%s", "token %s", "requirepass %s", "REDIS_PASS=%s", "adminPass=%s", "AUTH %s", "AUTH user %s"):
            self.assertNotIn(PW, redact.text(t % PW), t)
        self.gone({"status": {"message": "login failed, password: " + PW}})
        self.assertEqual(redact.text("NOAUTH Authentication required."), "NOAUTH Authentication required.")

    def test_acl_username_is_never_mistaken_for_a_hash(self):
        self.assertEqual(redact.acl_line("user #open on nopass ~* +@all"), "user #open on nopass ~* +@all")
        self.assertNotIn(PW, redact.acl_line("user a on >%s ~*" % PW))

    def test_events_logs_and_exporter_lines(self):
        k = FakeKube()
        k.lists["events"] = [own("Event", "e", "e", message="boom " + PW, type="Warning", reason="Failed", count=2,
                                 involvedObject={"name": "r-0", "namespace": "ns", "kind": "Pod"})]
        k.lists["prometheusrules"] = [own("PrometheusRule", "x", "x", spec={"groups": [{"rules": [
            {"alert": "A", "expr": "redis_up == 0", "annotations": {"d": PW}}, {"alert": "B", "expr": "node_up{x='%s'}" % PW}]}]})]
        k.raw = lambda path: ('redis_memory_used_bytes 5\nredis_key_value_as_string{key="k",val="%s"} 1\n' % PW, None)
        snap = run(k, read_secrets=True)
        self.assertNotIn(PW, json.dumps(snap))
        self.assertEqual(snap["kube"]["events"][0]["reason"], "Failed")
        self.assertEqual(next(p for p in snap["pods"] if p["pod"] == "r-0")["exporter"]["data"], ["redis_memory_used_bytes 5"])
        self.assertIn("memory_used_bytes", EXPORTER)


class FailedReadTest(unittest.TestCase):
    def test_every_failed_list_is_recorded(self):
        from valkey_hc.collect import KUBE_RESOURCES
        for name, path in KUBE_RESOURCES.items():
            self.assertIn(name, run(Failing(path))["errors"], name)
        self.assertIn("ValkeySentinel", run(Failing("/valkeysentinels"))["errors"])
        self.assertIn("discovery", run(Failing("/apis/%s/v1" % GROUP))["errors"])
        self.assertIn("version", run(Failing("/version"))["errors"])

    def test_operator_fields_are_saved(self):
        s = run(FakeKube())
        self.assertEqual(s["fields"], {"ValkeySentinel": [
            "spec", "spec.affinity", "spec.free", "spec.free.*", "spec.list", "spec.list.a", "spec.loop", "spec.loop.again",
            "spec.map", "spec.map.*", "spec.size", "status", "status.state"]})

    def test_unreadable_fields_do_not_stop_collection(self):
        for reply in (None, {}, {"components": None}, {"components": {"schemas": {"S": None}}}):
            k = FakeKube()
            k.openapi = reply
            s = run(k)
            self.assertEqual(s["fields"], {}, reply)
            self.assertIn("fields", s["errors"])
            self.assertTrue(s["pods"])

    def test_rule_without_a_spec(self):
        k = FakeKube()
        k.lists["prometheusrules"] = [own("PrometheusRule", "x", "x", spec=None)]
        k.lists["podmonitors"] = [own("PodMonitor", "x", "x", spec=None)]
        self.assertEqual(len(run(k)["kube"]["prometheusrules"]), 1)

    def test_finished_operator_jobs_are_not_read(self):
        k = FakeKube()
        k.lists["pods"].append(own("Pod", "hook", "h", status={"phase": "Succeeded"}, spec={"containers": [{"name": "o", "image": "x/valkey-operator:3"}]}))
        self.assertEqual(run(k)["operator"], [])

    def test_each_cluster_has_its_own_time(self):
        self.assertRegex(run(FakeKube())["collected_at"], r"^\d{4}-.*\+00:00$")

    def test_null_items(self):
        k = FakeKube()
        k.lists["pdbs"] = k.lists["poddisruptionbudgets"] = None
        self.assertEqual(run(k)["kube"]["pdbs"], [])

    def test_one_pod_failing_unexpectedly_does_not_stop_the_run(self):
        k = FakeKube()
        real = k.exec_sh
        def boom(ns, pod, *a):
            if pod == "r-0":
                raise KeyError("surprise")
            return real(ns, pod, *a)
        k.exec_sh = boom
        pods = {p["pod"]: p for p in run(k)["pods"]}
        self.assertIn("KeyError", pods["r-0"]["skipped"])
        self.assertIn("valkey", pods["s-sentinel-0"])

    def test_kinds_in_a_non_preferred_version_are_found(self):
        k = FakeKube()
        real = k.raw_json
        def raw_json(path):
            if path == "/apis":
                return {"groups": [{"name": GROUP, "preferredVersion": {"groupVersion": GROUP + "/v2"},
                                    "versions": [{"groupVersion": GROUP + "/v2"}, {"groupVersion": GROUP + "/v1"}]}]}, None
            if path == "/apis/%s/v2" % GROUP:
                return {"resources": [{"name": "valkeys", "kind": "Valkey", "verbs": ["list"]}]}, None
            return real(path)
        k.raw_json = raw_json
        self.assertLessEqual({"Valkey", "ValkeySentinel"}, set(run(k)["kinds"]))


class MappingTest(unittest.TestCase):
    def names(self, k):
        return {p["pod"]: p["role"] for p in run(k)["pods"]}

    def test_other_owner_listed_first(self):
        k = FakeKube()
        refs = k.lists["pods"][0]["metadata"]["ownerReferences"]
        refs[:] = [{"uid": "stranger"}, dict(refs[0], controller=True)]
        self.assertEqual(self.names(k), {"r-0": "data", "s-sentinel-0": "sentinel"})

    def test_containers_without_declared_ports(self):
        k = FakeKube()
        for p in k.lists["pods"][:2]:
            for c in p["spec"]["containers"]:
                c.pop("ports")
        k.lists["pods"][0]["spec"]["containers"][1]["image"] = "x/tanzu-valkey-instances:1"
        k.lists["pods"][1]["spec"]["containers"][1]["image"] = "x/tanzu-valkey-instances:1"
        self.assertEqual(self.names(k), {"r-0": "data", "s-sentinel-0": "sentinel"})

    def test_unrecognised_pod_is_recorded(self):
        k = FakeKube()
        k.lists["pods"][0]["spec"]["containers"] = [{"name": "odd", "image": "x"}]
        self.assertIn("r-0", run(k)["errors"]["mapping"])


class ReplyTest(unittest.TestCase):
    def ask(self, out, commands=DATA_COMMANDS[:1]):
        kube = mock.Mock()
        kube.exec_sh.return_value = (out, None)
        return valkey_query(kube, TARGET, commands, None)

    def test_cut_short_reply_is_an_error(self):
        full = "@@valkey-hc@@info\n# Server\nrole:master\n"
        self.assertIn("cut short", self.ask(full)["info"]["error"])
        self.assertIn("data", self.ask(full + "@@valkey-hc@@end\n")["info"])
        self.assertIn("data", self.ask(full.strip() + "@@valkey-hc@@end\n")["info"])

    def test_server_states_are_errors(self):
        for t in ("BUSY Valkey is busy running a script.", "LOADING Valkey is loading the dataset in memory",
                  "MASTERDOWN Link with MASTER is down", "CLUSTERDOWN The cluster is down"):
            self.assertIn("error", self.ask("@@valkey-hc@@info\n%s\n@@valkey-hc@@end\n" % t)["info"], t)

    def test_unexpected_text_is_an_error(self):
        self.assertIn("error", self.ask("@@valkey-hc@@info\nsomething else\n@@valkey-hc@@end\n")["info"])


class CredentialTest(unittest.TestCase):
    def cred(self, user, pw):
        c = Collector(FakeKube(), "c", read_secrets=True)
        c.kube.raw_json = lambda path: ({"data": {"username": user, "password": pw}}, None)
        return c.credential({"role": "data", "namespace": "ns", "_specs": [{"valkeySecret": {"name": "cred"}}]})

    def test_line_breaks_and_bad_bytes_are_explained(self):
        self.assertIn("line break", self.cred(b64("a\n"), b64(PW))[1])
        self.assertIn("line break", self.cred(b64("a"), b64("x\ny"))[1])
        self.assertEqual(self.cred(b64("a"), b64(PW + "\n"))[0], ("a", PW))
        self.assertIn("UTF-8", self.cred(b64("a"), "/w==")[1])

    def test_restricted_user_without_password_is_open_access(self):
        k = FakeKube(require_auth=False)
        real = k.exec_sh
        k.exec_sh = lambda *a: (real(*a)[0].replace("PONG", "NOPERM User default has no permissions to run the 'ping' command"), None)
        self.assertIs(run(k)["pods"][0]["unauthenticated_access"], True)

    def test_sentinel_uses_its_own_secret(self):
        k = FakeKube()
        run(k, read_secrets=True)
        self.assertEqual({c.rsplit("/", 1)[-1] for c in k.calls if "/secrets/" in c}, {"cred", "scred"})


class OperatorLogTest(unittest.TestCase):
    def errors(self, log, containers=("operator",)):
        k = FakeKube()
        k.paths = []
        k.raw = lambda path: (k.paths.append(path) or log, None)
        pods = [own("Pod", "op", "op", spec={"containers": [
            {"name": n, "image": "x/valkey-operator:3" if n == "operator" else "proxy"} for n in containers]})]
        self.path = None
        r = Collector(k, "c").operator_errors(pods)[0]
        self.path = k.paths[0]
        return r

    def test_common_formats(self):
        for line in ('{"level":"error","msg":"x"}', '{"level": "error", "msg": "x"}', '{"severity":"ERROR","message":"x"}',
                     "2026-12-22T10:00:00Z\tERROR\tsetup\tx", "E1223 10:00:00.000000       1 main.go:1] x", "panic: x"):
            self.assertEqual(self.errors(line)["count"], 1, line)

    def test_same_error_at_different_times_is_one_row(self):
        r = self.errors("2026-12-22T10:00:00Z\tERROR\tx\n2026-12-22T10:00:01Z\tERROR\tx")
        self.assertEqual([t["count"] for t in r["top"]], [2])

    def test_unknown_format_is_not_clean(self):
        self.assertIn("format", self.errors("hello\nworld")["error"])
        self.assertIsNone(self.errors('{"level":"info","msg":"x"}')["error"])
        self.assertIsNone(self.errors("")["error"])

    def test_error_text_is_redacted_in_every_format(self):
        for line in ('{"level":"error","msg":"a","error":"password: %s"}', '{"level":"error","msg":"token=%s"}', "panic: password %s",
                     "E1223 10:00:00.000000       1 main.go:1] password=%s", "2026-12-22T10:00:00Z\tERROR\tpassword=%s"):
            r = self.errors(line % PW)
            self.assertEqual(r["count"], 1, line)
            self.assertNotIn(PW, json.dumps(r), line)

    def test_names_the_operator_container(self):
        self.errors("", ("proxy", "operator"))
        self.assertIn("container=operator", self.path)


class RealProcessTest(unittest.TestCase):
    """Runs the generated script and the real Kubectl class; only the binaries are fake."""
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.addCleanup(self.d.cleanup)
        self.env = dict(os.environ, PATH=self.d.name + ":" + os.environ["PATH"])

    def test_script_logs_in_with_awkward_credentials(self):
        tool(self.d.name, "valkey-cli", 'printf "%s|%s\\n" "$REDISCLI_AUTH" "$*"\n')
        for user, pw in (("app", PW), ("a b", "q'\"$`\\ ! x"), ("ü", "pä ss"), ("", "x")):
            out = subprocess.run(["sh", "-c", build_script([("info", "INFO", False)], 6379, False, True)], env=self.env,
                                 input=("%s\n%s\n" % (user, pw)).encode(), capture_output=True).stdout.decode()
            body = split_output(out)["info"]
            self.assertTrue(body.startswith(pw + "|"), body)
            self.assertEqual("--user %s " % user in body, bool(user))

    def test_client_certificate_is_used_when_mounted(self):
        tool(self.d.name, "valkey-cli", 'echo "$*"\n')
        s = build_script([("info", "INFO", False)], 6379, True, False)
        go = lambda **e: subprocess.run(["sh", "-c", s], env=dict(self.env, **e), capture_output=True).stdout.decode()
        self.assertIn("--cert /t/c --key /t/k", go(VALKEY_TLS_CERT="/t/c", VALKEY_TLS_CERT_KEY="/t/k"))
        self.assertNotIn("--cert", go())

    def test_stdin_reaches_the_pod_in_any_locale(self):
        tool(self.d.name, "kubectl", 'echo "$*" >&2; cat\n')
        code = ("import sys; sys.path.insert(0, %r)\nfrom valkey_hc.kube import Kubectl\n"
                "print(ascii(Kubectl('c').exec_sh('n', 'p', 'c', 's', 'u\\np\\xe4\\n')))" % os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        for loc in ("en_US.US-ASCII", "C", "en_US.UTF-8"):
            r = subprocess.run([sys.executable, "-c", code], env=dict(self.env, LC_ALL=loc), capture_output=True)
            self.assertEqual(r.stdout.decode().strip(), ascii(("u\npä\n", None)), (loc, r.stderr))

    def test_hanging_kubectl_times_out(self):
        tool(self.d.name, "kubectl", "exec sleep 20\n")
        with mock.patch.dict(os.environ, self.env):
            self.assertIn("timed out", Kubectl(timeout=-4).raw("/x")[1])

    def test_error_text_has_no_url_credentials(self):
        tool(self.d.name, "kubectl", "echo 'proxy http://u:%s@h refused' >&2; exit 1\n" % PW)
        with mock.patch.dict(os.environ, self.env):
            self.assertNotIn(PW, Kubectl().raw("/x")[1])


class NotRunningTest(unittest.TestCase):
    def test_pod_that_is_not_running_is_skipped(self):
        k = FakeKube()
        k.lists["pods"][0]["status"]["phase"] = "Pending"
        p = next(p for p in run(k, read_secrets=True)["pods"] if p["pod"] == "r-0")
        self.assertIn("not Running", p["skipped"])
        self.assertNotIn("valkey", p)


class TwoSampleTest(unittest.TestCase):
    def test_second_sample_is_taken_with_the_login(self):
        with mock.patch("valkey_hc.collect.time.sleep"):
            snap = Collector(FakeKube(), "c", read_secrets=True, interval=1, log=lambda m: None).run()
        p = next(p for p in snap["pods"] if p["role"] == "data")
        self.assertIn("data", p["valkey"]["info_2"])


if __name__ == "__main__":
    unittest.main()
