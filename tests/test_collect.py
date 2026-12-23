import base64
import json
import unittest

from valkey_hc import redact
from valkey_hc.collect import (Collector, GROUP, MARK, DATA_COMMANDS, ERROR, build_script, clean,
                               find_key, valkey_query)

PW = "s3cr3t-Pa55"
b64 = lambda s: base64.b64encode(s.encode()).decode()


def own(kind, name, uid, owner=None, **extra):
    m = {"name": name, "namespace": "ns", "uid": uid}
    if owner:
        m["ownerReferences"] = [{"uid": owner}]
    return dict({"kind": kind, "metadata": m}, **extra)


def pod(name, owner, port):
    return own("Pod", name, "u-" + name, owner, status={"phase": "Running"}, spec={
        "nodeName": "n1", "containers": [
            {"name": "exporter", "ports": [{"containerPort": 9121}]},
            {"name": "valkey", "env": [{"name": "X", "value": PW}],
             "ports": [{"containerPort": port}]}]})


class FakeKube:
    """Sentinel CR -> Replication CR -> StatefulSet -> pods, like the operator creates."""
    def __init__(self, require_auth=True):
        self.calls, self.require_auth = [], require_auth
        ref = {"allOf": [{"$ref": "#/components/schemas/Loop"}]}
        self.openapi = {"components": {"schemas": {
            "S": {"x-kubernetes-group-version-kind": [{"group": GROUP, "version": "v1", "kind": "ValkeySentinel"}], "properties": {
                "metadata": {"properties": {"name": {}}}, "status": {"properties": {"state": {}}},
                "spec": {"properties": {
                    "size": {"type": "integer"}, "list": {"items": {"properties": {"a": {}}}}, "loop": ref,
                    "affinity": {"properties": {"nodeAffinity": {}}},
                    "free": {"x-kubernetes-preserve-unknown-fields": True}, "map": {"additionalProperties": {"type": "string"}}}}}},
            "List": {"x-kubernetes-group-version-kind": [{"group": GROUP, "version": "v1", "kind": "ValkeySentinelList"}], "properties": {"items": {}}},
            "Loop": {"properties": {"again": ref}}}}}
        spec = {"kubernetesConfig": {"valkeySecret": {"name": "cred"}},
                "valkeySentinelConfig": {"sentinelSecret": {"name": "scred"}}}
        self.lists = {
            "valkeysentinels": [own("ValkeySentinel", "s", "cs", spec=spec)],
            "valkeyreplications": [own("ValkeyReplication", "r", "cr", "cs", spec={})],
            "statefulsets": [own("StatefulSet", "r", "ssr", "cr"),
                             own("StatefulSet", "s-sentinel", "sss", "cs")],
            "pods": [pod("r-0", "ssr", 6379), pod("s-sentinel-0", "sss", 26379),
                     own("Pod", "other", "x", spec={"containers": []})],
        }

    def raw_json(self, path):
        self.calls.append(path)
        gv = GROUP + "/v1"
        if path == "/apis":
            return {"groups": [{"name": GROUP, "preferredVersion": {"groupVersion": gv}}]}, None
        if path == "/apis/" + gv:
            return {"resources": [{"name": n, "kind": k, "verbs": ["list"]} for n, k in (
                ("valkeysentinels", "ValkeySentinel"), ("valkeyreplications", "ValkeyReplication"),
                ("valkeyfutures", "ValkeyFuture"))]}, None
        if path == "/openapi/v3/apis/" + gv:
            return self.openapi, None
        if "/secrets/" in path:
            return {"data": {"username": b64("default"), "password": b64(PW)}}, None
        if "certificates" in path:
            return None, "forbidden"
        return {"items": self.lists.get(path.rsplit("/", 1)[-1], [])}, None

    def raw(self, path):
        return "redis_up 1\ngo_x 1\n", None

    def exec_sh(self, ns, pod, container, script, stdin):
        assert PW not in script
        out = []
        for key in [l.split(MARK)[1].rstrip("'") for l in script.splitlines() if MARK in l]:
            if self.require_auth and PW not in stdin:
                body = "NOAUTH Authentication required."
            else:
                body = {"ping": "PONG", "info": "# Server\r\nrole:master\r\n",
                        "config": json.dumps({"maxmemory": "0", "requirepass": PW}),
                        "acl": "user default on #abc123 ~* +@all",
                        "cluster_info": "cluster_state:ok", "cluster_nodes": "",
                        "slowlog": json.dumps([[1, 2, 3, ["SET", "k", PW], "1.2.3.4:5", ""]]),
                        "masters": json.dumps([{"name": "valkey-server", "flags": "master"}]),
                        "ckquorum valkey-server": "NOQUORUM 1 usable Sentinels.",
                        }.get(key, "[]")
            out.append(MARK + key + "\n" + body)
        return "\n".join(out), None


def run(kube, **kw):
    return Collector(kube, "c", interval=0, log=lambda m: None, **kw).run()


class CollectTest(unittest.TestCase):
    def test_pods_map_to_all_owning_instances(self):
        pods = {p["pod"]: p for p in run(FakeKube())["pods"]}
        self.assertEqual(set(pods), {"r-0", "s-sentinel-0"})
        self.assertEqual([i["kind"] for i in pods["r-0"]["instances"]],
                         ["ValkeyReplication", "ValkeySentinel"])
        self.assertEqual(pods["r-0"]["container"], "valkey")
        self.assertEqual(pods["s-sentinel-0"]["role"], "sentinel")

    def test_default_never_reads_secrets(self):
        kube = FakeKube()
        snap = run(kube)
        self.assertFalse([c for c in kube.calls if "secret" in c])
        self.assertIn("NOAUTH", snap["pods"][0]["valkey"]["info"]["error"])
        self.assertIs(snap["pods"][0]["unauthenticated_access"], False)

    def test_opt_in_logs_in_and_leaks_nothing(self):
        snap = run(FakeKube(), read_secrets=True)
        self.assertNotIn(PW, json.dumps(snap))
        pods = {p["pod"]: p["valkey"] for p in snap["pods"]}
        self.assertEqual(pods["r-0"]["info"]["data"]["role"], "master")
        self.assertEqual(pods["r-0"]["config"]["data"], {"maxmemory": "0"})
        self.assertEqual(pods["r-0"]["slowlog"]["data"][0]["command"], "SET")
        self.assertIn("NOQUORUM", pods["s-sentinel-0"]["ckquorum valkey-server"]["error"])

    def test_unauthenticated_access_detected(self):
        self.assertIs(run(FakeKube(require_auth=False))["pods"][0]["unauthenticated_access"], True)

    def test_unknown_kinds_collected_and_errors_recorded(self):
        snap = run(FakeKube())
        self.assertIn("ValkeyFuture", snap["kinds"])
        self.assertEqual(snap["errors"]["certificates"], "forbidden")


class ErrorTest(unittest.TestCase):
    def test_real_error_texts(self):
        """Captured from valkey-cli 9.0."""
        for text in ("NOAUTH Authentication required.",
                     "HELLO 3 failed: NOAUTH HELLO must be called with the client already authenticated",
                     "AUTH failed: WRONGPASS invalid username-password pair or user is disabled.",
                     "error:\"ERR unknown command 'NOSUCH', with args beginning with: \"",
                     "ERR This instance has cluster support disabled"):
            self.assertTrue(ERROR.match(text), text)
        self.assertFalse(ERROR.match("# Server\r\nredis_version:7.2.4"))


class RedactTest(unittest.TestCase):
    def test_objects(self):
        o = redact.obj({"spec": {"env": [{"name": "A", "value": PW}], "password": PW,
                                 "passwordKey": "pw", "valkeySecret": {"name": "cred"}}})
        self.assertNotIn(PW, json.dumps(o))
        self.assertEqual(o["spec"]["passwordKey"], "pw")
        self.assertEqual(o["spec"]["valkeySecret"], {"name": "cred"})

    def test_acl(self):
        line = redact.acl_line("user a on #deadbeef >%s ~app:* +@read" % PW)
        self.assertEqual(line, "user a on #<hash> ><redacted> ~app:* +@read")

    def test_find_key_any_depth(self):
        self.assertEqual(find_key({"a": [{"acl": {"x": 1}}]}, "acl"), {"x": 1})

    def test_script_reads_password_from_stdin(self):
        s = build_script(DATA_COMMANDS, 6379, True, True)
        self.assertIn("read -r REDISCLI_AUTH", s)
        self.assertIn("--tls", s)


if __name__ == "__main__":
    unittest.main()
