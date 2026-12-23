"""The access scripts, run for real by bash against a fake kubectl that records every change."""
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAKE = r'''#!%s
import json, os, sys
d = json.load(open(os.environ["STATE"]))
a = sys.argv[1:]
if a[:2] == ["config", "get-contexts"]: print("ctx"); sys.exit()
assert a[:2] == ["--context", "ctx"], a
a = a[2:]
line = " ".join(a)
for bad in d.get("fail", []):
    if line.startswith(bad): sys.stderr.write("Unable to connect to the server\n"); sys.exit(1)
ns = a[a.index("-n") + 1] if "-n" in a else None
def log():
    open(os.environ["STATE"] + ".log", "a").write(line + "\n")
if a[0] == "api-resources":
    if "--namespaced=true" in a: print("\n".join(d["types"]))
    else: print("\n".join(k + ".data.tanzu.vmware.com" for k in ("valkeys", "valkeyreplications", "valkeysentinels", "valkeyclusters")))
elif a[0] in ("apply", "delete"):
    if a[0] == "apply" and a[-1] == "-": sys.stdin.read()
    else: log()
elif a[0] == "create": log(); print("{}")
elif a[0] == "get":
    if a[1] in ("namespace", "serviceaccount"):
        ok = a[2] in d["namespaces"] if a[1] == "namespace" else True
        if ok: print(a[1] + "/" + a[2])
        elif "--ignore-not-found" not in a: sys.exit(1)
    elif a[1] in ("rolebinding", "clusterrolebinding"):
        print(d.get("refs", {}).get((ns + "/" if ns else "") + a[2], ""), end="")
    elif a[1] == "namespaces": print("x")
    else:
        kinds = a[1].split(",")
        print(json.dumps({"items": [o for o in d["objects"] if o["t"] in [k.split(".data")[0] for k in kinds]
                                    and (ns is None or o["metadata"].get("namespace") in (ns, None))]}))
''' % sys.executable


KIND = {"serviceaccounts": "ServiceAccount", "configmaps": "ConfigMap", "roles": "Role", "rolebindings": "RoleBinding"}


def obj(t, name, ns=None, **extra):
    return dict({"t": t, "kind": KIND.get(t, t), "metadata": dict({"name": name}, **({"namespace": ns} if ns else {}))}, **extra)


def inst(kind, name, ns, **secrets):
    return obj(kind, name, ns, spec={"kubernetesConfig": {k: {"name": v} for k, v in secrets.items()}})


class DeployTest(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.state = os.path.join(d.name, "state")
        with open(os.path.join(d.name, "kubectl"), "w") as f:
            f.write(FAKE)
        os.chmod(f.name, 0o755)
        self.env = dict(os.environ, PATH=d.name + ":" + os.environ["PATH"], STATE=self.state)
        self.d = {"namespaces": ["team-a", "team-b", "valkey-hc"], "types": ["configmaps", "serviceaccounts", "roles", "rolebindings", "events"],
                  "objects": [inst("valkeys", "one", "team-a", valkeySecret="one-creds"),
                              inst("valkeysentinels", "ha", "team-a", valkeySecret="ha-creds", sentinelSecret="sen-creds"),
                              inst("valkeys", "two", "team-b", valkeySecret="two-creds")]}

    def go(self, script, *args):
        """(exit code, output, changes made)"""
        with open(self.state, "w") as f:
            json.dump(self.d, f)
        log = self.state + ".log"
        if os.path.exists(log):
            os.remove(log)
        r = subprocess.run(["bash", os.path.join(ROOT, "deploy", script), "--context", "ctx"] + list(args), env=self.env,
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return r.returncode, r.stdout.decode(), open(log).read().splitlines() if os.path.exists(log) else []

    def test_secrets_are_granted_by_name_only(self):
        code, out, did = self.go("3-secret-access.sh", "team-a", "team-b")
        self.assertEqual(code, 0, out)
        roles = [l for l in did if l.startswith("create role ")]
        self.assertEqual([sorted(re.findall(r"--resource-name=(\S+)", r)) for r in roles],
                         [["ha-creds", "one-creds", "sen-creds"], ["two-creds"]])

    def test_failed_lookup_changes_nothing(self):
        for bad in ("get valkeysentinels", "get valkeys", "get valkeyclusters", "api-resources"):
            self.d["fail"] = [bad]
            code, out, did = self.go("3-secret-access.sh", "team-b", "team-a")
            self.assertNotEqual(code, 0, bad)
            self.assertEqual(did, [], (bad, out))
            self.assertNotIn("Traceback", out)

    def test_failed_lookup_is_not_shown_as_a_short_list(self):
        self.d["fail"] = ["get valkeysentinels"]
        code, out, _ = self.go("2-exec-access.sh")
        self.assertNotEqual(code, 0)
        self.assertNotIn("team-b", out)
        self.d["fail"] = []
        self.assertIn("team-a team-b", self.go("2-exec-access.sh")[1])

    def test_conflicting_binding_changes_nothing(self):
        for script, name, args in (("2-exec-access.sh", "valkey-hc-exec", ["team-a", "team-b"]),
                                   ("3-secret-access.sh", "valkey-hc-secrets", ["team-a", "team-b"]),
                                   ("4-optional-access.sh", "valkey-hc-prometheus", ["--kubelet", "--prometheus", "team-a", "team-b"])):
            self.d["refs"] = {"team-b/" + name: "something-else"}
            code, out, did = self.go(script, *args)
            self.assertNotEqual(code, 0)
            self.assertEqual(did, [], script)
            self.assertIn("something-else", out)
            self.d["refs"] = {"team-b/" + name: name}
            self.assertEqual(self.go(script, *args)[0], 0)

    def binding(self, name, ns, role):
        return obj("rolebindings", name, ns, roleRef={"name": role})

    def test_remove_keeps_a_namespace_in_use(self):
        ours = [obj("serviceaccounts", "valkey-hc", "valkey-hc"), obj("serviceaccounts", "default", "valkey-hc"),
                obj("configmaps", "kube-root-ca.crt", "valkey-hc"), self.binding("valkey-hc-exec", "valkey-hc", "valkey-hc-exec")]
        self.d["objects"] += ours
        code, out, did = self.go("5-remove-access.sh", "--yes")
        self.assertEqual(code, 0, out)
        self.assertTrue(any(l.startswith("delete namespace valkey-hc") for l in did), out)
        for extra in (obj("serviceaccounts", "ci", "valkey-hc"), self.binding("theirs", "valkey-hc", "view"), obj("roles", "r", "valkey-hc")):
            self.d["objects"].append(extra)
            _, out, did = self.go("5-remove-access.sh", "--yes")
            self.assertFalse(any("namespace valkey-hc" in l for l in did), extra)
            self.assertIn(extra["metadata"]["name"], out)
            self.d["objects"].pop()

    def test_remove_keeps_the_namespace_if_it_cannot_look(self):
        self.d["fail"] = ["api-resources --namespaced=true"]
        code, out, did = self.go("5-remove-access.sh", "--yes")
        self.assertFalse(any("namespace valkey-hc" in l for l in did), out)

    def test_remove_never_touches_other_bindings(self):
        self.d["objects"] += [self.binding("theirs", "team-a", "view"), self.binding("valkey-hc-exec", "team-a", "valkey-hc-exec")]
        self.assertEqual([l for l in self.go("5-remove-access.sh", "--yes", "team-a")[2] if l.startswith("delete")],
                         ["delete rolebinding valkey-hc-exec -n team-a --ignore-not-found"])
        self.assertEqual(self.go("5-remove-access.sh", "team-a")[2], [])  # no terminal, no --yes


class RbacTest(unittest.TestCase):
    def test_roles_match_what_the_collector_reads(self):
        from valkey_hc.collect import KUBE_RESOURCES
        with open(os.path.join(ROOT, "deploy", "rbac.yaml")) as f:
            docs = {re.search(r"kind: (\w+)\nmetadata: \{name: ([\w-]+)", d).groups(): d for d in f.read().split("\n---\n")
                    if re.search(r"^kind: ClusterRole$", d, re.M)}
        rules = lambda n: {(g.strip('"'), r) for g, rs in re.findall(r"apiGroups: \[(.*?)\]\n\s+resources: \[(.*?)\]", docs[("ClusterRole", n)])
                           for r in rs.replace('"', "").split(", ")}
        used = {("", "pods/log"), ("data.tanzu.vmware.com", "*")}
        for p in KUBE_RESOURCES.values():
            part = p.split("/")
            used.add(("" if part[1] == "api" else part[2], part[-1]))
        self.assertEqual(rules("valkey-hc-read"), used)
        self.assertEqual(rules("valkey-hc-exec"), {("", "pods/exec"), ("", "pods/proxy")})


if __name__ == "__main__":
    unittest.main()
