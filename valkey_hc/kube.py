"""Thin read-only wrapper around kubectl. Only get, raw GET and exec are exposed."""
import json
import subprocess

from .redact import urls


class Kubectl:
    def __init__(self, context=None, kubeconfig=None, timeout=30):
        self.base = ["kubectl"]
        if kubeconfig:
            self.base += ["--kubeconfig", kubeconfig]
        if context:
            self.base += ["--context", context]
        self.timeout = timeout

    def _run(self, args, stdin=None):
        """Return (stdout, error). error is None on success."""
        try:
            # Bytes in and out, so the locale cannot change a password. Never share the terminal's stdin.
            feed = {"stdin": subprocess.DEVNULL} if stdin is None else {"input": stdin.encode("utf-8")}
            p = subprocess.run(self.base + args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               timeout=self.timeout + 5, **feed)
        except subprocess.TimeoutExpired:
            return "", "timed out after %ss" % self.timeout
        except OSError as e:
            return "", "cannot run kubectl: %s" % e
        out, err = (b.decode("utf-8", "replace") for b in (p.stdout, p.stderr))
        if p.returncode:
            return out, urls(err.strip() or "exit code %d" % p.returncode)[-500:]
        return out, None

    def current_context(self):
        return self._run(["config", "current-context"])[0].strip()

    def raw(self, path):
        return self._run(["get", "--raw", path, "--request-timeout=%ds" % self.timeout])

    def raw_json(self, path):
        out, err = self.raw(path)
        if err:
            return None, err
        try:
            return json.loads(out), None
        except ValueError as e:
            return None, "invalid JSON: %s" % e

    def exec_sh(self, ns, pod, container, script, stdin):
        """Run a shell script in a container. Credentials go through stdin, never argv."""
        return self._run(["exec", "-i", "-n", ns, pod, "-c", container, "--",
                          "sh", "-c", script], stdin=stdin)
