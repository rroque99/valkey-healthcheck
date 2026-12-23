"""Everything that enters the snapshot passes through here first."""
import re

# Never stored: no check needs them, and any of them can hold a password.
DROP = {"managedFields", "annotations", "args", "command", "httpHeaders"}
SECRET_WORD = re.compile(r"passw|passphrase|pass$|pwd|token|credential|authorization|requirepass|masterauth", re.I)
SECRET_KEY = re.compile(r"(secret|api|access|private|encryption|signing)[-_]?(access)?[-_]?key", re.I)
REFERENCE = re.compile(r"(key|name|ref|file|path|secret)$", re.I)  # passwordKey names a field, it is not a password
AFTER_WORD = re.compile(r"""(?i)(\w*passw\w*|\w*passphrase|\w*pass|\w*pwd|\w*token\w*|\w*secret\w*|\w*credential\w*|"""
                        r"""\bauthorization|\bauth|\bbearer|\bsetuser|\w*access_?key\w*|\w*api_?key\w*|requirepass|"""
                        r"""masterauth)\b(["'=:\s]+)\S.*""", re.S)

# CONFIG GET values that are safe and useful. Anything else is never stored.
CONFIG_ALLOW = {
    "maxmemory", "maxmemory-policy", "maxmemory-samples", "maxmemory-clients", "maxclients",
    "timeout", "tcp-keepalive", "tcp-backlog", "save", "appendonly", "appendfsync",
    "aof-use-rdb-preamble", "no-appendfsync-on-rewrite", "auto-aof-rewrite-percentage",
    "auto-aof-rewrite-min-size", "stop-writes-on-bgsave-error", "rdbcompression", "rdbchecksum",
    "repl-backlog-size", "repl-backlog-ttl", "repl-timeout", "repl-diskless-sync",
    "min-replicas-to-write", "min-replicas-max-lag", "replica-read-only", "replica-priority",
    "replica-serve-stale-data", "client-output-buffer-limit", "protected-mode", "tls-port", "port",
    "tls-auth-clients", "tls-replication", "tls-cluster", "tls-protocols", "activedefrag",
    "io-threads", "hz", "slowlog-log-slower-than", "slowlog-max-len", "latency-monitor-threshold",
    "commandlog-execution-slower-than", "lazyfree-lazy-eviction", "lazyfree-lazy-expire",
    "lazyfree-lazy-server-del", "cluster-enabled", "cluster-node-timeout",
    "cluster-require-full-coverage", "cluster-allow-reads-when-down", "cluster-migration-barrier",
    "cluster-replica-validity-factor", "enable-debug-command", "enable-module-command",
    "enable-protected-configs", "databases", "acllog-max-len",
}


def sensitive(key):
    return bool(SECRET_KEY.search(key) or (SECRET_WORD.search(key) and not REFERENCE.search(key)))


def urls(value):
    """Remove user:password from any URL."""
    return re.sub(r"([A-Za-z][\w+.-]*://)[^\s/]*@", r"\1<redacted>@", value)


def obj(value, key=""):
    """Clean a Kubernetes object: no environment values, commands, annotations or inline secrets."""
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if k in DROP:
                continue
            plain = not isinstance(v, (dict, bool)) and v is not None
            if plain and (sensitive(k) or (k == "value" and (key == "env" or sensitive(key)))):
                out[k] = "<redacted>"
            elif k == "message" and isinstance(v, str):
                out[k] = text(v, 300)
            else:
                out[k] = obj(v, k)
        return out
    if isinstance(value, list):
        return [obj(v, key) for v in value]
    return urls(value) if isinstance(value, str) else value


def acl_line(line):
    """Replace passwords and hashes, but keep the fact that one exists. The user name is kept."""
    toks = line.split()
    out = toks[:2]
    for tok in toks[2:]:
        if tok[0] in ">#<!" and len(tok) > 1:
            tok = {"#": "#<hash>", ">": "><redacted>"}.get(tok[0], tok[0] + "<redacted>")
        out.append(tok)
    return " ".join(out)


def slowlog(entries):
    """Keep timing, command name and argument count. Never keys, values or clients."""
    out = []
    for e in entries if isinstance(entries, list) else []:
        if isinstance(e, list) and len(e) >= 4 and isinstance(e[3], list) and e[3]:
            out.append({"id": e[0], "time": e[1], "usec": e[2],
                        "command": str(e[3][0]).upper(), "args": len(e[3]) - 1})
    return out


def config(pairs):
    return {k: v for k, v in pairs.items() if k in CONFIG_ALLOW}


def text(value, limit=200):
    """Shorten free text. Everything after a word that announces a credential is removed."""
    return AFTER_WORD.sub(r"\1\2<redacted>", urls(str(value or "")))[:limit]
