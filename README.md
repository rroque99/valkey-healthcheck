# valkey-hc: health check for Tanzu for Valkey on Kubernetes

`valkey-hc` finds every Tanzu Valkey instance in one or more Kubernetes clusters, runs 69 checks, and
writes a single HTML report with findings and recommendations. It is read-only.

It covers all four deployment types: `Valkey` (standalone), `ValkeyReplication`, `ValkeySentinel` and
`ValkeyCluster`, plus the operator, the nodes they run on, and their backups.

**Contents:** [Quick start](#quick-start) · [How it works](#how-it-works) ·
[Access and permissions](#access-and-permissions) ·
[What it evaluates](#what-it-evaluates) · [Reading the report](#reading-the-report) ·
[Data handling](#data-handling) ·
[Limits](#limits) · [Adapting it](#adapting-it) · [Development](#development)

## Quick start

You need Python 3.9 or later and `kubectl`. There is nothing else to install.

```bash
python3 -m valkey_hc run --context my-cluster --read-secrets
open valkey-hc-output/report.html
```

| Task | Command |
|---|---|
| Several clusters in one report | `python3 -m valkey_hc run --context a --context b --read-secrets` |
| Compare with an earlier run | add `--previous old-snapshot.json` |
| Include the capacity forecast | add `--prometheus monitoring/kps-prometheus:9090` |
| Run without credentials | leave out `--read-secrets` |

| Option | Effect |
|---|---|
| `--context NAME` | kubeconfig context. Repeat it for more clusters. Default: the current context. |
| `--kubeconfig FILE` | Use this kubeconfig file. |
| `--read-secrets` | Log in with the credential Secrets each instance references. Off by default. |
| `--interval N` | Seconds between the two samples used for rates. Default 60; 0 takes one sample. |
| `--prometheus NAMESPACE/SERVICE:PORT` | Read 7 days of history through the Kubernetes API. |
| `--previous FILE` | Compare with an earlier `snapshot.json`. |
| `-d DIR` / `-o FILE` | Output directory for `run` / output file for a single stage. |

| Exit code | Meaning |
|---|---|
| `0` | Everything needed to find your instances was read, and there are no critical findings |
| `1` | A cluster could not be reached, or its inventory could not be read completely, so instances may be missing |
| `2` | Critical findings exist. This wins over `1`; the report still shows what could not be read |
| `3` | A mistake in the options or input files. Nothing was collected |

## How it works

```
cluster --> collect --> snapshot.json --> analyze --> analysis.json --> report --> report.html
```

| Stage | What it does | Contacts a cluster? |
|---|---|---|
| `collect` | Discovers the Valkey resource kinds the cluster has, maps pods to instances, reads Kubernetes objects, runs read-only Valkey commands, and removes sensitive values | Yes |
| `analyze` | Applies the checks, simulates node failures, and compares with an earlier snapshot | No |
| `report` | Renders one self-contained HTML file | No |

Because the stages are separate, you can collect at a restricted site and analyze elsewhere, or analyze an
old snapshot again with newer checks:

```bash
python3 -m valkey_hc collect --context my-cluster --read-secrets -o snapshot.json
python3 -m valkey_hc analyze snapshot.json -o analysis.json
python3 -m valkey_hc report analysis.json -o report.html
```

## Access and permissions

The tool uses your kubeconfig, so it can do whatever you can. **If you run it as a cluster admin, no setup is
needed.** To run it with limited access, a cluster admin runs the scripts in `deploy/` once. The tool never
runs them for you.

| Access | Allows | Active after step 1? | Without it |
|---|---|---|---|
| `valkey-hc-read` | Reading Kubernetes objects, Valkey resources, and the **logs of every pod in the cluster** (the tool reads only the operator's) | Yes, cluster-wide | Most checks cannot run |
| `valkey-hc-exec` | Running **any** command in the pods of a namespace, and reading their exporter metrics. The tool runs only read-only commands, but Kubernetes cannot enforce that | No, step 2 per namespace | No password test and no Valkey-level checks |
| Secret access | Reading the credentials an instance references | No, step 3 per namespace | Checks marked *login* are not assessed |
| `valkey-hc-kubelet` | CPU throttling and volume use. `nodes/proxy` can also be used to **run commands in any pod** | No, step 4, optional | Those two checks are not assessed |

### Setting up access

Run these as a cluster admin. They need `kubectl` and Python 3, and are safe to run again. Keep the files in
`deploy/` together, because the scripts share `common.sh` and `rbac.yaml`.

```bash
./deploy/1-read-access.sh     --context my-cluster
./deploy/2-exec-access.sh     --context my-cluster team-a team-b
./deploy/3-secret-access.sh   --context my-cluster team-a team-b
./deploy/4-optional-access.sh --context my-cluster --kubelet --prometheus monitoring
```

| Script | What it does | Needed for |
|---|---|---|
| `1-read-access.sh` | Applies `rbac.yaml`: creates the `valkey-hc` namespace and service account, and activates `valkey-hc-read` | Everything. Run it first |
| `2-exec-access.sh` | Binds `valkey-hc-exec` in each namespace you name | Password tests and Valkey-level checks |
| `3-secret-access.sh` | Finds the Secrets that Valkey instances reference in each namespace, and allows reading only those. It never reads or shows their contents | `--read-secrets` |
| `4-optional-access.sh` | `--kubelet` binds `valkey-hc-kubelet`. `--prometheus` allows requests to services in the namespaces you name | CPU throttling and volume use; capacity forecast |

- Everything is looked up before anything is changed. If a lookup fails, nothing is changed.
- `--context` is always required, so access is not granted on the wrong cluster by accident.
- Steps 2 and 3, and `--prometheus`, take one or more namespaces. If one does not exist, nothing is changed.
- Leave out the namespaces in step 2 or 3 to list the ones that have Valkey instances.
- Run step 3 again after adding an instance or changing which Secret it uses.

### Running with that access

**As the service account.** This builds a separate kubeconfig that holds only a one-hour token:

```bash
CONTEXT=my-cluster
SERVER=$(kubectl config view --minify --context $CONTEXT -o jsonpath='{.clusters[0].cluster.server}')
kubectl config view --raw --minify --flatten --context $CONTEXT \
  -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > hc-ca.crt
TOKEN=$(kubectl --context $CONTEXT create token valkey-hc -n valkey-hc --duration=1h)

export KUBECONFIG=$PWD/hc.kubeconfig
kubectl config set-cluster hc --server="$SERVER" --certificate-authority=hc-ca.crt --embed-certs=true
kubectl config set-credentials hc --token="$TOKEN"
kubectl config set-context $CONTEXT --cluster=hc --user=hc
unset KUBECONFIG TOKEN

python3 -m valkey_hc run --kubeconfig hc.kubeconfig --context $CONTEXT --read-secrets
```

**As a person.** The scripts grant access to the service account only. After running them, bind the same roles to
a user (`--user=NAME`) or group (`--group=NAME`):

```bash
kubectl --context my-cluster create clusterrolebinding valkey-hc-read-people \
  --clusterrole=valkey-hc-read --group=my-team

# In each Valkey namespace
kubectl --context my-cluster create rolebinding valkey-hc-exec-people -n team-a \
  --clusterrole=valkey-hc-exec --group=my-team
kubectl --context my-cluster create rolebinding valkey-hc-secrets-people -n team-a \
  --role=valkey-hc-secrets --group=my-team
```

### Removing access

```bash
./deploy/5-remove-access.sh --context my-cluster                 # everything
./deploy/5-remove-access.sh --context my-cluster team-a team-b   # only in these namespaces
rm -f hc.kubeconfig hc-ca.crt
```

The script lists what it will delete and asks first; `--yes` skips the question. It removes every binding
of these roles, including any you made for people or groups. Without namespaces, it also removes the service
account, which ends any token still in use, and the `valkey-hc` namespace, unless anything else is in it. Valkey instances, their data and their
Secrets are never touched.

### Why log in at all

Valkey answers nothing without a password, so Sentinel quorum, replication lag,
ACLs and the slow log cannot be checked without one. It is off by default. Even so, use it where you can:
without it the report cannot confirm that failover works.

## What it evaluates

Each check runs once per instance, or once per cluster where noted. Checks that do not apply to an instance
type are left out. The **Needs** column shows what a check depends on beyond read access to Kubernetes:

- **login**: `--read-secrets`
- **login or exporter**: `--read-secrets`, or the Valkey exporter sidecar
- other entries name the component or permission required

If that is missing, the check reports *Not assessed*.

### High availability
Can the instance survive the loss of a pod, node or zone, and will failover really happen?

| Check | What it evaluates | Needs |
|---|---|---|
| `ha.state` | The operator reports the instance as `Running` | |
| `ha.pods` | Every requested data and Sentinel pod exists and is ready. For `ValkeyCluster`, at least primaries plus replicas | |
| `ha.failover` | The deployment type offers automatic failover. Standalone and replication do not | |
| `ha.primary` | Exactly one primary exists: none means failed writes, two means split brain | |
| `ha.replicas` | At least two replicas, each with a working link to the primary | login or exporter |
| `ha.lag` | Replicas are online, less than 10 MiB behind, and replied within 10 seconds | login |
| `ha.backlog` | The replication backlog holds at least 60 seconds of writes, which avoids full resyncs | login |
| `ha.quorum` | Every Sentinel confirms with `CKQUORUM` that it can authorize a failover. Catches the case where all pods are Running but failover is impossible | login |
| `ha.sentinel_view` | All Sentinels name the same primary, and it is the real one | login |
| `ha.sentinel_config` | At least 3 Sentinels, an odd number, a majority quorum, and a detection time of 5 seconds or more but under 30 | |
| `ha.spread` | Data pods, and Sentinel pods, are on different nodes and zones | |
| `ha.placement_rule` | A hard scheduling rule that matches these pods enforces the spread, so it is not luck | |
| `ha.pdb` | Disruption budgets select the right pods, cover all of them, do not overlap, do not block node drains, and do not allow every pod to be evicted at once | |
| `ha.slots` | `ValkeyCluster`: all 16,384 slots are served, none are stuck migrating, and nodes agree on the layout | login |
| `ha.shards` | `ValkeyCluster`: each primary has a replica on another node and in another zone | login |
| `ha.balance` | `ValkeyCluster`: no shard holds over 1.3 times the average slots or memory. Memory is ignored below 100 MiB | login |

**Node failure simulation.** For each node that hosts Valkey, the report also predicts what happens to every
instance if that node is lost: outage, failover, no further failover possible, reduced redundancy, or no
effect. It is calculated from current placement, roles and health: a replica or Sentinel that is down now cannot take over. Nothing is shut down.

### Backup and recovery
If data is deleted or the cluster is lost, can it be recovered?

| Check | What it evaluates | Needs |
|---|---|---|
| `backup.persistence` | Persistence is on, volumes are bound and at least as large as the memory limit, and whether the storage class deletes data with the claim | |
| `backup.saves` | The last RDB save and AOF write succeeded | login or exporter |
| `backup.schedule` | A backup schedule exists and is active | |
| `backup.recent` | The newest backup holds data and is recent: no older than the scheduled run before last, or 24 hours without a schedule. A `Succeeded` backup with an empty or 0 B size counts as **unusable**, and every shard of a cluster backup must hold data. If shard records are missing or shards were added since, it is not assessed | |
| `backup.fresh` | No unsaved changes older than an hour. The operator uploads the last saved file, so a new backup can hold old data | login or exporter |
| `backup.location` | The target exists, is outside the cluster, uses HTTPS, and is not shared between namespaces | |
| `backup.restore` | A successful restore is on record from the last 90 days, and none has failed or stalled since | |
| `backup.dr` | A copy exists in another cluster, and its replication link is up | login or exporter, for the link |

### Security
Who can reach the data, and what can they do?

| Check | What it evaluates | Needs |
|---|---|---|
| `security.auth` | Each data and Sentinel pod refuses commands without a password. This is tested, not assumed from configuration | `pods/exec` |
| `security.users` | No user lacks a password, applications have their own users, and full access is limited | login |
| `security.tls` | TLS is on, and the certificate has more than 30 days left (critical under 7) | cert-manager, for expiry |
| `security.network` | A NetworkPolicy covers every pod and limits the sources allowed in | |
| `security.exposure` | No LoadBalancer, NodePort or external IP. Critical if exposed without TLS | |
| `security.pod` | On every pod, containers do not run as root or privileged, block privilege escalation, and have no plain-text passwords in their spec | |
| `security.denied` | The rate of rejected logins and commands is not unusual, since start and between the two samples | login |
| `security.consoles` | Per cluster: Valkey Admin and Commander are not exposed by a service or ingress | |

### Configuration
Are the settings safe, explicit and consistent?

| Check | What it evaluates | Needs |
|---|---|---|
| `config.maxmemory` | `maxmemory` is set, and is at most 80% of the container limit | login or exporter |
| `config.eviction` | The eviction policy suits the data. For example, `volatile-*` needs keys that have an expiry | login or exporter; login for `volatile-*` |
| `config.resources` | On every pod, CPU and memory requests and a memory limit are set. A CPU limit is optional, but should be at least 1 for data pods | |
| `config.deprecated` | No deprecated or removed fields, including the top-level Sentinel ACL that breaks quorum on 3.5.1, 3.6.0 and 3.6.1 | |
| `config.drift` | Pods run identical settings, and `maxclients` matches the custom resource | login |
| `config.debug` | Debug, module and protected-config commands are disabled | login |

### Valkey performance
Is Valkey fast, and does it have headroom?

| Check | What it evaluates | Needs |
|---|---|---|
| `performance.memory` | Memory used against `maxmemory` or the container limit, whichever is lower: warning at 80%, critical at 90% | login or exporter |
| `performance.fragmentation` | Fragmentation ratio between 1 and 1.5, once the dataset exceeds 100 MiB | login or exporter |
| `performance.hits` | Cache hit rate of at least 80%, after 1,000 lookups | login or exporter |
| `performance.evictions` | Keys evicted since start, and right now | login or exporter |
| `performance.clients` | Connections below 80% of the limit, none refused (critical if it is happening now), and no sign of missing connection pooling | login or exporter |
| `performance.commands` | Use of `KEYS`, `FLUSHALL` and similar, and slow reads of large collections | login or exporter |
| `performance.latency` | 99th percentile latency of busy commands under 10 ms, and recorded latency spikes | login |
| `performance.slowlog` | Commands that took 10 ms or longer. Only the command name and time are kept. Not assessed if the log is off or only records slower commands | login |
| `performance.fork` | The last fork, used for saves and full syncs, took under 500 ms | login or exporter |
| `performance.cpu` | Main thread under 80% busy. It limits throughput however many cores are available | login, two samples |

### Kubernetes
Is the platform giving Valkey what it needs?

| Check | What it evaluates | Needs |
|---|---|---|
| `kubernetes.restarts` | No out-of-memory kills (critical in the last 7 days, a warning after that), and fewer than 3 restarts per container | |
| `kubernetes.throttling` | CPU throttled in under 5% of periods (critical at 25%) | `nodes/proxy` |
| `kubernetes.usage` | Container memory below 80% of its limit (critical at 90%) | metrics-server |
| `kubernetes.volumes` | Volume use below 75% (critical at 90%) | `nodes/proxy`, and a storage driver that reports usage |
| `kubernetes.events` | Recent scheduling, storage, probe and image warnings | |
| `kubernetes.nodes` | Per cluster: nodes hosting Valkey are ready, have no memory or disk pressure, are not cordoned, and are below 85% use | metrics-server, for usage |
| `kubernetes.capacity` | Per cluster: enough nodes that accept the pods of Sentinel and cluster instances, given their taints, to keep three copies apart after losing one | |

### Operator
All of these run once per cluster.

| Check | What it evaluates | Needs |
|---|---|---|
| `operator.running` | The operator pod is ready and stable | |
| `operator.errors` | Repeated errors in its log from the last 24 hours | `pods/log` |
| `operator.webhooks` | Admission webhooks have a CA, and the operator certificate is valid and renewed on time | cert-manager, for the certificate |
| `operator.images` | Sidecars run the image versions set in `ValkeyImageSet` | |

### Upgrade readiness

| Check | What it evaluates | Needs |
|---|---|---|
| `upgrade.version` | The Valkey version is supported by this operator, is the newest patch it offers, and is the same on all pods. Without a login, the version comes from the image tag | |
| `upgrade.ready` | Persistence is on, a usable backup exists, the instance is running, and no earlier upgrade failed | |
| `upgrade.operator` | Per cluster: this operator version has been validated with this tool | |
| `upgrade.fields` | Per cluster: the operator still has every field these checks read. Checks that read a missing field are not assessed | Kubernetes 1.27 or later |

### Observability

| Check | What it evaluates | Needs |
|---|---|---|
| `observability.exporter` | The metrics exporter runs on every data pod | |
| `observability.scraped` | A PodMonitor or ServiceMonitor matches those pods | Prometheus Operator |
| `observability.alerts` | Per cluster: at least 5 alert rules use Valkey metrics | Prometheus Operator |
| `observability.latency` | Latency monitoring is on, so past spikes can be explained | login |

### Capacity
Growth over the last 7 days, projected forward. Warning at 30 days or less, critical at 7 or less.

| Check | What it evaluates | Needs |
|---|---|---|
| `capacity.memory` | Days until memory is full | `--prometheus`, 24 hours of history |
| `capacity.volume` | Days until the volume is full | `--prometheus`, 24 hours of history |

## Reading the report

| Status | Meaning |
|---|---|
| **Critical** | Data loss, an outage or open access is happening or likely. Act now |
| **Warning** | A real weakness. Plan a fix |
| **Advisory** | Worth knowing. It may be right for your workload |
| **Not assessed** | The data was unavailable. This is **not** a pass |
| **Pass** | Checked, with no problem found |

A check passes only if every pod it covers could be read.

If the tool could not list your instances or pods, the report says so at the top, and instances may be missing
from it. Do not read that report as a clean result.

The report contains, in order: totals, what to fix first, changes since the previous run, an instance
overview that links to the findings, the node failure simulation, findings you can filter and search, pods, checks not assessed, and
checks passed. Each finding gives the evidence, why it matters, what to do, **whether the fix restarts pods**,
and a documentation link.

## Data handling

- **Never changes anything.** It uses only `get`, `list` and `exec`, and never runs `KEYS`, `MONITOR`, `SAVE` or `CONFIG SET`.
- **Passwords** are read only with `--read-secrets`, passed through stdin, held in memory, and never written to a file.
- **Removed before saving:** environment variable values, annotations, container commands and arguments, ACL passwords and hashes, slow log keys and values, credentials in URLs, event messages, and fields whose name suggests a password, token or key. Only the settings, exporter metrics and monitoring fields the checks use are kept.
- **Operator log messages** are shortened, and cut after any word that announces a credential. This is pattern matching, so **review a snapshot before you share it**.
- **Still in the files:** host names, IP addresses, instance names, user names and configuration. Treat them as confidential. They are created readable only by you.
- The HTML report loads nothing from the internet.

## Limits

- **It is a snapshot.** It cannot show problems that were not happening at the time.
- **It cannot prove a backup restores.** It reports only whether a restore was done, and only from `ValkeyRestore` objects that still exist.
- **It reads operator log formats it knows** (JSON, klog and common console formats). Others are not assessed.
- **Instances that require client certificates** are checked with the certificate mounted in the pod.
- **It cannot see applications,** such as clients that do not follow a failover.
- **It cannot tell whether your network plugin enforces** NetworkPolicies.
- **Validated on operator 3.5.1, 3.6.0 and 3.6.1.** Other versions run, and the report says they are not validated and names any missing field.
- **It cannot notice a field that kept its name but changed its meaning.** Only testing a version can show that.
- **The capacity forecast and volume checks** have not yet been proven on a live cluster with real history.

## Adapting it

Thresholds, deprecated fields and validated versions are in `valkey_hc/facts.json`. Most can be changed
without touching code. Each check is a small function in `valkey_hc/checks.py`; add new ones there, and
document them above. A test fails if a check is missing from this file.

To add support for an operator release, see [Supporting a new operator version](docs/new-operator-version.md).

## Development

```bash
python3 -m unittest discover -s tests
```

| Path | Contents |
|---|---|
| `valkey_hc/collect.py`, `kube.py`, `redact.py` | Collection and redaction |
| `valkey_hc/model.py`, `checks.py`, `analyze.py` | Analysis, checks and node failure simulation |
| `valkey_hc/report.py` | HTML report |
| `deploy/` | Permissions, and scripts to grant and remove them |
| `docs/new-operator-version.md` | How to test and add an operator version |
| `tests/` | Tests that break a real snapshot one way at a time, fail every read in turn, and run the scripts against a fake `kubectl` |
| `tests/fixtures/` | One saved snapshot per validated operator version. The tests run against all of them |
| `tests/kind/` | Local test cluster, and `check-version.sh`, which tests an operator version on it |
