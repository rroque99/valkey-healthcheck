# Supporting a new operator version

How to test `valkey-hc` with a new release of the Tanzu for Valkey operator, and record that it works.
The examples use 3.7.0.

## What happens before you do this

The tool runs on untested operator versions. It finds resource types, API versions and supported Valkey
versions by asking the cluster. Two checks tell you where you stand:

| Check | Meaning |
|---|---|
| `upgrade.operator` is an advisory | Nobody has tested this version with the tool yet |
| `upgrade.fields` is a warning | The operator no longer has a field or resource type the tool reads. Checks that read it show "Not assessed" instead of guessing |

**Neither can notice a field that kept its name but changed its meaning.** For example, `replicas` in a
`ValkeyCluster` is a total in 3.5.1, 3.6.0 and 3.6.1. That is why each version needs a real test.

## 1. Read the release notes

Look for renamed, deprecated and removed fields, changed defaults, and new features worth checking.

## 2. Run the test script

```bash
./tests/kind/check-version.sh 3.7.0
```

It needs Docker with about 6 GB of free memory, `kind`, `helm`, `kubectl` and `python3`. It asks for your Broadcom
registry user name and token. The script:

1. creates a local kind cluster named `valkey-hc-3-7-0`, separate from any other
2. installs cert-manager, metrics-server, MinIO and the operator
3. creates one instance of each type, one with TLS, backups that work and fail, and a restore
4. runs the health check and compares it with the newest earlier version in `tests/fixtures/`
5. looks for the test passwords in the output
6. lists the operator fields that were added or removed, and marks those the checks read

If it stops, fix the cause and run it again. It continues with the same cluster. It never uses a cluster that kind
did not create.

## 3. Explain every difference

| You see | Do this |
|---|---|
| `- Kind.field   <-- the checks read this` | Find the replacement in the release notes, and update the checks (step 4) |
| `- Kind.field` | Usually nothing. If it was deprecated, see `deprecated_fields` in step 4 |
| `+ Kind.field` | Decide whether it deserves a check, or replaces advice such as "no field for it as of 3.6.1" |
| A new problem, or one that is gone | Find out if the operator changed or the check is wrong. Timing also causes some, such as slow commands and events |
| "No longer checked" | Something could not be read. Open the report and look under "Not assessed" |
| A warning that a resource did not reach its state | Look at the resource and the operator log. The manifests may need new fields |

Then test again what is known about 3.5.1, 3.6.0 and 3.6.1, because the checks and their advice depend on it:

- `valkeyClusterConfig.replicas` is the total number of replicas, not the number per shard. A test compares it with the running pods.
- An ACL at the top level of a `ValkeySentinel` breaks its quorum, although the instance reports `Running`. **Wait two minutes before
  you check:** Sentinels need 30 seconds to notice, and `SENTINEL CKQUORUM` says OK until then.
- There are no fields for `maxmemory`, `repl-backlog-size` or `latency-monitor-threshold`.
- A `ValkeyBackupSchedule` can name a `ValkeyCluster`, and then creates `ValkeyClusterBackup` objects.
- A backup of an instance that never saved to disk says `Succeeded` with a size of `0 B`, and stores no data.
- A backup to a bucket that does not exist succeeds, because the operator creates the bucket.

## 4. Update the tool

| File | Change |
|---|---|
| `valkey_hc/facts.json`, `fields` | Every operator field a check reads, by resource type. A test fails if one is missing |
| `valkey_hc/facts.json`, `deprecated_fields` | Newly deprecated fields and their replacements |
| `valkey_hc/checks.py`, `model.py` | Changed fields and advice. Find version-specific text with `grep -n "3\.6\|3-6" valkey_hc/*.py`. This includes the documentation links |
| `tests/kind/*.yaml` | New required fields |

**Keep older versions working.** If a field was renamed, list both names as one entry, such as
`"spec.newName|spec.oldName"`, and read both in the check: `dig(i.spec, "newName") or dig(i.spec, "oldName")`.
The tool reports the field as missing only if the operator has neither.

## 5. Save the snapshot and mark the version as validated

```bash
./tests/kind/check-version.sh 3.7.0 --save
```

This writes `tests/fixtures/3.7.0.json`. **Read through it before you commit it.** It comes from the test cluster, but
it still contains host names and IP addresses. Keep the older files: they prove that older versions still work.

Then add `"3.7.0"` to `validated_operator_versions` in `valkey_hc/facts.json`, update the "Validated on" line in
`README.md`, and run the tests:

```bash
python3 -m unittest discover -s tests
```

`tests/test_versions.py` runs against every saved version. It fails if a validated version has no snapshot, a check
breaks, a field the checks read is missing or not listed, or the pods do not match what was requested. The detailed tests in
the other files use 3.5.1 only.

## 6. Clean up

```bash
kind delete cluster --name valkey-hc-3-7-0
```
