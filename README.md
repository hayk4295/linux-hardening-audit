# Linux Hardening Audit

Review a saved Linux configuration snapshot against a small, explicit training baseline. For each control, the report separates a confirmed policy violation from missing or stale evidence. This matters in IT operations: an old snapshot that said “firewall enabled” is not proof about the current host.

Requires Python 3.9+ and no third-party packages. Runs offline. It reads only the two named input files, does not run system commands, and never connects to or modifies a host.

## Try it

From this directory:

```sh
python audit.py snapshot.example.json --policy baseline.example.json --as-of 2026-12-15T12:00:00Z
```

Expect **4 pass, 2 fail, 1 unknown**: the fixture reports a disabled firewall and two pending critical updates. It supplies no evidence for audit logging. The demonstration intentionally exits 1. Add `--format json` for structured output.

| Exit | Meaning |
| --- | --- |
| 0 | All required controls passed |
| 1 | At least one control failed, even if others are unknown |
| 2 | Bad arguments, invalid input, or unreadable file |
| 3 | No proven failure, but at least one outcome is unknown |

## Input and interpretation

- The policy lists required signals, maximum snapshot age in hours, and maximum pending critical updates. Only listed signals are scored. Freshness and pending-update checks always run.
- The snapshot supplies a synthetic host label, an observation time with UTC offset, and a map of signal names to true, false, or null. Omitted and null observations both mean unknown; values are not inferred. The pending-update count can also be omitted or null.
- Stale observations never pass or fail. A snapshot exactly at the age limit is fresh. A future observation is rejected. The caller supplies the comparison time to make historical reviews repeatable.
- This fictional baseline is not a compliance standard or an independent assessment. A reported enabled firewall says nothing about its rules. A reported automatic update mechanism may not meet an organization’s patching policy; some environments deliberately use an approved managed process instead. Provenance of the inputs is not authenticated.

## Practice

Copy `snapshot.example.json` to `snapshot.local.json` and edit only the copy. Set `host_firewall_enabled` to true and the critical-update count to zero. Run the same audit with that copy; it should exit 3 because audit-logging evidence is still missing. Then set `audit_logging_enabled` to true in the copy and confirm exit 0. Run it again with `--as-of 2026-12-16T09:00:01Z` and explain why the same observations now produce only unknown results.

```sh
python -B -m unittest -v
```
