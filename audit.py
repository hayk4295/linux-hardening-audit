"""Compare an offline Linux observation snapshot to an explicit training baseline."""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys

MAX_BYTES = 1_048_576
SIGNALS = {
    "ssh_root_login_disabled": ("high", "Confirm the effective SSH root-login setting in a trusted configuration review."),
    "host_firewall_enabled": ("high", "Confirm the intended host firewall is running and enforcing a reviewed policy."),
    "audit_logging_enabled": ("medium", "Confirm security audit logging is enabled and evidence is being retained."),
    "time_sync_enabled": ("medium", "Confirm time synchronization is enabled and the reported clock is trustworthy."),
    "automatic_security_updates_enabled": ("medium", "Confirm that security updates are automated or that an approved alternative is in place."),
}


class InvalidInput(ValueError):
    """An input file does not conform to the audit format."""


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InvalidInput(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def object_fields(value, required, optional, where):
    if not isinstance(value, dict):
        raise InvalidInput(f"{where} must be an object")
    missing = required - value.keys()
    extra = value.keys() - required - optional
    if missing or extra:
        raise InvalidInput(f"{where}: missing {sorted(missing)}, unsupported {sorted(extra)}")


def load_json(path):
    if not path.is_file():
        raise InvalidInput(f"{path}: expected a local regular file")
    with path.open("rb") as source:
        data = source.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise InvalidInput(f"{path}: file exceeds {MAX_BYTES} bytes")
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique_object)


def timestamp(value, where):
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(Z|[+-](?:0[0-9]|1[0-9]|2[0-3]):[0-5][0-9])",
        value,
    ):
        raise InvalidInput(f"{where} must be an ISO timestamp with seconds and a UTC offset")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)
    except (ValueError, OverflowError) as error:
        raise InvalidInput(f"{where} is invalid") from error


def nonnegative_int(value, where):
    if type(value) is not int or value < 0:
        raise InvalidInput(f"{where} must be a nonnegative integer")
    return value


def audit(policy, snapshot, as_of):
    object_fields(
        policy,
        {"required_signals", "max_snapshot_age_hours", "max_pending_critical_updates"},
        set(),
        "policy",
    )
    required = policy["required_signals"]
    if not isinstance(required, list) or not required or any(
        not isinstance(key, str) or key not in SIGNALS for key in required
    ) or len(required) != len(set(required)):
        raise InvalidInput("required_signals must list one or more distinct supported signals")
    max_hours = nonnegative_int(policy["max_snapshot_age_hours"], "max_snapshot_age_hours")
    max_pending = nonnegative_int(policy["max_pending_critical_updates"], "max_pending_critical_updates")

    object_fields(snapshot, {"host", "observed_at", "signals"}, {"pending_critical_updates"}, "snapshot")
    host = snapshot["host"]
    if not isinstance(host, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,79}", host):
        raise InvalidInput("host must be a short identifier using letters, digits, dots, underscores, or hyphens")
    observed = timestamp(snapshot["observed_at"], "observed_at")
    if observed > as_of:
        raise InvalidInput("observed_at cannot be later than as-of")
    object_fields(snapshot["signals"], set(), set(SIGNALS), "signals")
    for key, value in snapshot["signals"].items():
        if value is not None and type(value) is not bool:
            raise InvalidInput(f"{key} must be true, false, or null")
    pending = snapshot.get("pending_critical_updates")
    if pending is not None:
        pending = nonnegative_int(pending, "pending_critical_updates")

    age = int((as_of - observed).total_seconds())
    fresh = age <= max_hours * 3600
    findings = []

    def add(control, priority, status, evidence, next_step):
        findings.append(
            {"control": control, "priority": priority, "status": status, "evidence": evidence, "next_step": next_step}
        )

    add(
        "snapshot_freshness", "high", "pass" if fresh else "unknown",
        f"Snapshot age {age} seconds; maximum {max_hours} hours.",
        None if fresh else "Obtain a newer snapshot from an authorized source before judging the controls.",
    )

    for key in sorted(required):
        priority, review = SIGNALS[key]
        evidence = snapshot["signals"].get(key)
        if not fresh:
            add(key, priority, "unknown", "Snapshot is stale; observation not scored.", review)
        elif evidence is None:
            add(key, priority, "unknown", "No observation supplied.", review)
        elif evidence:
            add(key, priority, "pass", "Snapshot reports true.", None)
        else:
            add(key, priority, "fail", "Snapshot reports false; policy expects true.", review)

    patch_review = "Review the system's pending critical updates with its maintainer."
    if not fresh:
        add("pending_critical_updates", "high", "unknown", "Snapshot is stale; observation not scored.", patch_review)
    elif pending is None:
        add("pending_critical_updates", "high", "unknown", "No pending update count supplied.", patch_review)
    else:
        compliant = pending <= max_pending
        add("pending_critical_updates", "high", "pass" if compliant else "fail",
            f"{pending} reported pending; policy maximum {max_pending}.", None if compliant else patch_review)

    counts = {status: sum(item["status"] == status for item in findings) for status in ("pass", "fail", "unknown")}
    return {
        "host": host, "as_of": as_of.isoformat(), "observed_at": observed.isoformat(),
        "counts": counts, "findings": findings,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--as-of", required=True, help="Comparison time, e.g. 2026-12-15T12:00:00Z")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args(argv)
    try:
        result = audit(load_json(args.policy), load_json(args.snapshot), timestamp(args.as_of, "as-of"))
    except (OSError, ValueError, RecursionError) as error:
        print(f"Input error: {error}", file=sys.stderr)
        return 2
    counts = result["counts"]
    if args.format == "json":
        print(json.dumps(result, indent=2))
    else:
        print(f"Audit: {result['host']} | observed {result['observed_at']} | as of {result['as_of']}")
        for finding in result["findings"]:
            print(f"{finding['status'].upper():7} {finding['priority']:6} {finding['control']}: {finding['evidence']}")
            if finding["next_step"]:
                print(f"        Review: {finding['next_step']}")
        print(f"Summary: {counts['pass']} pass, {counts['fail']} fail, {counts['unknown']} unknown")
    return 1 if counts["fail"] else 3 if counts["unknown"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
