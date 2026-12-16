"""Exercise the actual CLI with only temporary inputs and synthetic data."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent


class AuditCLI(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.tmp = Path(directory.name)
        self.policy = json.loads((HERE / "baseline.example.json").read_text())
        self.snapshot = json.loads((HERE / "snapshot.example.json").read_text())

    def run_cli(self, when="2026-12-15T12:00:00Z", fmt="json", raw_snapshot=None):
        policy_path = self.tmp / "policy.json"
        snapshot_path = self.tmp / "snapshot.json"
        policy_path.write_text(json.dumps(self.policy))
        snapshot_path.write_text(json.dumps(self.snapshot) if raw_snapshot is None else raw_snapshot)
        before = (snapshot_path.read_bytes(), policy_path.read_bytes())
        result = subprocess.run(
            [sys.executable, "-B", str(HERE / "audit.py"), str(snapshot_path), "--policy", str(policy_path),
             "--as-of", when, "--format", fmt],
            capture_output=True, text=True, timeout=3,
        )
        self.assertEqual((snapshot_path.read_bytes(), policy_path.read_bytes()), before)
        return result

    def all_pass(self):
        for key in self.snapshot["signals"]:
            self.snapshot["signals"][key] = True
        self.snapshot["pending_critical_updates"] = 0

    def test_sample_distinguishes_failed_and_unknown(self):
        result = self.run_cli()
        self.assertEqual(result.returncode, 1)
        parsed = json.loads(result.stdout)
        self.assertEqual(parsed["counts"], {"pass": 4, "fail": 2, "unknown": 1})
        findings = {r["control"]: r for r in parsed["findings"]}
        self.assertEqual(findings["host_firewall_enabled"]["status"], "fail")
        self.assertEqual(findings["audit_logging_enabled"]["status"], "unknown")
        self.assertIn("2 reported pending", findings["pending_critical_updates"]["evidence"])

    def test_text_format_uses_actionable_review(self):
        result = self.run_cli(fmt="text")
        self.assertEqual(result.returncode, 1)
        self.assertIn("Summary: 4 pass, 2 fail, 1 unknown", result.stdout)
        self.assertIn("Review: Confirm the intended host firewall", result.stdout)

    def test_exact_freshness_boundary_and_timezone_offsets(self):
        self.all_pass()
        result = self.run_cli(when="2026-12-16T13:00:00+04:00")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout)["counts"]["pass"], 7)

    def test_stale_data_is_not_scored_at_all(self):
        result = self.run_cli(when="2026-12-16T09:00:01Z")
        self.assertEqual(result.returncode, 3)
        self.assertEqual(json.loads(result.stdout)["counts"], {"pass": 0, "fail": 0, "unknown": 7})

    def test_missing_control_and_count_are_unknown(self):
        self.all_pass()
        del self.snapshot["signals"]["time_sync_enabled"]
        del self.snapshot["pending_critical_updates"]
        result = self.run_cli()
        self.assertEqual(result.returncode, 3)
        self.assertEqual(json.loads(result.stdout)["counts"]["unknown"], 2)

    def test_fictional_alternative_policy_can_set_update_threshold(self):
        self.all_pass()
        self.policy["max_pending_critical_updates"] = 2
        self.snapshot["pending_critical_updates"] = 2
        self.assertEqual(self.run_cli().returncode, 0)
        self.snapshot["pending_critical_updates"] = 3
        self.assertEqual(self.run_cli().returncode, 1)

    def test_future_or_naive_or_invalid_offset_is_input_error(self):
        for when in ("2026-12-15T08:59:59Z", "2026-12-15T12:00:00", "2026-12-15T12:00:00+00:60"):
            with self.subTest(when=when):
                result = self.run_cli(when=when)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertIn("Input error", result.stderr)

    def test_boolean_cannot_be_a_count_and_numbers_cannot_be_signals(self):
        self.snapshot["pending_critical_updates"] = True
        self.assertIn("nonnegative integer", self.run_cli().stderr)
        self.snapshot["pending_critical_updates"] = 0
        self.snapshot["signals"]["time_sync_enabled"] = 1
        result = self.run_cli()
        self.assertEqual(result.returncode, 2)
        self.assertIn("true, false, or null", result.stderr)

    def test_reject_unknown_control_name_and_extra_field(self):
        self.policy["required_signals"].append("assumed_safe")
        self.assertEqual(self.run_cli().returncode, 2)
        self.policy["required_signals"].pop()
        self.snapshot["extra"] = {}
        result = self.run_cli()
        self.assertEqual(result.returncode, 2)
        self.assertIn("unsupported", result.stderr)

    def test_duplicate_json_observation_is_rejected(self):
        serialized = json.dumps(self.snapshot)
        serialized = serialized.replace('"time_sync_enabled": true', '"time_sync_enabled": false, "time_sync_enabled": true')
        result = self.run_cli(raw_snapshot=serialized)
        self.assertEqual(result.returncode, 2)
        self.assertIn("duplicate JSON key", result.stderr)


if __name__ == "__main__":
    unittest.main()
