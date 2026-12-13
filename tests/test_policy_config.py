"""Regression tests for cmd_rules indentation repair and narrow --config policy.

All tests drive the real CLI via subprocess so they catch IndentationError,
argument-parsing and end-to-end behaviour. JSON is stdlib-only (3.8 compatible).
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAIN_PY = os.path.join(REPO_ROOT, "main.py")
VULN_APP = os.path.join(REPO_ROOT, "samples", "vulnerable_app.py")
SAFE_APP = os.path.join(REPO_ROOT, "samples", "safe_app.py")

# Two findings with different severities on different lines:
#   line 1 -> high (SEC001 hardcoded password)
#   line 2 -> low  (ERR004 requests.get without timeout)
MIXED_CODE = 'password = "Sup3rS3cretValue123"\nimport requests\nrequests.get("http://example.com")\n'
HIGH_CODE = 'password = "Sup3rS3cretValue123"\n'


def run_cli(*args, input_data=None):
    """Run the real CLI and capture output (never shell out)."""
    return subprocess.run(
        [sys.executable, MAIN_PY] + list(args),
        input=input_data,
        capture_output=True,
        text=True,
        cwd=REPO_ROOT,
    )


def write_temp(suffix, content):
    fd, path = tempfile.mkstemp(suffix=suffix)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(content)
    return path


def write_config(data):
    """Write a JSON config object (or raw text) to a temp file, return path."""
    fd, path = tempfile.mkstemp(suffix=".json")
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        if isinstance(data, str):
            handle.write(data)
        else:
            json.dump(data, handle)
    return path


class ScanAndOutputTest(unittest.TestCase):
    """Baseline scan behaviour: the repaired cmd_rules must actually scan."""

    def test_scan_vulnerable_reports_findings(self):
        proc = run_cli("rules", VULN_APP, "--format", "json")
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertGreater(len(payload["findings"]), 0)
        self.assertIn("risk_score", payload)

    def test_scan_vulnerable_vs_safe(self):
        vuln = run_cli("rules", VULN_APP, "--format", "json")
        safe = run_cli("rules", SAFE_APP, "--format", "json")
        self.assertEqual(vuln.returncode, 0, msg=vuln.stderr)
        self.assertEqual(safe.returncode, 0, msg=safe.stderr)
        self.assertGreater(
            len(json.loads(vuln.stdout)["findings"]),
            len(json.loads(safe.stdout)["findings"]),
        )

    def test_output_file_is_written(self):
        fd, out_path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        try:
            proc = run_cli("rules", VULN_APP, "--format", "json", "--output", out_path)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            with open(out_path, encoding="utf-8") as handle:
                payload = json.load(handle)
            self.assertGreater(len(payload["findings"]), 0)
        finally:
            if os.path.exists(out_path):
                os.unlink(out_path)


class NoConfigTest(unittest.TestCase):
    """Absent --config must preserve existing behaviour."""

    def test_no_config_defaults_to_text(self):
        path = write_temp(".py", HIGH_CODE)
        try:
            proc = run_cli("rules", path)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            # Default format is human-readable text, not JSON.
            self.assertIn("finding(s)", proc.stdout)
            with self.assertRaises(json.JSONDecodeError):
                json.loads(proc.stdout)
        finally:
            os.unlink(path)

    def test_no_config_min_severity_default_shows_low(self):
        path = write_temp(".py", MIXED_CODE)
        try:
            proc = run_cli("rules", path, "--format", "json")
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            payload = json.loads(proc.stdout)
            severities = {f["severity"] for f in payload["findings"]}
            self.assertIn("high", severities)
            self.assertIn("low", severities)
        finally:
            os.unlink(path)


class ConfigTest(unittest.TestCase):
    """A valid --config file drives the same options as the CLI."""

    def test_config_sets_format_and_min_severity(self):
        target = write_temp(".py", MIXED_CODE)
        config = write_config({"format": "json", "min_severity": "high"})
        try:
            proc = run_cli("rules", target, "--config", config)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            payload = json.loads(proc.stdout)  # format came from config
            self.assertGreater(len(payload["findings"]), 0)
            for finding in payload["findings"]:
                self.assertIn(finding["severity"], ("high", "critical"))
        finally:
            os.unlink(target)
            os.unlink(config)

    def test_config_fail_on_returns_exit_1(self):
        target = write_temp(".py", HIGH_CODE)
        config = write_config({"fail_on": "high"})
        try:
            proc = run_cli("rules", target, "--config", config)
            self.assertEqual(proc.returncode, 1, msg=proc.stderr + proc.stdout)
        finally:
            os.unlink(target)
            os.unlink(config)

    def test_config_no_color_and_language_accepted(self):
        target = write_temp(".py", HIGH_CODE)
        config = write_config({"no_color": True, "language": "python"})
        try:
            proc = run_cli("rules", target, "--config", config)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        finally:
            os.unlink(target)
            os.unlink(config)

    def test_config_max_kb_accepted(self):
        target = write_temp(".py", HIGH_CODE)
        config = write_config({"max_kb": 500})
        try:
            proc = run_cli("rules", target, "--config", config)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        finally:
            os.unlink(target)
            os.unlink(config)


class CliOverrideTest(unittest.TestCase):
    """Explicit CLI flags win over config, even when they equal built-in defaults."""

    def test_cli_format_overrides_config(self):
        target = write_temp(".py", HIGH_CODE)
        config = write_config({"format": "text"})
        try:
            proc = run_cli("rules", target, "--config", config, "--format", "json")
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            payload = json.loads(proc.stdout)  # CLI json beats config text
            self.assertGreater(len(payload["findings"]), 0)
        finally:
            os.unlink(target)
            os.unlink(config)

    def test_cli_default_value_still_overrides_config(self):
        # --format text IS the built-in default, but spelling it out explicitly
        # must still beat {"format": "json"} from the config file.
        target = write_temp(".py", HIGH_CODE)
        config = write_config({"format": "json"})
        try:
            proc = run_cli("rules", target, "--config", config, "--format", "text")
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertIn("finding(s)", proc.stdout)
            with self.assertRaises(json.JSONDecodeError):
                json.loads(proc.stdout)
        finally:
            os.unlink(target)
            os.unlink(config)

    def test_cli_min_severity_default_overrides_config(self):
        # Config hides low findings; explicit --min-severity info restores them.
        target = write_temp(".py", MIXED_CODE)
        config = write_config({"format": "json", "min_severity": "high"})
        try:
            proc = run_cli(
                "rules", target, "--config", config, "--min-severity", "info"
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            payload = json.loads(proc.stdout)
            severities = {f["severity"] for f in payload["findings"]}
            self.assertIn("low", severities)
        finally:
            os.unlink(target)
            os.unlink(config)


class InvalidConfigTest(unittest.TestCase):
    """Missing/malformed files, unknown keys, wrong types, bad choices fail clearly."""

    def test_missing_config_file_fails(self):
        target = write_temp(".py", HIGH_CODE)
        try:
            proc = run_cli("rules", target, "--config", "/nonexistent/policy.json")
            self.assertEqual(proc.returncode, 2)
            self.assertIn("config", proc.stderr.lower())
        finally:
            os.unlink(target)

    def test_malformed_json_fails(self):
        target = write_temp(".py", HIGH_CODE)
        config = write_config("{not valid json,,,")
        try:
            proc = run_cli("rules", target, "--config", config)
            self.assertEqual(proc.returncode, 2)
            self.assertIn("config", proc.stderr.lower())
        finally:
            os.unlink(target)
            os.unlink(config)

    def test_unknown_key_rejected(self):
        target = write_temp(".py", HIGH_CODE)
        config = write_config({"format": "json", "policy_language": "datalog"})
        try:
            proc = run_cli("rules", target, "--config", config)
            self.assertEqual(proc.returncode, 2)
            self.assertIn("unknown", proc.stderr.lower())
        finally:
            os.unlink(target)
            os.unlink(config)

    def test_wrong_type_rejected(self):
        target = write_temp(".py", HIGH_CODE)
        config = write_config({"no_color": "yes"})
        try:
            proc = run_cli("rules", target, "--config", config)
            self.assertEqual(proc.returncode, 2)
            self.assertIn("no_color", proc.stderr.lower())
        finally:
            os.unlink(target)
            os.unlink(config)

    def test_wrong_type_max_kb_rejected(self):
        target = write_temp(".py", HIGH_CODE)
        config = write_config({"max_kb": "lots"})
        try:
            proc = run_cli("rules", target, "--config", config)
            self.assertEqual(proc.returncode, 2)
            self.assertIn("max_kb", proc.stderr.lower())
        finally:
            os.unlink(target)
            os.unlink(config)

    def test_invalid_choice_rejected(self):
        target = write_temp(".py", HIGH_CODE)
        config = write_config({"format": "yaml"})
        try:
            proc = run_cli("rules", target, "--config", config)
            self.assertEqual(proc.returncode, 2)
            self.assertIn("format", proc.stderr.lower())
        finally:
            os.unlink(target)
            os.unlink(config)

    def test_invalid_min_severity_rejected(self):
        target = write_temp(".py", HIGH_CODE)
        config = write_config({"min_severity": "extreme"})
        try:
            proc = run_cli("rules", target, "--config", config)
            self.assertEqual(proc.returncode, 2)
            self.assertIn("min_severity", proc.stderr.lower())
        finally:
            os.unlink(target)
            os.unlink(config)


class FailOnMinSeverityTest(unittest.TestCase):
    """fail-on and min-severity interact: filter first, then gate the exit code."""

    def test_min_severity_filters_low(self):
        target = write_temp(".py", MIXED_CODE)
        try:
            all_proc = run_cli("rules", target, "--format", "json")
            high_proc = run_cli(
                "rules", target, "--format", "json", "--min-severity", "high"
            )
            self.assertEqual(all_proc.returncode, 0, msg=all_proc.stderr)
            self.assertEqual(high_proc.returncode, 0, msg=high_proc.stderr)
            all_count = len(json.loads(all_proc.stdout)["findings"])
            high_count = len(json.loads(high_proc.stdout)["findings"])
            self.assertGreater(all_count, high_count)
            self.assertGreater(high_count, 0)
        finally:
            os.unlink(target)

    def test_fail_on_high_triggers_exit_1(self):
        target = write_temp(".py", HIGH_CODE)
        try:
            proc = run_cli("rules", target, "--fail-on", "high")
            self.assertEqual(proc.returncode, 1)
        finally:
            os.unlink(target)

    def test_fail_on_critical_passes_for_high_only(self):
        target = write_temp(".py", HIGH_CODE)
        try:
            proc = run_cli("rules", target, "--fail-on", "critical")
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        finally:
            os.unlink(target)


if __name__ == "__main__":
    unittest.main()
