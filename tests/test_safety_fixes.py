"""Regression tests for three bounded safety fixes.

Drives the real CLI via subprocess (stdlib only, no network).
Covers:
 (1) fail_on evaluates ALL unfiltered findings even when min_severity hides them.
 (2) duplicate JSON config keys rejected (top-level and nested) with exit 2.
 (3) incomplete scan + fail_on (CLI or config) => exit 2 with stderr explanation;
     benign Latin-1 fallback stays complete; no gate preserves partial-scan.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAIN_PY = os.path.join(REPO_ROOT, "main.py")
HIGH_CODE = 'password = "Sup3rS3cretValue123"\n'
MIXED_CODE = 'password = "Sup3rS3cretValue123"\nimport requests\nrequests.get("http://example.com")\n'


def run_cli(*args, input_data=None):
    return subprocess.run(
        [sys.executable, MAIN_PY] + list(args),
        input=input_data,
        capture_output=True,
        text=True,
        cwd=REPO_ROOT,
    )


def write_temp(suffix, content, mode="w"):
    fd, path = tempfile.mkstemp(suffix=suffix)
    if mode == "w":
        with os.fdopen(fd, "w", encoding="utf-8") as h:
            h.write(content)
    else:
        with os.fdopen(fd, "wb") as h:
            h.write(content)
    return path


def write_config(data):
    fd, path = tempfile.mkstemp(suffix=".json")
    with os.fdopen(fd, "w", encoding="utf-8") as h:
        if isinstance(data, str):
            h.write(data)
        else:
            json.dump(data, h)
    return path


class FailOnUnfilteredGateTest(unittest.TestCase):
    """(1) fail_on must see findings hidden by min_severity; report stays filtered."""

    def test_hidden_high_still_triggers_fail_on(self):
        target = write_temp(".py", HIGH_CODE)
        try:
            proc = run_cli("rules", target, "--format", "json",
                           "--min-severity", "critical", "--fail-on", "high")
            self.assertEqual(proc.returncode, 1,
                             msg="hidden high must still trip gate: rc=%s out=%s err=%s"
                             % (proc.returncode, proc.stdout, proc.stderr))
            payload = json.loads(proc.stdout)
            # Displayed report stays filtered (high hidden by critical).
            self.assertEqual(len(payload["findings"]), 0)
        finally:
            os.unlink(target)

    def test_hidden_high_text_format_still_exits_1(self):
        target = write_temp(".py", HIGH_CODE)
        try:
            proc = run_cli("rules", target, "--format", "text",
                           "--min-severity", "critical", "--fail-on", "high")
            self.assertEqual(proc.returncode, 1, msg=proc.stderr + proc.stdout)
        finally:
            os.unlink(target)

    def test_hidden_high_with_output_file_still_exits_1(self):
        target = write_temp(".py", HIGH_CODE)
        fd, out = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        try:
            proc = run_cli("rules", target, "--format", "json",
                           "--min-severity", "critical", "--fail-on", "high",
                           "--output", out)
            self.assertEqual(proc.returncode, 1, msg=proc.stderr + proc.stdout)
            with open(out, encoding="utf-8") as h:
                payload = json.load(h)
            self.assertEqual(len(payload["findings"]), 0)
        finally:
            os.unlink(target)
            if os.path.exists(out):
                os.unlink(out)

    def test_complete_clean_scan_no_threshold_exits_0(self):
        target = write_temp(".py", "x = 1\n")
        try:
            proc = run_cli("rules", target, "--format", "json",
                           "--min-severity", "critical", "--fail-on", "high")
            self.assertEqual(proc.returncode, 0, msg=proc.stderr + proc.stdout)
        finally:
            os.unlink(target)

    def test_gate_via_config_with_hidden_high(self):
        target = write_temp(".py", HIGH_CODE)
        config = write_config({"format": "json", "min_severity": "critical",
                               "fail_on": "high"})
        try:
            proc = run_cli("rules", target, "--config", config)
            self.assertEqual(proc.returncode, 1, msg=proc.stderr + proc.stdout)
            payload = json.loads(proc.stdout)
            self.assertEqual(len(payload["findings"]), 0)
        finally:
            os.unlink(target)
            os.unlink(config)


class DuplicateKeyConfigTest(unittest.TestCase):
    """(2) duplicate JSON keys rejected with exit 2, no silent last-wins."""

    def test_duplicate_top_level_key_rejected(self):
        target = write_temp(".py", HIGH_CODE)
        config = write_config('{"format": "json", "format": "text"}')
        try:
            proc = run_cli("rules", target, "--config", config)
            self.assertEqual(proc.returncode, 2, msg=proc.stderr + proc.stdout)
            self.assertIn("duplicate", proc.stderr.lower())
            self.assertNotIn("Traceback", proc.stderr)
            self.assertNotIn("Traceback", proc.stdout)
        finally:
            os.unlink(target)
            os.unlink(config)

    def test_duplicate_nested_key_rejected(self):
        target = write_temp(".py", HIGH_CODE)
        # Nested object is not a valid value, but the duplicate inside it
        # must still be reported as a duplicate (parsed before validation).
        config = write_config('{"format": "json", "language": {"a": 1, "a": 2}}')
        try:
            proc = run_cli("rules", target, "--config", config)
            self.assertEqual(proc.returncode, 2, msg=proc.stderr + proc.stdout)
            self.assertIn("duplicate", proc.stderr.lower())
            self.assertNotIn("Traceback", proc.stderr)
        finally:
            os.unlink(target)
            os.unlink(config)


class IncompleteScanGateTest(unittest.TestCase):
    """(3) incomplete + fail_on => exit 2; benign warnings and no-gate unaffected."""

    def test_good_plus_missing_with_cli_gate_exits_2_and_preserves_report(self):
        good = write_temp(".py", HIGH_CODE)
        missing = good + ".does-not-exist.py"
        try:
            proc = run_cli("rules", good, missing, "--format", "json",
                           "--fail-on", "high")
            self.assertEqual(proc.returncode, 2, msg=proc.stderr + proc.stdout)
            self.assertIn("incomplete", proc.stderr.lower())
            payload = json.loads(proc.stdout)
            self.assertGreater(len(payload["findings"]), 0)
        finally:
            os.unlink(good)

    def test_good_plus_oversized_skipped_with_gate_exits_2(self):
        d = tempfile.mkdtemp()
        good = os.path.join(d, "good.py")
        big = os.path.join(d, "big.py")
        with open(good, "w", encoding="utf-8") as h:
            h.write(HIGH_CODE)
        with open(big, "w", encoding="utf-8") as h:
            h.write("x = 1\n" * 5000)
        try:
            proc = run_cli("rules", good, big, "--max-kb", "1",
                           "--format", "json", "--fail-on", "high")
            self.assertEqual(proc.returncode, 2, msg=proc.stderr + proc.stdout)
            self.assertIn("incomplete", proc.stderr.lower())
            payload = json.loads(proc.stdout)
            self.assertGreater(len(payload["findings"]), 0)
        finally:
            os.unlink(good)
            os.unlink(big)
            os.rmdir(d)

    def test_good_plus_binary_skipped_with_gate_exits_2(self):
        good = write_temp(".py", HIGH_CODE)
        binary = write_temp(".py", b'x = "\x00\x01\x02 binary \xff\xfe"\n', mode="wb")
        try:
            proc = run_cli("rules", good, binary, "--format", "json",
                           "--fail-on", "high")
            self.assertEqual(proc.returncode, 2, msg=proc.stderr + proc.stdout)
            self.assertIn("incomplete", proc.stderr.lower())
        finally:
            os.unlink(good)
            os.unlink(binary)

    def test_incomplete_via_config_gate_exits_2(self):
        good = write_temp(".py", HIGH_CODE)
        missing = good + ".does-not-exist.py"
        config = write_config({"fail_on": "high", "format": "json"})
        try:
            proc = run_cli("rules", good, missing, "--config", config)
            self.assertEqual(proc.returncode, 2, msg=proc.stderr + proc.stdout)
            self.assertIn("incomplete", proc.stderr.lower())
        finally:
            os.unlink(good)
            os.unlink(config)

    def test_incomplete_report_preserved_to_output_file(self):
        good = write_temp(".py", HIGH_CODE)
        missing = good + ".does-not-exist.py"
        fd, out = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        try:
            proc = run_cli("rules", good, missing, "--format", "json",
                           "--fail-on", "high", "--output", out)
            self.assertEqual(proc.returncode, 2, msg=proc.stderr + proc.stdout)
            with open(out, encoding="utf-8") as h:
                payload = json.load(h)
            self.assertGreater(len(payload["findings"]), 0)
        finally:
            os.unlink(good)
            if os.path.exists(out):
                os.unlink(out)

    def test_benign_latin1_fallback_with_gate_is_complete(self):
        # Invalid UTF-8 that falls back to Latin-1 and still scans: benign.
        raw = b'password = "Sup3rS3cretValue123" # caf\xe9\n'
        latin = write_temp(".py", raw, mode="wb")
        try:
            proc = run_cli("rules", latin, "--format", "json",
                           "--fail-on", "high")
            # Gate still fires (high found) but NOT as incomplete => exit 1.
            self.assertEqual(proc.returncode, 1, msg=proc.stderr + proc.stdout)
            self.assertNotIn("incomplete", proc.stderr.lower())
        finally:
            os.unlink(latin)

    def test_no_gate_preserves_partial_scan_backward_compat(self):
        good = write_temp(".py", HIGH_CODE)
        missing = good + ".does-not-exist.py"
        try:
            proc = run_cli("rules", good, missing, "--format", "json")
            self.assertEqual(proc.returncode, 0, msg=proc.stderr + proc.stdout)
            payload = json.loads(proc.stdout)
            self.assertGreater(len(payload["findings"]), 0)
        finally:
            os.unlink(good)


if __name__ == "__main__":
    unittest.main()
