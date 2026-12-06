"""Regression tests for --config guard bugs.

Drives the real CLI via subprocess (no network, stdlib only).
Covers:
  (1) --output must not overwrite --config (same path, symlink, hardlink)
  (2) invalid UTF-8 config -> clear error, status 2, no traceback
  (3) huge JSON integer max_kb -> clean failure, no OverflowError
  (4) --config empty path -> fail, never silently bypass
  (5) unified max_kb validation (numeric + string): byte conversion finite
      and >= 1 byte, bool rejected, no traceback on extreme values.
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
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
    else:
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
    return path


def write_config(data):
    fd, path = tempfile.mkstemp(suffix=".json")
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        if isinstance(data, str):
            handle.write(data)
        else:
            json.dump(data, handle)
    return path


def read_bytes(path):
    with open(path, "rb") as handle:
        return handle.read()


class ConfigOutputGuardTest(unittest.TestCase):
    """(1) --output aliasing --config must fail 2 without altering the file."""

    def _fresh_pair(self):
        target = write_temp(".py", HIGH_CODE)
        config = write_config({"format": "json"})
        before = read_bytes(config)
        return target, config, before

    def test_output_same_path_as_config_fails_without_altering(self):
        target, config, before = self._fresh_pair()
        try:
            proc = run_cli("rules", target, "--config", config,
                           "--format", "json", "--output", config)
            self.assertEqual(proc.returncode, 2, msg=proc.stderr + proc.stdout)
            self.assertIn("config", proc.stderr.lower())
            self.assertEqual(read_bytes(config), before)
            # Config must still be usable JSON policy (not a report).
            with open(config, encoding="utf-8") as handle:
                self.assertEqual(json.load(handle), {"format": "json"})
        finally:
            os.unlink(target)
            os.unlink(config)

    def test_output_symlink_to_config_fails_without_altering(self):
        target, config, before = self._fresh_pair()
        link = config + ".symlink.json"
        try:
            if os.path.exists(link) or os.path.islink(link):
                os.unlink(link)
            os.symlink(config, link)
            proc = run_cli("rules", target, "--config", config,
                           "--format", "json", "--output", link)
            self.assertEqual(proc.returncode, 2, msg=proc.stderr + proc.stdout)
            self.assertIn("config", proc.stderr.lower())
            self.assertEqual(read_bytes(config), before)
        finally:
            if os.path.islink(link) or os.path.exists(link):
                os.unlink(link)
            os.unlink(target)
            os.unlink(config)

    def test_output_hardlink_to_config_fails_without_altering(self):
        target, config, before = self._fresh_pair()
        link = config + ".hardlink.json"
        try:
            if os.path.exists(link):
                os.unlink(link)
            os.link(config, link)
            proc = run_cli("rules", target, "--config", config,
                           "--format", "json", "--output", link)
            self.assertEqual(proc.returncode, 2, msg=proc.stderr + proc.stdout)
            self.assertIn("config", proc.stderr.lower())
            self.assertEqual(read_bytes(config), before)
        finally:
            if os.path.exists(link):
                os.unlink(link)
            os.unlink(target)
            os.unlink(config)

    def test_output_different_path_still_succeeds(self):
        """Positive case: distinct output path writes the report."""
        target, config, _ = self._fresh_pair()
        fd, out_path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        try:
            proc = run_cli("rules", target, "--config", config,
                           "--format", "json", "--output", out_path)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            with open(out_path, encoding="utf-8") as handle:
                payload = json.load(handle)
            self.assertGreater(len(payload["findings"]), 0)
            # Config file itself is untouched policy.
            with open(config, encoding="utf-8") as handle:
                self.assertEqual(json.load(handle), {"format": "json"})
        finally:
            os.unlink(target)
            os.unlink(config)
            if os.path.exists(out_path):
                os.unlink(out_path)

    def test_output_same_as_input_still_guarded(self):
        """Retain existing source-input overwrite guard."""
        target = write_temp(".py", HIGH_CODE)
        try:
            proc = run_cli("rules", target, "--format", "json",
                           "--output", target)
            self.assertEqual(proc.returncode, 2, msg=proc.stderr + proc.stdout)
            self.assertIn("input", proc.stderr.lower())
        finally:
            os.unlink(target)


class InvalidUtf8ConfigTest(unittest.TestCase):
    """(2) invalid UTF-8 config -> clear error, status 2, no traceback."""

    def test_invalid_utf8_fails_cleanly(self):
        target = write_temp(".py", HIGH_CODE)
        bad = write_temp(".json", b'{\xff\xfe not utf-8}', mode="wb")
        try:
            proc = run_cli("rules", target, "--config", bad)
            self.assertEqual(proc.returncode, 2, msg=proc.stderr + proc.stdout)
            self.assertIn("config", proc.stderr.lower())
            self.assertNotIn("Traceback", proc.stderr)
            self.assertNotIn("Traceback", proc.stdout)
            self.assertNotIn("UnicodeDecodeError", proc.stderr)
        finally:
            os.unlink(target)
            os.unlink(bad)


class HugeIntegerMaxKbTest(unittest.TestCase):
    """(3) huge JSON integer max_kb must fail cleanly, no OverflowError."""

    def test_huge_integer_max_kb_fails_cleanly(self):
        target = write_temp(".py", HIGH_CODE)
        config = write_config('{"max_kb": 1' + "0" * 2000 + '}')
        try:
            proc = run_cli("rules", target, "--config", config)
            self.assertEqual(proc.returncode, 2, msg=proc.stderr + proc.stdout)
            self.assertIn("max_kb", proc.stderr.lower())
            self.assertNotIn("Traceback", proc.stderr)
            self.assertNotIn("Traceback", proc.stdout)
            self.assertNotIn("OverflowError", proc.stderr)
            self.assertNotIn("OverflowError", proc.stdout)
        finally:
            os.unlink(target)
            os.unlink(config)


class EmptyConfigPathTest(unittest.TestCase):
    """(4) --config empty path must fail, never silently bypass policy."""

    def test_empty_config_path_fails(self):
        target = write_temp(".py", HIGH_CODE)
        try:
            proc = run_cli("rules", target, "--config", "")
            self.assertEqual(proc.returncode, 2, msg=proc.stderr + proc.stdout)
            self.assertIn("config", proc.stderr.lower())
            # Must not silently scan as if no config was given.
            self.assertTrue(proc.stderr.strip() != "" or proc.returncode != 0)
        finally:
            os.unlink(target)


class UnifiedMaxKbValidationTest(unittest.TestCase):
    """(5) numeric and string max_kb share byte-conversion rule."""

    def _check_rejected(self, raw_value, label):
        target = write_temp(".py", HIGH_CODE)
        config = write_config('{"max_kb": %s}' % raw_value)
        try:
            proc = run_cli("rules", target, "--config", config)
            self.assertEqual(proc.returncode, 2,
                             msg="%s: rc=%s stderr=%s stdout=%s"
                             % (label, proc.returncode, proc.stderr, proc.stdout))
            self.assertIn("max_kb", proc.stderr.lower(), msg=label)
            self.assertNotIn("Traceback", proc.stderr, msg=label)
            self.assertNotIn("Traceback", proc.stdout, msg=label)
            self.assertNotIn("OverflowError", proc.stderr, msg=label)
            self.assertNotIn("OverflowError", proc.stdout, msg=label)
        finally:
            os.unlink(target)
            os.unlink(config)

    def _check_accepted(self, data, label):
        target = write_temp(".py", HIGH_CODE)
        config = write_config(data)
        try:
            proc = run_cli("rules", target, "--config", config)
            self.assertEqual(proc.returncode, 0,
                             msg="%s: rc=%s stderr=%s" % (label, proc.returncode, proc.stderr))
        finally:
            os.unlink(target)
            os.unlink(config)

    def test_bool_rejected(self):
        self._check_rejected("true", "bool true")
        self._check_rejected("false", "bool false")

    def test_zero_and_negative_rejected(self):
        self._check_rejected("0", "numeric zero")
        self._check_rejected("-5", "numeric negative")
        self._check_rejected('"0"', "string zero")
        self._check_rejected('"-5"', "string negative")
        self._check_rejected('"lots"', "non-numeric string")

    def test_sub_byte_values_rejected(self):
        # 0.0001 KB ~= 0.1 bytes -> less than one byte, must be rejected
        # for both numeric and string forms.
        self._check_rejected("0.0001", "numeric sub-byte")
        self._check_rejected('"0.0001"', "string sub-byte")

    def test_non_finite_rejected_without_traceback(self):
        self._check_rejected("1e1000", "numeric inf (1e1000)")
        self._check_rejected('"1e1000"', "string inf")
        self._check_rejected('"NaN"', "string NaN")
        self._check_rejected('"inf"', "string inf")
        self._check_rejected("NaN", "numeric NaN")
        self._check_rejected("Infinity", "numeric Infinity")

    def test_extreme_values_no_traceback(self):
        self._check_rejected("1" + "0" * 2000, "huge int literal")
        self._check_rejected("1e308", "large finite KB overflowing bytes")
        self._check_rejected('"1e308"', "large string KB overflowing bytes")

    def test_positive_numeric_and_string_accepted(self):
        self._check_accepted({"max_kb": 500}, "numeric 500")
        self._check_accepted({"max_kb": "500"}, "string 500")
        self._check_accepted({"max_kb": 0.5}, "numeric 0.5KB=512B")
        self._check_accepted({"max_kb": "0.5"}, "string 0.5KB=512B")
        self._check_accepted({"max_kb": None}, "null means default")


if __name__ == "__main__":
    unittest.main()
