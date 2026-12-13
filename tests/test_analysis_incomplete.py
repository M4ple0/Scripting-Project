"""Regression tests for analysis-incomplete gates, symlink walks and hidden gates.

Drives the real CLI via subprocess and in-memory injection with isolated
temporary fixtures only. No files under rules/ are created or modified.
Covers:
  (1) rule check exception and contract-invalid discovery are structured
      analysis-incomplete: gated scans exit 2 with a warning, no-gate keeps
      warning/report behaviour, public APIs preserved, no exceptions escape.
  (2) symlinked subdirectories in requested directory walks are reported and
      mark the scan incomplete without following links/cycles; gated scans
      exit 2, no-gate keeps prior status with a warning. Hidden, build and
      dependency exclusions stay silent and complete.
  (3) directory walks scan supported extensions and ignore others; direct
      file paths scan irrespective of extension.
  (4) hidden tripping findings still exit 1 with a concise stderr note and
      untouched JSON stdout.
"""
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import warnings
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAIN_PY = os.path.join(REPO_ROOT, "main.py")
HIGH_CODE = 'password = "Sup3rS3cretValue123"\n'
CLEAN_CODE = "x = 1\n"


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


class FakeRaisingModule:
    __name__ = "fake_raising"

    def check(self, code):
        raise RuntimeError("boom")


class FakeGoodModule:
    __name__ = "fake_good"

    def check(self, code):
        return []


class EngineIncompleteFlagTest(unittest.TestCase):
    """(1) check exceptions are structured incomplete; APIs preserved."""

    def test_check_exception_marks_incomplete_no_exception_escapes(self):
        sys.path.insert(0, REPO_ROOT)
        try:
            from core.models import CodeInput
            from rules import engine as eng
        finally:
            try:
                sys.path.remove(REPO_ROOT)
            except ValueError:
                pass
        code = CodeInput(name="t.py", language="python", text=HIGH_CODE)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            findings, incomplete = eng.analyze_with_status(
                code, modules=[FakeGoodModule(), FakeRaisingModule()]
            )
        self.assertTrue(incomplete)
        self.assertTrue(any("fake_raising" in str(w.message) for w in caught))
        # Historical API still returns a list and never raises.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            legacy = eng.analyze(code, modules=[FakeGoodModule(), FakeRaisingModule()])
            legacy_many = eng.analyze_many([code], modules=[FakeGoodModule()])
        self.assertIsInstance(legacy, list)
        self.assertIsInstance(legacy_many, list)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            many_findings, many_bad = eng.analyze_many_with_status(
                [code], modules=[FakeRaisingModule()]
            )
        self.assertTrue(many_bad)
        self.assertIsInstance(many_findings, list)

    def test_clean_modules_stay_complete(self):
        sys.path.insert(0, REPO_ROOT)
        try:
            from core.models import CodeInput
            from rules import engine as eng
        finally:
            try:
                sys.path.remove(REPO_ROOT)
            except ValueError:
                pass
        code = CodeInput(name="t.py", language="python", text=CLEAN_CODE)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            _, incomplete = eng.analyze_with_status(code, modules=[FakeGoodModule()])
        self.assertFalse(incomplete)

    def test_contract_invalid_discovery_marks_incomplete(self):
        sys.path.insert(0, REPO_ROOT)
        try:
            from rules import engine as eng
            import pkgutil as _pkgutil
        finally:
            try:
                sys.path.remove(REPO_ROOT)
            except ValueError:
                pass
        real_modules = eng.load_rules()
        eng._discover.cache_clear()
        try:
            fake_info = mock.Mock()
            fake_info.name = "fake_contract_bad"
            bad_module = mock.Mock()
            bad_module.__name__ = "rules.fake_contract_bad"
            # Missing DESCRIPTION on purpose; hasattr() sees only set attrs.
            bad_module.NAME = "bad"
            bad_module.RULES = []
            # Ensure DESCRIPTION/check lookups fail.
            if hasattr(bad_module, "DESCRIPTION"):
                del bad_module.DESCRIPTION
            spec = {"fake_contract_bad": bad_module}

            def _fake_import(name, *a, **k):
                short = name.rsplit(".", 1)[-1]
                if short in spec:
                    return spec[short]
                import importlib as _il
                return _il.import_module(name, *a, **k)

            real_iter = _pkgutil.iter_modules
            real_import = __import__

            with mock.patch.object(
                _pkgutil, "iter_modules",
                return_value=[fake_info] + list(real_iter([os.path.join(REPO_ROOT, "rules")])),
            ):
                with mock.patch("rules.engine.importlib.import_module", side_effect=_fake_import):
                    with warnings.catch_warnings(record=True) as caught:
                        warnings.simplefilter("always")
                        modules, incomplete = eng.load_rules_with_status()
            self.assertTrue(incomplete)
            self.assertTrue(
                any("fake_contract_bad" in str(w.message) for w in caught)
            )
            # Contract-invalid script is excluded from the tuple.
            self.assertNotIn(bad_module, modules)
            # No exception escapes discovery.
        finally:
            eng._discover.cache_clear()

    def test_discovery_cache_helpers_preserved(self):
        sys.path.insert(0, REPO_ROOT)
        try:
            from rules import engine as eng
        finally:
            try:
                sys.path.remove(REPO_ROOT)
            except ValueError:
                pass
        self.assertTrue(hasattr(eng.load_rules, "cache_clear"))
        self.assertTrue(hasattr(eng, "load_rules_with_status"))
        self.assertTrue(hasattr(eng, "discovery_incomplete"))
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            self.assertIsInstance(eng.load_rules(), tuple)
            self.assertIsInstance(eng.discovery_incomplete(), bool)


class CliAnalysisGateTest(unittest.TestCase):
    """(1) CLI: analysis-incomplete exits 2 with gate, keeps report without gate."""

    def _run_cmd_rules(self, argv, stub_value):
        sys.path.insert(0, REPO_ROOT)
        try:
            import main as _main
            import importlib as _importlib
            _importlib.reload(_main)
            import rules.engine as _eng
            parser = _main.build_parser()
            args = parser.parse_args(argv)
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with mock.patch.object(
                _eng, "analyze_many_with_status", return_value=stub_value
            ):
                with redirect_stdout(out_buf), redirect_stderr(err_buf):
                    rc = _main.cmd_rules(args)
            return rc, out_buf.getvalue(), err_buf.getvalue()
        finally:
            try:
                sys.path.remove(REPO_ROOT)
            except ValueError:
                pass

    def test_incomplete_analysis_with_gate_exits_2(self):
        target = write_temp(".py", HIGH_CODE)
        try:
            sys.path.insert(0, REPO_ROOT)
            try:
                from core.models import CodeInput as _CI
            finally:
                try:
                    sys.path.remove(REPO_ROOT)
                except ValueError:
                    pass
            stub = ([], True)
            rc, out, err = self._run_cmd_rules(
                ["rules", target, "--format", "json", "--fail-on", "high"], stub
            )
            self.assertEqual(rc, 2, msg=out + err)
            self.assertIn("incomplete", err.lower())
            self.assertIn("warning", err.lower())
            # Report still preserved (valid JSON stdout path).
            payload = json.loads(out)
            self.assertIn("findings", payload)
            self.assertNotIn("Traceback", err)
        finally:
            os.unlink(target)

    def test_incomplete_analysis_no_gate_keeps_report(self):
        target = write_temp(".py", HIGH_CODE)
        try:
            rc, out, err = self._run_cmd_rules(
                ["rules", target, "--format", "json"], ([], True)
            )
            self.assertEqual(rc, 0, msg=out + err)
            self.assertIn("warning", err.lower())
            payload = json.loads(out)
            self.assertIn("findings", payload)
        finally:
            os.unlink(target)


class SymlinkWalkGateTest(unittest.TestCase):
    """(2) symlinked dirs warn + incomplete without following; exclusions silent."""

    def test_symlinked_dir_with_gate_exits_2_not_following_link(self):
        import shutil

        root = tempfile.mkdtemp()
        outside = tempfile.mkdtemp()
        try:
            clean = os.path.join(root, "clean.py")
            with open(clean, "w", encoding="utf-8") as h:
                h.write(CLEAN_CODE)
            victim = os.path.join(outside, "victim.py")
            with open(victim, "w", encoding="utf-8") as h:
                h.write(HIGH_CODE)
            os.symlink(outside, os.path.join(root, "linkdir"))
            proc = run_cli("rules", root, "--format", "json", "--fail-on", "high")
            self.assertEqual(proc.returncode, 2, msg=proc.stderr + proc.stdout)
            self.assertIn("symlink", proc.stderr.lower())
            self.assertIn("incomplete", proc.stderr.lower())
            self.assertNotIn("Traceback", proc.stderr)
            payload = json.loads(proc.stdout)
            # Linked high finding was not scanned (only clean file scanned).
            self.assertEqual(len(payload["findings"]), 0)
        finally:
            shutil.rmtree(root, ignore_errors=True)
            shutil.rmtree(outside, ignore_errors=True)

    def test_symlinked_dir_no_gate_keeps_status_with_warning(self):
        import shutil

        root = tempfile.mkdtemp()
        outside = tempfile.mkdtemp()
        try:
            clean = os.path.join(root, "clean.py")
            with open(clean, "w", encoding="utf-8") as h:
                h.write(CLEAN_CODE)
            victim = os.path.join(outside, "victim.py")
            with open(victim, "w", encoding="utf-8") as h:
                h.write(HIGH_CODE)
            os.symlink(outside, os.path.join(root, "linkdir"))
            proc = run_cli("rules", root, "--format", "json")
            self.assertEqual(proc.returncode, 0, msg=proc.stderr + proc.stdout)
            self.assertIn("symlink", proc.stderr.lower())
            payload = json.loads(proc.stdout)
            self.assertEqual(len(payload["findings"]), 0)
        finally:
            shutil.rmtree(root, ignore_errors=True)
            shutil.rmtree(outside, ignore_errors=True)

    def test_symlink_loop_does_not_hang(self):
        import shutil

        root = tempfile.mkdtemp()
        try:
            with open(os.path.join(root, "clean.py"), "w", encoding="utf-8") as h:
                h.write(CLEAN_CODE)
            os.symlink(root, os.path.join(root, "loop"))
            proc = run_cli("rules", root, "--format", "json")
            self.assertIn(proc.returncode, (0, 2), msg=proc.stderr + proc.stdout)
            self.assertNotIn("Traceback", proc.stderr)
            json.loads(proc.stdout)
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def test_excluded_dirs_stay_silent_and_complete(self):
        import shutil

        root = tempfile.mkdtemp()
        try:
            with open(os.path.join(root, "clean.py"), "w", encoding="utf-8") as h:
                h.write(CLEAN_CODE)
            for excluded in ("node_modules", "__pycache__", "venv", "dist", "build"):
                d = os.path.join(root, excluded)
                os.makedirs(d)
                with open(os.path.join(d, "victim.py"), "w", encoding="utf-8") as h:
                    h.write(HIGH_CODE)
            hidden = os.path.join(root, ".git")
            os.makedirs(hidden)
            with open(os.path.join(hidden, "victim.py"), "w", encoding="utf-8") as h:
                h.write(HIGH_CODE)
            proc = run_cli("rules", root, "--format", "json", "--fail-on", "high")
            self.assertEqual(proc.returncode, 0, msg=proc.stderr + proc.stdout)
            self.assertNotIn("incomplete", proc.stderr.lower())
            payload = json.loads(proc.stdout)
            self.assertEqual(len(payload["findings"]), 0)
        finally:
            shutil.rmtree(root, ignore_errors=True)


class ExtensionScopeTest(unittest.TestCase):
    """(3) walks ignore unsupported extensions; direct files scan any extension."""

    def test_unsupported_extension_ignored_in_walk(self):
        import shutil

        root = tempfile.mkdtemp()
        try:
            with open(os.path.join(root, "clean.py"), "w", encoding="utf-8") as h:
                h.write(CLEAN_CODE)
            with open(os.path.join(root, "notes.txt"), "w", encoding="utf-8") as h:
                h.write(HIGH_CODE)
            proc = run_cli("rules", root, "--format", "json", "--fail-on", "high")
            self.assertEqual(proc.returncode, 0, msg=proc.stderr + proc.stdout)
            payload = json.loads(proc.stdout)
            self.assertEqual(len(payload["findings"]), 0)
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def test_direct_file_scanned_irrespective_of_extension(self):
        fd, path = tempfile.mkstemp(suffix=".txt")
        os.close(fd)
        try:
            with open(path, "w", encoding="utf-8") as h:
                h.write(HIGH_CODE)
            proc = run_cli("rules", path, "--format", "json", "--fail-on", "high")
            self.assertEqual(proc.returncode, 1, msg=proc.stderr + proc.stdout)
            payload = json.loads(proc.stdout)
            self.assertGreater(len(payload["findings"]), 0)
        finally:
            os.unlink(path)


class HiddenFindingsNoteTest(unittest.TestCase):
    """(4) hidden tripping findings exit 1 with a stderr note; JSON intact."""

    def test_hidden_tripping_prints_note_and_keeps_json(self):
        target = write_temp(".py", HIGH_CODE)
        try:
            proc = run_cli(
                "rules", target, "--format", "json",
                "--min-severity", "critical", "--fail-on", "high",
            )
            self.assertEqual(proc.returncode, 1, msg=proc.stderr + proc.stdout)
            payload = json.loads(proc.stdout)
            self.assertEqual(len(payload["findings"]), 0)
            lowered = proc.stderr.lower()
            self.assertIn("hidden", lowered)
            self.assertIn("min-severity", lowered)
            self.assertNotIn("Traceback", proc.stderr)
        finally:
            os.unlink(target)

    def test_visible_tripping_needs_no_hidden_note(self):
        target = write_temp(".py", HIGH_CODE)
        try:
            proc = run_cli(
                "rules", target, "--format", "json",
                "--min-severity", "high", "--fail-on", "high",
            )
            self.assertEqual(proc.returncode, 1, msg=proc.stderr + proc.stdout)
            payload = json.loads(proc.stdout)
            self.assertGreater(len(payload["findings"]), 0)
            self.assertNotIn("hidden by min-severity", proc.stderr.lower())
        finally:
            os.unlink(target)


if __name__ == "__main__":
    unittest.main()
