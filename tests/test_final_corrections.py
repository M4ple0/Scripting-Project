"""Regression coverage for discovery, dangling links and legacy APIs."""
import contextlib
import dataclasses
import io
import json
import os
import subprocess
import sys
import tempfile
import types
import unittest
import warnings
from pathlib import Path
from unittest import mock

import main
from core.input_handler import from_text
from rules import engine

ROOT = Path(__file__).resolve().parent.parent


class RuleDiscoveryRegression(unittest.TestCase):
    def tearDown(self):
        engine._discover.cache_clear()

    def test_builtin_rules_are_valid(self):
        engine._discover.cache_clear()
        modules, incomplete = engine.load_rules_with_status()
        self.assertTrue(modules)
        self.assertFalse(incomplete)
        self.assertTrue(engine.list_rules())

    def test_bad_entries_are_skipped_and_fail_gate_without_list_crash(self):
        modules = engine.load_rules()
        rule = modules[0].RULES[0]
        invalid_entries = [None, dataclasses.replace(rule, languages=None),
                           dataclasses.replace(rule, severity='invalid'),
                           dataclasses.replace(rule, pattern='['),
                           dataclasses.replace(rule, id=None)]
        for entry in invalid_entries:
            with self.subTest(entry=entry):
                engine._discover.cache_clear()
                bad = types.SimpleNamespace(NAME='bad', DESCRIPTION='bad', RULES=[entry],
                                            check=lambda code: [])
                info = types.SimpleNamespace(name='broken')
                with mock.patch.object(engine.pkgutil, 'iter_modules', return_value=[info]), \
                     mock.patch.object(engine.importlib, 'import_module', return_value=bad), \
                     warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    self.assertEqual(engine.list_rules(), [])
                    self.assertTrue(engine.discovery_incomplete())
                    self.assertTrue(any('broken' in str(w.message) for w in caught))
                    with tempfile.TemporaryDirectory() as directory:
                        target = Path(directory) / 'good.py'
                        target.write_text('x = 1\n', encoding='utf-8')
                        out, err = io.StringIO(), io.StringIO()
                        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                            self.assertEqual(main.main(['rules', str(target), '--fail-on', 'high']), 2)
                        self.assertIn('incomplete', err.getvalue())
                        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                            self.assertEqual(main.main(['rules', '--list-rules']), 0)

    def test_public_empty_modules_falls_back_but_resolved_empty_does_not(self):
        code = from_text('password = "Sup3rS3cretValue123"\n', name='test.py')
        self.assertTrue(engine.analyze(code))
        self.assertEqual(engine.analyze(code, modules=[]), engine.analyze(code))
        with mock.patch.object(engine, 'load_rules_with_status', return_value=((), True)):
            self.assertEqual(engine.analyze_many_with_status([code]), ([], True))


class DanglingSymlinkRegression(unittest.TestCase):
    def test_dangling_entries_fail_gate_and_warn_without_gate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'good.py').write_text('x = 1\n', encoding='utf-8')
            for name in ('missing.py', 'missing', 'missing.txt'):
                (root / name).symlink_to(root / 'absent')
            for options, expected in ((['--fail-on', 'high'], 2), ([], 0)):
                proc = subprocess.run([sys.executable, str(ROOT / 'main.py'), 'rules', str(root),
                                       '--format', 'json'] + options,
                                      capture_output=True, text=True, cwd=str(ROOT))
                self.assertEqual(proc.returncode, expected, proc.stderr)
                for name in ('missing.py', 'missing', 'missing.txt'):
                    self.assertIn(name, proc.stderr)
                self.assertIn('symlink', proc.stderr.lower())
                self.assertEqual(json.loads(proc.stdout)['findings'], [])

    def test_excluded_directories_and_dangling_excluded_names_stay_silent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'good.py').write_text('x = 1\n', encoding='utf-8')
            for name in ('node_modules', '.hidden'):
                (root / name).mkdir()
                (root / name / 'missing.py').symlink_to(root / 'absent')
            (root / 'venv').symlink_to(root / 'absent')
            (root / '.hidden-link').symlink_to(root / 'absent')
            (root / '.hidden.py').symlink_to(root / 'absent')
            proc = subprocess.run([sys.executable, str(ROOT / 'main.py'), 'rules', str(root),
                                   '--fail-on', 'high'], capture_output=True, text=True, cwd=str(ROOT))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertNotIn('symlink', proc.stderr.lower())


if __name__ == '__main__':
    unittest.main()
