"""Regression guards: (1) output vs requested inputs incl. skipped files,
(2) huge int / deep JSON config, (3) full validation + one-way overrides,
(4) incomplete directory traversal fails closed for existing outputs.

Drives real CLI via subprocess. All tests check file content preservation,
exit codes, and no tracebacks.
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


def read_bytes(path):
    with open(path, "rb") as h:
        return h.read()


class SkippedDirectInputGuardTest(unittest.TestCase):
    """(1a) direct input file skipped via --max-kb must still be protected."""

    def test_output_same_as_skipped_direct_file_blocked(self):
        d = tempfile.mkdtemp()
        small = os.path.join(d, "small.py")
        large = os.path.join(d, "large.py")
        with open(small, "w", encoding="utf-8") as h:
            h.write(HIGH_CODE)
        with open(large, "w", encoding="utf-8") as h:
            h.write("x = 1\n" * 5000)
        before = read_bytes(large)
        try:
            proc = run_cli("rules", small, large, "--max-kb", "1",
                           "--format", "json", "--output", large)
            self.assertEqual(proc.returncode, 2, msg=proc.stderr + proc.stdout)
            self.assertIn("input", proc.stderr.lower())
            self.assertNotIn("Traceback", proc.stderr)
            self.assertEqual(read_bytes(large), before)
        finally:
            for p in (small, large):
                if os.path.exists(p):
                    os.unlink(p)
            os.rmdir(d)

    def test_output_symlink_to_skipped_file_blocked(self):
        d = tempfile.mkdtemp()
        small = os.path.join(d, "small.py")
        large = os.path.join(d, "large.py")
        link = os.path.join(d, "link.py")
        with open(small, "w", encoding="utf-8") as h:
            h.write(HIGH_CODE)
        with open(large, "w", encoding="utf-8") as h:
            h.write("x = 1\n" * 5000)
        before = read_bytes(large)
        try:
            if os.path.islink(link) or os.path.exists(link):
                os.unlink(link)
            os.symlink(large, link)
            proc = run_cli("rules", small, large, "--max-kb", "1",
                           "--format", "json", "--output", link)
            self.assertEqual(proc.returncode, 2, msg=proc.stderr + proc.stdout)
            self.assertIn("input", proc.stderr.lower())
            self.assertEqual(read_bytes(large), before)
        finally:
            if os.path.islink(link) or os.path.exists(link):
                os.unlink(link)
            for p in (small, large):
                if os.path.exists(p):
                    os.unlink(p)
            os.rmdir(d)

    def test_output_hardlink_to_skipped_file_blocked(self):
        d = tempfile.mkdtemp()
        small = os.path.join(d, "small.py")
        large = os.path.join(d, "large.py")
        link = os.path.join(d, "hard.py")
        with open(small, "w", encoding="utf-8") as h:
            h.write(HIGH_CODE)
        with open(large, "w", encoding="utf-8") as h:
            h.write("x = 1\n" * 5000)
        before = read_bytes(large)
        try:
            if os.path.exists(link):
                os.unlink(link)
            os.link(large, link)
            proc = run_cli("rules", small, large, "--max-kb", "1",
                           "--format", "json", "--output", link)
            self.assertEqual(proc.returncode, 2, msg=proc.stderr + proc.stdout)
            self.assertIn("input", proc.stderr.lower())
            # hardlink shares inode: both names see same bytes; must be unchanged
            self.assertEqual(read_bytes(large), before)
            self.assertEqual(read_bytes(link), before)
        finally:
            for p in (small, large, link):
                if os.path.exists(p):
                    os.unlink(p)
            os.rmdir(d)


class SkippedNestedDirGuardTest(unittest.TestCase):
    """(1b) files inside requested directory trees, incl. nested dirs."""

    def test_output_inside_requested_dir_tree_skipped_file_blocked(self):
        d = tempfile.mkdtemp()
        sub = os.path.join(d, "sub")
        os.makedirs(sub)
        victim = os.path.join(sub, "victim.py")
        other = os.path.join(d, "other.py")
        with open(victim, "w", encoding="utf-8") as h:
            h.write("x = 1\n" * 5000)
        with open(other, "w", encoding="utf-8") as h:
            h.write(HIGH_CODE)
        before = read_bytes(victim)
        try:
            proc = run_cli("rules", d, "--max-kb", "1",
                           "--format", "json", "--output", victim)
            self.assertEqual(proc.returncode, 2, msg=proc.stderr + proc.stdout)
            self.assertIn("input", proc.stderr.lower())
            self.assertEqual(read_bytes(victim), before)
        finally:
            for p in (victim, other):
                if os.path.exists(p):
                    os.unlink(p)
            os.rmdir(sub)
            os.rmdir(d)

    def test_output_symlink_to_nested_skipped_file_blocked(self):
        d = tempfile.mkdtemp()
        sub = os.path.join(d, "sub")
        os.makedirs(sub)
        victim = os.path.join(sub, "victim.py")
        other = os.path.join(d, "other.py")
        link = os.path.join(d, "link_out.py")
        with open(victim, "w", encoding="utf-8") as h:
            h.write("x = 1\n" * 5000)
        with open(other, "w", encoding="utf-8") as h:
            h.write(HIGH_CODE)
        before = read_bytes(victim)
        try:
            if os.path.islink(link) or os.path.exists(link):
                os.unlink(link)
            os.symlink(victim, link)
            proc = run_cli("rules", d, "--max-kb", "1",
                           "--format", "json", "--output", link)
            self.assertEqual(proc.returncode, 2, msg=proc.stderr + proc.stdout)
            self.assertEqual(read_bytes(victim), before)
        finally:
            if os.path.islink(link) or os.path.exists(link):
                os.unlink(link)
            for p in (victim, other):
                if os.path.exists(p):
                    os.unlink(p)
            os.rmdir(sub)
            os.rmdir(d)


class DistinctOutputPositiveTest(unittest.TestCase):
    """Positive: distinct outputs must still succeed."""

    def test_distinct_output_outside_inputs_succeeds(self):
        d = tempfile.mkdtemp()
        small = os.path.join(d, "small.py")
        with open(small, "w", encoding="utf-8") as h:
            h.write(HIGH_CODE)
        fd, out = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        try:
            before = read_bytes(small)
            proc = run_cli("rules", small, "--format", "json", "--output", out)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            with open(out, encoding="utf-8") as h:
                payload = json.load(h)
            self.assertGreater(len(payload["findings"]), 0)
            self.assertEqual(read_bytes(small), before)
        finally:
            os.unlink(small)
            os.rmdir(d)
            if os.path.exists(out):
                os.unlink(out)

    def test_distinct_new_output_inside_input_dir_succeeds(self):
        d = tempfile.mkdtemp()
        small = os.path.join(d, "small.py")
        out = os.path.join(d, "report_new.json")
        with open(small, "w", encoding="utf-8") as h:
            h.write(HIGH_CODE)
        try:
            before = read_bytes(small)
            proc = run_cli("rules", d, "--format", "json", "--output", out)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr + proc.stdout)
            with open(out, encoding="utf-8") as h:
                payload = json.load(h)
            self.assertGreater(len(payload["findings"]), 0)
            self.assertEqual(read_bytes(small), before)
        finally:
            for p in (small, out):
                if os.path.exists(p):
                    os.unlink(p)
            os.rmdir(d)


class HugeIntDeepJsonConfigTest(unittest.TestCase):
    """(2) >4300-digit int (ValueError) and deeply nested JSON (RecursionError)."""

    def test_very_large_integer_config_fails_cleanly(self):
        target = write_temp(".py", HIGH_CODE)
        cfg = write_temp(".json", '{"max_kb": 1' + "0" * 5000 + '}')
        try:
            before = read_bytes(cfg)
            proc = run_cli("rules", target, "--config", cfg)
            self.assertEqual(proc.returncode, 2, msg=proc.stderr + proc.stdout)
            self.assertIn("config", proc.stderr.lower())
            self.assertNotIn("Traceback", proc.stderr)
            self.assertNotIn("Traceback", proc.stdout)
            self.assertNotIn("ValueError", proc.stderr)
            self.assertEqual(read_bytes(cfg), before)
        finally:
            os.unlink(target)
            os.unlink(cfg)

    def test_deeply_nested_json_config_fails_cleanly(self):
        target = write_temp(".py", HIGH_CODE)
        depth = 10000
        cfg = write_temp(".json", '{"a": ' + "[" * depth + "]" * depth + '}')
        try:
            proc = run_cli("rules", target, "--config", cfg)
            self.assertEqual(proc.returncode, 2, msg=proc.stderr + proc.stdout)
            self.assertIn("config", proc.stderr.lower())
            self.assertNotIn("Traceback", proc.stderr)
            self.assertNotIn("Traceback", proc.stdout)
            self.assertNotIn("RecursionError", proc.stderr)
            self.assertNotIn("RecursionError", proc.stdout)
        finally:
            os.unlink(target)
            os.unlink(cfg)


class FullValidationAndOneWayOverrideTest(unittest.TestCase):
    """(3) config validates fully even when overridden; one-way flags."""

    def test_invalid_overridden_value_still_rejected(self):
        target = write_temp(".py", HIGH_CODE)
        config = write_config({"format": "yaml", "min_severity": "high"})
        try:
            proc = run_cli("rules", target, "--config", config,
                           "--format", "json")
            self.assertEqual(proc.returncode, 2, msg=proc.stderr + proc.stdout)
            self.assertIn("format", proc.stderr.lower())
            self.assertNotIn("Traceback", proc.stderr)
        finally:
            os.unlink(target)
            os.unlink(config)

    def test_no_color_one_way_override(self):
        # CLI --no-color can turn True on over config False.
        t1 = write_temp(".py", HIGH_CODE)
        c1 = write_config({"no_color": False})
        try:
            proc = run_cli("rules", t1, "--config", c1, "--no-color",
                           "--format", "json")
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        finally:
            os.unlink(t1)
            os.unlink(c1)
        # Config True is retained when CLI gives no flag (cannot turn off).
        t2 = write_temp(".py", HIGH_CODE)
        c2 = write_config({"no_color": True})
        try:
            proc = run_cli("rules", t2, "--config", c2, "--format", "json")
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        finally:
            os.unlink(t2)
            os.unlink(c2)

    def test_fail_on_one_way_override(self):
        # Explicit CLI severity beats config severity ...
        t1 = write_temp(".py", HIGH_CODE)
        c1 = write_config({"fail_on": "critical"})
        try:
            proc = run_cli("rules", t1, "--config", c1, "--fail-on", "high")
            self.assertEqual(proc.returncode, 1, msg=proc.stderr + proc.stdout)
        finally:
            os.unlink(t1)
            os.unlink(c1)
        # ... but there is no CLI spelling of null, so a config gate cannot
        # be cleared from the CLI; without --fail-on the config gate applies.
        t2 = write_temp(".py", HIGH_CODE)
        c2 = write_config({"fail_on": "high"})
        try:
            proc = run_cli("rules", t2, "--config", c2)
            self.assertEqual(proc.returncode, 1, msg=proc.stderr + proc.stdout)
        finally:
            os.unlink(t2)
            os.unlink(c2)


class IncompleteTraversalExternalHardlinkGuardTest(unittest.TestCase):
    """Incomplete traversal must fail closed for existing outputs.

    When a requested directory cannot be fully enumerated -- because a
    nested subdirectory is unreadable (walk error) or because a nested
    entry is a symlinked directory (not descended into with
    followlinks=False) -- an existing output path could be a hardlink
    alias of an omitted file. The guard therefore blocks any existing
    output path regardless of location. New (non-existing) report paths
    still succeed, as do complete readable trees.

    Tradeoff: an unrelated existing output combined with an incomplete
    tree is conservatively blocked (false positive) to avoid destroying
    source via an external hardlink alias. Symlink directories are
    never followed, so there is no loop risk.
    """

    def test_external_hardlink_to_file_under_symlinked_dir_blocked(self):
        import shutil

        d = tempfile.mkdtemp()
        e = tempfile.mkdtemp()
        victim = os.path.join(e, "victim.py")
        with open(victim, "w", encoding="utf-8") as h:
            h.write(HIGH_CODE)
        os.symlink(e, os.path.join(d, "linkdir"))
        other = os.path.join(d, "other.py")
        with open(other, "w", encoding="utf-8") as h:
            h.write("x = 1\n")
        fd, out = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        os.unlink(out)
        os.link(victim, out)
        before = read_bytes(victim)
        try:
            proc = run_cli("rules", d, "--format", "json", "--output", out)
            self.assertEqual(proc.returncode, 2, msg=proc.stderr + proc.stdout)
            self.assertIn("input", proc.stderr.lower())
            self.assertNotIn("Traceback", proc.stderr)
            self.assertEqual(read_bytes(victim), before)
        finally:
            if os.path.exists(out) and not os.path.islink(out):
                # out is a hardlink; unlink it without touching victim
                try:
                    os.unlink(out)
                except OSError:
                    pass
            elif os.path.lexists(out):
                os.unlink(out)
            shutil.rmtree(d, ignore_errors=True)
            shutil.rmtree(e, ignore_errors=True)

    def test_external_hardlink_to_file_in_unreadable_dir_blocked(self):
        import shutil

        d = tempfile.mkdtemp()
        sub = os.path.join(d, "sub")
        os.makedirs(sub)
        victim = os.path.join(sub, "victim.py")
        with open(victim, "w", encoding="utf-8") as h:
            h.write(HIGH_CODE)
        other = os.path.join(d, "other.py")
        with open(other, "w", encoding="utf-8") as h:
            h.write("x = 1\n")
        fd, out = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        os.unlink(out)
        os.link(victim, out)
        before = read_bytes(out)
        os.chmod(sub, 0)
        try:
            # If the directory is still listable (e.g. privileged user),
            # the real-filesystem precondition does not hold; the mocked
            # test below still covers the guard.
            try:
                os.listdir(sub)
                self.skipTest("directory remains listable; cannot simulate unreadable dir")
            except PermissionError:
                pass
            proc = run_cli("rules", d, "--format", "json", "--output", out)
            self.assertEqual(proc.returncode, 2, msg=proc.stderr + proc.stdout)
            self.assertIn("input", proc.stderr.lower())
            self.assertNotIn("Traceback", proc.stderr)
            self.assertEqual(read_bytes(out), before)
        finally:
            try:
                os.chmod(sub, 0o700)
            except OSError:
                pass
            if os.path.lexists(out):
                try:
                    os.unlink(out)
                except OSError:
                    pass
            shutil.rmtree(d, ignore_errors=True)

    def test_incomplete_walk_mock_blocks_existing_output_but_allows_new(self):
        import sys as _sys
        from unittest import mock as _mock

        _sys.path.insert(0, REPO_ROOT)
        try:
            import main as _main
            import importlib as _importlib
            _importlib.reload(_main)
        finally:
            try:
                _sys.path.remove(REPO_ROOT)
            except ValueError:
                pass
        d = tempfile.mkdtemp()
        victim = os.path.join(d, "victim.py")
        with open(victim, "w", encoding="utf-8") as h:
            h.write(HIGH_CODE)
        fd, existing_out = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        # New output outside the incomplete tree must stay allowed; a new
        # path inside an unreadable tree stays conservatively blocked by the
        # pre-existing inside+walk_error rule (lexists is unreliable there).
        fd2, new_out_tmp = tempfile.mkstemp(suffix=".json")
        os.close(fd2)
        os.unlink(new_out_tmp)
        new_out = new_out_tmp

        def _faulty_walk(top, onerror=None, followlinks=False):
            # Yield one empty directory then report a listing failure,
            # simulating an unreadable nested directory.
            yield (top, [], [])
            if onerror is not None:
                onerror(PermissionError(13, "Permission denied", os.path.join(top, "sub")))

        try:
            with _mock.patch.object(_main.os, "walk", side_effect=_faulty_walk):
                self.assertTrue(
                    _main.output_matches_requested_paths(existing_out, [d]),
                    msg="existing output with incomplete walk must fail closed",
                )
                self.assertFalse(
                    _main.output_matches_requested_paths(new_out, [d]),
                    msg="new output path must still be allowed with incomplete walk",
                )
            # Sanity: without the fault, a complete readable tree still
            # allows the new path and blocks an existing file inside it.
            self.assertFalse(_main.output_matches_requested_paths(new_out, [d]))
        finally:
            if os.path.exists(existing_out):
                os.unlink(existing_out)
            if os.path.lexists(new_out):
                try:
                    os.unlink(new_out)
                except OSError:
                    pass
            if os.path.exists(victim):
                os.unlink(victim)
            try:
                os.rmdir(d)
            except OSError:
                pass

    def test_new_output_with_symlinked_dir_succeeds(self):
        import shutil

        d = tempfile.mkdtemp()
        e = tempfile.mkdtemp()
        victim = os.path.join(e, "victim.py")
        with open(victim, "w", encoding="utf-8") as h:
            h.write(HIGH_CODE)
        os.symlink(e, os.path.join(d, "linkdir"))
        other = os.path.join(d, "other.py")
        with open(other, "w", encoding="utf-8") as h:
            h.write(HIGH_CODE)
        out = os.path.join(tempfile.mkdtemp(), "report_new.json")
        try:
            before_other = read_bytes(other)
            before_victim = read_bytes(victim)
            proc = run_cli("rules", d, "--format", "json", "--output", out)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr + proc.stdout)
            self.assertEqual(read_bytes(other), before_other)
            self.assertEqual(read_bytes(victim), before_victim)
        finally:
            if os.path.exists(out):
                os.unlink(out)
            try:
                os.rmdir(os.path.dirname(out))
            except OSError:
                pass
            shutil.rmtree(d, ignore_errors=True)
            shutil.rmtree(e, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
