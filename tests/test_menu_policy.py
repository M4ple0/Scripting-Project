"""Menu policy and report safety regressions; source fixtures are never executed."""
import json
import os
import tempfile
import unittest
import select
import subprocess
import time
if os.name == 'posix':
    import pty
from pathlib import Path
from unittest import mock

from ui import menu


class MenuPolicyTests(unittest.TestCase):
    def run_scan(self, command, save_as=None, analysis=None):
        captured = {}
        def loader(work, **kwargs):
            return work(lambda _: None)
        def viewer(session, title, lines, **kwargs):
            captured['text'] = '\n'.join(lines())
            if save_as is not None:
                with mock.patch.object(menu, '_prompt_line', return_value=str(save_as)):
                    captured['save'] = kwargs['on_key']('s', session)
        with mock.patch.object(menu, '_prompt_line', return_value=command), mock.patch.object(menu, '_run_with_cat_loader', side_effect=loader), mock.patch.object(menu, '_scrollable_view', side_effect=viewer), mock.patch.object(menu, 'clear'):
            if analysis is None:
                menu._screen_scan_path(menu._TerminalSession(), menu.MenuState())
            else:
                with mock.patch.object(menu, 'analyze_many_with_status', return_value=analysis):
                    menu._screen_scan_path(menu._TerminalSession(), menu.MenuState())
        return captured

    def test_both_save_flows_protect_aliases_and_allow_new_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp, 'src'); root.mkdir()
            good = root / 'good.py'; good.write_text('print(1)\n')
            nested = root / 'nested'; nested.mkdir()
            skipped = nested / 'large.py'; skipped.write_text('x' * 4096)
            config = Path(tmp, 'policy.json'); config.write_text('{"max_kb": 1}')
            links = []
            for name, target, linkfn in [('sym.py', skipped, os.symlink), ('hard.py', skipped, os.link), ('config-sym', config, os.symlink), ('config-hard', config, os.link)]:
                link = Path(tmp, name); linkfn(target, link); links.append(link)
            for target in [skipped, *links, config]:
                before = target.read_bytes()
                cmd = f'{root} --config {config} --output {target}'
                result = self.run_scan(cmd, target)
                self.assertIn('Cannot overwrite', result['text'])
                self.assertFalse(result['save'][0])
                self.assertEqual(target.read_bytes(), before)
            out = Path(tmp, 'new.txt')
            self.run_scan(f'{root} --config {config} --output {out}')
            self.assertTrue(out.is_file())
            other = Path(tmp, 'other.txt')
            self.assertTrue(self.run_scan(f'{root} --config {config}', other)['save'][0])

    def test_saved_gate_status_for_both_flows_and_formats(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp, 'source.py')
            source.write_text('import hashlib\nhashlib.md5(b"test")\n')
            clean = Path(tmp, 'clean.py'); clean.write_text('print(1)\n')
            missing = Path(tmp, 'missing.py')
            cases = [
                (f'{missing}', 'high', 'INCOMPLETE', ''),
                (f'{clean} {missing}', 'high', 'INCOMPLETE', ''),
                (f'{source}', 'low', 'FAIL', '--min-severity critical'),
                (f'{clean}', 'high', 'PASS', ''),
            ]
            for index, (paths, threshold, status, extra) in enumerate(cases):
                for fmt in ('text', 'json'):
                    with self.subTest(status=status, paths=paths, fmt=fmt):
                        immediate = Path(tmp, f'immediate-{index}.' + fmt)
                        viewer = Path(tmp, f'viewer-{index}.' + fmt)
                        result = self.run_scan(f'{paths} --fail-on {threshold} {extra} --format {fmt} --output {immediate}', viewer)
                        self.assertTrue(result['save'][0])
                        self.assertTrue(immediate.is_file(), 'immediate output missing')
                        text = immediate.read_text()
                        self.assertEqual(text, viewer.read_text())
                        if fmt == 'json':
                            report = json.loads(text)
                            self.assertEqual(report['policy_gate'], {'status': status, 'threshold': threshold})
                        else:
                            self.assertIn(f'Policy gate: {status}', text)
                            self.assertIn(f'threshold: {threshold}', text)

    def test_zero_inputs_without_gate_visibly_rejects_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp, 'out.txt')
            result = self.run_scan(f'{tmp}/missing.py --output {out}')
            self.assertIn('not saved', result['text'].lower())
            self.assertFalse(out.exists())

    def test_zero_input_gated_saves_protect_config_and_requested_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp, 'missing.py')
            config = Path(tmp, 'config.json'); config.write_text('{"fail_on":"high"}')
            for target in (missing, config):
                with self.subTest(target=target):
                    result = self.run_scan(f'{missing} --config {config} --output {target}', target)
                    self.assertIn('Cannot overwrite', result['text'])
                    self.assertFalse(result['save'][0])
            self.assertFalse(missing.exists())
            self.assertEqual(config.read_text(), '{"fail_on":"high"}')

    def test_plain_reports_remain_unchanged_for_both_flows(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp, 'clean.py'); source.write_text('print(1)\n')
            for fmt in ('text', 'json'):
                with self.subTest(fmt=fmt):
                    immediate = Path(tmp, 'plain.' + fmt)
                    viewer = Path(tmp, 'viewer.' + fmt)
                    result = self.run_scan(f'{source} --format {fmt} --output {immediate}', viewer)
                    self.assertTrue(result['save'][0])
                    expected = (menu.format_json([], 1) if fmt == 'json' else menu.format_text([], 1)) + '\n'
                    self.assertEqual(immediate.read_text(), expected)
                    self.assertEqual(viewer.read_text(), expected)

    def test_analysis_incomplete_overrides_fail_in_saved_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp, 'source.py'); source.write_text('import hashlib\nhashlib.md5(b"test")\n')
            loaded = menu.load_inputs([str(source)])
            findings, _ = menu.analyze_many_with_status(loaded.inputs)
            self.assertTrue(findings)
            config = Path(tmp, 'policy.json'); config.write_text('{"fail_on":"low"}')
            immediate = Path(tmp, 'out.json'); viewer = Path(tmp, 'viewer.json')
            result = self.run_scan(f'{source} --config {config} --format json --output {immediate}', viewer, analysis=(findings, True))
            self.assertTrue(result['save'][0])
            self.assertEqual(immediate.read_text(), viewer.read_text())
            self.assertEqual(json.loads(immediate.read_text())['policy_gate'], {'status': 'INCOMPLETE', 'threshold': 'low'})

    def test_gate_incomplete_and_no_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp, 'ok.py'); source.write_text('print(1)\n')
            missing = Path(tmp, 'missing.py')
            result = self.run_scan(f'{source} {missing} --fail-on high')
            self.assertIn('Gate: INCOMPLETE', result['text'])
            result = self.run_scan(f'{source} --fail-on high', analysis=([], True))
            self.assertIn('Gate: INCOMPLETE', result['text'])
            result = self.run_scan(f'{source} --fail-on high')
            self.assertIn('Gate: PASS', result['text'])
            result = self.run_scan(f'{source} {missing}')
            self.assertNotIn('Gate: ', result['text'])

    def test_incomplete_traversal_blocks_existing_output_for_both_flows(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp, 'root'); root.mkdir()
            (root / 'ok.py').write_text('print(1)\n')
            outside = Path(tmp, 'outside'); outside.mkdir()
            (root / 'link').symlink_to(outside, target_is_directory=True)
            existing = Path(tmp, 'existing.txt'); existing.write_text('keep')
            result = self.run_scan(f'{root} --output {existing}', existing)
            self.assertIn('Cannot overwrite', result['text'])
            self.assertFalse(result['save'][0])
            self.assertEqual(existing.read_text(), 'keep')
            fresh = Path(tmp, 'new.txt')
            self.assertTrue(self.run_scan(str(root), fresh)['save'][0])

    def test_walk_error_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp, 'root'); root.mkdir()
            existing = Path(tmp, 'existing'); existing.write_text('keep')
            def broken_walk(path, onerror, followlinks):
                onerror(OSError('cannot enumerate'))
                return iter(())
            with mock.patch.object(menu.cli.os, 'walk', side_effect=broken_walk):
                ok, _ = menu._save_report_file('report', str(existing), [], requested_paths=[str(root)])
            self.assertFalse(ok)
            self.assertEqual(existing.read_text(), 'keep')

    def test_paste_viewer_can_save_new_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp, 'paste.txt')
            loaded = menu.LoadResult(inputs=[menu.from_text('print(1)', name='<pasted>')])
            saved = {}
            def viewer(session, title, lines, **kwargs):
                with mock.patch.object(menu, '_prompt_line', return_value=str(target)):
                    saved['value'] = kwargs['on_key']('s', session)
            with mock.patch.object(menu, '_scrollable_view', side_effect=viewer), mock.patch.object(menu, 'clear'):
                menu._show_scan_results(menu._TerminalSession(), menu.MenuState(), '<pasted>', loaded, [])
            self.assertTrue(saved['value'][0])
            self.assertTrue(target.is_file())

    def test_policy_no_color_and_overrides(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp, 'a.py'); source.write_text('import hashlib\nhashlib.md5(b"test")\n')
            config = Path(tmp, 'policy.json'); config.write_text('{"no_color":true,"fail_on":"high","format":"json"}')
            result = self.run_scan(f'{source} --config {config} --format text --fail-on info --max-kb 50')
            self.assertIn('Gate: FAIL', result['text'])
            self.assertIn('No color: True', result['text'])
            self.assertNotIn('\x1b[1;33m', result['text'])
            self.assertIn('Max bytes: 51200', result['text'])

    def test_invalid_policy_does_not_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy = Path(tmp, 'bad.json'); policy.write_text('{broken')
            with mock.patch.object(menu, '_prompt_line', side_effect=[f'file.py --config {policy}', 'back']), mock.patch.object(menu, '_run_with_cat_loader') as loader:
                menu._screen_scan_path(menu._TerminalSession(), menu.MenuState())
                loader.assert_not_called()

    def test_policy_validation_and_all_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy = Path(tmp, 'policy.json')
            policy.write_text('{"format":"json","min_severity":"high","fail_on":"low","no_color":true,"max_kb":"2","language":"python"}')
            parsed = menu._parse_scan_command(f'x --config {policy}', menu.MenuState())
            self.assertEqual((parsed['report_format'], parsed['min_severity'], parsed['fail_on'], parsed['no_color'], parsed['max_bytes'], parsed['language']), (1, 'high', 'low', True, 2048, 'python'))
            policy.write_text('{"format":"json","format":"text"}')
            self.assertIn('duplicate', menu._parse_scan_command(f'x --config {policy} --format text', menu.MenuState())['message'])
            policy.write_text('{"format":"yaml"}')
            self.assertEqual(menu._parse_scan_command(f'x --config {policy} --format text', menu.MenuState())['action'], 'error')
            self.assertEqual(menu._parse_scan_command('x --config ""', menu.MenuState())['action'], 'error')

    @unittest.skipUnless(os.name == 'posix', 'PTY requires POSIX')
    def test_real_terminal_policy_and_navigation(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp, 'ok.py'); source.write_text('print(1)\n')
            policy = Path(tmp, 'policy.json'); policy.write_text('{"fail_on":"high"}')
            master, slave = pty.openpty()
            proc = subprocess.Popen(['python3', 'main.py', 'menu', '--no-intro'], stdin=slave, stdout=slave, stderr=slave, cwd=Path(__file__).resolve().parents[1])
            os.close(slave)
            data = bytearray()
            def wait_for(needle):
                end = time.monotonic() + 12
                while needle not in data and time.monotonic() < end:
                    if select.select([master], [], [], 0.2)[0]:
                        try: data.extend(os.read(master, 65536))
                        except OSError: break
                self.assertIn(needle, data)
                data.clear()
            try:
                wait_for(b'Scan file or folder')
                os.write(master, b'1')
                wait_for(b'Scan command')
                os.write(master, f'{source} --config {policy}\n'.encode())
                wait_for(b'press any key to view results')
                os.write(master, b' ')
                wait_for(b'Gate: PASS')
                os.write(master, b'q')
                wait_for(b'Scan file or folder')
                os.write(master, b'q')
                self.assertEqual(proc.wait(timeout=5), 0)
            finally:
                if proc.poll() is None:
                    proc.kill(); proc.wait()
                os.close(master)

    def test_scan_gate_uses_hidden_findings_and_viewer_saves_protected_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp, 'source.py')
            source.write_text('import hashlib\nhashlib.md5(b"test")\n')
            policy = Path(tmp, 'policy.json')
            policy.write_text('{"fail_on":"low", "min_severity":"critical"}')
            captured = {}
            def viewer(session, title, lines, **kwargs):
                captured['text'] = '\n'.join(lines())
                with mock.patch.object(menu, '_prompt_line', return_value=str(source)):
                    captured['save'] = kwargs['on_key']('s', session)
            def loader(work, **kwargs):
                return work(lambda _: None)
            with mock.patch.object(menu, '_prompt_line', return_value=f'{source} --config {policy}'), mock.patch.object(menu, '_run_with_cat_loader', side_effect=loader), mock.patch.object(menu, '_scrollable_view', side_effect=viewer), mock.patch.object(menu, 'clear'):
                menu._screen_scan_path(object(), menu.MenuState())
            self.assertIn('FAIL', captured['text'])
            self.assertIn('hidden', captured['text'].lower())
            self.assertFalse(captured['save'][0])
            self.assertEqual(source.read_text(), 'import hashlib\nhashlib.md5(b"test")\n')

    def test_explicit_defaults_override_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy = Path(tmp, 'policy.json')
            policy.write_text(json.dumps({'format': 'json', 'min_severity': 'high', 'language': 'python', 'max_kb': 2, 'no_color': True, 'fail_on': 'high'}))
            result = menu._parse_scan_command(f'source.py --config {policy} --format text --min-severity info --language auto', menu.MenuState())
            self.assertEqual(result['action'], 'scan')
            self.assertEqual((result['report_format'], result['min_severity'], result['language']), (0, 'info', None))
            self.assertEqual((result['max_bytes'], result['no_color'], result['fail_on']), (2048, True, 'high'))

    def test_oversized_requested_file_cannot_be_overwritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp, 'big.py')
            target.write_text('x' * 200)
            before = target.read_bytes()
            loaded = menu.load_inputs([str(target)], max_bytes=1)
            ok, _ = menu._save_report_file('report', str(target), loaded.inputs, requested_paths=[str(target)])
            self.assertFalse(ok)
            self.assertEqual(target.read_bytes(), before)
