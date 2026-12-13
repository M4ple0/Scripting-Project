"""Regressions for menu notices, incomplete reports and scan arguments."""
import json
import os
import re
import select
import shlex
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

if os.name == 'posix':
    import fcntl
    import pty
    import struct
    import termios

from ui import menu
import test_menu_policy


class MenuRegressionTests(unittest.TestCase):
    def test_incomplete_reports_both_save_paths(self):
        runner = test_menu_policy.MenuPolicyTests()
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp, 'ok.py'); source.write_text('print(1)\n')
            missing = Path(tmp, 'missing.py')
            for kind in ('input', 'analysis'):
                for fmt in ('text', 'json'):
                    with self.subTest(kind=kind, fmt=fmt):
                        direct = Path(tmp, 'direct.' + fmt)
                        viewer = Path(tmp, 'viewer.' + fmt)
                        paths = f'{source} {missing}' if kind == 'input' else str(source)
                        result = runner.run_scan(f'{paths} --format {fmt} --output {direct}', viewer,
                                                 analysis=([], True) if kind == 'analysis' else None)
                        self.assertTrue(result['save'][0])
                        text = direct.read_text()
                        self.assertEqual(text, viewer.read_text())
                        if fmt == 'json':
                            data = json.loads(text)
                            self.assertEqual(data['scan_status'], 'INCOMPLETE')
                            warnings = ' '.join(data['warnings'])
                        else:
                            self.assertIn('INCOMPLETE', text)
                            warnings = text
                        self.assertIn('missing.py' if kind == 'input' else 'analysis', warnings.lower())

    def test_paste_analysis_failure_marks_saved_report_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp, 'pasted.json')
            state = menu.MenuState(); state.report_format = 1
            def loader(work, **kwargs):
                return work(lambda _: None)
            def viewer(session, title, lines, **kwargs):
                with mock.patch.object(menu, '_prompt_line', return_value=str(output)):
                    self.assertTrue(kwargs['on_key']('s', session)[0])
            with mock.patch('builtins.input', side_effect=['print(1)', 'END']), \
                 mock.patch.object(menu, '_run_with_cat_loader', side_effect=loader), \
                 mock.patch.object(menu, '_scrollable_view', side_effect=viewer), \
                 mock.patch.object(menu, 'analyze_many_with_status', return_value=([], True)), \
                 mock.patch.object(menu, 'clear'), mock.patch.object(menu, 'write'):
                menu._screen_paste_scan(menu._TerminalSession(), state)
            report = json.loads(output.read_text())
            self.assertEqual(report['scan_status'], 'INCOMPLETE')
            self.assertIn('analysis', ' '.join(report['warnings']).lower())

    def test_equals_options_and_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp, 'policy = a.json')
            config.write_text('{"format":"json","min_severity":"high","language":"python","fail_on":"high"}')
            command = (f'"file = a.py" --config={shlex.quote(str(config))} --format=text '
                       '--min-severity=info --language=auto --max-kb=2 --fail-on=low '
                       '--output="out = a.txt" --no-color')
            result = menu._parse_scan_command(command, menu.MenuState())
            self.assertEqual(result['action'], 'scan')
            self.assertEqual((result['paths'], result['config_path'], result['output_path']),
                             (['file = a.py'], str(config), 'out = a.txt'))
            self.assertEqual((result['report_format'], result['min_severity'], result['language'],
                              result['max_bytes'], result['fail_on'], result['no_color']),
                             (0, 'info', None, 2048, 'low', True))
            for arg in ('--config=', '--output=', '--config --format text', '--no-color=false',
                        '--format=', '--max-kb=nan', '--fail-on=bogus', '--format=json=oops'):
                with self.subTest(arg=arg):
                    self.assertEqual(menu._parse_scan_command('file.py ' + arg, menu.MenuState())['action'], 'error')

    @unittest.skipUnless(os.name == 'posix', 'PTY requires POSIX')
    def test_policy_error_visible_in_real_80_column_terminal(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp, 'a' * 90); folder.mkdir()
            policy = folder / 'policy.json'
            for rows in (24, 10):
                for contents, reason in (('{"format":"text","format":"json"}', 'duplicate key'),
                                         ('{broken', 'not valid JSON')):
                    with self.subTest(rows=rows, reason=reason):
                        policy.write_text(contents)
                        master, slave = pty.openpty()
                        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', rows, 80, 0, 0))
                        proc = subprocess.Popen(['python3', 'main.py', 'menu', '--no-intro'], stdin=slave,
                                                stdout=slave, stderr=slave, cwd=Path(__file__).resolve().parents[1])
                        os.close(slave)
                        data = bytearray()
                        def wait(needle):
                            end = time.monotonic() + 8
                            while needle not in data and time.monotonic() < end:
                                if select.select([master], [], [], .1)[0]:
                                    try: data.extend(os.read(master, 65536))
                                    except OSError: break
                            self.assertIn(needle, data)
                        try:
                            wait(b'Scan file or folder'); data.clear()
                            os.write(master, b'1'); wait(b'Scan command'); data.clear()
                            os.write(master, f'x --config {policy}\n'.encode()); wait(b'Scan command')
                            screen = bytes(data).split(b'\x1b[2J\x1b[H')[-1]
                            screen = re.sub(rb'\x1b\[[0-9;?]*[A-Za-z]', b'', screen)
                            visible = b'\n'.join(screen.splitlines()[-rows:]).decode(errors='replace')
                            self.assertIn(reason, visible)
                            self.assertIn('policy.json', visible)
                        finally:
                            if proc.poll() is None:
                                proc.kill(); proc.wait()
                            os.close(master)
