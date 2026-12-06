"""Regression tests for v1.0.1; no Ghidra, Java or proprietary binaries needed."""
import contextlib
import io
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from app.core.pe_validation import (
    read_pe_architecture, architecture_warnings, ARCHITECTURE_WARNING_PREFIX,
)
from app.core.process_control import (
    _windows_batch_launch, _decode_output_line, stream_process,
)
from app.ui.qt_backend import DEFAULTS, prepare_request
from app.core.analysis_control import AnalysisControl, AnalysisCancelled, active
from app import cli


def pe_file(path, machine=0x8664, bits=64):
    """Minimal synthetic PE, with a complete header and section table."""
    data = bytearray(512)
    data[:2] = b'MZ'
    struct.pack_into('<I', data, 0x3C, 0x80)
    data[0x80:0x84] = b'PE\0\0'
    struct.pack_into('<HHIIIHH', data, 0x84, machine, 1, 0, 0, 0, 0xE0, 0x2002)
    struct.pack_into('<H', data, 0x98, 0x20B if bits == 64 else 0x10B)
    struct.pack_into('<I', data, 0x98 + 60, 512)
    path.write_bytes(data)
    return path


class ArchitectureTests(unittest.TestCase):
    def test_matching_and_mismatching(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            x64 = pe_file(root / '64.dll')
            x86 = pe_file(root / '32.dll', 0x14C, 32)
            arm64 = pe_file(root / 'arm.dll', 0xAA64, 64)
            a, b, c = map(read_pe_architecture, (x64, x86, arm64))
            self.assertEqual(a, (0x8664, 64))
            self.assertEqual(b, (0x14C, 32))
            self.assertEqual(architecture_warnings(a, a, True), [])
            self.assertEqual(architecture_warnings(b, b), [])
            self.assertEqual(len(architecture_warnings(b, b, True)), 1)
            self.assertEqual(len(architecture_warnings(a, b, True)), 2)
            self.assertEqual(len(architecture_warnings(b, a)), 1)
            self.assertEqual(len(architecture_warnings(a, c)), 1)

    def test_malformed(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for data in (b'', b'MZ', b'MZ' + bytes(62), bytes(512)):
                p = root / 'broken.dll'
                p.write_bytes(data)
                with self.assertRaises(ValueError):
                    read_pe_architecture(p)
            with self.assertRaises(ValueError):
                read_pe_architecture(pe_file(root / 'bad.dll', 0x8664, 32))
            p = pe_file(root / 'truncated.dll')
            p.write_bytes(p.read_bytes()[:150])
            with self.assertRaises(ValueError):
                read_pe_architecture(p)

    def test_preflight_warns_without_banning(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            a = pe_file(root / '64.dll')
            b = pe_file(root / '32.dll', 0x14C, 32)
            ghidra = root / 'ghidra'
            (ghidra / 'support').mkdir(parents=True)
            for name in ('analyzeHeadless', 'analyzeHeadless.bat'):
                (ghidra / 'support' / name).touch()
            ref = root / 'ref.toml'
            ref.touch()
            settings = dict(DEFAULTS, ghidra=str(ghidra), cache=str(root/'cache'),
                            single_results_base=str(root/'results'), toml=str(ref),
                            auto_bsim=False)
            main = {'single.known': str(a), 'single.target': str(b)}
            _, errors, warnings = prepare_request(settings, main, False, root)
            self.assertEqual(errors, [])
            self.assertTrue(any(ARCHITECTURE_WARNING_PREFIX in w for w in warnings))
            self.assertFalse((root/'results').exists())
            main['single.target'] = str(a)
            _, errors, warnings = prepare_request(settings, main, False, root)
            self.assertEqual(errors, [])
            self.assertFalse(any(ARCHITECTURE_WARNING_PREFIX in w for w in warnings))
            b.write_bytes(b'bad')
            main['single.target'] = str(b)
            _, errors, _ = prepare_request(settings, main, False, root)
            self.assertTrue(any('Новая DLL:' in e for e in errors))


class CliTests(unittest.TestCase):
    def run_cli(self, flags=(), tty=False, answer='', warnings=None, event=None):
        warnings = [ARCHITECTURE_WARNING_PREFIX + ' x64 / x86'] if warnings is None else warnings
        stdin = io.StringIO(answer)
        stdin.isatty = lambda: tty
        with patch.object(cli, 'build_request', return_value=(object(), warnings, 'normal')), \
             patch.object(cli, 'execute', return_value=0) as execute, \
             patch.object(sys, 'stdin', stdin), contextlib.redirect_stderr(io.StringIO()):
            code = cli._main(['analyze', *flags], event)
        return code, execute.called

    def test_noninteractive_requires_explicit_flag(self):
        self.assertEqual(self.run_cli(), (3, False))
        self.assertEqual(self.run_cli(['--allow-architecture-mismatch']), (0, True))

    def test_interactive_yes_and_no(self):
        self.assertEqual(self.run_cli(tty=True, answer='да\n'), (0, True))
        self.assertEqual(self.run_cli(tty=True, answer='\n'), (3, False))
        self.assertEqual(self.run_cli(tty=True, answer='нет\n'), (3, False))

    def test_json_never_prompts(self):
        events = []
        def event(kind, **data): events.append((kind, data))
        self.assertEqual(self.run_cli(tty=True, answer='yes\n', event=event), (3, False))
        self.assertEqual(self.run_cli(['--allow-architecture-mismatch'], event=event), (0, True))

    def test_normal_request_unchanged(self):
        self.assertEqual(self.run_cli(warnings=['Необязательный этап']), (0, True))


class ProcessTests(unittest.TestCase):
    def test_batch_command(self):
        cmd = [r'C:\Program Files (x86)\Ghidra\support\analyzeHeadless.bat',
               r'D:\Кэш (1)\проект', 'DLLAnalysis', '-import',
               r'C:\Program Files (x86)\Steam\example.dll', '-max-cpu', '4']
        origin = {'SystemRoot': r'C:\Windows', 'PATH': 'old', 'rvatrace_batch_command': 'old'}
        raw, executable, env = _windows_batch_launch(cmd, origin)
        self.assertEqual(executable, r'C:\Windows\System32\cmd.exe')
        self.assertTrue(raw.endswith('/d /v:off /s /c "%RVATRACE_BATCH_COMMAND%"'))
        self.assertNotIn('Program Files', raw)
        self.assertEqual(env['RVATRACE_BATCH_COMMAND'],
                         '"'+cmd[0]+'" "'+cmd[1]+'" DLLAnalysis -import "'+cmd[4]+'" -max-cpu 4')
        self.assertEqual(origin['rvatrace_batch_command'], 'old')
        self.assertNotIn('rvatrace_batch_command', env)
        for bad in ['a%PATH%b', 'a!b', 'a^b', 'a"b', 'a\nb']:
            with self.assertRaises(ValueError):
                _windows_batch_launch([cmd[0], bad], origin)

    def test_unicode_and_oem(self):
        lines = ['Ghidra: анализ завершён\r\n', 'Непредвиденное появление: test.dll\r\n']
        self.assertEqual(_decode_output_line(lines[0].encode('utf-8'), ('cp866',)), lines[0].replace('\r\n','\n'))
        self.assertEqual(_decode_output_line(lines[1].encode('cp866'), ('cp866',)), lines[1].replace('\r\n','\n'))
        self.assertEqual(_decode_output_line(b'REPORT: Import succeeded\r\n', ('cp866',)), 'REPORT: Import succeeded\n')
        self.assertEqual(_decode_output_line(b'\xff', ('unknown-codec',)), '\ufffd')

    def test_stream_marker_and_exit_code(self):
        with tempfile.TemporaryDirectory() as folder:
            lines=[]
            code=stream_process([sys.executable, '-c', 'print("REPORT: Import succeeded"); raise SystemExit(7)'], folder, lines.append, timeout=5)
            self.assertEqual(code, 7)
            self.assertEqual(lines, ['REPORT: Import succeeded\n'])

    def test_timeout(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(subprocess.TimeoutExpired):
                stream_process([sys.executable, '-c', 'import time; time.sleep(20)'], folder, lambda _: None, timeout=0.2)

    def test_cancel(self):
        with tempfile.TemporaryDirectory() as folder:
            control = AnalysisControl(1, lambda *args: None)
            timer = threading.Timer(0.15, control.cancel)
            timer.start()
            try:
                with active(control), self.assertRaises(AnalysisCancelled):
                    stream_process([sys.executable, '-c', 'import time; time.sleep(20)'], folder, lambda _: None, timeout=5)
            finally:
                timer.cancel()
                timer.join()

    @unittest.skipUnless(os.name == 'nt', 'Requires actual Windows cmd.exe')
    def test_windows_batch_nested_arguments(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)/'Program Files (x86) Тест'
            root.mkdir()
            bat = root/'analyzeHeadless.bat'
            nested = root/'nested.bat'
            bat.write_text('@echo off\r\ncall "%~dp0nested.bat" %*\r\nexit /b %errorlevel%\r\n', encoding='ascii', newline='')
            nested.write_text('@echo off\r\nif not exist "%~1" exit /b 81\r\nif not "%~2"=="a(b)" exit /b 82\r\necho REPORT: Import succeeded\r\nexit /b 7\r\n', encoding='ascii', newline='')
            lines=[]
            argument = root/'Steam'/'test.dll'
            argument.parent.mkdir()
            argument.touch()
            code = stream_process([str(bat), str(argument), 'a(b)'], root, lines.append, timeout=15)
            self.assertEqual(code, 7)
            self.assertIn('REPORT: Import succeeded\n', lines)


if __name__ == '__main__':
    unittest.main()
