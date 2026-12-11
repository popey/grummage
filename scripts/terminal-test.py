#!/usr/bin/env python3
"""Exercise installed Grummage in a PTY using owned SBOM/scanner fixtures."""
import argparse
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pty
import re
import select
import shutil
import signal
import struct
import tempfile
import termios
import time

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--native-python', help='Development only; default tests the strict installed snap')
args = parser.parse_args()
ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / 'test-results' / 'terminal'
RESULTS.mkdir(parents=True, exist_ok=True)
ANSI = re.compile(rb'\x1b\[[0-?]*[ -/]*[@-~]')


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def terminal(directory, name, steps):
    evidence = directory / (name + '-scanner.json')
    command = [str(directory / 'terminal-driver.py'), str(directory / 'navigation.spdx.json'),
               str(directory / 'vulnerabilities.json'), str(evidence)]
    if args.native_python:
        command = [args.native_python] + command + ['--native']
    else:
        command = ['snap', 'run', '--shell', 'grummage', '-c',
                   'exec "$SNAP/bin/python3" "$@"', 'fixture-driver'] + command
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir(directory)
        os.environ['TERM'] = 'xterm-256color'
        os.environ['XDG_CONFIG_HOME'] = str(directory / 'config')
        os.environ['XDG_DATA_HOME'] = str(directory / 'data')
        os.environ['GRUMMAGE_DEBUG_LOG'] = str(directory / (name + '.debug'))
        os.execvp(command[0], command)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack('HHHH', 45, 130, 0, 0))
    transcript = bytearray()
    exited = False
    try:
        for expected, keys in steps:
            start = len(transcript)
            deadline = time.monotonic() + 20
            while expected.encode() not in ANSI.sub(b'', bytes(transcript[start:])):
                if time.monotonic() > deadline:
                    raise AssertionError(f'{name}: terminal did not show {expected!r}')
                if not select.select([fd], [], [], 0.2)[0]:
                    continue
                try:
                    data = os.read(fd, 65536)
                except OSError as error:
                    if error.errno == errno.EIO:
                        raise AssertionError(f'{name}: exited before {expected!r}') from error
                    raise
                if not data:
                    raise AssertionError(f'{name}: closed before {expected!r}')
                transcript.extend(data)
                if b'\x1b[6n' in data:
                    os.write(fd, b'\x1b[1;1R')
            if isinstance(keys, list):
                # Expansion changes the tree's visible rows on the next render;
                # type navigation keys at a bounded human pace across frames.
                for key in keys:
                    os.write(fd, key)
                    time.sleep(0.15)
            else:
                os.write(fd, keys)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            child, status = os.waitpid(pid, os.WNOHANG)
            if child:
                exited = True
                require(os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, f'{name}: failed exit status {status}')
                break
            # Drain output so a final render cannot block the child's exit.
            if select.select([fd], [], [], 0.1)[0]:
                try:
                    transcript.extend(os.read(fd, 65536))
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
        else:
            raise AssertionError(f'{name}: did not quit')
        require(b'Traceback' not in transcript and b'Error:' not in transcript, 'Terminal reported an error')
        calls = json.loads(evidence.read_text())
        expected = ['database status fixture', 'owned SBOM passed to scanner']
        if name == 'navigation':
            expected.append('explain TEST-ALPHA')
            visible = ANSI.sub(b'', bytes(transcript))
            require(b'1.2.3' in visible and b'1.2.4' in visible and b'High' in visible, 'Expected vulnerability details missing')
        require(calls['calls'] == expected, calls)
        require(calls['installed_snap'] is (not bool(args.native_python)), 'Unexpected application environment')
        require(calls['module_sha256'] == hashlib.sha256((ROOT / 'grummage.py').read_bytes()).hexdigest(), 'Application source differs')
    finally:
        (RESULTS / (name + '.terminal')).write_bytes(transcript)
        for path in [evidence, directory / (name + '.debug')]:
            if path.exists():
                shutil.copyfile(path, RESULTS / path.name)
        if not exited:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
        os.close(fd)


result = {'passed': False, 'installed_snap': not bool(args.native_python), 'checks': [],
          'coverage': 'Real application CLI, worker and terminal UI; external Grype replies are owned fixtures.'}
try:
    with tempfile.TemporaryDirectory(prefix='grummage-check-', dir=Path.home()) as temporary:
        directory = Path(temporary)
        for path in (ROOT / 'tests/fixtures').iterdir():
            if path.is_file():
                shutil.copyfile(path, directory / path.name)
        terminal(directory, 'navigation', [
            ('Vulnerability data loaded.', b't'),
            ('Package Types', b'v'),
            ('Vulnerabilities', b's'),
            ('Severity Levels', b'p'),
            ('Packages', b'/'),
            ('Enter search term', b'TEST-\r'),
            ('Selected TEST-ALPHA', [b'j', b'l', b'j', b'\r']),
            ('Selected TEST-ZEBRA', [b'k', b'h', b'k', b'\r']),
            ('Selected TEST-ALPHA', b'n'),
            ('Selected TEST-ZEBRA', b'N'),
            ('Selected TEST-ALPHA', b'e'),
            ('Fixture analysis for TEST-ALPHA', b'q'),
        ])
        terminal(directory, 'reopen', [('Vulnerability data loaded.', b'q')])
        result['checks'] = ['owned SBOM load and scanner handoff', 'package/type/vulnerability/severity views',
                            'search and next/previous results', 'h/j/k/l navigation and Enter selection',
                            'select vulnerability details and fix version',
                            'explain command input and displayed response', 'clean quit and reopen']
        result['passed'] = True
finally:
    (RESULTS / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
print('Grummage terminal fixture checks passed')
