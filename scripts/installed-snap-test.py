#!/usr/bin/env python3
"""Check installed Grummage and its bundled Grype without a live advisory DB."""
import json
from pathlib import Path
import subprocess
import tomllib

root = Path(__file__).resolve().parents[1]
results = root / 'test-results'
results.mkdir(exist_ok=True)
expected_app = tomllib.loads((root / 'pyproject.toml').read_text())['project']['version']
expected_grype = json.loads((root / 'snap/grype-lock.json').read_text())['version']
result = {'passed': False, 'checks': []}


def run(name, command):
    completed = subprocess.run(command, capture_output=True, text=True, timeout=30)
    (results / (name + '.stdout')).write_text(completed.stdout)
    (results / (name + '.stderr')).write_text(completed.stderr)
    completed.check_returncode()
    return completed.stdout


try:
    help_text = run('help', ['snap', 'run', 'grummage', '--help'])
    assert 'Interactive terminal frontend for Grype' in help_text
    assert 'Navigation:' in help_text and 'Explain vulnerability' in help_text
    result['checks'].append('installed application help')
    metadata = run('metadata', ['snap', 'run', '--shell', 'grummage', '-c',
        '''"$SNAP/bin/python3" -c 'import importlib.metadata; print(importlib.metadata.version("grummage"))' ''']).strip()
    assert metadata == expected_app, (metadata, expected_app)
    result['checks'].append('installed Python distribution matches local source version')
    grype = json.loads(run('grype-version', ['snap', 'run', '--shell', 'grummage', '-c',
                                           '"$SNAP/usr/bin/grype" version -o json']))
    assert grype['version'] == expected_grype, (grype, expected_grype)
    result['checks'].append('bundled Grype executes and matches reviewed lock')
    run('connections', ['snap', 'connections', 'grummage'])
    result['passed'] = True
finally:
    (results / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
print('Installed Grummage source/dependency checks passed')
