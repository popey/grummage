"""Run the real installed CLI/UI with deterministic Grype process responses.

Only the external scanner boundary is substituted. The application's SBOM file
loader, worker, JSON handling, widgets, actions and CLI entry point remain real.
This proves UI behavior, not Grype detection or live advisory database behavior.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import types

import grummage

sbom_path, report_path, evidence_path = map(Path, sys.argv[1:4])
native = sys.argv[4:] == ['--native']
module = Path(grummage.__file__).resolve()
if not native:
    assert module.is_relative_to(Path(os.environ['SNAP']).resolve()), module
else:
    # The native development run deliberately skips only the online binary
    # version probe, just as the snap does. Its evidence is marked native.
    os.environ['SNAP_TEST_FIXTURE'] = 'native'
expected_sbom = json.loads(sbom_path.read_text())
report = json.loads(report_path.read_text())
evidence = {'installed_snap': not native, 'module': str(module),
            'module_sha256': hashlib.sha256(module.read_bytes()).hexdigest(), 'calls': []}


def record(operation, output):
    evidence['calls'].append(operation)
    evidence_path.write_text(json.dumps(evidence, indent=2) + '\n')
    return subprocess.CompletedProcess(['grype'], 0, stdout=output, stderr='')


def scanner(command, **kwargs):
    assert kwargs.get('capture_output') is True and kwargs.get('text') is True
    if command == ['grype', 'db', 'check', '-o', 'json']:
        return record('database status fixture', '{"updateAvailable": false}')
    if len(command) == 4 and command[0] == 'grype' and command[2:] == ['-o', 'json']:
        assert json.loads(Path(command[1]).read_text()) == expected_sbom
        return record('owned SBOM passed to scanner', json.dumps(report))
    if len(command) == 4 and command[:3] == ['grype', 'explain', '--id']:
        assert json.loads(kwargs['input']) == report
        assert command[3] in {m['vulnerability']['id'] for m in report['matches']}
        return record('explain ' + command[3], 'Fixture analysis for ' + command[3])
    raise AssertionError('Unexpected scanner operation: ' + repr(command))


grummage.subprocess = types.SimpleNamespace(run=scanner)
sys.argv = ['grummage', str(sbom_path)]
grummage.main()
