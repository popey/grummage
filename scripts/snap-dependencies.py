#!/usr/bin/env python3
"""Review and install pinned Grype assets; requires Python 3.11 or newer."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import tarfile
import tempfile
import tomllib
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
LOCK = Path('snap/grype-lock.json')
ARCHES = {'amd64': 'amd64', 'arm64': 'arm64', 'ppc64el': 'ppc64le', 's390x': 's390x'}
BASE = 'https://github.com/anchore/grype/releases/download'


def set_open_file_mode(output, mode):
    # Build/update directories are trusted and must not have concurrent writers.
    # POSIX can set mode through the owned descriptor; Windows lacks fchmod.
    fchmod = getattr(os, 'fchmod', None)
    if fchmod is not None:
        fchmod(output.fileno(), mode)
    else:
        os.chmod(output.name, mode)


def version(value):
    if not isinstance(value, str) or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', value):
        raise ValueError('Expected an X.Y.Z release version')
    return tuple(map(int, value.split('.')))


def check_source(root):
    """The application is this checkout, never a separately relabelled release."""
    project = tomllib.loads((root / 'pyproject.toml').read_text())['project']
    recipe = (root / 'snap/snapcraft.yaml').read_text()
    expected = project['version']
    version(expected)
    if project['name'] != 'grummage' or re.findall(r'^name: (.+)$', recipe, re.M) != ['grummage']:
        raise ValueError('Unexpected application identity')
    if re.findall(r"^version: '([^']+)'$", recipe, re.M) != [expected]:
        raise ValueError('Snap version must match the application in this checkout')
    if re.findall(r'^\s+source: (.+)$', recipe, re.M) != ['.']:
        raise ValueError('Expected only the local application source')
    if re.search(r'^\s+source-(?:tag|commit|branch):', recipe, re.M):
        raise ValueError('Local application source cannot have a separate revision')
    return expected


def validate_lock(lock):
    if set(lock) != {'version', 'assets'} or set(lock['assets']) != set(ARCHES):
        raise ValueError('Lock must cover exactly the supported snap architectures')
    version(lock['version'])
    for arch, upstream_arch in ARCHES.items():
        asset = lock['assets'][arch]
        if set(asset) != {'name', 'sha256'}:
            raise ValueError('Unexpected asset fields')
        if asset['name'] != f"grype_{lock['version']}_linux_{upstream_arch}.tar.gz":
            raise ValueError('Asset does not match the locked version/architecture')
        if not re.fullmatch(r'[0-9a-f]{64}', asset['sha256']):
            raise ValueError('Expected a SHA-256 digest')
    return lock


def fetch(url):
    request = urllib.request.Request(url, headers={'User-Agent': 'grummage-snap-updater'})
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read()


def resolve(release, checksums):
    tag = release['tag_name']
    if not isinstance(tag, str) or not tag.startswith('v'):
        raise ValueError('Expected a versioned Grype release')
    value = tag[1:]
    version(value)
    if release.get('draft') or release.get('prerelease'):
        raise ValueError('Expected a published stable Grype release')
    hashes = {}
    for line in checksums.decode('ascii').splitlines():
        digest, name = line.split()
        if name in hashes or not re.fullmatch(r'[0-9a-f]{64}', digest):
            raise ValueError('Ambiguous or invalid checksum manifest')
        hashes[name] = digest
    assets = {}
    for arch, upstream_arch in ARCHES.items():
        name = f'grype_{value}_linux_{upstream_arch}.tar.gz'
        matches = [asset for asset in release['assets'] if asset['name'] == name]
        if len(matches) != 1 or name not in hashes:
            raise ValueError(f'Missing/duplicate release asset or checksum: {name}')
        # GitHub asset digests, when available, must agree with the release manifest.
        if matches[0].get('digest') not in (None, 'sha256:' + hashes[name]):
            raise ValueError(f'GitHub and release checksums disagree: {name}')
        assets[arch] = {'name': name, 'sha256': hashes[name]}
    return validate_lock({'version': value, 'assets': assets})


def update(root):
    check_source(root)
    path = root / LOCK
    old = validate_lock(json.loads(path.read_text())) if path.exists() else None
    release = json.loads(fetch('https://api.github.com/repos/anchore/grype/releases/latest'))
    tag = release['tag_name']
    if not isinstance(tag, str) or not tag.startswith('v'):
        raise ValueError('Expected a versioned Grype release')
    version(tag.removeprefix('v'))  # Validate before constructing any URL.
    manifest = fetch(f'{BASE}/{tag}/grype_{tag.removeprefix("v")}_checksums.txt')
    new = resolve(release, manifest)
    if old:
        if version(new['version']) < version(old['version']):
            raise ValueError('Refusing a Grype downgrade')
        if new['version'] == old['version']:
            if new != old:
                raise ValueError('Published checksums changed for an already locked release')
            print('Grype lock is current')
            return
    # Only replace the lock after every architecture has resolved and validated.
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, delete=False) as output:
            temporary = Path(output.name)
            json.dump(new, output, indent=2)
            output.write('\n')
            set_open_file_mode(output, 0o644)
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    print(f"Locked Grype {new['version']} for {', '.join(ARCHES)}")


def install(root, arch, destination):
    check_source(root)
    lock = validate_lock(json.loads((root / LOCK).read_text()))
    asset = lock['assets'][arch]
    with tempfile.TemporaryDirectory(prefix='grummage-grype-') as temporary:
        archive = Path(temporary) / asset['name']
        digest = hashlib.sha256()
        request = urllib.request.Request(f"{BASE}/v{lock['version']}/{asset['name']}",
                                         headers={'User-Agent': 'grummage-snap-build'})
        with urllib.request.urlopen(request, timeout=60) as response, archive.open('wb') as output:
            while chunk := response.read(1024 * 1024):
                digest.update(chunk)
                output.write(chunk)
        if digest.hexdigest() != asset['sha256']:
            raise ValueError('Grype archive does not match its reviewed SHA-256')
        with tarfile.open(archive) as bundle:
            matches = [member for member in bundle.getmembers() if member.name == 'grype']
            if len(matches) != 1 or not matches[0].isfile():
                raise ValueError('Expected exactly one regular grype executable')
            binary = Path(temporary) / 'grype'
            with bundle.extractfile(matches[0]) as source, binary.open('wb') as output:
                shutil.copyfileobj(source, output)
        destination = Path(destination)
        destination.parent.mkdir(parents=True, exist_ok=True)
        staged = None
        try:
            with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as output:
                staged = Path(output.name)
                with binary.open('rb') as source:
                    shutil.copyfileobj(source, output)
                set_open_file_mode(output, 0o755)
            staged.replace(destination)
        finally:
            if staged is not None:
                staged.unlink(missing_ok=True)
    print(f"Installed verified Grype {lock['version']} ({arch})")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['check', 'update', 'install'])
    parser.add_argument('--root', type=Path, default=ROOT)
    parser.add_argument('--arch', choices=ARCHES)
    parser.add_argument('--destination')
    args = parser.parse_args()
    if args.command == 'update':
        update(args.root)
    elif args.command == 'install':
        if not args.arch or not args.destination:
            parser.error('install requires --arch and --destination')
        install(args.root, args.arch, args.destination)
    else:
        app = check_source(args.root)
        lock = validate_lock(json.loads((args.root / LOCK).read_text()))
        print(f"Local Grummage {app}; locked Grype {lock['version']}")


if __name__ == '__main__':
    main()
