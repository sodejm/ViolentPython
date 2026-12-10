#!/usr/bin/env python3
"""Generate the reviewed source and direct runtime dependency inventory."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
BOM = ROOT / 'sbom.cdx.json'
# Review imports and runtime requirements before updating these hashes.
REVIEWED = {
    'anon-ftp.py': '120fcc8bcb8cd261f502a79d344678019872b30e388e4884b1422649f4016630',
    'nmap-portscan.py': '54ce442961023b4f8cc1531e9ba9a4830b69e8e7e9e3354c7ac64c45066ebad6',
    'portscanner.py': 'caae3983af0fa7fb5464a699afdb4cd336da5f0186de2adf8a0bc7c34bb6760c',
    'ssh-bruteforce.py': '19400bd0f15fc2da674a4f6c2066610927a7b53b4c19d71826396823f4ffeebb',
    'ssh-worm.py': '7a8d36753abc1370e3dd96054053b8009490afdbb133c7d24d251b1694b87d7f',
    'unixpasswordcracker.py': 'ebeebff94b1fe5f33f617d1d4235ba757013fba40b4b877e59d4f5d60ced8c41',
    'vulnscanner.py': 'c87f981d41eea268445d55d35f096c78206f17cfd1fc9e7d183d1359adf92316',
    'README.md': '1b99f882bbfe82ad53a90ca3648720a1db00c9069ad3084cd58070043ec087be',
}
ALLOWED = set(REVIEWED) | {'.idea/ViolentPython.iml', '.idea/misc.xml', '.idea/modules.xml', '.idea/vcs.xml', 'sbom.cdx.json', 'scripts/generate_sbom.py', '.github/workflows/sbom.yml'}


def generate():
    tracked = subprocess.check_output(['git', 'ls-files', '--stage', '-z'], cwd=ROOT)
    for record in tracked.split(b'\0'):
        if not record:
            continue
        metadata, path = record.split(b'\t', 1)
        mode, _, stage = metadata.split()
        name = os.fsdecode(path)
        if mode != b'100644' or stage != b'0' or not (name.endswith('.md') or name in ALLOWED):
            raise ValueError(f'Unreviewed tracked file: {name!r}; update inventory and its scope.')
    for name, expected in REVIEWED.items():
        if hashlib.sha256((ROOT / name).read_bytes()).hexdigest() != expected:
            raise ValueError(f'{name} changed: review requirements, update inventory and reviewed hash.')
    root = 'repository:sodejm/ViolentPython'
    components = [
        {'type': 'framework', 'bom-ref': 'runtime:python', 'name': 'Python', 'description': 'Unpinned runtime; several scripts use Python 2 syntax.'},
        {'type': 'library', 'bom-ref': 'pkg:pypi/pexpect', 'name': 'pexpect', 'purl': 'pkg:pypi/pexpect', 'description': 'Direct import; version is not pinned.'},
        {'type': 'library', 'bom-ref': 'module:pxssh', 'name': 'pxssh', 'description': 'Direct import described in source as part of pexpect; distribution and version are not pinned.'},
        {'type': 'library', 'bom-ref': 'module:nmap', 'name': 'nmap', 'description': 'Direct Python module import; distribution and version are not established.'},
        {'type': 'application', 'bom-ref': 'tool:ssh', 'name': 'ssh', 'description': 'External executable invoked by ssh-worm.py; version is not pinned.'},
    ]
    refs = {'nmap-portscan.py': ['module:nmap'], 'ssh-bruteforce.py': ['module:pxssh'], 'ssh-worm.py': ['pkg:pypi/pexpect', 'tool:ssh']}
    files = sorted(name for name in REVIEWED if name.endswith('.py'))
    components.extend({'type': 'file', 'bom-ref': 'file:' + name, 'name': name, 'hashes': [{'alg': 'SHA-256', 'content': REVIEWED[name]}]} for name in files)
    deps = [{'ref': root, 'dependsOn': sorted([c['bom-ref'] for c in components])}]
    deps.extend({'ref': 'file:' + name, 'dependsOn': sorted(['runtime:python'] + refs.get(name, []))} for name in files)
    deps.extend({'ref': ref} for ref in ['runtime:python', 'pkg:pypi/pexpect', 'module:pxssh', 'module:nmap', 'tool:ssh'])
    bom = {'$schema': 'https://cyclonedx.org/schema/bom-1.6.schema.json', 'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'version': 1,
           'metadata': {'component': {'type': 'application', 'bom-ref': root, 'name': 'ViolentPython', 'externalReferences': [{'type': 'vcs', 'url': 'https://github.com/sodejm/ViolentPython'}]}}, 'components': components, 'dependencies': deps}
    return (json.dumps(bom, indent=2) + '\n').encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    try:
        expected = generate()
        if args.check:
            if not BOM.is_file() or BOM.read_bytes() != expected:
                raise ValueError('SBOM missing or stale; regenerate after reviewing dependencies.')
        else:
            BOM.write_bytes(expected)
    except (OSError, subprocess.CalledProcessError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 1
    print('SBOM current' if args.check else 'SBOM generated')
    return 0


if __name__ == '__main__':
    sys.exit(main())
