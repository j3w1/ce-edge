#!/usr/bin/env python3
"""Select a checked main commit and package only tracked release inputs."""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile

SHA40_RE = re.compile(r'[0-9a-f]{40}')
VERSION_RE = re.compile(r'[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}')

PACKAGE_STATIC_FILES = (
    'forced',
    'ce-edge-rpc',
    'ce-edge-wildcard',
    'ce-edge',
    'gateway-expire.service',
    'gateway-expire.timer',
    'gateway-wildcard.service',
    'gateway-wildcard.timer',
    'gateway-door.service',
    'gateway-door.socket',
    'gateway-map.conf',
    'default.conf',
    'gateway.nft',
    'LICENSE',
    'README.md',
    'CONTRACT.md',
)
PACKAGE_SCRIPTS = (
    'scripts/install.py',
    'scripts/check.py',
    'scripts/switch-on.py',
    'scripts/try.py',
    'scripts/undo.py',
)
REQUIRED_RUNTIME_MODULES = ('gateway.py', 'rpc.py', 'health.py', 'certificates.py', 'expire.py', 'door.py', 'wildcard.py')
EXECUTABLE_PATHS = {'forced', 'ce-edge-rpc', 'ce-edge-wildcard', 'ce-edge', *PACKAGE_SCRIPTS}

FILES = (*PACKAGE_STATIC_FILES, *PACKAGE_SCRIPTS, *REQUIRED_RUNTIME_MODULES, 'scripts/release.py')


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def is_full_green_run(jobs, *, required_job: str = 'PR checks passed') -> bool:
    if not jobs:
        return False
    seen_required = False
    for job in jobs:
        if not isinstance(job, dict):
            return False
        if job.get('status') != 'completed' or job.get('conclusion') != 'success':
            return False
        if job.get('name') == required_job:
            seen_required = True
    return seen_required


def select_green_commit(main_commits, runs, jobs_for_run):
    # Git history determines the order, not the time someone re-ran a job.
    latest = {}
    for run in runs:
        if run['head_branch'] == 'main' and run['event'] == 'push':
            sha = run['head_sha']
            if sha not in latest or run['id'] > latest[sha]['id']:
                latest[sha] = run
    for sha in main_commits:
        run = latest.get(sha)
        if (run and run['status'] == 'completed' and run['conclusion'] == 'success'
                and is_full_green_run(jobs_for_run(run['id']))):
            return sha
    raise ValueError('No green main commit')


def versions(tags, releases):
    published = [r['tag_name'] for r in releases if not r['draft']]
    reserved = [*tags, *(r['tag_name'] for r in releases)]

    def highest(names):
        return max((int(tag[5:]) for tag in names if re.fullmatch(r'v0\.1\.[0-9]{1,6}', tag)), default=-1)

    previous = highest(published)
    return f'0.1.{highest(reserved) + 1}', '' if previous < 0 else f'0.1.{previous}'


def select():
    def rows(endpoint, key=None):
        pages = json.loads(output('gh', 'api', '--paginate', '--slurp', 'repos/{owner}/{repo}/' + endpoint))
        return [item for page in pages for item in (page[key] if key else page)]

    def jobs(number):
        return rows(f'actions/runs/{number}/jobs?per_page=100', 'jobs')

    history = output('git', 'rev-list', '--first-parent', 'HEAD').splitlines()
    runs = rows('actions/workflows/checks.yml/runs?branch=main&event=push&per_page=100', 'workflow_runs')
    sha = select_green_commit(history, runs, jobs)
    tags = output('git', 'tag', '--list', 'v0.1.*').splitlines()
    version, previous = versions(tags, rows('releases?per_page=100'))
    if previous:
        prior = output('git', 'rev-parse', f'v{previous}^{{commit}}')
        if prior not in history or history.index(prior) <= history.index(sha):
            raise ValueError('Release must advance past the previous version')
    with open(os.environ['GITHUB_OUTPUT'], 'a') as out:
        print(f'sha={sha}\nversion={version}\nprevious={previous}', file=out)


def build_archive(commit, version, out_path):
    if not VERSION_RE.fullmatch(version) or not SHA40_RE.fullmatch(commit):
        raise ValueError('Expected numeric version and full commit')
    raw = subprocess.check_output(['git', 'archive', '--format=tar', commit, '--', *FILES])
    with tarfile.open(fileobj=io.BytesIO(raw)) as source:
        payload = {}
        for name in FILES:
            member = source.getmember(name)
            if not member.isfile():
                raise ValueError(f'Expected regular file: {name}')
            payload[name] = source.extractfile(member).read()
    payload['VERSION'] = (version + '\n').encode('ascii')
    payload['COMMIT'] = (commit + '\n').encode('ascii')
    checksum_lines = [f'{hashlib.sha256(payload[name]).hexdigest()}  {name}\n' for name in sorted(payload)]
    payload['SHA256SUMS'] = ''.join(checksum_lines).encode('ascii')

    prefix = f'ce-edge-{version}'
    with out_path.open('wb') as dest, gzip.GzipFile(filename='', mode='wb', fileobj=dest, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode='w', format=tarfile.PAX_FORMAT) as tar:
            for rel in sorted(payload):
                data = payload[rel]
                info = tarfile.TarInfo(f'{prefix}/{rel}')
                info.type = tarfile.REGTYPE
                info.mode = 0o755 if rel in EXECUTABLE_PATHS else 0o644
                info.size = len(data)
                info.uid = info.gid = 0
                info.uname = info.gname = 'root'
                tar.addfile(info, io.BytesIO(data))


if __name__ == '__main__':
    if sys.argv[1:] == ['select']:
        select()
    else:
        _, sha, version = sys.argv
        build_archive(sha, version, Path(f'ce-edge-{version}.tar.gz'))
