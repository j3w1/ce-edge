"""Release policy and package checks. The destructive trial lives in Docker."""
import hashlib
import importlib.util
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('release', 'tools/build-release.py')
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)

OLD, HEAD = 'a' * 40, 'b' * 40
GREEN = dict(name='PR checks passed', status='completed', conclusion='success')


def run(commit, number, **changes):
    return dict(dict(head_sha=commit, id=number, head_branch='main', event='push',
                     status='completed', conclusion='success'), **changes)


class Release(unittest.TestCase):
    def test_green_main_only(self):
        jobs = {1: [GREEN], 2: [GREEN, dict(GREEN, conclusion='skipped')]}
        pick = lambda rows: release.select_green_commit([HEAD, OLD], rows, jobs.get)
        self.assertEqual(pick([run(OLD, 1), run(HEAD, 2)]), OLD)
        self.assertEqual(pick([run(OLD, 1), run(HEAD, 1)]), HEAD)
        for rejected in ([], [run(HEAD, 1, event='pull_request')], [run(HEAD, 1, head_branch='topic')],
                         [run(HEAD, 2)], [run(HEAD, 1, conclusion='failure')], [run('c' * 40, 1)]):
            with self.subTest(rejected=rejected), self.assertRaises(ValueError):
                pick(rejected)
        for result in ([], [dict(GREEN, name='other')], [dict(GREEN, conclusion='failure')]):
            jobs[1] = result
            with self.assertRaises(ValueError):
                pick([run(HEAD, 1)])

    def test_number_accounts_for_tags_drafts_and_published_versions(self):
        self.assertEqual(release.versions([], []), ('0.1.0', ''))
        releases = [dict(tag_name='v0.1.10', draft=True), dict(tag_name='v0.1.9', draft=False),
                    dict(tag_name='v0.1.2', draft=False)]
        self.assertEqual(release.versions([], releases), ('0.1.11', '0.1.9'))
        self.assertEqual(release.versions(['v0.1.12', 'v0.1.2', 'other'], releases), ('0.1.13', '0.1.9'))

    def test_package_from_commit(self):
        sha = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()
        with tempfile.TemporaryDirectory() as d:
            archive = Path(d) / 'ce-edge-0.1.0.tar.gz'
            release.build_archive(sha, '0.1.0', archive)
            first = archive.read_bytes()
            release.build_archive(sha, '0.1.0', archive)
            self.assertEqual(archive.read_bytes(), first)
            with tarfile.open(archive) as tar:
                members = {m.name.removeprefix('ce-edge-0.1.0/'): m for m in tar}
                data = {name: tar.extractfile(m).read() for name, m in members.items()}
            self.assertEqual(data['VERSION'], b'0.1.0\n')
            self.assertEqual(data['COMMIT'], (sha + '\n').encode())
            self.assertEqual(data['gateway.py'], subprocess.check_output(['git', 'show', sha + ':gateway.py']))
            for name in ('install', 'check', 'switch-on', 'try', 'undo'):
                self.assertEqual(members[f'scripts/{name}.py'].mode, 0o755)
            self.assertFalse({'AGENTS.md', 'CLAUDE.md'} & data.keys())
            self.assertFalse(any(p.startswith(('.', 'tests/', 'tools/')) for p in data))
            checks = data.pop('SHA256SUMS').decode().splitlines()
            self.assertEqual(checks, [f'{hashlib.sha256(data[p]).hexdigest()}  {p}' for p in sorted(data)])
        for bad in ('../v0.1.0', '0.1.0\n', 'v0.1.0'):
            with self.assertRaises(ValueError):
                release.build_archive(sha, bad, archive)
