"""Release policy and package checks. The destructive trial lives in Docker."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('release', 'tools/build-release.py')
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)

OLD, HEAD = 'a' * 40, 'b' * 40
GREEN = dict(name='PR checks passed', status='completed', conclusion='success')


def run(commit, number, **changes):
    return dict(dict(head_sha=commit, id=number, head_branch='main', event='push',
                     status='completed', conclusion='success'), **changes)


class Release(unittest.TestCase):
    def test_select_queries_the_repository_for_runs_jobs_and_releases(self):
        responses = {
            'actions/workflows/checks.yml/runs?branch=main&event=push&per_page=100':
                [dict(workflow_runs=[run(HEAD, 17)])],
            'actions/runs/17/jobs?per_page=100': [dict(jobs=[GREEN])],
            'releases?per_page=100': [[]],
        }

        def command(*args):
            if args[0] == 'git':
                return HEAD if args[1] == 'rev-list' else ''
            self.assertEqual(args[:-1], ('gh', 'api', '--paginate', '--slurp'))
            path = args[-1].format(owner='example', repo='gateway')
            self.assertTrue(path.startswith('repos/example/gateway/'), path)
            return json.dumps(responses.pop(path.removeprefix('repos/example/gateway/')))

        with tempfile.TemporaryDirectory() as folder, patch.object(release, 'output', command):
            output = Path(folder) / 'selection'
            with patch.dict(os.environ, GITHUB_OUTPUT=str(output)):
                release.select()
            self.assertEqual(responses, {})
            self.assertEqual(output.read_text().splitlines(), [f'sha={HEAD}', 'version=0.1.0', 'previous='])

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

    def test_release_holds_both_locks_and_cleans_old_lock(self):
        import sys
        import gateway

        prev_bytecode = sys.dont_write_bytecode
        prev_path = sys.path.copy()
        try:
            mod_spec = importlib.util.spec_from_file_location('gateway_release', 'scripts/release.py')
            mod = importlib.util.module_from_spec(mod_spec)
            mod_spec.loader.exec_module(mod)
        finally:
            sys.dont_write_bytecode = prev_bytecode
            sys.path[:] = prev_path

        self.assertEqual(mod.LOCK, Path('/run/ce-edge.lock'))
        self.assertEqual(mod.OLD_LOCK, Path('/run/ce-preview-edge.lock'))

        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            pkg = root / 'pkg'
            pkg.mkdir()
            for fname, body in (('VERSION', '0.1.4\n'), ('COMMIT', 'a' * 40 + '\n')):
                p = pkg / fname
                p.write_text(body)
                p.chmod(0o644)
            state = root / 'state'
            work = state / 'release-state'
            pending = work / 'pending.json'
            verified = work / 'verified.json'
            new_lock = root / 'ce-edge.lock'
            old_lock = root / 'ce-preview-edge.lock'
            tls_lock = root / 'tls.lock'
            cfg_dir = root / 'etc'
            cfg_dir.mkdir()
            paths_file = cfg_dir / 'paths.json'
            paths_file.write_text(json.dumps({'tls_lock': str(tls_lock)}))
            paths_file.chmod(0o644)
            gw_file = root / 'gateway.py'
            stopped = []

            def fake_run(args, **kwargs):
                stopped.append(args)
                if args == ('systemctl', 'stop', 'gateway-wildcard.service'):
                    return subprocess.CompletedProcess(args, 5, b'', b'Failed to stop gateway-wildcard.service: Unit gateway-wildcard.service not loaded.\n')
                return subprocess.CompletedProcess(args, 0, b'', b'')

            class FakeOs:
                def __getattr__(self, name):
                    return getattr(os, name)

                @staticmethod
                def geteuid():
                    return 0

                @staticmethod
                def chdir(_path):
                    pass

            with patch.object(mod, 'os', FakeOs()), \
                    patch.object(mod, 'PACKAGE', pkg), \
                    patch.object(mod, 'CONFIG', cfg_dir), \
                    patch.object(mod, 'STATE', state), \
                    patch.object(mod, 'WORK', work), \
                    patch.object(mod, 'PENDING', pending), \
                    patch.object(mod, 'VERIFIED', verified), \
                    patch.object(mod, 'LOCK', new_lock), \
                    patch.object(mod, 'OLD_LOCK', old_lock), \
                    patch.object(mod, 'FILES', {'gateway.py': gw_file}), \
                    patch.object(mod, 'load_paths', side_effect=lambda r, c: {'tls_lock': tls_lock} if (c / 'paths.json').exists() else (_ for _ in ()).throw(gateway.Refused('missing'))), \
                    patch.object(mod, 'sync'), \
                    patch.object(mod, 'version', return_value='uninstalled'), \
                    patch.object(mod.subprocess, 'run', side_effect=fake_run), \
                    patch('builtins.print'):
                # Holding tls_lock, old_lock, or new_lock refuses release work and leaves old_lock intact.
                with gateway.locked(tls_lock):
                    with self.assertRaises(BlockingIOError):
                        mod.main('undo')
                self.assertEqual(stopped, [])

                with gateway.locked(old_lock):
                    with self.assertRaises(BlockingIOError):
                        mod.main('undo')
                self.assertTrue(old_lock.exists())
                self.assertEqual(stopped, [])

                with gateway.locked(new_lock):
                    with self.assertRaises(BlockingIOError):
                        mod.main('undo')
                self.assertTrue(old_lock.exists())
                self.assertEqual(stopped, [])

                # While the active gateway still uses the old lock name, keep old_lock and stop services.
                gw_file.write_text(f"LOCK = Path('{old_lock}')\n")
                gw_file.chmod(0o644)
                self.assertTrue(mod.active_uses_old_lock())
                mod.main('undo')
                self.assertTrue(old_lock.exists())
                self.assertEqual(stopped, [
                    ('systemctl', 'stop', 'gateway-expire.service'),
                    ('systemctl', 'stop', 'gateway-wildcard.service'),
                ])

                # A real systemctl failure (not exit 5 / not loaded) fails closed.
                with patch.object(mod.subprocess, 'run', return_value=subprocess.CompletedProcess(
                        ('systemctl', 'stop', 'gateway-expire.service'), 1, b'', b'Access denied\n')), \
                        self.assertRaises(subprocess.CalledProcessError):
                    mod.stop_services()

                # An untrusted active gateway.py fails closed and keeps old_lock.
                gw_file.chmod(0o666)
                self.assertTrue(mod.active_uses_old_lock())
                mod.main('undo')
                self.assertTrue(old_lock.exists())

                # While a pending update receipt exists, keep old_lock until settled.
                gw_file.write_text(f"LOCK = Path('{new_lock}')\n")
                gw_file.chmod(0o644)
                self.assertFalse(mod.active_uses_old_lock())
                work.mkdir(parents=True, exist_ok=True)
                pending.write_text(json.dumps({'id': ['0.1.3', 'b' * 40]}))
                pending.chmod(0o644)
                with self.assertRaisesRegex(gateway.Refused, 'another release pending'):
                    mod.main('undo')
                self.assertTrue(old_lock.exists())
                pending.unlink()

                # Once active gateway uses the new lock and no pending receipt remains, old_lock is removed.
                stopped.clear()
                mod.main('undo')
                self.assertFalse(old_lock.exists())
                self.assertTrue(new_lock.exists())
                self.assertTrue(tls_lock.exists())
                self.assertEqual(stopped, [
                    ('systemctl', 'stop', 'gateway-expire.service'),
                    ('systemctl', 'stop', 'gateway-wildcard.service'),
                ])
