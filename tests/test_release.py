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
                # Neutral-only undo (no old gateway, no old_lock on disk) never creates old_lock.
                self.assertFalse(old_lock.exists())
                mod.main('undo')
                self.assertFalse(old_lock.exists())
                self.assertTrue(new_lock.exists())
                self.assertEqual(stopped, [])

                # Holding tls_lock, old_lock (when present), or new_lock refuses release work.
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

                # While the active gateway still uses the old lock name, keep old_lock in place.
                gw_file.write_text(f"LOCK = Path('{old_lock}')\n")
                gw_file.chmod(0o644)
                self.assertTrue(mod.active_uses_old_lock())
                mod.main('undo')
                self.assertTrue(old_lock.exists())

                # A real systemctl failure (not exit 5 / not loaded) fails closed; exit 5/not loaded is tolerated.
                mod.stop_services()
                self.assertEqual(stopped, [
                    ('systemctl', 'stop', 'gateway-expire.service'),
                    ('systemctl', 'stop', 'gateway-wildcard.service'),
                ])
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
                # Include RETIRED_LOCKS with old_lock in neutral gateway.py to verify only LOCK= counts.
                gw_file.write_text(f"LOCK = Path('{new_lock}')\nRETIRED_LOCKS = frozenset({{'{old_lock}'}})\n")
                gw_file.chmod(0o644)
                self.assertFalse(mod.active_uses_old_lock())
                work.mkdir(parents=True, exist_ok=True)
                pending.write_text(json.dumps({'id': ['0.1.3', 'b' * 40]}))
                pending.chmod(0o644)
                with self.assertRaisesRegex(gateway.Refused, 'another release pending'):
                    mod.main('undo')
                self.assertTrue(old_lock.exists())
                pending.unlink()

                # Once active gateway uses the new lock and no pending receipt remains, stray old_lock is removed.
                mod.main('undo')
                self.assertFalse(old_lock.exists())
                self.assertTrue(new_lock.exists())
                self.assertTrue(tls_lock.exists())

                # Missing paths.json allows nonmutating install without stopping services,
                # but refuses live undo (with 'before') before restoring or stopping services.
                stopped.clear()
                paths_file.unlink()
                with patch.object(mod, 'staged', return_value={'gateway.py': [0o644, 'x']}):
                    mod.main('install')
                self.assertTrue(pending.exists())
                self.assertEqual(stopped, [])
                self.assertFalse(old_lock.exists())
                pending.unlink()

                verified.write_text(json.dumps({'id': ['0.1.4', 'a' * 40], 'before': {'files': {'gateway.py': None}}}))
                verified.chmod(0o644)
                with patch.object(mod, 'restore') as mock_restore, \
                        self.assertRaisesRegex(gateway.Refused, 'missing'):
                    mod.main('undo')
                mock_restore.assert_not_called()
                self.assertEqual(stopped, [])
                verified.unlink()

            # write_files() gates rpc.py first, drains active RPCs, writes gateway.py, and writes rpc.py last.
            events = []
            dst = root / 'lib'
            dst.mkdir()
            rpc_dst = dst / 'rpc.py'
            gw_dst = dst / 'gateway.py'
            rpc_dst.write_text('old rpc\n')
            gw_dst.write_text('old gw\n')
            real_replace = os.replace

            def trace_replace(src, target):
                events.append('replace:' + Path(target).name)
                return real_replace(src, target)

            def trace_drain(stat_pair):
                events.append(('drain', not rpc_dst.exists(), gw_dst.read_text().strip()))

            with patch.object(mod, 'FILES', {'gateway.py': gw_dst, 'rpc.py': rpc_dst, 'ce-edge-rpc': root / 'bin-rpc'}), \
                    patch.object(mod, 'drain_rpcs', side_effect=trace_drain), \
                    patch.object(mod, 'sync'), \
                    patch.object(mod.os, 'replace', side_effect=trace_replace):
                mod.write_files({'gateway.py': [0o644, 'new gw\n'], 'rpc.py': [0o644, 'new rpc\n'], 'ce-edge-rpc': None})
            self.assertEqual(events, [
                ('drain', True, 'old gw'),
                'replace:gateway.py',
                'replace:rpc.py',
            ])

            # Even when rpc.py is already absent (retry after an interrupted retire_rpc),
            # retire_rpc() still drains active RPC processes before republishing files.
            rpc_dst.unlink()
            events.clear()
            with patch.object(mod, 'FILES', {'gateway.py': gw_dst, 'rpc.py': rpc_dst, 'ce-edge-rpc': root / 'bin-rpc'}), \
                    patch.object(mod, 'drain_rpcs', side_effect=lambda st: events.append(('drain', st))), \
                    patch.object(mod, 'sync'):
                mod.retire_rpc()
            self.assertEqual(events, [('drain', None)])
