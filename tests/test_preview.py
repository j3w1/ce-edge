import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, call

from gateway import Gateway, Refused, API

EMPTY = b'{"schema":"ce-edge-routes/v1","routes":{},"previous":{}}\n'
WEB = 'web.example.com'
CHAT = 'chat.example.com'
SITE = 'site.example.com'


def grant(owner, kind, *targets):
    return dict(owner=owner, kind=kind, targets=list(targets), health_path='/ready')


class Routes(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.grants = {
            WEB: grant('team', 'preview', '192.0.2.1:20000', '192.0.2.1:20001'),
            CHAT: grant('tools', 'private', '/run/tools/web.sock'),
            SITE: grant('team', 'site', '192.0.2.2:8080'),
        }
        self.effects = Mock()
        self.now = 1800000000
        self.edge = Gateway(self.base, self.base, self.grants, self.effects, lambda: self.now, doors=self.base)
        self.registry = self.base / 'routes.json'
        self.registry.write_bytes(EMPTY)
        self.conf = self.base / '70-gateway.conf'

    def call(self, op, name=WEB, caller='team', check=False, **params):
        return self.edge.request(caller, dict(api_version=API, op=op, check=check,
                                              params=dict(hostname=name, **params)))

    def publish(self, port=20000, **kw):
        return self.call('route.preview.set', target=f'192.0.2.1:{port}', ttl_hours=2, **kw)

    def test_set_identifies_the_exact_entry_for_client_undo(self):
        result = self.publish()
        self.assertEqual(result['tested'], ['nginx', 'gateway'])
        self.assertEqual(result['after'], self.edge.load()['routes'][WEB])
        self.now += 1
        self.assertNotEqual(result['after'], self.publish()['after'])

    def test_validate_before_write(self):
        for invalid in [True, 0, -1, 169, 2.0]:
            with self.assertRaises(Refused):
                self.call('route.preview.set', target='192.0.2.1:20000', ttl_hours=invalid)
        with self.assertRaises(Refused):
            self.publish(20002)
        self.publish(check=True)
        self.assertEqual(list(self.base.iterdir()), [self.edge.registry])
        self.assertEqual(self.edge.registry.read_bytes(), EMPTY)
        self.assertFalse(self.effects.mock_calls)

    def test_write_probe_and_undo(self):
        self.publish()
        self.assertIn('proxy_pass http://192.0.2.1:20000;', self.conf.read_text())
        self.assertEqual([m[0] for m in self.effects.mock_calls], ['upstream', 'confirm', 'reload', 'probe'])
        self.publish(20001)
        self.call('route.undo')
        row, = self.edge.request('team', dict(api_version=API, op='route.list', params={}))['routes']
        self.assertEqual(row['target'], '192.0.2.1:20000')
        self.assertEqual(row['expires_at'], self.now + 7200)
        self.call('route.remove')
        self.assertFalse(self.conf.exists())
        self.now += 7200
        with self.assertRaises(Refused):
            self.call('route.undo')

    def test_rollback_both_and_reload_previous(self):
        self.publish()
        original = self.registry.read_bytes(), self.conf.read_bytes()
        self.effects.probe.side_effect = RuntimeError('outside failed')
        with self.assertRaisesRegex(RuntimeError, 'outside failed'):
            self.publish(20001)
        self.assertEqual(original, (self.registry.read_bytes(), self.conf.read_bytes()))
        self.assertEqual(self.effects.reload.call_count, 3)

    def test_new_route_bad_nginx(self):
        self.effects.reload.side_effect = [RuntimeError('nginx'), None]
        with self.assertRaisesRegex(RuntimeError, 'nginx'):
            self.publish()
        self.assertEqual(self.registry.read_bytes(), EMPTY)
        self.assertFalse(self.conf.exists())
        self.effects.probe.assert_not_called()

    def test_expiry(self):
        self.publish()
        self.now += 7200
        self.edge.expire()
        self.assertFalse(self.conf.exists())
        self.assertEqual(json.loads(self.registry.read_text())['routes'], {})

    def test_private_never_rendered(self):
        self.call('route.private.set', CHAT, 'tools', target='/run/tools/web.sock')
        self.assertFalse(self.conf.exists())
        self.publish()
        self.assertNotIn(CHAT, self.conf.read_text())
        self.call('route.undo')
        self.assertIn(CHAT, json.loads(self.registry.read_text())['routes'])

    def test_drift_refused(self):
        self.publish()
        self.conf.write_text('other')
        with self.assertRaises(Refused):
            self.call('route.remove')
        self.assertEqual(self.conf.read_text(), 'other')

    def test_failed_private_check_restores_drop_in(self):
        self.edge.doors = self.base / 'door.d'
        self.edge.doors.mkdir()
        self.call('route.private.set', CHAT, 'tools', target='/run/tools/web.sock')
        path = self.edge.door_path(CHAT)
        original = self.registry.read_bytes(), path.read_bytes()
        self.effects.reload.side_effect = [RuntimeError('nginx'), None]
        with self.assertRaises(RuntimeError):
            self.call('route.remove', CHAT, 'tools')
        self.effects.probe.assert_not_called()
        self.assertEqual((self.registry.read_bytes(), path.read_bytes()), original)
        self.assertFalse(self.conf.exists())

    def test_broken_rollback_stays_recoverable(self):
        self.publish()
        original = self.registry.read_bytes(), self.conf.read_bytes()
        self.effects.reload.side_effect = [RuntimeError('reload'), RuntimeError('reload')]
        with self.assertRaisesRegex(Refused, 'rollback pending'):
            self.publish(20001)
        self.assertTrue(self.edge.pending.is_file())
        with self.assertRaisesRegex(Refused, 'rollback pending'):
            self.call('route.remove')
        self.effects.reload.side_effect = None
        self.edge.rollback()
        self.assertFalse(self.edge.pending.exists())
        self.assertEqual(original, (self.registry.read_bytes(), self.conf.read_bytes()))

    def test_partial_write(self):
        import gateway
        from unittest.mock import patch
        self.publish()
        original = self.registry.read_bytes(), self.conf.read_bytes()
        write = gateway.atomic

        def interrupted(path, data):
            if path == self.conf and data != original[1]:
                raise OSError('write failed')
            write(path, data)

        with patch.object(gateway, 'atomic', interrupted), self.assertRaises(OSError):
            self.publish(20001)
        self.assertEqual(original, (self.registry.read_bytes(), self.conf.read_bytes()))

    def test_unrelated_files_and_symlinks(self):
        other = self.base / 'other.conf'
        other.write_text('preserved')
        self.conf.symlink_to(other)
        with self.assertRaises(OSError):
            self.publish()
        self.conf.unlink()
        self.publish()
        self.call('route.remove')
        self.assertEqual(other.read_text(), 'preserved')

    def test_ttl_guard_is_strict_at_boundary(self):
        import re
        from gateway import expiry_guard
        for cutoff in [1800000000, 1893456123]:
            pattern = expiry_guard(cutoff).split('"')[1]
            for delta in [-3600, -1, 0, 1, 10000]:
                self.assertEqual(bool(re.match(pattern, str(cutoff + delta) + '.000')), delta < 0)

    def test_multiple_names_cannot_publish_same_destination(self):
        self.grants['other.example.com'] = self.grants[WEB]
        self.publish()
        with self.assertRaises(Refused):
            self.call('route.preview.set', 'other.example.com', target='20000', ttl_hours=3)

    def test_stale_workers_keep_snapshot_until_restored_route_answers(self):
        self.publish()
        old = self.edge.load()['routes'][WEB]
        self.effects.probe.side_effect = RuntimeError('outside')
        self.effects.confirm.side_effect = [None, Refused('old workers not active')]
        with self.assertRaisesRegex(Refused, 'rollback pending'):
            self.publish(20001)
        self.assertTrue(self.edge.pending.exists())
        self.assertEqual(self.effects.confirm.call_args_list,
                         [call(WEB, False, None), call(WEB, False, old), call(WEB, False, old)])
        self.now += 7200
        self.effects.confirm.side_effect = None
        self.edge.rollback()
        self.assertFalse(self.edge.pending.exists())
        self.effects.confirm.assert_called_with(WEB, False, old)

    def test_private_routes_skip_gateway_probe_and_report_nginx_only(self):
        params = dict(target='/run/tools/web.sock')
        self.effects.reload.side_effect = [RuntimeError('nginx'), None]
        with self.assertRaises(RuntimeError):
            self.call('route.private.set', CHAT, 'tools', **params)
        self.assertEqual(self.registry.read_bytes(), EMPTY)
        self.assertFalse(self.edge.door_path(CHAT).exists())
        self.assertFalse(self.edge.pending.exists())
        self.effects.reload.side_effect = None
        result = self.call('route.private.set', CHAT, 'tools', **params)
        self.assertEqual(result['tested'], ['nginx'])
        self.assertIs(self.call('edge.health', CHAT, 'tools')['tested'], False)
        self.assertEqual(self.call('route.undo', CHAT, 'tools')['tested'], ['nginx'])
        self.effects.confirm.assert_not_called()
        self.effects.probe.assert_not_called()

    def missing_dns(self, missing):
        import socket

        def resolve(name, private, previous):
            if name == missing:
                raise socket.gaierror(socket.EAI_NONAME, 'unresolved')

        self.effects.confirm.side_effect = resolve
        self.effects.probe.side_effect = lambda old, new: resolve((new or old)['hostname'], None, old)

    def refused_without_writes(self, action):
        import gateway
        import socket
        from unittest.mock import patch

        with patch.object(gateway, 'atomic', wraps=gateway.atomic) as write:
            with self.assertRaises(socket.gaierror):
                action()
            write.assert_not_called()
        self.assertFalse(self.edge.pending.exists())

    def other_owner_can_publish_and_expire(self, owner):
        name = 'z.example.com'
        self.grants[name] = grant(owner, 'preview', '192.0.2.2:20002')
        self.call('route.preview.set', name, owner, target='20002', ttl_hours=1)
        self.now += 3600
        self.edge.expire()
        self.assertNotIn(name, self.edge.load()['routes'])

    def test_missing_dns_for_new_private_name(self):
        self.missing_dns(CHAT)
        self.call('route.private.set', CHAT, 'tools', target='/run/tools/web.sock')
        result = self.edge.request('tools', dict(api_version=API, op='route.list', params={}))
        self.assertIsNone(result['last_verified'][CHAT])
        self.effects.confirm.assert_not_called()
        self.other_owner_can_publish_and_expire('team')

    def test_missing_dns_for_new_public_name(self):
        self.missing_dns(WEB)
        self.refused_without_writes(self.publish)
        self.other_owner_can_publish_and_expire('tools')

    def test_missing_dns_for_approved_site_keeps_permit(self):
        params = dict(target='192.0.2.2:8080')
        plan = self.call('route.site.set', SITE, check=True, **params)
        self.edge.permit.write_text(plan['approval'])
        self.missing_dns(SITE)
        self.refused_without_writes(lambda: self.call('route.site.set', SITE, **params))
        self.assertEqual(self.edge.permit.read_text(), plan['approval'])
        self.other_owner_can_publish_and_expire('tools')

    def test_missing_dns_after_publish_blocks_only_that_name(self):
        self.publish()
        self.publish(20001)
        self.missing_dns(WEB)
        self.refused_without_writes(self.publish)
        for op in ('route.remove', 'route.preview.close', 'route.undo'):
            with self.subTest(op=op):
                self.refused_without_writes(lambda: self.call(op))
        self.assertEqual(self.edge.load()['routes'][WEB]['target'], '192.0.2.1:20001')
        self.other_owner_can_publish_and_expire('tools')

    def test_expiry_reports_missing_dns_and_removes_later_route(self):
        self.publish()
        later = 'z.example.com'
        self.grants[later] = grant('tools', 'preview', '192.0.2.2:20002')
        self.call('route.preview.set', later, 'tools', target='20002', ttl_hours=1)
        self.missing_dns(WEB)
        self.now += 7200
        with self.assertRaisesRegex(Refused, 'expiry failed'):
            self.edge.expire()
        self.assertFalse(self.edge.pending.exists())
        self.assertEqual(list(self.edge.load()['routes']), [WEB])
        self.assertIn('return 410;', self.conf.read_text())
        self.call('route.preview.set', later, 'tools', target='20002', ttl_hours=2)
        self.assertIn(later, self.edge.load()['routes'])

    def test_missing_registry_never_reinitializes_routes(self):
        from unittest.mock import patch

        self.registry.unlink()
        for action in (self.publish, lambda: self.call('route.preview.close'),
                       lambda: self.call('route.undo'), self.edge.expire):
            with self.subTest(action=action), patch('gateway.atomic') as write:
                with self.assertRaisesRegex(Refused, 'route list missing'):
                    action()
                write.assert_not_called()
                self.assertFalse(self.effects.mock_calls)
                self.assertFalse(list(self.base.iterdir()))

    def test_null_rollback_cannot_delete_restored_registry(self):
        from unittest.mock import patch

        self.publish()
        saved = self.registry.read_bytes(), self.conf.read_bytes()
        self.edge.pending.write_text(json.dumps(dict(name=WEB, registry=None, nginx=None)))
        self.effects.reset_mock()
        with patch('gateway.atomic') as write:
            with self.assertRaisesRegex(Refused, 'route list missing'):
                self.edge.rollback()
            write.assert_not_called()
        self.assertFalse(self.effects.mock_calls)
        self.assertTrue(self.edge.pending.exists())
        self.assertEqual(saved, (self.registry.read_bytes(), self.conf.read_bytes()))
