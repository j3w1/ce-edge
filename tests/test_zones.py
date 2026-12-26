"""A zone grant works without any per-preview record on either machine."""
import hashlib
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import MagicMock, Mock, patch

from gateway import API, Gateway, Refused, validate_grants
from test_preview import EMPTY
import observer
import rpc

ZONE = '*.preview.example.com'
NAME = 'branch.preview.example.com'
SHARED = 'wildcard.example.com'


def zone(owner='team', **changes):
    return dict(dict(kind='preview', owner=owner, host='192.0.2.1', ports=[20001, 20003],
                     reserved=['account'], certificate=SHARED), **changes)


class Zones(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.grants = {ZONE: zone(), 'exact.preview.example.com': dict(
            kind='preview', owner='tools', targets=['192.0.2.2:20009'], health_path='/fixed')}
        self.now = 1800000000
        self.effects = Mock()
        self.edge = Gateway(self.root, self.root, self.grants, self.effects, lambda: self.now)
        self.edge.registry.write_bytes(EMPTY)

    def call(self, op, name=NAME, caller='team', check=False, **params):
        return self.edge.request(caller, dict(api_version=API, op=op, check=check,
                                              params=dict(hostname=name, **params)))

    def preview(self, name=NAME, target='20001', **kwargs):
        return self.call('route.preview.set', name, target=target, ttl_hours=2, **kwargs)

    def test_no_per_name_setup_and_shared_certificate(self):
        self.assertNotIn(NAME, self.grants)
        plan = self.preview(check=True, health_path='/ready')
        self.assertEqual(plan['after']['health_path'], '/ready')
        self.assertFalse(self.effects.mock_calls)
        self.preview(target='192.0.2.1:20001', health_path='/ready')
        self.preview('second.preview.example.com', '20003')
        rows = self.edge.load()['routes']
        self.assertEqual(rows[NAME], plan['after'])
        self.assertEqual(rows['second.preview.example.com']['health_path'], '/')
        self.assertEqual(rows[NAME]['expires_at'], self.now + 7200)
        conf = self.edge.conf.read_text()
        for filename in ('fullchain.pem', 'privkey.pem'):
            self.assertEqual(conf.count(f'/certs/{SHARED}/{filename}'), 2)
            self.assertNotIn(f'/certs/{NAME}/{filename}', conf)
        self.assertEqual(self.call('edge.health')['route']['certificate'], SHARED)

    def test_rejected_before_io(self):
        for name in ('preview.example.com', 'a.b.preview.example.com', 'account.preview.example.com',
                     'branch.other.example.com', 'a.preview.example.com.', ZONE):
            with self.subTest(name=name), self.assertRaises(Refused):
                self.preview(name)
        for target in ['20000', '20004', '192.0.2.2:20002', '020001', ':20001', 20001]:
            with self.subTest(target=target), self.assertRaises(Refused):
                self.preview(target=target)
        for path in ('/bad?query', '/..', '/\r\nHost: other', '/.well-known/gateway-configuration', None):
            with self.subTest(path=path), self.assertRaises(Refused):
                self.preview(health_path=path)
        with self.assertRaises(Refused):
            self.preview(caller='tools')
        for op in ['route.site.set', 'route.private.set', 'cert.sign']:
            with self.subTest(op=op), self.assertRaises(Refused):
                self.call(op, **({'csr': 'test'} if op == 'cert.sign' else {'target': '20001'}))
        self.assertFalse(self.effects.mock_calls)
        self.assertEqual(list(self.root.iterdir()), [self.edge.registry])
        self.assertEqual(self.edge.registry.read_bytes(), EMPTY)

    def test_exact_entry_wins_for_all_operations(self):
        exact = 'exact.preview.example.com'
        with self.assertRaises(Refused):
            self.preview(exact)
        with self.assertRaises(Refused):
            self.preview(exact, '20009', caller='tools', health_path='/other')
        self.preview(exact, '20009', caller='tools', health_path='/fixed')
        self.assertEqual(self.edge.load()['routes'][exact]['certificate'], exact)
        for op in ('route.remove', 'route.preview.close', 'route.undo', 'edge.health'):
            with self.assertRaises(Refused):
                self.call(op, exact)
        self.call('route.remove', exact, 'tools')
        with self.assertRaises(Refused):
            self.preview(exact)

    def test_zone_restore_undo_and_expiry(self):
        self.preview(health_path='/one')
        before = self.edge.registry.read_bytes(), self.edge.conf.read_bytes()
        self.effects.probe.side_effect = Refused('outside')
        with self.assertRaisesRegex(Refused, 'outside'):
            self.preview(target='20002', health_path='/two')
        self.assertEqual(before, (self.edge.registry.read_bytes(), self.edge.conf.read_bytes()))
        self.effects.probe.side_effect = None
        self.preview(target='20002', health_path='/two')
        self.call('route.undo')
        self.assertEqual(self.edge.load()['routes'][NAME]['health_path'], '/one')
        self.now += 7200
        self.edge.expire()
        self.assertFalse(self.edge.conf.exists())
        with self.assertRaises(Refused):
            self.call('route.undo')

    def test_summary_reads_shared_chain(self):
        self.preview()
        self.edge.effects = rpc.Effects()
        with patch('health.command', side_effect=OSError), patch('health.read', side_effect=OSError), \
                patch('health.kernel_pending', return_value=None), patch('health.end_date', return_value=1800001111) as end:
            result = self.edge.request('team', dict(api_version=API, op='edge.health', params={}))
        end.assert_any_call(Path('/etc/ce-edge/certs') / SHARED / 'fullchain.pem', NAME)
        self.assertEqual(result['certificates'], [dict(hostname=NAME, expires_at=1800001111)])

    def test_cli_sends_health_path(self):
        client = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'ce-edge'))
        request = client['request'](['preview', 'open', NAME, '--to', '20001', '--health-path', '/ok', '--check'])
        self.assertEqual(self.edge.request('team', request)['after']['health_path'], '/ok')

    def test_full_registry_keeps_cleanup_undo_and_render_available(self):
        import gateway
        with patch.object(gateway, 'NAME_LIMIT', 2):
            other = 'second.preview.example.com'
            third = 'third.preview.example.com'
            self.preview()
            self.preview(other, '20002')
            for check in [True, False]:
                with self.assertRaisesRegex(Refused, 'route list full'):
                    self.preview(third, '20003', check=check)
            self.preview(target='20003', health_path='/new')
            self.call('route.undo')
            self.assertEqual(self.edge.load()['routes'][NAME]['target'], '192.0.2.1:20001')
            self.call('route.preview.close')
            with self.assertRaisesRegex(Refused, 'route list full'):
                self.preview(third, '20003')
            self.call('route.undo')
            self.assertEqual(gateway.render(self.edge.load()['routes']), self.edge.conf.read_bytes())
            self.call('route.remove', other)
            self.now += 7200
            self.edge.expire()
            self.assertEqual(self.edge.load()['routes'], {})
            self.preview(third, '20003')
            self.assertEqual(set(self.edge.load()['previous']), {third})

    def test_largest_rows_leave_room_for_cleanup(self):
        import gateway
        name = '.'.join(['n' * 63] * 3 + ['a' * 61])
        grant = zone('x' * 63, certificate=name, host='192.0.2.100')
        row = gateway.entry(name, grant, '20001', 1999999999, '/' + 'a' * 255)
        history = {name: dict(owner=grant['owner'], route=row, verified_at=self.now)}
        registry = gateway.encode(dict(schema=gateway.SCHEMA, routes={name: row}, previous=history))
        self.assertLess(max(len(registry), len(gateway.render({name: row}))) * gateway.NAME_LIMIT, 2**20)

    def test_reservations_deny_all_callers_inside_and_outside_zone(self):
        names = ['held.preview.example.com', 'other.example.com']
        for name in names:
            self.grants[name] = dict(kind='reserved', owner=None)
        self.edge = Gateway(self.root, self.root, self.grants, self.effects)
        for name in names:
            for caller in ('team', 'tools'):
                for op, params in [
                    ('route.preview.set', dict(target='20001', ttl_hours=1)),
                    ('route.site.set', dict(target='192.0.2.2:8080')),
                    ('route.private.set', dict(target='/run/tools/web.sock')),
                    ('cert.sign', dict(csr='test')), ('edge.health', {}),
                    ('route.remove', {}), ('route.preview.close', {}), ('route.undo', {}),
                ]:
                    with self.subTest(name=name, caller=caller, op=op), self.assertRaisesRegex(Refused, 'not granted'):
                        self.call(op, name, caller, **params)
        self.assertFalse(self.effects.mock_calls)
        self.assertEqual(list(self.root.iterdir()), [self.edge.registry])
        self.assertEqual(self.edge.registry.read_bytes(), EMPTY)
        self.preview()

    def test_reserved_name_cannot_adopt_an_existing_route(self):
        self.preview()
        self.grants[NAME] = dict(kind='reserved', owner=None)
        with self.assertRaisesRegex(Refused, 'route outside policy'):
            self.edge.load()

    def test_unmanaged_site_checksums_survive_every_transition(self):
        sites = [self.root / '10-first.conf', self.root / '20-second.conf']
        for index, path in enumerate(sites):
            path.write_bytes(f'server {{ server_name site{index}.example.com; }}\n'.encode())

        def fingerprints():
            return [(hashlib.sha256(path.read_bytes()).digest(), path.stat().st_ino,
                     path.stat().st_ctime_ns) for path in sites]

        original = fingerprints()
        self.effects.reload.side_effect = lambda: self.assertEqual(fingerprints(), original)
        self.preview()
        self.assertEqual(fingerprints(), original)
        self.call('route.remove')
        self.assertFalse(self.edge.conf.exists())
        self.assertEqual(fingerprints(), original)
        self.call('route.undo')
        restored = self.edge.conf.read_bytes()
        self.assertEqual(fingerprints(), original)
        self.effects.probe.side_effect = Refused('outside')
        with self.assertRaisesRegex(Refused, 'outside'):
            self.preview(target='20002')
        self.assertEqual(self.edge.conf.read_bytes(), restored)
        self.assertEqual(fingerprints(), original)
        self.effects.probe.side_effect = None
        self.now += 7200
        self.edge.expire()
        self.assertEqual(self.edge.load()['routes'], {})
        self.assertFalse(self.edge.conf.exists())
        self.assertEqual(fingerprints(), original)


class Policies(unittest.TestCase):
    def test_reservations_are_exact_and_ownerless(self):
        marker = dict(kind='reserved', owner=None)
        for key, value in [(ZONE, marker), (NAME, dict(marker, owner='team')),
                           (NAME, dict(marker, targets=[])), (NAME, dict(kind='reserved'))]:
            with self.subTest(key=key, value=value), self.assertRaises(Refused):
                validate_grants({key: value})

    def test_reject_nested_foreign_zones_in_both_orders(self):
        for nested in ('*.x.preview.example.com', '*.x.y.preview.example.com'):
            grants = {ZONE: zone(), nested: zone('other')}
            for policy in [grants, dict(reversed(grants.items()))]:
                with self.assertRaises(Refused):
                    validate_grants(policy)

    def test_exact_entry_cannot_fall_through_when_disabled(self):
        from gateway import lookup
        for marker in [None, {}, dict(owner='tools', disabled=True)]:
            self.assertIs(lookup({ZONE: zone(), NAME: marker}, NAME), marker)

    def test_invalid_zone_policies(self):
        for invalid in [dict(kind='site'), dict(ports=[20003, 20002]), dict(ports=[1, 20002]),
                        dict(host='other.example.com'), dict(reserved=['a.b']), dict(certificate='../private')]:
            with self.subTest(policy=invalid), self.assertRaises(ValueError):
                validate_grants({ZONE: zone(**invalid)})

    def test_observer_one_label_exact_override_and_confirmation(self):
        for private, ip in [(False, '192.0.2.3'), (True, str(observer.TAILNET[0][7]))]:
            policy = {ZONE: dict(private=private, addresses=[ip])}
            query = dict(hostname=NAME, private=private, expected='digest', health_path='/live')
            with patch('socket.create_connection') as connect, patch('http.client.HTTPResponse') as response:
                connect.return_value.__enter__.return_value.getpeername.return_value = (ip, 443)
                ctx = MagicMock()
                reply = response.return_value.__enter__.return_value
                reply.status = 200
                reply.getheader.return_value = 'digest'
                observer.probe(query, policy, ctx)
                self.assertIn(b'GET /live HTTP', ctx.wrap_socket.return_value.sendall.call_args.args[0])
                reply.status = 204
                observer.probe(dict(hostname=NAME, private=private, expected='digest', confirm=True), policy, ctx)
                for change in [dict(hostname='preview.example.com'), dict(hostname='b.' + NAME),
                               dict(hostname='outside.example.com'), dict(private=not private),
                               dict(health_path='/bad\r\nX: b'), dict(health_path='/..')]:
                    with self.subTest(change=change), self.assertRaises(Refused):
                        observer.probe(dict(query, **change), policy, ctx)
                policy[NAME] = dict(private=private, addresses=[ip], health_path='/exact')
                with self.assertRaises(Refused):
                    observer.probe(query, policy, ctx)
                observer.probe(dict(query, health_path='/exact'), policy, ctx)
                policy[NAME]['addresses'] = []
                with self.assertRaises(Refused):
                    observer.probe(dict(query, health_path='/exact'), policy, ctx)
