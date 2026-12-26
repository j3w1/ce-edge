import unittest
from unittest.mock import patch

import test_preview as fixture
from gateway import Refused, read_json, API
import rpc


class Authority(unittest.TestCase):
    setUp = fixture.Routes.setUp
    call = fixture.Routes.call
    publish = fixture.Routes.publish

    def test_even_first_claim_and_undo_require_grant(self):
        with self.assertRaises(Refused):
            self.publish(caller='tools')
        self.publish()
        for op in ('route.remove', 'route.undo', 'cert.sign', 'route.preview.close'):
            with self.assertRaises(Refused):
                self.call(op, caller='tools')
        self.call('route.remove')
        with self.assertRaises(Refused):
            self.call('route.undo', caller='tools')
        self.grants[fixture.WEB]['owner'] = 'tools'
        with self.assertRaises(Refused):
            self.call('route.undo', caller='tools')

    def test_site_needs_local_permit(self):
        params = dict(target='192.0.2.2:8080')
        result = self.call('route.site.set', fixture.SITE, check=True, **params)
        with self.assertRaises(Refused):
            self.call('route.site.set', fixture.SITE, **params)
        permit = self.base / 'approved.json'
        permit.write_text(result['approval'])
        self.call('route.site.set', fixture.SITE, **params)
        self.assertFalse(permit.exists())
        for op in ('route.remove', 'route.undo', 'route.preview.close'):
            with self.assertRaises(Refused):
                self.call(op, fixture.SITE)

    def test_closed_wire_and_no_shell(self):
        for bad in ('{"op":"x","op":"y"}', '{}{}', '{"a":NaN}'):
            with self.assertRaises(ValueError):
                read_json(bad)
        with self.assertRaises(Refused):
            self.edge.request('tools', dict(api_version=API, op='route.list', params={}, caller='team'))
        for params in ({'owner': 'team'}, {'approved': True}):
            with self.assertRaises(Refused):
                self.publish(**params)
        with self.assertRaises(Refused):
            self.call('dns.record.set')
        with patch.dict('os.environ', {'SSH_ORIGINAL_COMMAND':'id'}):
            with self.assertRaises(Refused):
                rpc.forced(['--caller', 'team'])

    def test_wrong_name_cannot_order_even_before_registration(self):
        for name, owner in [(fixture.CHAT, 'team'), (fixture.WEB, 'team'), ('bad.example.com', 'team')]:
            with self.assertRaises(Refused):
                self.call('cert.sign', name, owner, csr='request')
        self.effects.sign.assert_not_called()
        self.call('cert.sign', fixture.CHAT, 'tools', csr='request')
        self.effects.sign.assert_called_once_with(fixture.CHAT, 'request', False)

    def test_site_rollback_requires_new_approval(self):
        params = dict(target='192.0.2.2:8080')
        plan = self.call('route.site.set', fixture.SITE, check=True, **params)
        self.edge.permit.write_text(plan['approval'])
        self.effects.probe.side_effect = RuntimeError('site failed')
        with self.assertRaises(RuntimeError):
            self.call('route.site.set', fixture.SITE, **params)
        self.assertEqual(self.registry.read_bytes(), fixture.EMPTY)
        self.assertFalse(self.conf.exists())
        self.assertFalse(self.edge.permit.exists())

    def test_rpc_and_bounded_input(self):
        import io
        import json
        with patch.object(rpc, 'LOCK', self.base / 'lock'), patch.object(rpc, 'gateway', return_value=self.edge):
            request = dict(api_version=API, op='route.list', params={})

            def send(data):
                return rpc.exchange(['--caller', 'team'], io.BytesIO(data))

            self.assertTrue(send(json.dumps(request).encode())['ok'])
            for invalid in [b'{}', b'[]', b'x' * 32769, b'\xff',
                            json.dumps(dict(request, api_version='ce-edge/v2')).encode()]:
                self.assertFalse(send(invalid)['ok'])

    def test_reload_order(self):
        with patch.object(rpc, 'run') as run:
            rpc.Effects().reload()
        self.assertEqual([c.args[0] for c in run.call_args_list],
                         [['nginx', '-t'], ['systemctl', 'reload', 'nginx'],
                          ['systemctl', 'is-active', '--quiet', 'nginx']])

    def test_cli_port_resolution(self):
        import runpy
        from pathlib import Path
        client = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'ce-edge'))
        request = client['request'](['preview', 'open', fixture.WEB, '--to', '20001', '--check'])
        self.assertEqual(self.edge.request('team', request)['after']['target'], '192.0.2.1:20001')

    def test_invalid_request_never_triggers_recovery(self):
        import io
        self.edge.pending.write_text('{}')
        with patch.object(rpc, 'LOCK', self.base / 'lock'), patch.object(rpc, 'gateway', return_value=self.edge), \
                patch.object(self.edge, 'rollback') as rollback:
            self.assertFalse(rpc.exchange(['--caller', 'team'], io.BytesIO(b'{}'))['ok'])
            rollback.assert_not_called()

    def test_pinned_observer_and_health(self):
        self.publish()
        row = self.call('edge.health')['route']
        with patch.object(rpc, 'run', return_value=b'ok\n') as run:
            rpc.Effects().probe(None, row)
            args, data = run.call_args.args
            self.assertEqual(args[-1], 'observer')
            for flag in ['-oStrictHostKeyChecking=yes', '-oIdentitiesOnly=yes', '-oIdentityAgent=none',
                         '-oClearAllForwardings=yes', '-oForwardAgent=no', '-oControlPath=none']:
                self.assertIn(flag, args)
            self.assertEqual(read_json(data)['hostname'], fixture.WEB)
            run.return_value = b'ok\nextra'
            with self.assertRaises(Refused):
                rpc.Effects().probe(None, row)

    def test_list_distinguishes_last_verified_from_live_health(self):
        self.publish()
        self.now += 10
        result = self.edge.request('team', dict(api_version=API, op='route.list', params={}))
        self.assertEqual(result['last_verified'][fixture.WEB], self.now - 10)
        self.call('route.remove')
        result = self.edge.request('team', dict(api_version=API, op='route.list', params={}))
        self.assertEqual(result['last_verified'], {})

    def test_gateway_summary_with_no_hostname(self):
        import runpy
        from pathlib import Path
        request = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'ce-edge'))['request'](['health'])
        self.assertEqual(request['params'], {})
        self.publish()
        self.effects.summary.return_value = {'version': None}
        self.assertEqual(self.edge.request('tools', request), {'version': None})
        self.assertEqual(self.effects.summary.call_args.args[0], [fixture.WEB])
        with self.assertRaises(Refused):
            self.edge.request('stranger', request)
        self.edge.request('tools', dict(request, check=True))
        self.effects.summary.assert_called_once()

    def test_site_remove_and_undo_have_separate_spent_permits(self):
        def permit(op, **params):
            plan = self.call(op, fixture.SITE, check=True, **params)
            self.edge.permit.write_text(plan['approval'])

        target = dict(target='192.0.2.2:8080')
        permit('route.site.set', **target)
        self.call('route.site.set', fixture.SITE, **target)
        permit('route.undo')
        with self.assertRaisesRegex(Refused, 'approval required'):
            self.call('route.remove', fixture.SITE)
        permit('route.remove')
        self.call('route.remove', fixture.SITE)
        self.assertFalse(self.edge.permit.exists())
        permit('route.undo')
        self.effects.probe.side_effect = RuntimeError('outside failed')
        with self.assertRaisesRegex(RuntimeError, 'outside failed'):
            self.call('route.undo', fixture.SITE)
        self.assertFalse(self.edge.permit.exists())
        self.effects.probe.side_effect = None
        with self.assertRaisesRegex(Refused, 'approval required'):
            self.call('route.undo', fixture.SITE)
        permit('route.undo')
        self.call('route.undo', fixture.SITE)
        self.assertEqual(self.call('edge.health', fixture.SITE)['route']['kind'], 'site')

    def test_slow_headers_cannot_hold_gateway_lock(self):
        import signal
        import gateway
        lock = self.base / 'lock'
        def incomplete_headers():
            remaining, interval = signal.getitimer(signal.ITIMER_REAL)
            self.assertGreater(remaining, 0)
            self.assertLessEqual(remaining, 10)
            self.assertEqual(interval, 0)
            signal.raise_signal(signal.SIGALRM)

        with patch('http.client.HTTPConnection') as client:
            client.return_value.getresponse.side_effect = incomplete_headers
            self.effects.upstream.side_effect = rpc.Effects().upstream
            with self.assertRaisesRegex(Refused, 'upstream'), gateway.locked(lock):
                self.publish()
            self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0, 0))
            self.effects.upstream.side_effect = None
            with gateway.locked(lock):
                self.publish()

    def test_summary_check_only_creates_runtime_lock(self):
        import io
        import json
        lock = self.base / 'lock'
        query = dict(api_version=API, op='edge.health', params={}, check=True)
        with patch.object(rpc, 'LOCK', lock), patch.object(rpc, 'gateway', return_value=self.edge):
            result = rpc.exchange(['--caller', 'team'], io.BytesIO(json.dumps(query).encode()))
        self.assertTrue(result['ok'])
        self.assertIsNone(result['result']['nginx_running'])
        self.assertCountEqual(list(self.base.iterdir()), [lock, self.registry])
        self.assertEqual(self.registry.read_bytes(), fixture.EMPTY)
        self.assertEqual(lock.read_bytes(), b'')
        self.assertFalse(self.effects.mock_calls)
