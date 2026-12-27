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

    def test_gateway_self_probe_and_health(self):
        from unittest.mock import MagicMock
        from gateway import digest
        self.publish()
        row = self.call('edge.health')['route']
        ctx = MagicMock()
        live = rpc.Effects(context=ctx)
        with patch('socket.create_connection') as connect, patch('http.client.HTTPResponse') as response, \
                patch('time.sleep'):
            reply = response.return_value.__enter__.return_value
            reply.status = 200
            reply.getheader.return_value = digest(row)
            live.probe(None, row)
            connect.assert_called_once_with(('127.0.0.1', 443), timeout=5)
            ctx.wrap_socket.assert_called_once_with(connect.return_value.__enter__.return_value,
                                                    server_hostname=fixture.WEB)
            sent = ctx.wrap_socket.return_value.sendall.call_args.args[0]
            self.assertIn(b'GET /ready HTTP/1.1\r\nHost: web.example.com\r\n', sent)
            reply.getheader.assert_called_once_with('X-Gateway-Route')
            for status, header in [(200, 'wrong'), (302, digest(row))]:
                reply.status, reply.getheader.return_value = status, header
                with self.assertRaisesRegex(Refused, 'gateway test failed'):
                    live.probe(None, row)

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


class Client(unittest.TestCase):
    setUp = fixture.Routes.setUp
    call = fixture.Routes.call
    publish = fixture.Routes.publish
    preview = ['preview', 'open', fixture.WEB, '--to', '20000']

    def run_client(self, argv, *replies):
        import json
        import runpy
        import subprocess
        client = runpy.run_path('ce-edge')
        results = [subprocess.CompletedProcess([], 0, stdout=reply if isinstance(reply, bytes)
                                               else json.dumps(reply).encode()) for reply in replies]
        with patch('subprocess.run', side_effect=results) as ssh:
            result = client['run'](argv)
        self.assertEqual(ssh.call_count, len(replies))
        return result

    def success(self, result):
        return dict(api_version=API, ok=True, result=result)

    def test_site_undo_plan_preserves_approval(self):
        params = dict(target='192.0.2.2:8080')
        plan = self.call('route.site.set', fixture.SITE, check=True, **params)
        self.edge.permit.write_text(plan['approval'])
        self.call('route.site.set', fixture.SITE, **params)
        undo = self.call('route.undo', fixture.SITE, check=True)
        reply = self.run_client(['undo', fixture.SITE, '--check'], self.success(undo))
        self.assertEqual(reply, self.success(undo))
        self.edge.permit.write_bytes(reply['result']['approval'].encode())
        self.call('route.undo', fixture.SITE)
        self.assertNotIn(fixture.SITE, self.edge.load()['routes'])

    @patch('http.client.HTTPSConnection')
    def test_private_set_rejects_public_peer_before_get(self, https):
        target = '/run/tools/web.sock'
        result = self.call('route.private.set', fixture.CHAT, 'tools', target=target)
        listed = self.edge.request('tools', dict(api_version=API, op='route.list', params={}))
        undo = self.call('route.undo', fixture.CHAT, 'tools')
        https.return_value.sock.getpeername.return_value = ('192.0.2.1', 443)
        https.return_value.getresponse.return_value.status = 200
        reply = self.run_client(['name', 'add', fixture.CHAT, '--to', target],
                                self.success(result), self.success(listed), self.success(undo))
        https.return_value.request.assert_not_called()
        self.assertFalse(reply['ok'])
        self.assertEqual(reply['undo'], self.success(undo))

    def test_private_set_and_restore_cannot_duplicate_unmanaged_name(self):
        from gateway import encode
        doors = self.base / 'door.d'
        doors.mkdir()
        self.edge.doors = doors
        target = '/run/tools/web.sock'
        self.call('route.private.set', fixture.CHAT, 'tools', target=target)
        self.call('route.remove', fixture.CHAT, 'tools')
        for name, socket in [(fixture.CHAT, target), ('second.example.com', '/run/second/web.sock')]:
            (doors / (name + '.json')).write_bytes(encode(dict(name=name, certificate=name, socket=socket)))
        original = {p: p.read_bytes() for p in doors.iterdir()}
        registry = self.registry.read_bytes()
        self.effects.reset_mock()
        for op, params in [('route.private.set', dict(target=target)), ('route.undo', {})]:
            with self.subTest(op=op), self.assertRaisesRegex(Refused, 'door drift'):
                self.call(op, fixture.CHAT, 'tools', **params)
        self.assertEqual(original, {p: p.read_bytes() for p in doors.iterdir()})
        self.assertEqual(registry, self.registry.read_bytes())
        self.assertFalse(self.effects.mock_calls)

    def test_private_rollback_refuses_duplicate_door_and_can_retry(self):
        from gateway import encode

        doors = self.base / 'door.d'
        doors.mkdir()
        self.edge.doors = doors
        name = fixture.CHAT
        managed = self.edge.door_path(name)
        self.call('route.private.set', name, 'tools', target='/run/tools/web.sock')
        previous = self.registry.read_bytes(), managed.read_bytes()
        with patch.object(self.edge, 'rollback', side_effect=RuntimeError('interrupted')), \
                patch.object(self.effects, 'reload', side_effect=RuntimeError('interrupted')):
            with self.assertRaisesRegex(Refused, 'rollback pending'):
                self.call('route.remove', name, 'tools')
        conflict = doors / 'manual.json'
        manual = encode(dict(name=name, certificate=name, socket='/run/manual/web.sock'))
        conflict.write_bytes(manual)
        pending = self.edge.pending.read_bytes()
        interrupted_registry = self.registry.read_bytes()
        self.effects.reload.reset_mock()

        with self.assertRaisesRegex(Refused, 'door drift'):
            self.edge.rollback()
        self.assertEqual(self.edge.pending.read_bytes(), pending)
        self.assertEqual(self.registry.read_bytes(), interrupted_registry)
        self.assertEqual(conflict.read_bytes(), manual)
        self.assertFalse(managed.exists())
        self.effects.reload.assert_not_called()

        conflict.unlink()
        self.edge.rollback()
        self.assertEqual((self.registry.read_bytes(), managed.read_bytes()), previous)
        self.assertFalse(self.edge.pending.exists())

    @patch('http.client.HTTPSConnection')
    def test_partial_replies_do_not_confirm_set_or_undo(self, https):
        result = self.publish()
        for missing in ['expires_at', 'visibility']:
            row = dict(result['after'])
            del row[missing]
            with self.subTest(missing=missing), self.assertRaises(KeyError):
                self.run_client(self.preview, self.success(dict(result, after=row)))
        https.assert_not_called()
        partial = self.run_client(['undo', fixture.WEB], self.success(dict(changed=fixture.WEB)))
        self.assertFalse(partial['ok'])

    @patch('http.client.HTTPSConnection')
    def test_real_health_path_and_public_digest(self, https):
        from gateway import digest
        result = self.publish()
        reply = https.return_value.getresponse.return_value
        reply.status = 200
        reply.getheader.return_value = digest(result['after'])
        self.assertEqual(self.run_client(self.preview, self.success(result)), self.success(result))
        https.return_value.request.assert_called_once_with('GET', '/ready')
        reply.getheader.return_value = 'stale'
        listed = self.edge.request('team', dict(api_version=API, op='route.list', params={}))
        refused = dict(api_version=API, ok=False, error='busy')
        failure = self.run_client(self.preview, self.success(result), self.success(listed), refused)
        self.assertFalse(failure['ok'])
        self.assertEqual(failure['undo'], refused)

    @patch('http.client.HTTPSConnection')
    def test_private_client_check_and_no_undo_on_unclear_set(self, https):
        target = '/run/tools/web.sock'
        argv = ['name', 'add', fixture.CHAT, '--to', target]
        result = self.call('route.private.set', fixture.CHAT, 'tools', target=target)
        for unclear in [b'{', b'{"ok":false,"ok":true,"api_version":"ce-edge/v1"}',
                        dict(api_version=API, ok=False, error='busy')]:
            self.assertFalse(self.run_client(argv, unclear)['ok'])
        for bad in [dict(result, changed=fixture.WEB), dict(result, tested=[]),
                    dict(result, after=dict(result['after'], target='/run/wrong/web.sock'))]:
            with self.assertRaises(ValueError):
                self.run_client(argv, self.success(bad))
        for other in [argv + ['--check'], ['remove', fixture.CHAT], ['preview', 'close', fixture.WEB],
                      ['undo', fixture.CHAT]]:
            self.run_client(other, self.success(result))
        https.assert_not_called()
        https.return_value.sock.getpeername.return_value = ('100.64.0.2', 443)
        https.return_value.getresponse.return_value.status = 204
        self.assertTrue(self.run_client(argv, self.success(result))['ok'])
        https.assert_called_once_with(fixture.CHAT, timeout=5)
        https.return_value.request.assert_called_once_with('GET', '/ready')

    @patch('http.client.HTTPSConnection')
    def test_incomplete_private_set_reply_is_unclear(self, https):
        import io
        import json
        import runpy
        import subprocess

        target = '/run/tools/web.sock'
        argv = ['ce-edge', 'name', 'add', fixture.CHAT, '--to', target]
        result = self.call('route.private.set', fixture.CHAT, 'tools', target=target)
        https.return_value.sock.getpeername.return_value = ('100.64.0.2', 443)
        https.return_value.getresponse.return_value.status = 204
        for missing in ('owner', 'certificate', 'dns'):
            row = dict(result['after'])
            del row[missing]
            raw = json.dumps(self.success(dict(result, after=row))).encode()
            with self.subTest(missing=missing), patch('sys.argv', argv), \
                    patch('sys.stdout', new_callable=io.StringIO) as stdout, \
                    patch('subprocess.run', return_value=subprocess.CompletedProcess([], 0, raw)) as ssh:
                with self.assertRaises(SystemExit) as exit_status:
                    runpy.run_path('ce-edge', run_name='__main__')
                self.assertEqual(exit_status.exception.code, 1)
                self.assertEqual(json.loads(stdout.getvalue()),
                                 dict(api_version=API, ok=False, error='unclear reply'))
                ssh.assert_called_once()
        https.assert_not_called()

    @patch('http.client.HTTPSConnection')
    def test_client_never_undoes_a_replacement_or_uncertain_readback(self, https):
        https.return_value.request.side_effect = TimeoutError
        published = self.success(self.publish())
        self.now += 1
        self.publish()
        listed = self.edge.request('team', dict(api_version=API, op='route.list', params={}))
        for reply in [self.success(listed), self.success(dict(routes=[], last_verified={})), b'',
                      dict(api_version=API, ok=False, error='busy')]:
            failure = self.run_client(self.preview, published, reply)
            self.assertFalse(failure['ok'])
            self.assertIsNone(failure['undo'])
