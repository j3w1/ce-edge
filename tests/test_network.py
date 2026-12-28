import socket
import ssl
import rpc
import unittest

import door
from gateway import Refused, hostname
from certificates import validate_request


class Network(unittest.TestCase):
    def test_names(self):
        for bad in ('*.example.com', 'a.example.com.', 'bad\n', 'a..com', '-x.com', 'a;return.com'):
            with self.assertRaises(Refused):
                hostname(bad)

    def test_private_source_and_authority(self):
        source = str(door.TAILNET[0][8])
        peer = door.Proxy(socket.AF_INET, source, '192.0.2.2', 50000, 443)
        self.assertEqual(door.parse_proxy_header(peer.header('wrong.example.com')), peer)
        self.assertTrue(peer.header('a.example.com').endswith(b'a.example.com'))
        with self.assertRaises(door.Refused):
            door.parse_proxy_header(door.Proxy(socket.AF_INET, '192.0.2.3', source, 50000, 443).header())
        with self.assertRaises(door.Refused):
            door.peer_uid(('127.0.0.1', 3000), ('127.0.0.1', 443), lambda _: b'')

    def test_reject_non_csr(self):
        with self.assertRaises(Refused):
            validate_request('a.example.com', 'not a request')

    def test_lock_contention(self):
        import tempfile
        from pathlib import Path
        from gateway import locked
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / 'lock'
            with locked(path), self.assertRaises(BlockingIOError), locked(path):
                self.fail('second writer admitted')

    def test_expiry_skips_only_a_busy_route_lock(self):
        import runpy
        import sys
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        import gateway

        with tempfile.TemporaryDirectory() as work, \
                patch.object(gateway, 'LOCK', Path(work) / 'lock'), \
                patch.object(sys, 'path', sys.path.copy()), \
                patch.object(rpc, 'gateway') as open_edge:
            with gateway.locked(gateway.LOCK):
                runpy.run_module('expire', run_name='__main__')
                open_edge.assert_not_called()

            edge = open_edge.return_value
            edge.pending.exists.return_value = True
            runpy.run_module('expire', run_name='__main__')
            edge.rollback.assert_called_once_with()
            edge.expire.assert_called_once_with()

            edge.expire.side_effect = BlockingIOError('expiry failed')
            with self.assertRaisesRegex(BlockingIOError, 'expiry failed'):
                runpy.run_module('expire', run_name='__main__')
            with patch.object(gateway.fcntl, 'flock', side_effect=PermissionError):
                with self.assertRaises(PermissionError):
                    runpy.run_module('expire', run_name='__main__')

    def test_tls_settings_and_resolvers(self):
        from unittest.mock import patch
        from gateway import encode
        import certificates
        cfg = dict(email='user@example.com', resolvers=['192.0.2.1:53'])
        with patch.object(certificates, 'read', return_value=encode(cfg)):
            self.assertEqual(certificates.settings(), cfg)
        for invalid in [{}, dict(cfg, extra=True), dict(cfg, resolvers=[]),
                        dict(cfg, resolvers=['192.0.2.1:80']), dict(cfg, email='bad')]:
            with patch.object(certificates, 'read', return_value=encode(invalid)), self.assertRaises(ValueError):
                certificates.settings()

    def test_firewall(self):
        from pathlib import Path
        text = (Path(__file__).resolve().parents[1] / 'gateway.nft').read_text()
        self.assertIn('table inet ce_edge', text)
        self.assertIn('hook forward priority 10; policy drop;', text)
        self.assertIn('hook input priority 10; policy drop;', text)
        self.assertEqual([s.strip() for s in text.splitlines() if 'tcp dport' in s],
                         ['iifname "tailscale0" tcp dport 22 accept', 'tcp dport {80,443} accept'])
        self.assertNotIn('flush ruleset', text)

    def test_door_names_are_unique(self):
        from pathlib import Path
        from unittest.mock import patch
        import tempfile
        from gateway import encode
        with tempfile.TemporaryDirectory() as work, patch.object(door, 'check_chain'), patch.object(door, 'context'):
            folder = Path(work)
            for first in ('a', 'b'):
                name = first + '.example.com'
                (folder / (first + '.json')).write_bytes(encode(dict(
                    name=name, certificate=name, socket='/run/' + first + '/web.sock')))
            routes = door.routes(folder, folder)
            self.assertEqual(routes['a.example.com'][1], '/run/a/web.sock')
            self.assertEqual(routes['b.example.com'][1], '/run/b/web.sock')
            (folder / 'duplicate.json').write_bytes((folder / 'a.json').read_bytes())
            with self.assertRaises(door.Refused):
                door.routes(folder, folder)

    def test_untrusted_peer_closed_before_read(self):
        import asyncio
        from unittest.mock import Mock, patch
        server = door.Terminator(lookup=lambda *_: 1000)
        sock = Mock()
        try:
            with patch.object(door, 'read_proxy_header') as read_header:
                asyncio.run(server.connection(sock))
                read_header.assert_not_called()
                sock.close.assert_called_once()
        finally:
            server.lookup_pool.shutdown()

    def test_no_success_for_stale_or_unchecked_certificate(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        import certificates
        with tempfile.TemporaryDirectory() as work, patch.object(certificates, 'STATE', Path(work)), \
                patch.object(certificates, 'tls_lock', return_value=Path(work) / 'lock'), \
                patch.object(certificates, 'settings'), patch.object(certificates, 'validate_request', return_value=b'csr'), \
                patch.object(certificates, 'order') as order:
            def issue(store, *_):
                path = store / 'certificates'
                path.mkdir(exist_ok=True)
                (path / (store.name + '.crt')).write_bytes(b'chain')

            order.side_effect = issue
            with patch.object(certificates, 'check_issued') as check:
                self.assertEqual(certificates.sign('a.example.com', 'csr', False)['chain'], 'chain')
                check.assert_called_once()
                with self.assertRaisesRegex(Refused, 'fresh'):
                    certificates.sign('a.example.com', 'csr', False)
                check.side_effect = Refused('mismatch')
                with self.assertRaisesRegex(Refused, 'mismatch'):
                    certificates.sign('b.example.com', 'csr', False)

    def test_unknown_sni_alert_flushes(self):
        import asyncio
        import ssl
        from unittest.mock import AsyncMock

        async def handshake():
            tls = door.TLS(None, {})
            tls.flush = AsyncMock()
            outgoing = ssl.MemoryBIO()
            client = ssl.create_default_context().wrap_bio(ssl.MemoryBIO(), outgoing,
                                                           server_hostname='unknown.example.com')
            with self.assertRaises(ssl.SSLWantReadError):
                client.do_handshake()
            tls.incoming.write(outgoing.read())
            with self.assertRaises(ssl.SSLError):
                await tls.handshake()
            tls.flush.assert_awaited_once()

        asyncio.run(handshake())

    def test_resolver_refusals_precede_credentials(self):
        from unittest.mock import patch, Mock
        import certificates
        import subprocess
        cfg = dict(email='user@example.com', resolvers=['192.0.2.1:53'])
        for reply in [b'status: REFUSED, ANSWER: 1', b'status: NXDOMAIN, ANSWER: 0',
                      b'status: NOERROR, ANSWER: 0', subprocess.TimeoutExpired('dig', 5), OSError()]:
            result = Mock(stdout=reply) if isinstance(reply, bytes) else reply
            with patch('subprocess.run', side_effect=[Mock(stdout=b'lego version v5.0'), result]), \
                    patch.object(certificates, 'credentials') as creds, \
                    self.assertRaises((Refused, OSError, subprocess.TimeoutExpired)):
                certificates.order(None, None, cfg, None)
            creds.assert_not_called()

    def test_order_uses_only_selected_resolvers_and_stops_on_timeout(self):
        from pathlib import Path
        from unittest.mock import patch, Mock
        import certificates
        import subprocess
        import tempfile
        cfg = dict(email='user@example.com', resolvers=['192.0.2.1:53'])
        with tempfile.TemporaryDirectory() as work, patch('subprocess.run', side_effect=[
                Mock(stdout=b'lego version v5.0'), Mock(stdout=b'status: NOERROR, ANSWER: 1')]), \
                patch.object(certificates, 'credentials', return_value={}), \
                patch('subprocess.Popen') as start, patch('os.killpg') as stop:
            child = start.return_value.__enter__.return_value
            child.wait.side_effect = [subprocess.TimeoutExpired('lego', 30), 1]
            child.poll.return_value = None
            with self.assertRaises(subprocess.TimeoutExpired):
                certificates.order(Path(work), Path(work) / 'request.csr', cfg, 3)
            stop.assert_called_once()
            self.assertEqual(start.call_args.kwargs['env']['LEGO_DNS_RESOLVERS'], '192.0.2.1:53')

    def test_probe_rejects_timeout_and_non_unrecognized_tls_error(self):
        from unittest.mock import patch, MagicMock
        query = dict(hostname='a.example.com', expected=None, health_path='/ready')
        ctx = MagicMock()
        failure = ssl.SSLError()
        failure.reason = 'CERTIFICATE_VERIFY_FAILED'
        with patch('socket.create_connection') as connect, patch('time.sleep'):
            ctx.wrap_socket.side_effect = failure
            with self.assertRaisesRegex(Refused, 'gateway test failed'):
                rpc.Effects(context=ctx).observe(query)
            connect.side_effect = TimeoutError
            with self.assertRaisesRegex(Refused, 'gateway test failed'):
                rpc.Effects(context=ctx).observe(query)

    def test_gateway_probe_connects_to_local_listener_only(self):
        from unittest.mock import MagicMock, patch
        name = 'a.example.com'
        alert = ssl.SSLError()
        alert.reason = 'TLSV1_UNRECOGNIZED_NAME'
        for expected in ['abc', None]:
            ctx = MagicMock()
            with patch('socket.create_connection') as connect, patch('http.client.HTTPResponse') as response:
                reply = response.return_value.__enter__.return_value
                reply.status, reply.getheader.return_value = 200, 'abc'
                if expected is None:
                    ctx.wrap_socket.side_effect = alert
                rpc.Effects(context=ctx).observe(dict(hostname=name, expected=expected, health_path='/'))
                connect.assert_called_once_with(('127.0.0.1', 443), timeout=5)
                ctx.wrap_socket.assert_called_once_with(connect.return_value.__enter__.return_value,
                                                       server_hostname=name)

    def test_private_reload_retries_failed_host_without_stamp_change(self):
        import asyncio
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from gateway import encode

        async def scenario(folder):
            def add(label):
                name = label + '.example.com'
                (folder / (label + '.json')).write_bytes(encode(dict(
                    name=name, certificate=name, socket='/run/' + label + '/web.sock')))
            add('a')
            server = door.Terminator(load=lambda: door.routes(folder, folder))
            server.stamp = lambda: tuple(sorted(folder.glob('*.json')))
            self.addCleanup(server.lookup_pool.shutdown)
            with patch.object(door, 'check_chain', side_effect=[None, Refused('timeout'), None, None, None]), \
                    patch.object(door, 'context'):
                self.assertTrue((await server.current())['a.example.com'])
                add('b')
                partial = await server.current()
                self.assertTrue(partial['b.example.com'])
                self.assertIsNone(partial['a.example.com'])
                self.assertIsNone((await server.current())['a.example.com'])
                server.retry_at = 0
                self.assertTrue((await server.current())['a.example.com'])

        with tempfile.TemporaryDirectory() as work:
            asyncio.run(scenario(Path(work)))

    def test_writer_inherits_tls_lock_after_parent_closes(self):
        from pathlib import Path
        from unittest.mock import patch, Mock
        import tempfile
        import subprocess
        import sys
        import certificates
        import gateway

        real_start = subprocess.Popen
        children = []
        def launch(*args, **kwargs):
            child = real_start([sys.executable, '-I', '-c', 'import sys; sys.stdin.read(1)'],
                               stdin=subprocess.PIPE, pass_fds=kwargs.get('pass_fds', ()))
            children.append(child)
            return MockContext()

        class MockContext:
            def __enter__(self):
                return Mock(wait=Mock(return_value=0))
            def __exit__(self, *args):
                pass

        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            lock = root / 'tls.lock'
            try:
                with patch.object(certificates, 'tls_lock', return_value=lock), patch.object(certificates, 'STATE', root), \
                        patch.object(certificates, 'settings', return_value={'email':'user@example.com','resolvers':['192.0.2.1:53']}), \
                        patch.object(certificates, 'validate_request', return_value=b'csr'), \
                        patch.object(certificates, 'credentials', return_value={}), \
                        patch('subprocess.run', side_effect=[Mock(stdout=b'lego version v5.0'), Mock(stdout=b'status: NOERROR, ANSWER: 1')]), \
                        patch('subprocess.Popen', side_effect=launch), self.assertRaisesRegex(Refused, 'no fresh'):
                    certificates.sign('a.example.com', 'csr', False)
                with self.assertRaises(BlockingIOError), gateway.locked(lock):
                    self.fail('writer lost its lock')
            finally:
                for child in children:
                    child.communicate(b'x', timeout=3)
            with gateway.locked(lock):
                self.assertEqual(children[0].returncode, 0)

    def test_rollback_proof_is_bound_to_saved_digest(self):
        from unittest.mock import patch, MagicMock
        query = dict(hostname='a.example.com', private=False, confirm=True, expected='restored')
        ctx = MagicMock()
        with patch('socket.create_connection'), patch('http.client.HTTPResponse') as response, patch('time.sleep'):
            reply = response.return_value.__enter__.return_value
            reply.status = 204
            reply.getheader.return_value = 'stale'
            with self.assertRaises(Refused):
                rpc.Effects(context=ctx).observe(query)
            reply.getheader.return_value = 'restored'
            rpc.Effects(context=ctx).observe(query)
            self.assertIn(b'GET /.well-known/gateway-configuration ', ctx.wrap_socket.return_value.sendall.call_args.args[0])

    def test_path_settings_validation(self):
        import json
        from pathlib import Path
        import tempfile
        import gateway

        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            paths = root / 'paths.json'

            with self.assertRaisesRegex(Refused, r'/etc/ce-edge/paths\.json.*tls_lock'):
                gateway.load_paths(config=root)

            paths.write_text(json.dumps({'tls_lock': '/run/example-tls.lock'}))
            paths.chmod(0o644)
            self.assertEqual(gateway.load_paths(config=root),
                             dict(tls_lock=Path('/run/example-tls.lock'),
                                  wildcard_certificate=None, renewal_timer=None))

            full = {'tls_lock': '/run/ce-edge/tls.lock',
                    'wildcard_certificate': '/etc/ce-edge/certs/wildcard.example.com/fullchain.pem',
                    'renewal_timer': 'tls-renew@site.timer'}
            paths.write_text(json.dumps(full))
            self.assertEqual(gateway.load_paths(config=root),
                             dict(tls_lock=Path('/run/ce-edge/tls.lock'),
                                  wildcard_certificate=Path('/etc/ce-edge/certs/wildcard.example.com/fullchain.pem'),
                                  renewal_timer='tls-renew@site.timer'))

            paths.write_text(json.dumps({'tls_lock': '/run/example.lock',
                                         'wildcard_certificate': '/etc/ssl/wildcard.crt',
                                         'renewal_timer': None}))
            self.assertEqual(gateway.load_paths(config=root),
                             dict(tls_lock=Path('/run/example.lock'),
                                  wildcard_certificate=Path('/etc/ssl/wildcard.crt'),
                                  renewal_timer=None))

            bad_raw = [b'{', b'[]', b'{"tls_lock":"/run/a.lock","tls_lock":"/run/b.lock"}']
            for raw in bad_raw:
                paths.write_bytes(raw)
                with self.subTest(raw=raw), self.assertRaisesRegex(Refused, r'/etc/ce-edge/paths\.json.*tls_lock'):
                    gateway.load_paths(config=root)

            bad_docs = [
                ({}, 'tls_lock'),
                ({'tls_lock': None}, 'tls_lock'),
                ({'tls_lock': '/run/a.lock', 'extra': 'x'}, 'unknown key'),
                ({'tls_lock': ''}, 'tls_lock'),
                ({'tls_lock': 123}, 'tls_lock'),
                ({'tls_lock': 'relative.lock'}, 'tls_lock'),
                ({'tls_lock': '/tmp/a.lock'}, 'tls_lock'),
                ({'tls_lock': '/var/run/a.lock'}, 'tls_lock'),
                ({'tls_lock': '/run/a'}, 'tls_lock'),
                ({'tls_lock': '/run/.lock'}, 'tls_lock'),
                ({'tls_lock': '/run/../tmp/a.lock'}, 'tls_lock'),
                ({'tls_lock': '/run/./a.lock'}, 'tls_lock'),
                ({'tls_lock': '/run//a.lock'}, 'tls_lock'),
                ({'tls_lock': '/run/a.lock/'}, 'tls_lock'),
                ({'tls_lock': '/run/a.lock\n'}, 'tls_lock'),
                ({'tls_lock': '/run/a..b.lock'}, 'tls_lock'),
                ({'tls_lock': '/run/' + 'a' * 250 + '.lock'}, 'tls_lock'),
                ({'tls_lock': '/run/a.lock', 'wildcard_certificate': ''}, 'wildcard_certificate'),
                ({'tls_lock': '/run/a.lock', 'wildcard_certificate': 'certs/fullchain.pem'}, 'wildcard_certificate'),
                ({'tls_lock': '/run/a.lock', 'wildcard_certificate': '/fullchain.pem'}, 'wildcard_certificate'),
                ({'tls_lock': '/run/a.lock', 'wildcard_certificate': '/etc/../shadow.pem'}, 'wildcard_certificate'),
                ({'tls_lock': '/run/a.lock', 'wildcard_certificate': '/etc/ce-edge/certs/file.txt'}, 'wildcard_certificate'),
                ({'tls_lock': '/run/a.lock', 'wildcard_certificate': '/etc/ce-edge/certs/.hidden.pem'}, 'wildcard_certificate'),
                ({'tls_lock': '/run/a.lock', 'wildcard_certificate': '/etc/ce-edge/certs/-bad.pem'}, 'wildcard_certificate'),
                ({'tls_lock': '/run/a.lock', 'wildcard_certificate': '/etc/ce-edge/certs/a.pem\n'}, 'wildcard_certificate'),
                ({'tls_lock': '/run/a.lock', 'renewal_timer': ''}, 'renewal_timer'),
                ({'tls_lock': '/run/a.lock', 'renewal_timer': 123}, 'renewal_timer'),
                ({'tls_lock': '/run/a.lock', 'renewal_timer': 'example-tls'}, 'renewal_timer'),
                ({'tls_lock': '/run/a.lock', 'renewal_timer': 'example-tls.service'}, 'renewal_timer'),
                ({'tls_lock': '/run/a.lock', 'renewal_timer': '.timer'}, 'renewal_timer'),
                ({'tls_lock': '/run/a.lock', 'renewal_timer': '-p.timer'}, 'renewal_timer'),
                ({'tls_lock': '/run/a.lock', 'renewal_timer': 'a..b.timer'}, 'renewal_timer'),
                ({'tls_lock': '/run/a.lock', 'renewal_timer': 'a@.timer'}, 'renewal_timer'),
                ({'tls_lock': '/run/a.lock', 'renewal_timer': 'a@b@c.timer'}, 'renewal_timer'),
                ({'tls_lock': '/run/a.lock', 'renewal_timer': 'a/b.timer'}, 'renewal_timer'),
                ({'tls_lock': '/run/a.lock', 'renewal_timer': 'a b.timer'}, 'renewal_timer'),
                ({'tls_lock': '/run/a.lock', 'renewal_timer': 'a.timer\n'}, 'renewal_timer'),
                ({'tls_lock': '/run/a.lock', 'renewal_timer': 'a' * 123 + '.timer'}, 'renewal_timer'),
            ]
            for doc, expected in bad_docs:
                paths.write_text(json.dumps(doc))
                with self.subTest(doc=doc), self.assertRaisesRegex(Refused, rf'/etc/ce-edge/paths\.json.*{expected}'):
                    gateway.load_paths(config=root)

            paths.write_text(json.dumps({'tls_lock': '/run/a.lock'}))
            paths.chmod(0o664)
            with self.assertRaisesRegex(Refused, r'/etc/ce-edge/paths\.json.*tls_lock'):
                gateway.load_paths(config=root)

            target = root / 'real.json'
            target.write_text(json.dumps({'tls_lock': '/run/a.lock'}))
            paths.unlink()
            paths.symlink_to(target)
            with self.assertRaisesRegex(Refused, r'/etc/ce-edge/paths\.json.*tls_lock'):
                gateway.load_paths(config=root)

    def test_cert_sign_requires_tls_lock_and_uses_configured_path(self):
        import contextlib
        import json
        from pathlib import Path
        import tempfile
        from unittest.mock import patch
        import certificates

        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            with patch.object(certificates, 'CONFIG', root), patch.object(certificates, 'STATE', root), \
                    patch.object(certificates, 'validate_request', return_value=b'csr'), \
                    patch.object(certificates, 'locked') as lock_call, \
                    patch.object(certificates, 'order') as order_call:
                for check in (True, False):
                    with self.subTest(missing_check=check), \
                            self.assertRaisesRegex(Refused, r'/etc/ce-edge/paths\.json.*tls_lock'):
                        certificates.sign('a.example.com', 'csr', check)
                (root / 'paths.json').write_text(json.dumps({'tls_lock': '/tmp/bad.lock'}))
                (root / 'paths.json').chmod(0o644)
                with self.assertRaisesRegex(Refused, r'/etc/ce-edge/paths\.json.*tls_lock'):
                    certificates.sign('a.example.com', 'csr', False)
                lock_call.assert_not_called()
                order_call.assert_not_called()

                (root / 'paths.json').write_text(json.dumps({'tls_lock': '/run/custom-tls.lock'}))
                self.assertEqual(certificates.sign('a.example.com', 'csr', True),
                                 {'checked': 'a.example.com', 'ordered': False})
                lock_call.assert_not_called()

                seen_locks = []

                @contextlib.contextmanager
                def fake_lock(path):
                    seen_locks.append(path)
                    yield 3

                def issue(store, *_):
                    folder = store / 'certificates'
                    folder.mkdir(exist_ok=True)
                    (folder / (store.name + '.crt')).write_bytes(b'chain')

                lock_call.side_effect = fake_lock
                order_call.side_effect = issue
                with patch.object(certificates, 'settings', return_value={'email': 'user@example.com', 'resolvers': ['192.0.2.1:53']}), \
                        patch.object(certificates, 'check_issued'):
                    self.assertEqual(certificates.sign('a.example.com', 'csr', False)['chain'], 'chain')
                self.assertEqual(seen_locks, [Path('/run/custom-tls.lock')])

    def test_no_fixed_legacy_paths_in_code_or_readme(self):
        from pathlib import Path
        root = Path(__file__).resolve().parents[1]
        legacy = 'ce-' + 'dev'
        checked = [
            'README.md', 'CONTRACT.md', 'gateway.py', 'certificates.py', 'health.py',
            'rpc.py', 'expire.py', 'door.py', 'ce-edge', 'ce-edge-rpc', 'forced',
            *(str(p.relative_to(root)) for p in sorted((root / 'scripts').glob('*.py'))),
        ]
        for name in checked:
            self.assertNotIn(legacy, (root / name).read_text(), name)

    def test_neutral_route_lock_name(self):
        from pathlib import Path
        import gateway
        import wildcard

        self.assertEqual(gateway.LOCK, Path('/run/ce-edge.lock'))
        self.assertEqual(rpc.LOCK, Path('/run/ce-edge.lock'))
        self.assertEqual(wildcard.LOCK, Path('/run/ce-edge.lock'))
        root = Path(__file__).resolve().parents[1]
        old_name = 'ce-preview-edge'
        checked = [
            'README.md', 'CONTRACT.md', 'certificates.py', 'health.py',
            'rpc.py', 'expire.py', 'door.py', 'wildcard.py',
            'ce-edge', 'ce-edge-rpc', 'ce-edge-wildcard', 'forced',
        ]
        for name in checked:
            self.assertNotIn(old_name, (root / name).read_text(), name)

    def test_tls_lock_rejects_route_locks(self):
        import json
        from pathlib import Path
        import tempfile
        from unittest.mock import patch
        import certificates
        import gateway
        import wildcard

        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            for colliding in ('/run/ce-edge.lock', '/run/ce-preview-edge.lock'):
                with self.subTest(tls_lock=colliding):
                    paths = root / 'paths.json'
                    paths.write_text(json.dumps({'tls_lock': colliding}))
                    paths.chmod(0o644)
                    with self.assertRaisesRegex(Refused, r'/etc/ce-edge/paths\.json.*tls_lock'):
                        gateway.load_paths(config=root)
                    with self.assertRaisesRegex(Refused, r'/etc/ce-edge/paths\.json.*tls_lock'):
                        wildcard.tls_lock_path(config=root)
                    with patch.object(certificates, 'CONFIG', root), \
                            patch.object(certificates, 'validate_request', return_value=b'csr'), \
                            patch.object(certificates, 'locked') as lock_call, \
                            patch.object(certificates, 'order') as order_call:
                        for check in (True, False):
                            with self.assertRaisesRegex(Refused, r'/etc/ce-edge/paths\.json.*tls_lock'):
                                certificates.sign('a.example.com', 'csr', check)
                        lock_call.assert_not_called()
                        order_call.assert_not_called()

    def test_package_expire_locks_installed_legacy_lock(self):
        from pathlib import Path
        import tempfile
        from unittest.mock import patch
        import expire
        import gateway

        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            new_lock = root / 'ce-edge.lock'
            old_lock = root / 'ce-preview-edge.lock'
            installed_gw = root / 'installed-gateway.py'
            installed_gw.write_text(f"LOCK = Path('{old_lock}')\n")
            installed_gw.chmod(0o644)

            # installed_lock() ignores non-/run paths unless matching; test direct parsing with real /run paths first.
            real_old = root / 'real-old-gw.py'
            real_old.write_text("LOCK = Path('/run/ce-preview-edge.lock')\n")
            real_old.chmod(0o644)
            self.assertEqual(expire.installed_lock(real_old), Path('/run/ce-preview-edge.lock'))

            real_new = root / 'real-new-gw.py'
            real_new.write_text("LOCK = Path('/run/ce-edge.lock')\n")
            real_new.chmod(0o644)
            self.assertIsNone(expire.installed_lock(real_new))
            self.assertIsNone(expire.installed_lock(root / 'missing-gw.py'))

            with patch.object(expire, 'LOCK', new_lock), \
                    patch.object(expire, 'installed_lock', return_value=old_lock), \
                    patch.object(expire, 'gateway') as open_edge:
                # Holding the installed legacy lock prevents package expire.py from racing.
                with gateway.locked(old_lock):
                    expire.run()
                    open_edge.assert_not_called()

                # Once free, package expire.py takes both locks and runs rollback + expire.
                edge = open_edge.return_value
                edge.pending.exists.return_value = True

                def assert_both_held():
                    with self.assertRaises(BlockingIOError), gateway.locked(new_lock):
                        self.fail('new lock not held')
                    with self.assertRaises(BlockingIOError), gateway.locked(old_lock):
                        self.fail('old lock not held')

                edge.rollback.side_effect = assert_both_held
                expire.run()
                edge.rollback.assert_called_once_with()
                edge.expire.assert_called_once_with()


class SignatureChecks(unittest.TestCase):
    def test_verify_and_subject_streams(self):
        from unittest.mock import patch
        import subprocess
        import certificates

        ok = b'Certificate request self-signature verify OK\n'
        subject = b'subject=CN=web.example.com\n'
        pem = '-----BEGIN CERTIFICATE REQUEST-----\nYQ==\n-----END CERTIFICATE REQUEST-----\n'
        details = (b'Public Key Algorithm: id-ecPublicKey\nASN1 OID: prime256v1\nAttributes:\n'
                   b'Requested Extensions:\nX509v3 Subject Alternative Name:\nDNS:web.example.com\n'
                   b'Signature Algorithm: ecdsa-with-SHA256\n')

        def validate(stdout, stderr):
            with patch.object(certificates, 'openssl', side_effect=[
                    (b'a', b''), (stdout, stderr), (details, b'')]):
                return validate_request('web.example.com', pem)

        for name in (subject, b'subject=\n'):
            self.assertEqual(validate(name, ok), pem.encode())
            self.assertEqual(validate(ok + name, b''), pem.encode())
        for stdout, stderr in [(subject, b''), (subject, b'prefix ' + ok), (subject, ok + b'extra\n'),
                               (ok + subject, ok), (subject, b'verify OK\n'), (subject, ok.rstrip() + b' extra\n'),
                               (ok + b'subject=CN=other.example.com\n', b'')]:
            with self.subTest(stdout=stdout, stderr=stderr), self.assertRaises(Refused):
                validate(stdout, stderr)
        with patch('subprocess.run', side_effect=subprocess.CalledProcessError(1, 'openssl', output=ok + subject)), \
                self.assertRaises(Refused):
            certificates.openssl('req', '-verify', data=pem.encode())

    def test_real_openssl_rejects_damaged_signature(self):
        import base64
        from pathlib import Path
        import subprocess
        import tempfile

        with tempfile.TemporaryDirectory() as work:
            pem = subprocess.run(['openssl', 'req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
                                  '-nodes', '-keyout', str(Path(work) / 'key'), '-subj', '/CN=web.example.com',
                                  '-addext', 'subjectAltName=DNS:web.example.com'],
                                 capture_output=True, check=True, timeout=10).stdout
            self.assertEqual(validate_request('web.example.com', pem.decode()), pem)
            lines = pem.splitlines()
            der = bytearray(base64.b64decode(b''.join(lines[1:-1])))
            der[-1] ^= 1
            damaged = b'\n'.join([lines[0], base64.b64encode(der), lines[-1], b''])
            with self.assertRaises(Refused):
                validate_request('web.example.com', damaged.decode())
