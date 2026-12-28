"""Only in the disposable hosted network namespace. Real nginx, TLS, and OpenSSL."""
import asyncio
import base64
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import runpy
import selectors
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import AsyncMock, Mock, patch

import certificates
import door
import gateway
import health
import rpc
import wildcard

WEB = 'web.example.com'
SECOND = 'second.example.com'


def run(*args):
    subprocess.run(args, check=True, capture_output=True)


def request(folder, name, extra='', *, curve='P-256', subject=None, extensions=()):
    key = folder / 'privkey.pem'
    csr = folder / 'request.csr'
    run('openssl', 'req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:' + curve,
        '-nodes', '-keyout', key, '-out', csr, '-subj', '/CN=' + (subject or name), '-addext',
        'subjectAltName=DNS:' + name + extra, *extensions)
    return csr


class Upstream(BaseHTTPRequestHandler):
    available = True

    def do_GET(self):
        broken = (self.server.server_port == 20001 and self.headers.get('Host') == WEB
                  and self.headers.get('X-Forwarded-Proto'))
        self.send_response(503 if broken or not self.available else 200)
        self.end_headers()
        self.wfile.write(b'upstream')


class Live(rpc.Effects):
    def __init__(self, config, ctx):
        self.args = ['nginx', '-c', str(config)]
        super().__init__(context=ctx)
        self.reloads = 0

    def reload(self):
        run(*self.args, '-t')
        run(*self.args, '-s', 'reload')
        self.reloads += 1


class LiveWildcardNginx(wildcard.Nginx):
    def __init__(self, config, pid_file, ctx):
        super().__init__(context=ctx)
        self.args = ['nginx', '-c', str(config)]
        self.pid_file = pid_file
        self.events = []
        self.timer_enabled = False

    def test(self):
        self.events.append('test')
        run(*self.args, '-t')

    def reload(self):
        self.events.append('reload')
        master = self.pid_file.read_text().strip()
        children = Path(f'/proc/{master}/task/{master}/children').read_text().split()
        with selectors.DefaultSelector() as selector:
            fds = []
            for pid in children:
                try:
                    fd = os.pidfd_open(int(pid))
                except ProcessLookupError:
                    continue
                fds.append(fd)
                selector.register(fd, selectors.EVENT_READ)
            try:
                run(*self.args, '-s', 'reload')
                deadline = time.monotonic() + 8
                while selector.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise RuntimeError('nginx workers did not retire')
                    for key, _ in selector.select(remaining):
                        selector.unregister(key.fileobj)
            finally:
                for fd in fds:
                    os.close(fd)

    def set_timer(self, enabled):
        self.events.append(('timer', enabled))
        self.timer_enabled = enabled


class Hosted(unittest.TestCase):
    def setUp(self):
        self.assertNotEqual(os.readlink('/proc/self/ns/net'), os.readlink('/proc/1/ns/net'))
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.ca = self.root / 'issuer.crt'
        self.key = self.root / 'issuer.key'
        run('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
            '-nodes', '-keyout', self.key, '-out', self.ca, '-days', '5',
            '-subj', '/CN=Test Issuer', '-addext', 'basicConstraints=critical,CA:TRUE',
            '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-addext', 'subjectKeyIdentifier=hash')
        self.ctx = ssl.create_default_context(cafile=str(self.ca))
        for name in (WEB, SECOND):
            folder = self.root / name
            folder.mkdir()
            csr = request(folder, name)
            chain = folder / 'fullchain.pem'
            run('openssl', 'x509', '-req', '-in', csr, '-CA', self.ca, '-CAkey', self.key,
                '-days', '3', '-copy_extensions', 'copy', '-out', chain)

    def test_signer_and_private_hosts(self):
        for name in (WEB, SECOND):
            folder = self.root / name
            csr = certificates.validate_request(name, (folder / 'request.csr').read_text())
            chain = folder / 'fullchain.pem'
            certificates.check_issued(chain, name, csr, ca=self.ca)
            with self.assertRaises(gateway.Refused):
                certificates.check_chain(chain, 'other.example.com', ca=self.ca)
            with self.assertRaises(gateway.Refused):
                certificates.validate_request('other.example.com', csr.decode())
            (self.root / (name + '.json')).write_bytes(gateway.encode(dict(
                name=name, certificate=name, socket='/run/' + name.split('.')[0] + '/web.sock')))
        with patch.dict(os.environ, SSL_CERT_FILE=str(self.ca)), patch.object(
                door, 'check_chain', lambda *args, **kw: certificates.check_chain(*args, ca=self.ca, **kw)):
            routes = door.routes(self.root, self.root)
            self.assertEqual(set(routes), {WEB, SECOND})
            self.assertNotEqual(routes[WEB][1], routes[SECOND][1])
            asyncio.run(self.handshakes(routes))
        multi = request(self.root, WEB, ',DNS:' + SECOND)
        with self.assertRaises(gateway.Refused):
            certificates.validate_request(WEB, multi.read_text())
        with self.assertRaises(gateway.Refused):
            certificates.check_issued(self.root / WEB / 'fullchain.pem', WEB, multi.read_bytes(), ca=self.ca)

    async def handshakes(self, routes):
        peer = door.Proxy(socket.AF_INET, str(door.TAILNET[0][9]), '192.0.2.1', 50000, 443)
        server = door.Terminator(lookup=lambda *_: 0)
        self.addCleanup(server.lookup_pool.shutdown)
        server.current = AsyncMock(return_value=routes)

        def visit(sock, host):
            with sock:
                sock.settimeout(5)
                sock.sendall(peer.header())
                with self.ctx.wrap_socket(sock, server_hostname=host) as tls:
                    tls.sendall(b'hello')
                    return tls.recv(1024)

        for host in (WEB, SECOND):
            path = self.root / (host + '.sock')
            received = asyncio.get_running_loop().create_future()
            async def backend(reader, writer):
                received.set_result(await reader.readexactly(len(peer.header(host)) + 5))
                writer.write(b'answer')
                await writer.drain()
                writer.close()

            async with await asyncio.start_unix_server(backend, path):
                client, listener = socket.socketpair()
                listener.setblocking(False)
                real_open = asyncio.open_unix_connection
                async def connect(endpoint):
                    self.assertEqual(endpoint, '/run/' + host.split('.')[0] + '/web.sock')
                    return await real_open(path)
                with patch('asyncio.open_unix_connection', connect):
                    reply, _ = await asyncio.wait_for(asyncio.gather(
                        asyncio.to_thread(visit, client, host), server.connection(listener)), 10)
                self.assertEqual(reply, b'answer')
                self.assertEqual(received.result(), peer.header(host) + b'hello')

    def test_invalid_requests_never_order(self):
        with patch.object(certificates, 'order') as order:
            for options in [dict(subject=SECOND), dict(curve='P-384'),
                            dict(extensions=('-addext', 'basicConstraints=CA:TRUE'))]:
                csr = request(self.root, WEB, **options)
                with self.assertRaises(gateway.Refused):
                    certificates.sign(WEB, csr.read_text(), False)
            lines = request(self.root, WEB).read_text().splitlines()
            raw = bytearray(base64.b64decode(''.join(lines[1:-1])))
            raw[-1] ^= 1
            damaged = '\n'.join([lines[0], base64.b64encode(raw).decode(), lines[-1], ''])
            with self.assertRaises(gateway.Refused):
                certificates.sign(WEB, damaged, False)
            order.assert_not_called()

    def test_gateway_and_client_rollback(self):
        conf = self.root / 'conf'
        conf.mkdir()
        config = self.root / 'nginx.conf'
        config.write_text(f'''pid {self.root}/nginx.pid;
error_log {self.root}/error.log;
events {{}}
http {{
    access_log off;
    include {Path.cwd()}/default.conf;
    include {Path.cwd()}/gateway-map.conf;
    include {conf}/*.conf;
}}
''')
        live = Live(config, self.ctx)
        for port in (20000, 20001):
            server = self.enterContext(ThreadingHTTPServer(('127.0.0.1', port), Upstream))
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.addCleanup(server.shutdown)
        unmanaged = conf / '10-unmanaged.conf'
        unmanaged.write_text(f'''server {{
    listen 443 ssl;
    server_name {SECOND};
    ssl_certificate {self.root / SECOND}/fullchain.pem;
    ssl_certificate_key {self.root / SECOND}/privkey.pem;
    return 200 "unmanaged";
}}
''')
        site = unmanaged.read_bytes(), unmanaged.stat().st_ino
        run(*live.args)
        self.addCleanup(run, *live.args, '-s', 'quit')
        targets = ['127.0.0.1:20000', '127.0.0.1:20001']
        grants = {WEB: dict(owner='team', kind='preview', targets=targets, health_path='/ready')}
        grants['*.preview.example.com'] = dict(owner='team', kind='preview', host='127.0.0.1',
                                              ports=[20001, 20001], reserved=[], certificate=WEB)
        now = int(time.time())
        edge = gateway.Gateway(self.root, conf, grants, live, clock=lambda: now, certs=self.root)
        edge.registry.write_bytes(b'{"schema":"ce-edge-routes/v1","routes":{},"previous":{}}\n')

        def publish(target, hours=1):
            return edge.request('team', dict(api_version=gateway.API, op='route.preview.set',
                                              params=dict(hostname=WEB, ttl_hours=hours, target=target)))

        publish(targets[0])
        with socket.create_connection(('127.0.0.1', 443), timeout=5) as sock:
            with self.assertRaises(ssl.SSLError) as rejected:
                self.ctx.wrap_socket(sock, server_hostname='unknown.example.com')
            self.assertIn('UNRECOGNIZED_NAME', rejected.exception.reason)
        original = edge.registry.read_bytes(), edge.conf.read_bytes()
        row = edge.load()['routes'][WEB]

        def restored():
            self.assertEqual(original, (edge.registry.read_bytes(), edge.conf.read_bytes()))
            self.assertEqual(site, (unmanaged.read_bytes(), unmanaged.stat().st_ino))
            self.assertFalse(edge.pending.exists())
            self.assertEqual(row, edge.load()['routes'][WEB])
            live.probe(row, row)
            with socket.create_connection(('127.0.0.1', 443), timeout=5) as sock:
                with self.ctx.wrap_socket(sock, server_hostname=SECOND) as tls:
                    tls.sendall(f'GET / HTTP/1.1\r\nHost: {SECOND}\r\nConnection: close\r\n\r\n'.encode())
                    with http.client.HTTPResponse(tls) as response:
                        response.begin()
                        self.assertEqual(response.read(), b'unmanaged')

        with self.assertRaisesRegex(gateway.Refused, 'gateway test failed'):
            publish(targets[1])
        self.assertEqual(live.reloads, 3)
        restored()

        with patch.object(Upstream, 'available', False), self.assertRaisesRegex(gateway.Refused, 'upstream'):
            publish(targets[0], 2)
        restored()

        write = gateway.atomic
        for step, error in [('snapshot', OSError), ('partial write', OSError),
                            ('nginx -t', subprocess.CalledProcessError), ('reload', OSError),
                            ('certificate', gateway.Refused), ('verification write', OSError)]:
            def inject(path, data):
                if step == 'snapshot' and path == edge.pending and data:
                    raise OSError(step)
                if step == 'verification write' and path == edge.registry and data != original[0] and b'verified_at' in data:
                    raise OSError(step)
                if path == edge.conf and data != original[1]:
                    if step == 'partial write':
                        self.assertNotEqual(edge.registry.read_bytes(), original[0])
                        raise OSError(step)
                    if step in ('nginx -t', 'certificate'):
                        folder = 'missing' if step == 'nginx -t' else SECOND
                        data = data.replace(f'/{WEB}/'.encode(), f'/{folder}/'.encode())
                write(path, data)

            def reload():
                if step == 'reload' and edge.conf.read_bytes() != original[1]:
                    run(*live.args, '-t')
                    raise OSError(step)
                Live.reload(live)

            with self.subTest(step=step):
                with patch.object(gateway, 'atomic', inject), patch.object(live, 'reload', reload), \
                        self.assertRaises(error) as failed:
                    publish(targets[0], 2)
                if step == 'certificate':
                    self.assertEqual(str(failed.exception), 'gateway test failed')
                restored()

        # The zone's actual certificate pair is trusted but covers only WEB.
        with self.assertRaisesRegex(gateway.Refused, 'gateway test failed'):
            edge.request('team', dict(api_version=gateway.API, op='route.preview.set',
                                      params=dict(hostname='new.preview.example.com', ttl_hours=1, target='20001')))
        restored()
        live.confirm('new.preview.example.com', False, None)

        # Seed the same one-step history that undo will leave behind.
        publish(targets[0], 2)
        publish(targets[0])
        original = edge.registry.read_bytes(), edge.conf.read_bytes()
        operations = []

        def transport(request):
            operations.append(request['op'])
            result = edge.request('team', request)
            if request['op'].endswith('.set'):
                self.assertEqual(result['tested'], ['nginx', 'gateway'])
            return dict(api_version=gateway.API, ok=True, result=result)

        # Only loopback exists here. The real hostname cannot be reached.
        client = runpy.run_path('ce-edge')
        https = Mock()
        init = http.client.HTTPSConnection.__init__

        def record_address(connection, *args, **kwargs):
            https(*args, **kwargs)
            init(connection, *args, **kwargs)

        with patch.object(http.client.HTTPSConnection, '__init__', record_address):
            failure = client['run'](['preview', 'open', WEB, '--to', '20000', '--hours', '2'], transport)
            https.assert_called_once_with(WEB, timeout=5)
        self.assertFalse(failure['ok'])
        self.assertEqual(failure['error'], 'real address check failed')
        self.assertTrue(failure['undo']['ok'])
        self.assertEqual(failure['undo']['result']['changed'], WEB)
        self.assertEqual(operations, ['route.preview.set', 'route.list', 'route.undo'])
        restored()
        edge.request('team', dict(api_version=gateway.API, op='route.remove', params=dict(hostname=WEB)))
        self.assertFalse(edge.conf.exists())
        self.assertEqual(site, (unmanaged.read_bytes(), unmanaged.stat().st_ino))

    def test_wildcard_staging_switch_renewal_and_health(self):
        zone = 'preview.example.com'
        cert_id = 'wildcard.example.com'
        demo = 'demo.' + zone

        # Ensure port 443 is released if an earlier test stopped nginx asynchronously.
        for _ in range(40):
            with socket.socket() as sock:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    sock.bind(('127.0.0.1', 443))
                    break
                except OSError:
                    time.sleep(0.05)

        config_dir = self.root / 'etc'
        state_dir = self.root / 'state'
        certs_dir = config_dir / 'certs'
        conf_dir = self.root / 'wc-conf'
        legacy_dir = self.root / 'legacy' / 'current'
        for folder in (config_dir, state_dir, certs_dir, conf_dir, legacy_dir):
            folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        # nginx worker/master and temp config live in root-owned namespace.
        staging_ca = self.root / 'staging-ca.crt'
        staging_key = self.root / 'staging-ca.key'
        run('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
            '-nodes', '-keyout', staging_key, '-out', staging_ca, '-days', '120',
            '-subj', '/CN=Staging Test CA',
            '-addext', 'basicConstraints=critical,CA:TRUE',
            '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
            '-addext', 'subjectKeyIdentifier=hash')

        def sign_wildcard(csr_path, ca_path, ca_key, out_path, days):
            run('openssl', 'x509', '-req', '-in', csr_path, '-CA', ca_path, '-CAkey', ca_key,
                '-days', str(days), '-copy_extensions', 'copy', '-out', out_path)
            os.chmod(out_path, 0o644)

        # Provision existing legacy wildcard pair (2-day validity).
        old_key, old_csr = wildcard.make_request(zone, legacy_dir)
        sign_wildcard(old_csr, self.ca, self.key, legacy_dir / 'fullchain.pem', days=2)
        old_csr.unlink()
        os.symlink(str(legacy_dir), certs_dir / cert_id)

        tls_lock = Path(f'/run/ce-edge-hosted-{os.getpid()}.lock')
        self.addCleanup(tls_lock.unlink, missing_ok=True)
        route_lock = self.root / 'route.lock'
        grants = {
            '*.' + zone: dict(kind='preview', owner='team', host='127.0.0.1',
                              ports=[20000, 20001], reserved=[], certificate=cert_id),
        }
        gateway.atomic(config_dir / 'grants.json', gateway.encode(grants))
        gateway.atomic(config_dir / 'paths.json', gateway.encode({
            'tls_lock': str(tls_lock),
            'wildcard_certificate': str(legacy_dir / 'fullchain.pem'),
            'renewal_timer': 'legacy-tls.timer',
        }))
        tls_cfg = {'email': 'admin@example.com', 'resolvers': ['192.0.2.53:53']}
        gateway.atomic(config_dir / 'tls.json', gateway.encode(tls_cfg))
        creds_path = config_dir / 'credentials.json'
        gateway.atomic(creds_path, gateway.encode({'NAMECHEAP_API_USER': 'testuser', 'NAMECHEAP_API_KEY': 'testkey'}))
        os.chmod(creds_path, 0o600)
        self.enterContext(patch.object(wildcard, 'read_dns_records', return_value={
            'domain': 'example.com', 'email_type': 'MX',
            'records': [{'name': '@', 'type': 'A', 'address': '192.0.2.1', 'ttl': 1800, 'mx_pref': None}],
        }))

        nginx_conf = self.root / 'wc-nginx.conf'
        pid_file = self.root / 'wc-nginx.pid'
        nginx_conf.write_text(f'''pid {pid_file};
error_log {self.root}/wc-error.log;
events {{}}
http {{
    access_log off;
    include {Path.cwd()}/default.conf;
    include {Path.cwd()}/gateway-map.conf;
    include {conf_dir}/*.conf;
}}
''')
        unmanaged = conf_dir / '10-unmanaged.conf'
        unmanaged.write_text(f'''server {{
    listen 443 ssl;
    server_name {SECOND};
    ssl_certificate {self.root / SECOND}/fullchain.pem;
    ssl_certificate_key {self.root / SECOND}/privkey.pem;
    return 200 "unmanaged";
}}
''')
        server = self.enterContext(ThreadingHTTPServer(('127.0.0.1', 20000), Upstream))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)

        live_rpc = Live(nginx_conf, self.ctx)
        run(*live_rpc.args)

        def stop_nginx():
            run(*live_rpc.args, '-s', 'stop')
            for _ in range(40):
                if not pid_file.exists():
                    return
                time.sleep(0.05)

        self.addCleanup(stop_nginx)

        now = int(time.time())
        edge = gateway.Gateway(state_dir, conf_dir, grants, live_rpc, clock=lambda: now, certs=certs_dir)
        edge.registry.write_bytes(b'{"schema":"ce-edge-routes/v1","routes":{},"previous":{}}\n')
        edge.request('team', dict(api_version=gateway.API, op='route.preview.set',
                                  params=dict(hostname=demo, target='20000', ttl_hours=2)))

        def served_der(host):
            with socket.create_connection(('127.0.0.1', 443), timeout=5) as sock, \
                    self.ctx.wrap_socket(sock, server_hostname=host) as tls:
                return tls.getpeercert(binary_form=True)

        def cert_der(path):
            return certificates.openssl('x509', '-in', str(path), '-outform', 'DER')[0]

        old_der = cert_der(legacy_dir / 'fullchain.pem')
        old_end = health.end_date(certs_dir / cert_id / 'fullchain.pem')
        self.assertEqual(served_der(demo), old_der)
        self.assertEqual(health.end_date(certs_dir / cert_id / 'fullchain.pem', demo), old_end)

        site_before = (unmanaged.read_bytes(), unmanaged.stat().st_ino, unmanaged.stat().st_ctime_ns)
        legacy_before = (
            (legacy_dir / 'fullchain.pem').read_bytes(), (legacy_dir / 'fullchain.pem').stat().st_ino,
            (legacy_dir / 'privkey.pem').read_bytes(), (legacy_dir / 'privkey.pem').stat().st_ino,
            os.readlink(certs_dir / cert_id),
        )
        conf_before = edge.conf.read_bytes()

        def make_fake_order(ca_path, ca_key, days, *, expect_server=None, fail=None):
            def _order(store, csr_path, cfg, lock_fd, *, server=None, cert_name=None):
                self.assertEqual(server, expect_server)
                self.assertEqual(cert_name, zone)
                with self.assertRaises(BlockingIOError), gateway.locked(tls_lock):
                    self.fail('shared tls lock not held')
                if fail is not None:
                    raise fail
                out_dir = store / 'certificates'
                out_dir.mkdir(parents=True, exist_ok=True)
                sign_wildcard(csr_path, ca_path, ca_key, out_dir / (cert_name + '.crt'), days=days)
            return _order

        # Step 1: Staging order writes only into ce-edge's own staging store and changes nothing live.
        with patch.object(certificates, 'settings', return_value=tls_cfg), \
                patch.object(certificates, 'order', side_effect=make_fake_order(
                    staging_ca, staging_key, days=90, expect_server=wildcard.STAGING_SERVER)):
            staged = wildcard.stage(zone, state=state_dir, config=config_dir)
        self.assertEqual(staged['mode'], 'staging')
        self.assertIs(staged['live_changed'], False)
        self.assertFalse((state_dir / 'wildcard' / zone / 'live').exists())
        self.assertEqual((unmanaged.read_bytes(), unmanaged.stat().st_ino, unmanaged.stat().st_ctime_ns), site_before)
        self.assertEqual((
            (legacy_dir / 'fullchain.pem').read_bytes(), (legacy_dir / 'fullchain.pem').stat().st_ino,
            (legacy_dir / 'privkey.pem').read_bytes(), (legacy_dir / 'privkey.pem').stat().st_ino,
            os.readlink(certs_dir / cert_id),
        ), legacy_before)
        self.assertEqual(edge.conf.read_bytes(), conf_before)
        self.assertEqual(served_der(demo), old_der)
        self.assertEqual(health.end_date(certs_dir / cert_id / 'fullchain.pem'), old_end)

        wc_nginx = LiveWildcardNginx(nginx_conf, pid_file, self.ctx)

        # Failed live order, failed nginx -t, and failed reload all leave the old certificate serving.
        with patch.object(certificates, 'settings', return_value=tls_cfg), \
                patch.object(certificates, 'order', side_effect=make_fake_order(
                    self.ca, self.key, days=5, fail=gateway.Refused('order failed'))), \
                self.assertRaisesRegex(gateway.Refused, 'order failed'):
            wildcard.switch(zone, state=state_dir, certs=certs_dir, config=config_dir,
                            route_lock=route_lock, effects=wc_nginx, ca=self.ca)
        self.assertEqual(wc_nginx.events, [])
        self.assertEqual(served_der(demo), old_der)
        self.assertEqual(health.end_date(certs_dir / cert_id / 'fullchain.pem'), old_end)

        broken_test = LiveWildcardNginx(nginx_conf, pid_file, self.ctx)
        real_test = broken_test.test
        failed_once = {'done': False}

        def fail_first_test():
            if not failed_once['done']:
                failed_once['done'] = True
                broken_test.events.append('test-fail')
                raise subprocess.CalledProcessError(1, ['nginx', '-t'])
            real_test()

        broken_test.test = fail_first_test
        with patch.object(certificates, 'settings', return_value=tls_cfg), \
                patch.object(certificates, 'order', side_effect=make_fake_order(self.ca, self.key, days=5)), \
                self.assertRaises(subprocess.CalledProcessError):
            wildcard.switch(zone, state=state_dir, certs=certs_dir, config=config_dir,
                            route_lock=route_lock, effects=broken_test, ca=self.ca)
        self.assertNotIn('reload', broken_test.events)
        self.assertEqual(os.readlink(certs_dir / cert_id), str(legacy_dir))
        self.assertEqual(served_der(demo), old_der)
        self.assertEqual(health.end_date(certs_dir / cert_id / 'fullchain.pem'), old_end)

        broken_reload = LiveWildcardNginx(nginx_conf, pid_file, self.ctx)
        real_reload = broken_reload.reload
        reload_failed = {'done': False}

        def fail_first_reload():
            if not reload_failed['done']:
                reload_failed['done'] = True
                broken_reload.events.append('reload-fail')
                raise OSError('reload failed')
            real_reload()

        broken_reload.reload = fail_first_reload
        with patch.object(certificates, 'settings', return_value=tls_cfg), \
                patch.object(certificates, 'order', side_effect=make_fake_order(self.ca, self.key, days=5)), \
                self.assertRaisesRegex(OSError, 'reload failed'):
            wildcard.switch(zone, state=state_dir, certs=certs_dir, config=config_dir,
                            route_lock=route_lock, effects=broken_reload, ca=self.ca)
        self.assertEqual(os.readlink(certs_dir / cert_id), str(legacy_dir))
        self.assertEqual(served_der(demo), old_der)
        self.assertEqual(health.end_date(certs_dir / cert_id / 'fullchain.pem'), old_end)

        # Step 2: Live switch activates a fresh 5-day certificate, enables timer, and health reports it automatically.
        with patch.object(certificates, 'settings', return_value=tls_cfg), \
                patch.object(certificates, 'order', side_effect=make_fake_order(self.ca, self.key, days=5)):
            switched = wildcard.switch(zone, state=state_dir, certs=certs_dir, config=config_dir,
                                       route_lock=route_lock, effects=wc_nginx, ca=self.ca, clock=lambda: now)
        self.assertEqual(switched['mode'], 'live')
        self.assertEqual(wc_nginx.events, ['test', 'reload', ('timer', True)])
        self.assertTrue(wc_nginx.timer_enabled)
        switch_der = cert_der(certs_dir / cert_id / 'fullchain.pem')
        switch_end = health.end_date(certs_dir / cert_id / 'fullchain.pem')
        self.assertNotEqual(switch_der, old_der)
        self.assertGreater(switch_end, old_end)
        self.assertEqual(served_der(demo), switch_der)
        self.assertEqual(health.end_date(certs_dir / cert_id / 'fullchain.pem', demo), switch_end)
        self.assertEqual(wildcard.active_wildcard(state=state_dir, certs=certs_dir),
                         (certs_dir / cert_id / 'fullchain.pem', 'gateway-wildcard'))

        # Daily renewal skips when not due and renews cleanly when due without touching timer or legacy files.
        wc_nginx.events.clear()
        with patch.object(certificates, 'order') as no_order:
            skipped = wildcard.renew(state=state_dir, certs=certs_dir, config=config_dir,
                                     route_lock=route_lock, effects=wc_nginx, ca=self.ca, renew_before=86400)
            self.assertEqual(skipped, {'mode': 'renew', 'zones': [{'zone': zone, 'action': 'skip'}]})
            no_order.assert_not_called()
        self.assertEqual(wc_nginx.events, [])

        with patch.object(certificates, 'settings', return_value=tls_cfg), \
                patch.object(certificates, 'order', side_effect=make_fake_order(self.ca, self.key, days=60)):
            renewed = wildcard.renew(state=state_dir, certs=certs_dir, config=config_dir,
                                     route_lock=route_lock, effects=wc_nginx, ca=self.ca, clock=lambda: now + 60)
        self.assertEqual(renewed['zones'][0]['action'], 'renewed')
        self.assertEqual(wc_nginx.events, ['test', 'reload'])
        renewed_der = cert_der(certs_dir / cert_id / 'fullchain.pem')
        renewed_end = health.end_date(certs_dir / cert_id / 'fullchain.pem')
        self.assertNotEqual(renewed_der, switch_der)
        self.assertGreater(renewed_end, switch_end)
        self.assertEqual(served_der(demo), renewed_der)
        self.assertEqual(health.end_date(certs_dir / cert_id / 'fullchain.pem', demo), renewed_end)

        # Revert with a missing previous target refuses and leaves live nginx and timer untouched.
        wc_nginx.events.clear()
        moved_legacy = self.root / 'legacy-missing'
        legacy_dir.rename(moved_legacy)
        try:
            with self.assertRaisesRegex(gateway.Refused, 'previous certificate target missing'):
                wildcard.revert(zone, state=state_dir, certs=certs_dir, config=config_dir,
                                route_lock=route_lock, effects=wc_nginx)
            self.assertEqual(wc_nginx.events, [])
            self.assertTrue(wc_nginx.timer_enabled)
            self.assertEqual(served_der(demo), renewed_der)
            self.assertTrue(wildcard.is_active_zone(zone, cert_id, state=state_dir, certs=certs_dir))
            self.assertTrue((state_dir / 'wildcard' / zone / 'live' / 'switched.json').exists())
        finally:
            moved_legacy.rename(legacy_dir)

        # Revert restores the prior symlink, reloads nginx back to the old cert, disables timer, and health follows.
        wc_nginx.events.clear()
        reverted = wildcard.revert(zone, state=state_dir, certs=certs_dir, config=config_dir,
                                   route_lock=route_lock, effects=wc_nginx)
        self.assertEqual(reverted, {'mode': 'reverted', 'zone': zone, 'certificate': cert_id})
        self.assertEqual(wc_nginx.events, ['test', 'reload', ('timer', False)])
        self.assertFalse(wc_nginx.timer_enabled)
        self.assertEqual(os.readlink(certs_dir / cert_id), str(legacy_dir))
        self.assertEqual(served_der(demo), old_der)
        self.assertEqual(health.end_date(certs_dir / cert_id / 'fullchain.pem'), old_end)
        self.assertEqual(wildcard.active_wildcard(state=state_dir, certs=certs_dir), (None, None))
        self.assertEqual((unmanaged.read_bytes(), unmanaged.stat().st_ino, unmanaged.stat().st_ctime_ns), site_before)
        self.assertEqual((
            (legacy_dir / 'fullchain.pem').read_bytes(), (legacy_dir / 'fullchain.pem').stat().st_ino,
            (legacy_dir / 'privkey.pem').read_bytes(), (legacy_dir / 'privkey.pem').stat().st_ino,
        ), legacy_before[:4])
