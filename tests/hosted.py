"""Only in the disposable hosted network namespace. Real nginx, TLS, and OpenSSL."""
import asyncio
import base64
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import runpy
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
import rpc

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
