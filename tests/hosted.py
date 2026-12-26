"""Only in the disposable hosted network namespace. Real nginx, TLS, and OpenSSL."""
import asyncio
import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import AsyncMock, patch

import certificates
import door
import gateway
import observer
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
    def do_GET(self):
        # Both preflight checks succeed. Only the second route fails behind nginx.
        broken = self.server.server_port == 20001 and self.headers.get('X-Forwarded-Proto')
        self.send_response(503 if broken else 200)
        self.end_headers()
        self.wfile.write(b'upstream')


class Live(rpc.Effects):
    def __init__(self, config, ctx):
        self.args = ['nginx', '-c', str(config)]
        self.ctx = ctx
        self.reloads = 0

    def reload(self):
        run(*self.args, '-t')
        run(*self.args, '-s', 'reload')
        self.reloads += 1

    def observe(self, query):
        observer.verify(query, {WEB: dict(health_path='/', private=False, addresses=['127.0.0.1'])}, self.ctx)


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

    def test_outside_rollback(self):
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
        run(*live.args)
        self.addCleanup(run, *live.args, '-s', 'quit')
        targets = ['127.0.0.1:20000', '127.0.0.1:20001']
        grants = {WEB: dict(owner='team', kind='preview', targets=targets, health_path='/')}
        edge = gateway.Gateway(self.root, conf, grants, live, certs=self.root)
        edge.registry.write_bytes(b'{"schema":"ce-edge-routes/v1","routes":{},"previous":{}}\n')

        def publish(target):
            return edge.request('team', dict(api_version=gateway.API, op='route.preview.set',
                                              params=dict(hostname=WEB, ttl_hours=1, target=target)))

        resolve = socket.getaddrinfo
        self.enterContext(patch('socket.getaddrinfo', lambda host, *args:
                               resolve('127.0.0.1' if host == WEB else host, *args)))
        publish(targets[0])
        with socket.create_connection(('127.0.0.1', 443), timeout=5) as sock:
            with self.assertRaises(ssl.SSLError) as rejected:
                self.ctx.wrap_socket(sock, server_hostname='unknown.example.com')
            self.assertIn('UNRECOGNIZED_NAME', rejected.exception.reason)
        original = edge.registry.read_bytes(), edge.conf.read_bytes()
        with self.assertRaises(gateway.Refused):
            publish(targets[1])
        self.assertEqual(live.reloads, 3)
        self.assertEqual(original, (edge.registry.read_bytes(), edge.conf.read_bytes()))
        row = edge.load()['routes'][WEB]
        live.probe(row, row)
        edge.request('team', dict(api_version=gateway.API, op='route.remove', params=dict(hostname=WEB)))
        self.assertFalse(edge.conf.exists())
