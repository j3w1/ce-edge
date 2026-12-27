"""One bounded JSON exchange per forced SSH command."""
from contextlib import closing
import http.client
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import sys
import time

from gateway import (API, CONFIG, STATE, LOCK, Gateway, Refused, caller_id, digest,
                     health_path, hostname, locked, read, read_json, require)

ENV = {'PATH': '/usr/bin:/usr/sbin', 'LANG': 'C'}
LIMIT = 32768


def forced(args):
    require(len(args) == 2 and args[0] == '--caller'
            and not os.environ.get('SSH_ORIGINAL_COMMAND'), 'forced command only')
    return caller_id(args[1])


def run(args):
    subprocess.run(args, input=b'', capture_output=True, env=ENV, timeout=30, check=True)


class Effects:
    def __init__(self, context=None):
        self.context = context

    def summary(self, names, refs):
        import health
        return health.summary(names, refs=refs)

    def upstream(self, row):
        client = http.client.HTTPConnection(row['target'], timeout=10)

        def deadline(signum, frame):
            raise Refused('upstream timeout')

        previous = signal.signal(signal.SIGALRM, deadline)
        try:
            signal.setitimer(signal.ITIMER_REAL, 10)
            client.request('GET', row['health_path'], headers={'Host': row['hostname']})
            require(200 <= client.getresponse().status < 300, 'upstream failed')
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous)
            client.close()

    def reload(self):
        run(['nginx', '-t'])
        run(['systemctl', 'reload', 'nginx'])
        run(['systemctl', 'is-active', '--quiet', 'nginx'])

    def probe(self, old, new):
        row = new or old
        self.observe(dict(hostname=row['hostname'], health_path=row['health_path'],
                          expected=digest(new) if new else None))

    def confirm(self, name, private, previous):
        self.observe(dict(hostname=name, confirm=True, expected=digest(previous) if previous else None))

    def observe(self, query):
        name, expected, cert = hostname(query['hostname']), query.get('expected'), query.get('certificate')
        confirm = query.get('confirm', False)
        path = None if cert is not None else (
            '/.well-known/gateway-configuration' if confirm else health_path(query['health_path']))
        ctx = self.context or ssl.create_default_context()
        # After reload the previous nginx workers can still answer briefly.
        for attempt in range(4):
            if attempt:
                time.sleep(0.25)
            try:
                with socket.create_connection(('127.0.0.1', 443), timeout=5) as sock, \
                        closing(ctx.wrap_socket(sock, server_hostname=name)) as tls:
                    if cert is not None:
                        if tls.getpeercert(binary_form=True) == cert:
                            return
                        continue
                    if expected is None:
                        continue
                    tls.sendall(f'GET {path} HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n'.encode())
                    with http.client.HTTPResponse(tls) as res:
                        res.begin()
                        healthy = res.status == 204 if confirm else 200 <= res.status < 300
                        if healthy and res.getheader('X-Gateway-Route') == expected:
                            return
            except ssl.SSLError as exc:
                if cert is None and expected is None and getattr(exc, 'reason', None) == 'TLSV1_UNRECOGNIZED_NAME':
                    return
            except (OSError, http.client.HTTPException):
                pass
        raise Refused('gateway test failed')

    def sign(self, name, csr, check):
        import certificates
        return certificates.sign(name, csr, check)


def gateway():
    return Gateway(STATE, Path('/etc/nginx/conf.d'), read_json(read(CONFIG / 'grants.json')), Effects())


def receive(stream):
    signal.alarm(10)
    try:
        raw = stream.read(LIMIT + 1)
    finally:
        signal.alarm(0)
    require(len(raw) <= LIMIT)
    return read_json(raw.decode('utf-8'))


def exchange(args, stream):
    try:
        caller = forced(args)
        # Keep the inode alive while waiting for stdin, without holding the
        # route lock. Undo or an update can retire this writer in the meantime.
        with open(__file__, 'rb') as writer:
            request = receive(stream)
            op = request.get('op') if isinstance(request, dict) else None
            if op == 'cert.sign' or (op == 'edge.health' and request.get('params') == {}):
                result = gateway().request(caller, request, summary_lock=LOCK)
            else:
                with locked(LOCK):
                    require(os.path.exists(__file__) and os.path.samefile(writer.fileno(), __file__), 'interrupted')
                    result = gateway().request(caller, request)
        return dict(api_version=API, ok=True, result=result)
    except Refused as error:
        reason = str(error)
    except BlockingIOError:
        reason = 'busy'
    except Exception:
        reason = 'operation failed'
    return dict(api_version=API, ok=False, error=reason)


def interrupt(signum, frame):
    raise Refused('interrupted')


def main():
    for sig in (signal.SIGALRM, signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, interrupt)
    os.umask(0o077)
    print(json.dumps(exchange(sys.argv[1:], sys.stdin.buffer), separators=(',', ':')))
