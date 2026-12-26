"""One bounded JSON exchange per forced SSH command."""
import http.client
import json
import os
from pathlib import Path
import signal
import subprocess
import sys

from gateway import (API, CONFIG, STATE, LOCK, Gateway, Refused, caller_id, digest,
                     encode, locked, read, read_json, require)

ENV = {'PATH': '/usr/bin:/usr/sbin', 'LANG': 'C'}
LIMIT = 32768


def forced(args):
    require(len(args) == 2 and args[0] == '--caller'
            and not os.environ.get('SSH_ORIGINAL_COMMAND'), 'forced command only')
    return caller_id(args[1])


def run(args, data=None):
    return subprocess.run(args, input=data or b'', capture_output=True,
                          env=ENV, timeout=30, check=True).stdout


class Effects:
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
        query = dict(hostname=row['hostname'], health_path=row['health_path'],
                     private=row['kind'] == 'private', expected=digest(new) if new else None)
        self.observe(query)

    def confirm(self, name, private, previous):
        self.observe(dict(hostname=name, private=private, confirm=True,
                          expected=digest(previous) if previous else None))

    def observe(self, query):
        result = run(['ssh', '-F', '/etc/ce-edge/observer.conf', '-T',
                      '-oBatchMode=yes', '-oIdentitiesOnly=yes', '-oIdentityAgent=none',
                      '-oStrictHostKeyChecking=yes', '-oClearAllForwardings=yes',
                      '-oForwardAgent=no', '-oForwardX11=no', '-oControlMaster=no',
                      '-oControlPath=none', '-oConnectTimeout=5', 'observer'], encode(query))
        require(result == b'ok\n', 'outside test failed')

    def sign(self, name, csr, check):
        import certificates
        return certificates.sign(name, csr, check)


def gateway():
    return Gateway(STATE, Path('/etc/nginx/conf.d'), read_json(read(CONFIG / 'grants.json')), Effects())


def exchange(args, stream):
    try:
        caller = forced(args)
        signal.alarm(10)
        try:
            raw = stream.read(LIMIT + 1)
        finally:
            signal.alarm(0)
        require(len(raw) <= LIMIT)
        request = read_json(raw.decode('utf-8'))
        if isinstance(request, dict) and request.get('op') == 'cert.sign':
            # A long DNS order uses the TLS lock alone. No nginx or route writes.
            result = gateway().request(caller, request)
        elif isinstance(request, dict) and request.get('op') == 'edge.health' and request.get('params') == {}:
            result = gateway().request(caller, request, summary_lock=LOCK)
        else:
            with locked(LOCK):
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
