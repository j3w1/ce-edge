"""Destructive release test. Only run in the disposable image built by release-trial.sh."""
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import threading

if not Path('/.dockerenv').exists() or Path.cwd() != Path('/root/trial'):
    raise SystemExit('requires the disposable trial container')
_, sha, version, previous = sys.argv
ROOT = Path.cwd()
LIB = Path('/usr/local/lib/ce-edge')
RPC = Path('/usr/local/bin/ce-edge-rpc')
UNITS = Path('/etc/systemd/system')
CONFIG = Path('/etc/ce-edge')
STATE = Path('/var/lib/ce-edge')
ROUTES = STATE / 'routes.json'
CONF = Path('/etc/nginx/conf.d')
PENDING = STATE / 'release-state/pending.json'
VERIFIED = STATE / 'release-state/verified.json'
LOCK = Path('/run/ce-preview-edge.lock')
NAME = 'trial.example.test'
KEEP = 'existing.example.test'
TARGET = '127.0.0.1:20000'
SERVICE = 'gateway-expire.service'
TIMER = 'gateway-expire.timer'
PY = [sys.executable, '-I', '-B']


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def unpack(number):
    folder = ROOT / f'ce-edge-{number}'
    run('tar', '-xzf', f'{folder}.tar.gz')
    run('sha256sum', '--check', '--strict', '--quiet', 'SHA256SUMS', cwd=folder)
    assert (folder / 'VERSION').read_text().strip() == number
    return folder


new, old = unpack(version), unpack(previous)
assert (new / 'COMMIT').read_text().strip() == sha


class Backend(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.headers.get('X-Forwarded-Proto') == 'https':
            with (ROOT / 'answers').open('a') as log:
                print(self.headers['Host'], file=log)
        self.send_response(200)
        self.end_headers()

    def log_message(self, *args):
        pass


def seed():
    for port in (20000, 20001):
        server = HTTPServer(('127.0.0.1', port), Backend)
        threading.Thread(target=server.serve_forever, daemon=True).start()
    CONFIG.mkdir()
    grants = {}
    for port, name in enumerate((NAME, KEEP), start=20000):
        grants[name] = dict(owner='team', kind='preview', targets=[f'127.0.0.1:{port}'], health_path='/')
        cert = CONFIG / 'certs' / name
        cert.mkdir(parents=True)
        run('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
            '-nodes', '-keyout', cert / 'privkey.pem', '-out', cert / 'fullchain.pem',
            '-days', '2', '-subj', '/CN=' + name, '-addext', 'subjectAltName=DNS:' + name)
        shutil.copy(cert / 'fullchain.pem', f'/usr/local/share/ca-certificates/{name}.crt')
    run('update-ca-certificates')
    (CONFIG / 'grants.json').write_text(json.dumps(grants))
    Path('/etc/ssh').mkdir(exist_ok=True)
    Path('/etc/ssh/sshd_config').write_text('PermitRootLogin no\n')
    Path('/root/.ssh').mkdir(exist_ok=True)
    Path('/root/.ssh/authorized_keys').write_text('# existing caller entry\n')
    Path('/etc/nftables.conf').write_text('# existing rules\n')
    # The listener already supplies the map and default rejection, without
    # installing any package sample as a managed site.
    Path('/etc/nginx/sites-enabled/default').unlink(missing_ok=True)
    (CONF / '00-listener.conf').write_bytes((new / 'gateway-map.conf').read_bytes()
                                           + (new / 'default.conf').read_bytes())
    for site in ('alpha', 'beta'):
        (CONF / f'10-{site}.conf').write_text(
            'server { listen 80; server_name ' + site + '.example.test; return 204; }\n')
    run('nginx', '-t')
    run('nginx')


def checksums(paths):
    return {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths if p.is_file()}


seed()
protected = [*CONF.glob('*.conf'), *CONFIG.rglob('*'), Path('/etc/ssh/sshd_config'),
             Path('/root/.ssh/authorized_keys'), Path('/etc/nftables.conf')]
baseline = checksums(protected)
print('Foreign site checksums before', checksums(CONF.glob('10-*.conf')))


def state():
    files = [*LIB.glob('*'), RPC, UNITS / SERVICE, UNITS / TIMER, ROUTES, CONF / '70-gateway.conf',
             Path('/root/enabled'), Path('/run/active')]
    return {str(p): (p.stat().st_mode, p.read_bytes()) for p in files if p.is_file()}


def guard():
    assert checksums(protected) == baseline
    assert not list(UNITS.glob('gateway-door.*'))
    assert not Path('/usr/local/bin/ce-edge').exists()


def script(pkg, name, *args, fail=False):
    proc = subprocess.run([*PY, pkg / 'scripts' / (name + '.py'), *args], text=True, capture_output=True)
    assert (proc.returncode != 0) == fail, (name, proc.returncode, proc.stdout, proc.stderr)
    guard()
    return proc.stdout


def stage(pkg):
    before = state()
    script(pkg, 'install')
    assert before == state()
    script(pkg, 'check')
    assert before == state()


def install(pkg):
    stage(pkg)
    (ROOT / 'answers').write_text('')
    script(pkg, 'switch-on', NAME, TARGET)
    assert NAME in (ROOT / 'answers').read_text().splitlines()
    assert NAME not in json.loads(ROUTES.read_bytes())['routes']
    assert not PENDING.exists() and VERIFIED.exists()
    for name in ('VERSION', 'COMMIT'):
        assert (LIB / name).read_bytes() == (pkg / name).read_bytes()


def undo(pkg, expected, before):
    for _ in range(2):
        result = script(pkg, 'undo')
        assert result.strip() == 'After undo: ' + expected, result
        assert state() == before and not PENDING.exists()
        assert not list(PENDING.parent.glob('trial*.json'))
    print(result.strip())


def rpc(op, **params):
    request = dict(api_version='ce-edge/v1', op=op, params=params)
    response = run(RPC, '--caller', 'team', input=json.dumps(request), text=True, capture_output=True)
    reply = json.loads(response.stdout)
    assert reply['ok'], reply
    return reply['result']


def exercise_failures(before):
    harness = [*PY, ROOT / 'release_interrupt.py', new]
    stage(new)
    run(*harness, 'trace', '0', NAME, TARGET)
    steps = (ROOT / 'steps').read_text().splitlines()
    assert {'route.preview.set', 'edge.health', 'route.preview.close'} <= set(steps)
    undo(new, 'hand install', before)
    for mode in ('error', 'stop'):
        for index, label in enumerate(steps, start=1):
            stage(new)
            result = subprocess.run([*harness, mode, str(index), NAME, TARGET], capture_output=True, text=True)
            print(result.stdout.strip())
            if mode == 'stop':
                assert result.returncode == 77, (label, result.stderr)
                # Drop volatile runtime state and reconstitute the timer from disk.
                LOCK.unlink(missing_ok=True)
                Path('/run/active').unlink(missing_ok=True)
                if Path('/root/enabled').exists():
                    Path('/run/active').touch()
            else:
                assert result.returncode and 'injected failure' in result.stderr, (label, result.stderr)
                assert state() == before and not PENDING.exists(), label
            undo(new, 'hand install', before)
            assert rpc('edge.health', hostname=KEEP)['tested'] is True


def interrupt(step, label, mode='error'):
    args = [] if step == 'install' else [NAME, TARGET]
    proc = subprocess.run([*PY, ROOT / 'release_interrupt.py', new, mode, label, step, *args],
                          capture_output=True, text=True)
    print(step, proc.stdout.strip())
    if mode == 'stop':
        assert proc.returncode == 77, proc.stderr
    else:
        assert proc.returncode and 'injected failure' in proc.stderr, proc.stderr
    guard()


def trial_https():
    ctx = ssl.create_default_context()
    with socket.create_connection(('127.0.0.1', 443), timeout=5) as sock, \
            ctx.wrap_socket(sock, server_hostname=NAME) as tls:
        tls.sendall(f'GET / HTTP/1.0\r\nHost: {NAME}\r\n\r\n'.encode())
        assert tls.recv(256).split()[1] == b'200'


def numbered_failures(before, backup):
    for step in ('install', 'switch-on'):
        receipt = 'pending.json' if step == 'install' else 'verified.json'
        for boundary in ('replace ', 'durable '):
            if step == 'switch-on':
                stage(new)
            interrupt(step, boundary + receipt)
            # Inspect automatic recovery before any manual intervention.
            assert state() == before and not PENDING.exists()
            assert VERIFIED.read_bytes() == backup

    stage(new)
    interrupt('switch-on', 'remove pending.json')
    assert state() == before and not PENDING.exists() and VERIFIED.read_bytes() == backup

    # After a process exit the previous receipt must be recoverable from disk.
    stage(new)
    interrupt('switch-on', 'durable verified.json', 'stop')
    assert VERIFIED.read_bytes() != backup and PENDING.exists()
    added = CONF / '15-intervening.conf'
    edit = b'server { listen 80; server_name intervening.example.test; return 204; }\n'
    added.write_bytes(edit)
    undo(new, previous, before)
    assert VERIFIED.read_bytes() == backup and added.read_bytes() == edit
    added.unlink()
    print('Numbered update restored the previous receipt across staging, publication and interruption')

    stage(new)
    interrupt('switch-on', 'route.preview.set', 'stop')
    trial_https()
    stale = Path('/run/stale-nginx')
    stale.touch()
    result = script(new, 'undo', fail=True)
    assert 'After undo:' not in result
    assert json.loads(PENDING.read_bytes())['trial_name'] == NAME
    assert (PENDING.parent / 'trial.json').exists()
    assert VERIFIED.read_bytes() == backup
    trial_https()
    stale.unlink()
    undo(new, previous, before)
    try:
        trial_https()
    except ssl.SSLError as error:
        assert error.reason == 'TLSV1_UNRECOGNIZED_NAME', error
    else:
        raise AssertionError('test listener survived recovery')
    print('Undo kept recovery evidence until HTTPS rejected the test name')


empty = state()
install(new)
script(new, 'try', NAME, TARGET)
undo(new, 'uninstalled', empty)
print('Fresh installation, public test and undo passed')

# Start from an unnumbered install, including an existing active preview.
for name in ('gateway.py', 'rpc.py', 'certificates.py', 'health.py', 'expire.py', 'forced'):
    shutil.copy(old / name, LIB / name)
shutil.copy(old / 'ce-edge-rpc', RPC)
for unit in (TIMER, SERVICE):
    shutil.copy(old / unit, UNITS / unit)
Path('/root/enabled').touch()
Path('/run/active').touch()
ROUTES.write_text('{"schema":"ce-edge-routes/v1","routes":{},"previous":{}}\n')
rpc('route.preview.set', hostname=KEEP, target='127.0.0.1:20001', ttl_hours=3)
deadline = rpc('route.list')['routes'][0]['expires_at']
original_routes = ROUTES.read_bytes()
hand = state()
assert not any((VERIFIED.exists(), PENDING.exists(), (LIB / 'VERSION').exists(), (LIB / 'COMMIT').exists()))
exercise_failures(hand)
print('Hand update and recovery at every switch step passed')

install(old)
before = state()
backup = VERIFIED.read_bytes()
numbered_failures(before, backup)
script(new, 'install')
record = json.loads(PENDING.read_bytes())
record['new']['VERSION'][1] = '0.0.0\n'
PENDING.write_text(json.dumps(record))
script(new, 'check', fail=True)
assert not PENDING.exists() and state() == before and VERIFIED.read_bytes() == backup
stage(new)
script(new, 'switch-on', NAME, '127.0.0.1:20999', fail=True)
assert not PENDING.exists() and state() == before and VERIFIED.read_bytes() == backup
for boundary in ('replace pending.json', 'durable pending.json', 'replace verified.json', 'durable verified.json'):
    install(new)
    interrupt('try', boundary)
    assert state() == before and not PENDING.exists() and not VERIFIED.exists()
install(new)
assert ROUTES.read_bytes() == original_routes
assert rpc('route.list')['routes'][0]['expires_at'] == deadline
assert rpc('edge.health', hostname=KEEP)['tested'] is True
site = CONF / '20-added.conf'
content = b'server { listen 80; server_name added.example.test; return 204; }\n'
site.write_bytes(content)
run('nginx', '-t')
protected.append(site)
baseline[str(site)] = hashlib.sha256(content).hexdigest()
undo(new, previous, before)
assert not VERIFIED.exists()
print('Repeated undo preserved the site added after installation')
print('Verified update from', previous, 'preserved preview deadline and undo passed')
print('Foreign site checksums after', checksums(CONF.glob('10-*.conf')))
