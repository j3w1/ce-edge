"""Destructive release test. Only run in the disposable image built by release-trial.sh."""
import fcntl
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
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
LOCK = Path('/run/ce-edge.lock')
OLD_LOCK = Path('/run/ce-preview-edge.lock')
TLS_LOCK = Path('/run/trial-tls.lock')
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
    grants = {'*.history.example.test': dict(owner='team', kind='preview', host='127.0.0.1',
                                           ports=[20000, 20000], reserved=[], certificate=NAME),
              '*.wildcard.example.test': dict(owner='team', kind='preview', host='127.0.0.1',
                                            ports=[20002, 20002], reserved=[], certificate='wildcard.example.test')}
    legacy = ROOT / 'legacy-wildcard'
    legacy.mkdir()
    run('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
        '-nodes', '-keyout', legacy / 'privkey.pem', '-out', legacy / 'fullchain.pem',
        '-days', '2', '-subj', '/CN=wildcard.example.test',
        '-addext', 'subjectAltName=DNS:wildcard.example.test,DNS:*.wildcard.example.test')
    (CONFIG / 'certs').mkdir(parents=True, exist_ok=True)
    os.symlink(str(legacy), CONFIG / 'certs' / 'wildcard.example.test')
    for port, name in enumerate((NAME, KEEP), start=20000):
        grants[name] = dict(owner='team', kind='preview', targets=[f'127.0.0.1:{port}'], health_path='/')
        cert = CONFIG / 'certs' / name
        cert.mkdir(parents=True)
        san = 'DNS:' + name + (',DNS:*.history.example.test' if name == NAME else '')
        run('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
            '-nodes', '-keyout', cert / 'privkey.pem', '-out', cert / 'fullchain.pem',
            '-days', '2', '-subj', '/CN=' + name, '-addext', 'subjectAltName=' + san)
        shutil.copy(cert / 'fullchain.pem', f'/usr/local/share/ca-certificates/{name}.crt')
    run('update-ca-certificates')
    (CONFIG / 'grants.json').write_text(json.dumps(grants))
    (CONFIG / 'tls.json').write_text(json.dumps(dict(email='ops@example.test', resolvers=['192.0.2.53:53'])))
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


def state():
    files = [*LIB.glob('*'), RPC, UNITS / SERVICE, UNITS / TIMER, ROUTES, CONF / '70-gateway.conf',
             Path('/root/enabled'), Path('/run/active')]
    return {str(p): (p.stat().st_mode, p.read_bytes()) for p in files if p.is_file()}


def check_paths_preflight():
    paths = CONFIG / 'paths.json'
    before = state()

    def raw_script(step, *args):
        return subprocess.run([*PY, new / 'scripts' / (step + '.py'), *args], text=True, capture_output=True)

    # Missing paths.json must refuse before activating anything.
    assert raw_script('install').returncode == 0
    proc = raw_script('check')
    assert proc.returncode != 0 and '/etc/ce-edge/paths.json' in proc.stderr and 'tls_lock' in proc.stderr, proc
    assert state() == before and not PENDING.exists() and not LIB.exists()

    # Malformed paths.json must also refuse before activating anything.
    for bad, token in [
        ({}, 'tls_lock'),
        ({'tls_lock': '/tmp/bad.lock'}, 'tls_lock'),
        ({'tls_lock': '/run/ce-edge.lock'}, 'tls_lock'),
        ({'tls_lock': '/run/ce-preview-edge.lock'}, 'tls_lock'),
        ({'tls_lock': '/run/trial-tls.lock', 'extra': 'x'}, 'unknown key'),
        ({'tls_lock': '/run/trial-tls.lock', 'renewal_timer': 'trial-tls'}, 'renewal_timer'),
    ]:
        paths.write_text(json.dumps(bad))
        assert raw_script('install').returncode == 0
        proc = raw_script('check')
        assert proc.returncode != 0 and '/etc/ce-edge/paths.json' in proc.stderr and token in proc.stderr, (bad, proc)
        assert state() == before and not PENDING.exists() and not LIB.exists()

    # Valid minimal paths.json reports unset optional keys clearly; removing it before switch-on refuses activation.
    paths.write_text(json.dumps({'tls_lock': '/run/trial-tls.lock'}))
    assert raw_script('install').returncode == 0
    proc = raw_script('check')
    assert proc.returncode == 0, proc
    assert 'wildcard_certificate' in proc.stdout and 'renewal_timer' in proc.stdout, proc.stdout
    paths.unlink()
    proc = raw_script('switch-on', NAME, TARGET)
    assert proc.returncode != 0 and '/etc/ce-edge/paths.json' in proc.stderr and 'tls_lock' in proc.stderr, proc
    assert state() == before and not PENDING.exists() and not LIB.exists()

    # When both optional keys are set, no unset notice is printed.
    paths.write_text(json.dumps({
        'tls_lock': '/run/trial-tls.lock',
        'wildcard_certificate': f'/etc/ce-edge/certs/{NAME}/fullchain.pem',
        'renewal_timer': 'trial-tls.timer',
    }))
    assert raw_script('install').returncode == 0
    proc = raw_script('check')
    assert proc.returncode == 0 and 'Notice:' not in proc.stdout, proc
    assert raw_script('undo').returncode == 0 and state() == before and not PENDING.exists()

    paths.write_text(json.dumps({'tls_lock': '/run/trial-tls.lock'}))
    print('Update refused missing/malformed paths.json before activation and reported unset optional settings')


check_paths_preflight()
protected = [*CONF.glob('*.conf'), *CONFIG.rglob('*'), Path('/etc/ssh/sshd_config'),
             Path('/root/.ssh/authorized_keys'), Path('/etc/nftables.conf')]
baseline = checksums(protected)
print('Foreign site checksums before', checksums(CONF.glob('10-*.conf')))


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


def exercise_failures(before, *, disabled=False):
    if disabled:
        assert not Path('/root/enabled').exists() and not Path('/run/active').exists()
    harness = [*PY, ROOT / 'release_interrupt.py', new]
    stage(new)
    run(*harness, 'trace', '0', NAME, TARGET)
    steps = (ROOT / 'steps').read_text().splitlines()
    assert {'route.preview.set', 'edge.health', 'route.preview.close'} <= set(steps)
    show = 'systemctl show -p LoadState,UnitFileState,ActiveState ' + TIMER
    reload = ['nginx -t', 'systemctl reload nginx', 'systemctl is-active --quiet nginx']
    activation = ['systemctl daemon-reload', 'systemctl enable ' + TIMER, 'systemctl start ' + TIMER]
    commands = [s for s in steps if s.startswith(('systemctl ', 'nginx '))]
    stop = ['systemctl stop gateway-expire.service', 'systemctl stop gateway-wildcard.service']
    assert commands == ['nginx -t', show, *activation, *reload, *reload, *reload, show, *stop], commands
    first_reload = steps.index('systemctl reload nginx')
    assert steps.index('systemctl start ' + TIMER) < first_reload < steps.index('replace trial.json')
    print('Initially disabled and inactive:', disabled, 'Traced commands:', commands)
    undo(new, 'hand install', before)
    for mode in ('error', 'stop'):
        for index, label in enumerate(steps, start=1):
            if disabled and label not in commands:
                continue
            stage(new)
            result = subprocess.run([*harness, mode, str(index), NAME, TARGET], capture_output=True, text=True)
            print(result.stdout.strip())
            if mode == 'stop':
                assert result.returncode == 77, (label, result.stderr)
                # Drop volatile runtime state and reconstitute the timer from disk.
                LOCK.unlink(missing_ok=True)
                OLD_LOCK.unlink(missing_ok=True)
                TLS_LOCK.unlink(missing_ok=True)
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


def full_registry():
    # A live preview and 255 removed previews with unexpired undo entries.
    for i in range(255):
        name = f'p{i}.history.example.test'
        rpc('route.preview.set', hostname=name, target=TARGET, ttl_hours=168)
        rpc('route.preview.close', hostname=name)
    registry = ROUTES.read_bytes()
    projection = (CONF / '70-gateway.conf').read_bytes()
    doc = json.loads(registry)
    assert set(doc['routes']) == {KEEP} and doc['routes'][KEEP]['expires_at'] == deadline
    assert len(doc['previous']) == 256 and NAME not in doc['previous']

    def unchanged():
        request = dict(api_version='ce-edge/v1', op='route.preview.set',
                       params=dict(hostname=NAME, target=TARGET, ttl_hours=1))
        result = run(RPC, '--caller', 'team', input=json.dumps(request), text=True, capture_output=True)
        reply = json.loads(result.stdout)
        assert reply['ok'] is False and reply['error'] == 'route list full', reply
        assert ROUTES.read_bytes() == registry and (CONF / '70-gateway.conf').read_bytes() == projection
        assert rpc('edge.health', hostname=KEEP)['tested'] is True

    unchanged()
    install(new)
    unchanged()
    (ROOT / 'answers').write_text('')
    script(new, 'try', NAME, TARGET)
    assert NAME in (ROOT / 'answers').read_text().splitlines()
    unchanged()
    assert rpc('route.undo', hostname=name)['after'] == doc['previous'][name]['route']
    print('Full registry update and repeat trial preserved routes, undo, deadlines and the 256-name limit')


def refused(step, command, *args):
    proc = subprocess.run([*PY, new / 'scripts' / (step + '.py'), *args], capture_output=True, text=True)
    assert proc.returncode and KEEP in proc.stderr and command in proc.stderr, proc
    guard()


def last_gateway():
    # A temporary write belongs to the installer, even across a reboot.
    stage(new)
    interrupt('switch-on', 'gateway write trial-rollback.json', 'stop')
    LOCK.unlink()
    OLD_LOCK.unlink(missing_ok=True)
    TLS_LOCK.unlink(missing_ok=True)
    Path('/run/active').unlink()
    undo(new, 'uninstalled', empty)

    install(new)
    Path('/run/active').unlink()
    request = dict(api_version='ce-edge/v1', op='route.preview.set',
                   params=dict(hostname=KEEP, target='127.0.0.1:20001', ttl_hours=3))
    stopped = subprocess.run([*PY, ROOT / 'release_interrupt.py', new, 'stop',
                              'gateway write rollback.json', 'rpc', '--caller', 'team'],
                             input=json.dumps(request), text=True)
    assert stopped.returncode == 77
    rollback = STATE / 'rollback.json'
    saved = state(), rollback.read_bytes(), VERIFIED.read_bytes()
    refused('undo', 'python3 -I expire.py')
    assert (state(), rollback.read_bytes(), VERIFIED.read_bytes()) == saved
    run(*PY, 'expire.py', cwd=new)
    assert not rollback.exists()
    undo(new, 'uninstalled', empty)
    print('Undo recovered an interrupted test write and kept live recovery available without a timer')

    install(new)
    rpc(request['op'], **request['params'])
    saved = state(), VERIFIED.read_bytes()
    refused('undo', 'ce-edge list --json')
    assert (state(), VERIFIED.read_bytes()) == saved and not PENDING.exists()
    refused('try', 'ce-edge list --json', NAME, '127.0.0.1:20999')
    assert (state(), VERIFIED.read_bytes()) == saved and PENDING.exists()
    assert rpc('edge.health', hostname=KEEP)['tested'] is True
    rpc('route.preview.close', hostname=KEEP)
    remaining = empty | {str(ROUTES): (ROUTES.stat().st_mode, ROUTES.read_bytes())}
    # More bytes than the pipe can hold prove the installed RPC has begun
    # reading. Keep stdin open until both undo calls have finished.
    with subprocess.Popen([RPC, '--caller', 'team'], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          pipesize=4096) as delayed:
        size = fcntl.fcntl(delayed.stdin, fcntl.F_GETPIPE_SZ)
        assert size < 32768 - 1024
        delayed.stdin.write(b' ' * (size + 1))
        delayed.stdin.flush()
        undo(new, 'uninstalled', remaining)
        restore = dict(api_version='ce-edge/v1', op='route.undo', params=dict(hostname=KEEP))
        output, _ = delayed.communicate(json.dumps(restore).encode(), timeout=10)
        reply = json.loads(output)
        assert delayed.returncode == 0 and reply['ok'] is False, reply
        assert reply['error'] == 'interrupted', reply
        assert state() == remaining and not rollback.exists()
    try:
        with socket.create_connection(('127.0.0.1', 443), timeout=5) as sock, \
                ssl.create_default_context().wrap_socket(sock, server_hostname=KEEP):
            raise AssertionError('delayed RPC restored the removed route')
    except ssl.SSLError as error:
        assert error.reason == 'TLSV1_UNRECOGNIZED_NAME', error
    print('A request held across uninstall could not reopen the route or change undo history')
    print('Explicit undo and failed repeat trial kept the last gateway until its live route was closed')


def group_access():
    import grp
    wrapper = LIB / 'forced'
    group = grp.getgrnam('nogroup').gr_gid
    os.chown(wrapper, 0, group)
    wrapper.chmod(0o750)

    def probe():
        assert wrapper.stat().st_gid == group
        result = subprocess.run([wrapper, 'team'], cwd='/', user='nobody', group='nogroup', extra_groups=[],
                                env={'SSH_ORIGINAL_COMMAND': 'id'}, capture_output=True)
        assert result.returncode == 1 and json.loads(result.stdout)['error'] == 'forced command only'

    probe()
    saved = state()
    stage(new)
    script(new, 'switch-on', NAME, '127.0.0.1:20999', fail=True)
    assert state() == saved and not PENDING.exists()
    probe()
    install(new)
    undo(new, 'hand install', saved)
    probe()
    print('Group-only wrapper access survived failed activation and explicit undo')


def wildcard_undo_guard():
    # Release install alone never enables the wildcard timer.
    assert not Path('/root/wildcard-enabled').exists() and not Path('/run/wildcard-active').exists()
    zone = 'wildcard.example.test'
    legacy = ROOT / 'legacy-wildcard'
    live = STATE / 'wildcard' / zone / 'live'
    gen = live / 'generations' / 'trial-gen'
    gen.mkdir(mode=0o700, parents=True, exist_ok=True)
    for fname in ('fullchain.pem', 'privkey.pem'):
        (gen / fname).write_bytes((legacy / fname).read_bytes())
    (gen / 'privkey.pem').chmod(0o600)
    current = live / 'current'
    os.symlink('generations/trial-gen', current)
    cert_link = CONFIG / 'certs' / zone
    cert_link.unlink()
    os.symlink(str(current), cert_link)
    (live / 'switched.json').write_text(json.dumps(
        {'zone': zone, 'certificate': zone, 'previous': str(legacy)}))
    Path('/root/wildcard-enabled').touch()
    Path('/run/wildcard-active').touch()

    saved = state(), VERIFIED.read_bytes()
    proc = subprocess.run([*PY, new / 'scripts/undo.py'], capture_output=True, text=True)
    assert proc.returncode and zone in proc.stderr and 'ce-edge-wildcard revert' in proc.stderr, proc
    assert (state(), VERIFIED.read_bytes()) == saved and not PENDING.exists()

    moved = ROOT / 'legacy-wildcard-moved'
    legacy.rename(moved)
    try:
        refused_revert = subprocess.run(['/usr/local/bin/ce-edge-wildcard', 'revert', zone],
                                        capture_output=True, text=True)
        assert refused_revert.returncode == 1, refused_revert
        assert json.loads(refused_revert.stdout) == {'ok': False, 'error': 'previous certificate target missing'}, refused_revert
        assert (live / 'switched.json').exists()
        assert os.readlink(cert_link) == str(current)
        assert Path('/root/wildcard-enabled').exists() and Path('/run/wildcard-active').exists()
    finally:
        moved.rename(legacy)

    reverted = run('/usr/local/bin/ce-edge-wildcard', 'revert', zone, capture_output=True, text=True)
    assert json.loads(reverted.stdout)['ok'] is True, reverted.stdout
    assert not (live / 'switched.json').exists()
    assert not Path('/root/wildcard-enabled').exists() and not Path('/run/wildcard-active').exists()
    assert os.readlink(cert_link) == str(legacy)
    guard()
    shutil.rmtree(STATE / 'wildcard')
    print('Undo refused while wildcard renewal was switched and succeeded after ce-edge-wildcard revert')


def hold_lock(path):
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    stream = os.fdopen(fd, 'r+b')
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BaseException:
        stream.close()
        raise
    return stream


def spawn_stale_services():
    procs = {}
    for unit in ('gateway-expire.service', 'gateway-wildcard.service'):
        proc = subprocess.Popen([*PY, '-c', 'import signal; signal.pause()'])
        Path(f'/run/{unit}.pid').write_text(f'{proc.pid}\n')
        Path(f'/run/{unit}.active').touch()
        procs[unit] = proc
    return procs


def assert_services_stopped(procs):
    for unit, proc in procs.items():
        proc.wait(timeout=5)
        assert not Path(f'/run/{unit}.pid').exists(), unit
        assert not Path(f'/run/{unit}.active').exists(), unit


def cleanup_services(procs):
    for unit, proc in procs.items():
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=5)
        Path(f'/run/{unit}.pid').unlink(missing_ok=True)
        Path(f'/run/{unit}.active').unlink(missing_ok=True)


def open_waiting_rpc():
    proc = subprocess.Popen([RPC, '--caller', 'team'], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            pipesize=4096)
    size = fcntl.fcntl(proc.stdin, fcntl.F_GETPIPE_SZ)
    assert size < 32768 - 1024
    proc.stdin.write(b' ' * (size + 1))
    proc.stdin.flush()
    return proc


def legacy_lock_update():
    gw = LIB / 'gateway.py'
    paths_file = CONFIG / 'paths.json'
    orig_gw = gw.read_bytes()
    orig_paths = paths_file.read_bytes()
    old_gw = orig_gw.replace(b"LOCK = Path('/run/ce-edge.lock')", b"LOCK = Path('/run/ce-preview-edge.lock')")
    assert b"LOCK = Path('/run/ce-preview-edge.lock')" in old_gw
    gw.write_bytes(old_gw)
    stale = {}
    waiting = []
    try:
        OLD_LOCK.unlink(missing_ok=True)
        assert rpc('route.list')['routes'][0]['hostname'] == KEEP
        assert OLD_LOCK.exists()

        # Holding the old lock or tls_lock blocks installing the new release.
        with hold_lock(OLD_LOCK):
            script(new, 'install', fail=True)
            assert not PENDING.exists()
        with hold_lock(TLS_LOCK):
            script(new, 'install', fail=True)
            assert not PENDING.exists()

        # Invalid paths.json while a renewal is active: install stages without stopping the service,
        # and check refuses without stopping the service.
        stale = spawn_stale_services()
        paths_file.write_text(json.dumps({'tls_lock': '/run/trial-tls.lock', 'renewal_timer': 'bad'}))
        try:
            proc_inst = subprocess.run([*PY, new / 'scripts/install.py'], text=True, capture_output=True)
            assert proc_inst.returncode == 0, proc_inst
            assert PENDING.exists()
            assert stale['gateway-wildcard.service'].poll() is None
            proc_chk = subprocess.run([*PY, new / 'scripts/check.py'], text=True, capture_output=True)
            assert proc_chk.returncode != 0 and '/etc/ce-edge/paths.json' in proc_chk.stderr, proc_chk
            assert not PENDING.exists()
            assert stale['gateway-wildcard.service'].poll() is None
        finally:
            paths_file.write_bytes(orig_paths)
            cleanup_services(stale)
            stale = {}

        # Staging and checking while old code is active keeps OLD_LOCK intact.
        stage(new)
        assert OLD_LOCK.exists()

        # Holding the old lock or tls_lock blocks switching on without dropping the checked receipt.
        with hold_lock(OLD_LOCK):
            script(new, 'switch-on', NAME, TARGET, fail=True)
            assert PENDING.exists()
        with hold_lock(TLS_LOCK):
            script(new, 'switch-on', NAME, TARGET, fail=True)
            assert PENDING.exists()

        # Interrupt switch-on right after replace gateway.py (before replace rpc.py) while a 0.1.3 RPC
        # is held in receive(): the waiting RPC is already drained and no fresh RPC can run before undo.
        delayed_cut = open_waiting_rpc()
        waiting.append(delayed_cut)
        interrupt('switch-on', 'replace gateway.py', 'stop')
        out_cut, _ = delayed_cut.communicate(
            json.dumps(dict(api_version='ce-edge/v1', op='route.list', params={})).encode(), timeout=10)
        waiting.remove(delayed_cut)
        assert delayed_cut.returncode == 0 and json.loads(out_cut)['error'] == 'interrupted', out_cut
        fresh_cut = subprocess.run([RPC, '--caller', 'team'],
                                   input=json.dumps(dict(api_version='ce-edge/v1', op='route.list', params={})),
                                   text=True, capture_output=True)
        assert fresh_cut.returncode != 0, fresh_cut
        script(new, 'undo')
        assert not PENDING.exists() and OLD_LOCK.exists()
        assert rpc('edge.health', hostname=KEEP)['tested'] is True

        # Package expire.py respects the installed 0.1.3 lock during recovery when OLD_LOCK is held.
        rollback = STATE / 'rollback.json'
        req_set = dict(api_version='ce-edge/v1', op='route.preview.set',
                       params=dict(hostname=NAME, target=TARGET, ttl_hours=1))
        old_rpc_code = '\n'.join([
            'import os, sys',
            'sys.path.insert(0, "/usr/local/lib/ce-edge")',
            'import gateway, rpc',
            'orig = gateway.atomic',
            'def stop_at(path, data):',
            '    orig(path, data)',
            '    if path.name == "rollback.json":',
            '        os._exit(77)',
            'gateway.atomic = stop_at',
            'rpc.main()',
        ])
        stopped_old = subprocess.run([*PY, '-c', old_rpc_code, '--caller', 'team'],
                                     input=json.dumps(req_set), text=True)
        assert stopped_old.returncode == 77 and rollback.exists()
        saved_rb = rollback.read_bytes()
        with hold_lock(OLD_LOCK):
            run(*PY, 'expire.py', cwd=new)
            assert rollback.exists() and rollback.read_bytes() == saved_rb
        run(*PY, 'expire.py', cwd=new)
        assert not rollback.exists()

        # switch-on drains waiting 0.1.3 RPCs (route and health), stops stale services, and retires OLD_LOCK
        # so finishing stdin on those drained processes cannot recreate OLD_LOCK.
        stage(new)
        waiting_route = open_waiting_rpc()
        waiting_health = open_waiting_rpc()
        waiting.extend([waiting_route, waiting_health])
        stale = spawn_stale_services()
        script(new, 'switch-on', NAME, TARGET)
        assert_services_stopped(stale)
        stale = {}
        assert not PENDING.exists() and VERIFIED.exists()
        assert LOCK.exists() and not OLD_LOCK.exists()
        for proc, payload in [
            (waiting_route, dict(api_version='ce-edge/v1', op='route.list', params={})),
            (waiting_health, dict(api_version='ce-edge/v1', op='edge.health', params={})),
        ]:
            out, _ = proc.communicate(json.dumps(payload).encode(), timeout=10)
            waiting.remove(proc)
            assert proc.returncode == 0 and json.loads(out)['error'] == 'interrupted', out
        assert not OLD_LOCK.exists()

        # After the update, runtime operations use only the neutral lock name.
        assert rpc('edge.health', hostname=KEEP)['tested'] is True
        run(*PY, 'expire.py', cwd=new)
        assert not OLD_LOCK.exists()

        # Repeat trial is blocked by tls_lock or invalid paths.json (without stopping a running renewal),
        # succeeds while holding tls_lock itself without touching OLD_LOCK, and stops stale services.
        with hold_lock(TLS_LOCK):
            script(new, 'try', NAME, TARGET, fail=True)
        stale = spawn_stale_services()
        paths_file.unlink()
        try:
            proc_try = subprocess.run([*PY, new / 'scripts/try.py', NAME, TARGET], text=True, capture_output=True)
            assert proc_try.returncode != 0 and '/etc/ce-edge/paths.json' in proc_try.stderr, proc_try
            assert stale['gateway-wildcard.service'].poll() is None
            assert not PENDING.exists() and VERIFIED.exists()
            proc_undo = subprocess.run([*PY, new / 'scripts/undo.py'], text=True, capture_output=True)
            assert proc_undo.returncode != 0 and '/etc/ce-edge/paths.json' in proc_undo.stderr, proc_undo
            assert stale['gateway-wildcard.service'].poll() is None
            assert VERIFIED.exists()
        finally:
            paths_file.write_bytes(orig_paths)
            cleanup_services(stale)
            stale = {}

        stale = spawn_stale_services()
        script(new, 'try', NAME, TARGET)
        assert_services_stopped(stale)
        stale = {}
        assert not OLD_LOCK.exists()

        # Interrupted try when VERIFIED['before'] is an old-lock gateway: OLD_LOCK stays absent during
        # the neutral trial, then is acquired and held during legacy recovery back to old_gw.
        interrupt('try', 'replace pending.json')
        assert not VERIFIED.exists() and not PENDING.exists()
        assert OLD_LOCK.exists()
        assert rpc('edge.health', hostname=KEEP)['tested'] is True

        # Re-update from old_gw to test lock contention on undo and waiting RPC drain across undo.
        install(new)
        assert LOCK.exists() and not OLD_LOCK.exists()

        with hold_lock(LOCK):
            busy = run(RPC, '--caller', 'team',
                       input=json.dumps(dict(api_version='ce-edge/v1', op='route.list', params={})),
                       text=True, capture_output=True)
            assert json.loads(busy.stdout)['error'] == 'busy', busy.stdout
            script(new, 'undo', fail=True)

        with hold_lock(OLD_LOCK):
            assert rpc('route.list')['routes'][0]['hostname'] == KEEP
            script(new, 'undo', fail=True)

        with hold_lock(TLS_LOCK):
            script(new, 'undo', fail=True)

        # Undo back to the old-lock gateway drains waiting new RPCs, stops stale services,
        # keeps OLD_LOCK, and restores working old RPCs.
        waiting_new = open_waiting_rpc()
        waiting.append(waiting_new)
        stale = spawn_stale_services()
        script(new, 'undo')
        assert_services_stopped(stale)
        stale = {}
        out_new, _ = waiting_new.communicate(
            json.dumps(dict(api_version='ce-edge/v1', op='route.list', params={})).encode(), timeout=10)
        waiting.remove(waiting_new)
        assert waiting_new.returncode == 0 and json.loads(out_new)['error'] == 'interrupted', out_new
        assert not VERIFIED.exists() and not PENDING.exists()
        assert OLD_LOCK.exists()
        assert rpc('edge.health', hostname=KEEP)['tested'] is True
    finally:
        for proc in waiting:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=5)
        cleanup_services(stale)
        paths_file.write_bytes(orig_paths)
        gw.write_bytes(orig_gw)
        if b"LOCK = Path('/run/ce-preview-edge.lock')" not in orig_gw:
            OLD_LOCK.unlink(missing_ok=True)
    print('Update, recovery and undo serialized across route and TLS locks, drained waiting RPCs and stale services, and retired the old lock')


empty = state()
assert not LIB.exists()
mask = os.umask(0o077)
try:
    install(new)
finally:
    os.umask(mask)
assert LIB.stat().st_mode & 0o7777 == 0o755
assert LOCK.exists() and not OLD_LOCK.exists()
wrapper = subprocess.run([LIB / 'forced', 'team'], user='nobody', group='nogroup', extra_groups=[],
                         cwd='/', env={'SSH_ORIGINAL_COMMAND': 'id'}, capture_output=True)
assert wrapper.returncode == 1 and json.loads(wrapper.stdout)['error'] == 'forced command only'
print('Unprivileged caller executed the restricted wrapper after installation under umask 077')
script(new, 'try', NAME, TARGET)
wildcard_undo_guard()
undo(new, 'uninstalled', empty)
print('Fresh installation, public test and undo passed')
last_gateway()

# Start from an unnumbered install, including an existing active preview.
for name in ('gateway.py', 'rpc.py', 'certificates.py', 'health.py', 'expire.py', 'forced'):
    shutil.copy(old / name, LIB / name)
shutil.copy(old / 'ce-edge-rpc', RPC)
for unit in (TIMER, SERVICE):
    shutil.copy(old / unit, UNITS / unit)
LIB.chmod(0o751)
ROUTES.write_text('{"schema":"ce-edge-routes/v1","routes":{},"previous":{}}\n')
group_access()
rpc('route.preview.set', hostname=KEEP, target='127.0.0.1:20001', ttl_hours=3)
deadline = rpc('route.list')['routes'][0]['expires_at']
original_routes = ROUTES.read_bytes()
exercise_failures(state(), disabled=True)
Path('/root/enabled').touch()
Path('/run/active').touch()
hand = state()
assert not any((VERIFIED.exists(), PENDING.exists(), (LIB / 'VERSION').exists(), (LIB / 'COMMIT').exists()))
exercise_failures(hand)
assert LIB.stat().st_mode & 0o7777 == 0o751
print('Hand update and recovery at every switch step passed')
legacy_lock_update()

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
assert LOCK.exists() and not OLD_LOCK.exists()
assert ROUTES.read_bytes() == original_routes
assert rpc('route.list')['routes'][0]['expires_at'] == deadline
assert rpc('edge.health', hostname=KEEP)['tested'] is True
summary = rpc('edge.health')
assert summary['wildcard_expires_at'] is None and summary['renewal'] == {'active': None, 'last_success': None}, summary
site = CONF / '20-added.conf'
content = b'server { listen 80; server_name added.example.test; return 204; }\n'
site.write_bytes(content)
run('nginx', '-t')
protected.append(site)
baseline[str(site)] = hashlib.sha256(content).hexdigest()
undo(new, previous, before)
assert not VERIFIED.exists()
assert (CONFIG / 'paths.json').is_file()
assert rpc('edge.health', hostname=KEEP)['tested'] is True
run(*PY, '-c', f'import sys; sys.path.insert(0, "{LIB}"); import certificates; '
    'assert certificates.settings() == {"email": "ops@example.test", "resolvers": ["192.0.2.53:53"]}')
print('Undo back to previous version kept paths.json intact and tls.json readable')
print('Repeated undo preserved the site added after installation')
print('Verified update from', previous, 'preserved preview deadline and undo passed')
full_registry()
assert LIB.stat().st_mode & 0o7777 == 0o751
print('Foreign site checksums after', checksums(CONF.glob('10-*.conf')))
