"""Root-only gateway update. Run from a trusted, verified package."""
import contextlib
import hashlib
import os
from pathlib import Path
import re
import runpy
import selectors
import signal
import subprocess
import sys
import tempfile
import time

PACKAGE = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(PACKAGE))
from gateway import (CONFIG, LOCK, PATHS_FILE, STATE, SCHEMA, Refused, atomic,
                     encode, load_paths, locked, read, read_json, require)

OLD_LOCK = Path('/run/ce-preview-edge.lock')

LIB = Path('/usr/local/lib/ce-edge')
UNITS = Path('/etc/systemd/system')
TIMER = 'gateway-expire.timer'
SERVICES = ('gateway-expire.service', 'gateway-wildcard.service')
CONF = Path('/etc/nginx/conf.d/70-gateway.conf')
ROUTES = STATE / 'routes.json'
EMPTY = encode(dict(schema=SCHEMA, routes={}, previous={}))
WORK = STATE / 'release-state'
PENDING = WORK / 'pending.json'
VERIFIED = WORK / 'verified.json'
TRIAL = WORK / 'trial.json', WORK / 'trial-rollback.json'
FILES = {n: LIB / n for n in ('gateway.py', 'certificates.py', 'rpc.py', 'health.py',
                              'expire.py', 'wildcard.py', 'forced', 'VERSION', 'COMMIT')}
FILES.update({'ce-edge-rpc': Path('/usr/local/bin/ce-edge-rpc'),
              'ce-edge-wildcard': Path('/usr/local/bin/ce-edge-wildcard'),
              TIMER: UNITS / TIMER, 'gateway-expire.service': UNITS / 'gateway-expire.service',
              'gateway-wildcard.timer': UNITS / 'gateway-wildcard.timer',
              'gateway-wildcard.service': UNITS / 'gateway-wildcard.service'})


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, timeout=30,
                          env={'PATH': '/usr/bin:/usr/sbin', 'LANG': 'C'}).stdout


def reload_nginx():
    run('nginx', '-t')
    run('systemctl', 'reload', 'nginx')
    run('systemctl', 'is-active', '--quiet', 'nginx')


def timer():
    # A missing unit is expected on a fresh install. Fail on other unknown states.
    fields = dict(line.split('=', 1) for line in run(
        'systemctl', 'show', '-p', 'LoadState,UnitFileState,ActiveState', TIMER).decode().splitlines())
    if fields['LoadState'] == 'not-found':
        return [False, False]
    require(fields['LoadState'] == 'loaded' and fields['UnitFileState'] in ('enabled', 'disabled')
            and fields['ActiveState'] in ('active', 'inactive'), 'unexpected timer state')
    return [fields['UnitFileState'] == 'enabled', fields['ActiveState'] == 'active']


def set_timer(enabled, active):
    run('systemctl', 'enable' if enabled else 'disable', TIMER)
    run('systemctl', 'start' if active else 'stop', TIMER)


def stop_services():
    for unit in SERVICES:
        proc = subprocess.run(('systemctl', 'stop', unit), input=b'', capture_output=True, timeout=30,
                              env={'PATH': '/usr/bin:/usr/sbin', 'LANG': 'C'})
        if proc.returncode == 0 or (proc.returncode == 5 and b'not loaded' in proc.stderr.lower()):
            continue
        raise subprocess.CalledProcessError(proc.returncode, proc.args, proc.stdout, proc.stderr)


def snapshot():
    return {name: None if (data := read(path)) is None else [path.stat().st_mode & 0o777, data.decode()]
            for name, path in FILES.items()}


def groups():
    return {name: path.stat().st_gid for name, path in FILES.items() if path.exists()}


def _ancestors():
    seen = set()
    pid = os.getpid()
    while pid > 1 and pid not in seen:
        seen.add(pid)
        try:
            stat_text = Path(f'/proc/{pid}/stat').read_text()
            ppid = int(stat_text.rsplit(')', 1)[1].split()[1])
        except (OSError, IndexError, ValueError):
            break
        pid = ppid
    return seen


def _active_rpcs(old_rpc_stat):
    skip = _ancestors()
    rpc_bin = str(FILES['ce-edge-rpc']).encode()
    rpc_paths = {str(FILES['rpc.py']), str(FILES['rpc.py']) + ' (deleted)'}
    found = []
    try:
        entries = list(Path('/proc').iterdir())
    except OSError:
        return found
    for entry in entries:
        if not entry.name.isdecimal():
            continue
        pid = int(entry.name)
        if pid in skip:
            continue
        try:
            stat_text = (entry / 'stat').read_text()
            state = stat_text.rsplit(')', 1)[1].split()[0]
            if state == 'Z':
                continue
            cmdline = (entry / 'cmdline').read_bytes().split(b'\x00')
        except (OSError, IndexError):
            continue
        matched = (bool(cmdline) and (
            cmdline[0] == rpc_bin or
            (os.path.basename(cmdline[0]).startswith(b'python') and rpc_bin in cmdline[1:])
        ))
        if not matched:
            try:
                for fd_link in (entry / 'fd').iterdir():
                    try:
                        if old_rpc_stat is not None:
                            info = fd_link.stat()
                            if (info.st_dev, info.st_ino) == old_rpc_stat:
                                matched = True
                                break
                        if os.readlink(fd_link) in rpc_paths:
                            matched = True
                            break
                    except OSError:
                        continue
            except OSError:
                pass
        if matched:
            found.append(pid)
    return found


def drain_rpcs(old_rpc_stat, timeout=5.0):
    deadline = time.monotonic() + timeout
    pids = _active_rpcs(old_rpc_stat)
    if not pids:
        return
    with selectors.DefaultSelector() as selector:
        for pid in pids:
            try:
                pfd = os.pidfd_open(pid)
            except ProcessLookupError:
                continue
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                os.close(pfd)
                continue
            selector.register(pfd, selectors.EVENT_READ, pid)
        try:
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                events = selector.select(remaining)
                if not events:
                    break
                for key, _ in events:
                    selector.unregister(key.fd)
                    os.close(key.fd)
            require(not selector.get_map(), 'active RPC did not exit')
        finally:
            for key in list(selector.get_map().values()):
                selector.unregister(key.fd)
                os.close(key.fd)


def retire_rpc():
    old_rpc_stat = None
    if FILES['rpc.py'].exists():
        info = FILES['rpc.py'].stat()
        old_rpc_stat = (info.st_dev, info.st_ino)
        atomic(FILES['rpc.py'], None)
    drain_rpcs(old_rpc_stat)


def write_files(files, gids=None):
    # Gate and drain waiting RPCs before replacing gateway.py so an abrupt stop
    # cannot leave writers of two lock generations running concurrently.
    retire_rpc()
    ordered = [name for name in FILES if name != 'rpc.py'] + ['rpc.py']
    for name in ordered:
        path = FILES[name]
        if files[name] is None:
            if path.exists():
                atomic(path, None)
            continue
        mode, text = files[name]
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
            try:
                out.write(text.encode())
                out.flush()
                if gids is not None:
                    os.fchown(out.fileno(), -1, gids[name])
                os.fchmod(out.fileno(), mode)
                os.fsync(out.fileno())
                os.replace(out.name, path)
            finally:
                Path(out.name).unlink(missing_ok=True)
        sync(path.parent)


def sync(directory):
    fd = os.open(directory, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def staged():
    return {name: [0o755 if name in ('forced', 'ce-edge-rpc', 'ce-edge-wildcard') else 0o644, read(PACKAGE / name).decode()]
            for name in FILES}


def check(record, paths=None):
    run('sha256sum', '--check', '--strict', str(PACKAGE / 'SHA256SUMS'))
    require(staged() == record['new'], 'staged payload changed')
    for name, (_, text) in record['new'].items():
        if name.endswith('.py') or name in ('ce-edge-rpc', 'ce-edge-wildcard'):
            compile(text, name, 'exec')
    require(not (STATE / 'rollback.json').exists(), 'route recovery required')
    paths = load_paths(read, CONFIG) if paths is None else paths
    unset = [key for key in ('wildcard_certificate', 'renewal_timer') if paths[key] is None]
    if unset:
        print(f'Notice: {PATHS_FILE} leaves {", ".join(unset)} unset; '
              'edge.health will report null without probing them.')
    run('nginx', '-t')


def foreign():
    return {str(p): hashlib.sha256(p.read_bytes()).hexdigest()
            for folder in (CONF.parent, Path('/etc/nginx/sites-enabled'))
            for p in folder.glob('*') if p != CONF and p.is_file()}


def baseline():
    registry = read(ROUTES)
    config = read(CONF)
    if registry is None:
        require(config is None, 'missing route list')
    else:
        import rpc
        rpc.gateway().load()
    return dict(files=snapshot(), groups=groups(), timer=timer(), sites=foreign(), fresh=registry is None,
                routes=hashlib.sha256(registry or EMPTY).hexdigest(),
                config=None if config is None else config.decode())


def version():
    if not (LIB / 'VERSION').exists():
        return 'hand install' if (LIB / 'rpc.py').exists() else 'uninstalled'
    return run(sys.executable, '-I', '-B', '-c',
               f'import sys; sys.path.insert(0, "{LIB}"); import health; print(health.version())').decode().strip()


def reload_restored(record):
    reload_nginx()
    if 'trial_name' in record:
        from rpc import Effects
        Effects().confirm(record['trial_name'], False, None)


def restore(record, receipt):
    if 'before' in record:
        before = record['before']
        registry = read(ROUTES) or EMPTY
        routes = read_json(registry)['routes']
        names = ', '.join(sorted(routes)) or 'none'
        # A normal writer needs its own snapshot and the installed gateway.
        # The installer's private trial-rollback.json belongs to this undo.
        rollback = read(STATE / 'rollback.json', 4 << 20)
        if rollback is not None:
            name = read_json(rollback)['name']
            raise SystemExit(f'Interrupted route change for {name}. Current routes: {names}. '
                             'Run python3 -I expire.py as root from the verified package, then retry scripts/undo.py.')
        sites = foreign()
        trial = receipt == PENDING and 'trial_name' in record
        if trial and hashlib.sha256(registry).hexdigest() == before['routes']:
            # The temporary test projection can survive a power loss.
            config = before['config']
            original = None if config is None else config.encode()
            if read(CONF) != original:
                atomic(CONF, original)
        if routes and any(before['files'][path] is None for path in ('forced', 'ce-edge-rpc', 'rpc.py', 'gateway.py')):
            # Finish an interrupted trial without uninstalling the only way
            # to manage live routes. Keep the receipt for a later retry.
            if trial:
                reload_restored(record)
            raise SystemExit(f'Cannot remove the last gateway. Live routes: {names}. '
                             'Run ce-edge list --json on the client. Have the owners remove the routes '
                             'before retrying scripts/undo.py.')
        switched = sorted(p.parents[1].name for p in (STATE / 'wildcard').glob('*/live/switched.json'))
        if switched and any(before['files'].get(path) is None for path in (
                'wildcard.py', 'ce-edge-wildcard', 'gateway-wildcard.service', 'gateway-wildcard.timer')):
            if trial:
                reload_restored(record)
            raise SystemExit(f'Cannot undo while wildcard renewal is switched for: {", ".join(switched)}. '
                             'Run ce-edge-wildcard revert ZONE as root before retrying scripts/undo.py.')
        # Retire outstanding RPCs under the lock before dismantling the
        # last installation, even if undo itself stops halfway through.
        if before['files']['rpc.py'] is None:
            retire_rpc()
        if before['fresh'] and read(ROUTES) == EMPTY:
            atomic(ROUTES, None)
        run('systemctl', 'daemon-reload')
        if FILES[TIMER].exists():
            set_timer(False, False)
        write_files(before['files'], before.get('groups'))
        run('systemctl', 'daemon-reload')
        stop_services()
        if FILES[TIMER].exists():
            set_timer(*before['timer'])
        reload_restored(record)
        require(snapshot() == before['files'] and timer() == before['timer'], 'restore incomplete')
        if 'groups' in before:
            require(groups() == before['groups'], 'file groups changed')
        require(foreign() == sites, 'site files changed')
        old = before['files']['VERSION']
        if old:
            require(version() == old[1].strip(), 'unexpected restored version')
    for path in TRIAL:
        atomic(path, None)
    if 'prior' in record:
        prior = record['prior']
        if receipt == PENDING and receipt_data(VERIFIED) != prior:
            atomic(VERIFIED, None if prior is None else prior.encode())
    restored = version()
    atomic(receipt, None)
    print('After undo:', restored)


def activate(record, name, target):
    record['before'] = baseline()
    record['prior'] = receipt_data(VERIFIED)
    atomic(PENDING, encode(record))
    # Create the wrapper's directory traversable in one step. Never chmod an
    # existing installation or leave a root-only directory after a stop.
    mask = os.umask(0o022)
    try:
        LIB.mkdir(mode=0o755, exist_ok=True)
    finally:
        os.umask(mask)
    sync(LIB.parent)
    write_files(record['new'])
    if record['before']['fresh']:
        atomic(ROUTES, EMPTY)
    run('systemctl', 'daemon-reload')
    set_timer(True, True)
    reload_nginx()
    verify(record, name, target)


def verify(record, name, target):
    def remember(hostname):
        record['trial_name'] = hostname
        atomic(PENDING, encode(record))

    sys.path.insert(0, str(LIB))
    sys.modules.pop('rpc', None)
    runpy.run_path(str(PACKAGE / 'scripts/try.py'))['exercise'](name, target, *TRIAL, remember)
    for path in TRIAL:
        atomic(path, None)
    require(snapshot() == record['new'] and timer() == [True, True], 'activation incomplete')
    require(hashlib.sha256(read(ROUTES)).hexdigest() == record['before']['routes'], 'route list changed')
    require(foreign() == record['before']['sites'], 'site files changed')
    require(version() == record['new']['VERSION'][1].strip(), 'wrong installed version')
    stop_services()
    # Keep the pending snapshot (including the previous receipt) until the
    # replacement and its directory entry are durable. Never chain snapshots.
    atomic(VERIFIED, encode({k: v for k, v in record.items() if k not in ('prior', 'trial_name')}))
    atomic(PENDING, None)


def recover(record):
    # An error syncing the last unlink can leave only the in-memory snapshot.
    if 'before' in record and not PENDING.exists():
        atomic(PENDING, encode(record))
    restore(record, PENDING)


def receipt_data(path):
    data = read(path, 8 << 20)
    return data.decode() if data is not None else None


def receipt(path):
    data = receipt_data(path)
    return read_json(data) if data else None


def gateway_uses_old_lock(data):
    if data is None:
        return False
    pattern = rb"^LOCK\s*=\s*Path\('" + re.escape(str(OLD_LOCK).encode()) + rb"'\)\s*$"
    return re.search(pattern, data, re.M) is not None


def active_uses_old_lock():
    try:
        data = read(FILES['gateway.py'])
    except (OSError, Refused):
        return True
    return gateway_uses_old_lock(data)


def before_uses_old_lock(before):
    if not isinstance(before, dict):
        return True
    files = before.get('files')
    if not isinstance(files, dict):
        return True
    gw = files.get('gateway.py')
    if gw is None:
        return False
    if isinstance(gw, list) and len(gw) == 2 and isinstance(gw[1], str):
        return gateway_uses_old_lock(gw[1].encode())
    return True


def main(step):
    require(os.geteuid() == 0, 'root required')
    os.chdir(PACKAGE)
    with contextlib.ExitStack() as stack:
        tls_held = False
        old_lock_held = False

        def ensure_tls_lock(paths):
            nonlocal tls_held
            if not tls_held:
                stack.enter_context(locked(paths['tls_lock']))
                tls_held = True

        def ensure_old_lock():
            nonlocal old_lock_held
            if not old_lock_held:
                stack.enter_context(locked(OLD_LOCK))
                old_lock_held = True

        # Acquire TLS lock first when paths.json is valid (matches wildcard.py lock order).
        paths = None
        try:
            paths = load_paths(read, CONFIG)
        except Refused:
            paths = None
        if paths is not None:
            ensure_tls_lock(paths)
        stack.enter_context(locked(LOCK))
        if active_uses_old_lock() or os.path.lexists(OLD_LOCK):
            ensure_old_lock()
        try:
            STATE.mkdir(mode=0o700, exist_ok=True)
            sync(STATE.parent)
            WORK.mkdir(mode=0o700, exist_ok=True)
            sync(STATE)
            identity = [read(PACKAGE / n).decode().strip() for n in ('VERSION', 'COMMIT')]
            pending = receipt(PENDING)
            if pending:
                require(pending['id'] == identity, 'another release pending')
            if step == 'undo':
                current = pending or receipt(VERIFIED)
                if current and current['id'] == identity:
                    if 'before' in current:
                        if paths is None:
                            paths = load_paths(read, CONFIG)
                            ensure_tls_lock(paths)
                        if before_uses_old_lock(current['before']):
                            ensure_old_lock()
                    restore(current, PENDING if pending else VERIFIED)
                else:
                    print('After undo:', version())
                return
            verified = receipt(VERIFIED)
            if step == 'install':
                require(not pending, 'undo unfinished update first')
                require(not verified or verified['id'] != identity, 'already installed')
                try:
                    atomic(PENDING, encode(dict(id=identity, new=staged(), checked=False)))
                except BaseException:
                    atomic(PENDING, None)
                    raise
                return
            if step == 'try':
                require(not pending and verified and verified['id'] == identity, 'switch on first')
                if paths is None:
                    paths = load_paths(read, CONFIG)
                    ensure_tls_lock(paths)
                current = baseline()
                require(current['files'] == verified['new'], 'installed files changed')
                for key in ('config', 'routes', 'sites'):
                    verified['before'][key] = current[key]
                # A failed repeat trial undoes the installed release itself.
                verified['prior'] = None
                try:
                    atomic(PENDING, encode(verified))
                    check(verified, paths=paths)
                    verify(verified, *sys.argv[1:])
                except BaseException:
                    if before_uses_old_lock(verified['before']):
                        ensure_old_lock()
                    recover(verified)
                    raise
                return
            require(pending and 'before' not in pending, 'install first or undo interrupted update')
            try:
                if paths is None:
                    paths = load_paths(read, CONFIG)
                    ensure_tls_lock(paths)
                check(pending, paths=paths)
                if step == 'check':
                    pending['checked'] = True
                    atomic(PENDING, encode(pending))
                else:
                    require(pending['checked'], 'check first')
                    activate(pending, *sys.argv[1:])
            except BaseException:
                if 'before' in pending and before_uses_old_lock(pending['before']):
                    ensure_old_lock()
                recover(pending)
                raise
        finally:
            if old_lock_held and not PENDING.exists() and not active_uses_old_lock():
                OLD_LOCK.unlink(missing_ok=True)
