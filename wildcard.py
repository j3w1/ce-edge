"""Root-only wildcard certificate staging, live switch, revert and daily renewal."""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import ssl
import stat
import sys
import tempfile
import time

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import certificates
from gateway import (CONFIG, LOCK, STATE, Refused, atomic, encode, hostname,
                     locked, read, read_json, require, validate_grants)
import rpc

STAGING_SERVER = 'https://acme-staging-v02.api.letsencrypt.org/directory'
TIMER, RENEW_BEFORE, PAIR = 'gateway-wildcard.timer', 30 * 86400, ('fullchain.pem', 'privkey.pem')


def atomic_symlink(link, target):
    tmp = link.parent / f'.{link.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp'
    try:
        os.symlink(str(target), tmp)
        os.replace(tmp, link)
    finally:
        tmp.unlink(missing_ok=True)
    fd = os.open(link.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def ensure_dir(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode)
            and info.st_uid in (0, os.geteuid()) and not info.st_mode & 0o022, 'untrusted directory')
    return path


def tls_lock_path(config=CONFIG):
    require((raw := read(config / 'paths.json', 4096)) is not None, 'paths config missing')
    cfg = read_json(raw)
    require(isinstance(cfg, dict) and set(cfg) <= {'tls_lock', 'wildcard_certificate', 'renewal_timer'}, 'invalid paths config')
    lock = cfg.get('tls_lock')
    require(isinstance(lock, str) and lock.startswith('/') and '\x00' not in lock
            and '..' not in Path(lock).parts and len(Path(lock).parts) > 1, 'invalid tls_lock')
    return Path(lock)


def _grants(cfg_dir):
    require((raw := read(cfg_dir / 'grants.json')) is not None, 'grants missing')
    return validate_grants(read_json(raw))


def preview_zone(grants, zone):
    name = hostname(zone)
    key = '*.' + name
    grant = grants.get(key)
    require(grant and grant['kind'] == 'preview', 'unknown preview zone')
    cert_id = grant['certificate']
    require([k for k, g in grants.items() if k.startswith('*.') and g['certificate'] == cert_id] == [key]
            and not any(k != name and not k.startswith('*.') and g.get('kind') != 'reserved' and k == cert_id
                        for k, g in grants.items()), 'shared certificate identifier')
    return name, cert_id


def make_request(zone, work):
    key, csr = work / 'privkey.pem', work / 'request.csr'
    certificates.openssl('req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
                         '-nodes', '-keyout', str(key), '-out', str(csr), '-subj', '/CN=' + zone,
                         '-addext', f'subjectAltName=DNS:{zone},DNS:*.{zone}')
    os.chmod(key, 0o600)
    return key, csr


def _points_to(link, expected):
    return link.is_symlink() and os.path.normpath(os.path.join(str(link.parent), os.readlink(link))) == os.path.normpath(str(expected))


def is_active_zone(zone, cert_id, *, state=None, certs=None):
    current = (state or STATE) / 'wildcard' / zone / 'live' / 'current'
    if not current.is_symlink() or not all((current.resolve() / f).is_file() for f in PAIR):
        return False
    target = (certs or CONFIG / 'certs') / cert_id
    return _points_to(target, current) if target.is_symlink() else (
        target.is_dir() and all(_points_to(target / f, current / f) for f in PAIR))


def active_wildcard(state=None, certs=None):
    state_dir, certs_dir = state or STATE, certs or (CONFIG / 'certs')
    active = []
    for path in sorted((state_dir / 'wildcard').glob('*/live/switched.json')):
        if (raw := read(path, 4096)) is not None:
            info = read_json(raw)
            zone, cert_id = hostname(info['zone']), hostname(info['certificate'])
            if is_active_zone(zone, cert_id, state=state_dir, certs=certs_dir):
                active.append(certs_dir / cert_id / 'fullchain.pem')
    return ((active[0] if len(active) == 1 else None), 'gateway-wildcard') if active else (None, None)


def needs_renewal(chain_path, zone, *, renew_before=RENEW_BEFORE):
    certificates.check_chain(chain_path, zone, seconds=0, extra_sans=('*.' + zone,), trust=False)
    try:
        certificates.openssl('x509', '-in', str(chain_path), '-noout', '-checkend', str(renew_before))
        return False
    except Refused:
        return True


class Nginx:
    def __init__(self, context=None):
        self.context = context

    def test(self):
        rpc.run(['nginx', '-t'])

    def reload(self):
        rpc.run(['systemctl', 'reload', 'nginx'])
        rpc.run(['systemctl', 'is-active', '--quiet', 'nginx'])

    def set_timer(self, enabled):
        rpc.run(['systemctl', 'enable' if enabled else 'disable', TIMER])
        rpc.run(['systemctl', 'start' if enabled else 'stop', TIMER])

    def verify_served(self, host, expected_der):
        ctx = self.context or ssl.create_default_context()
        for attempt in range(4):
            if attempt:
                time.sleep(0.25)
            try:
                with socket.create_connection(('127.0.0.1', 443), timeout=5) as sock, \
                        closing(ctx.wrap_socket(sock, server_hostname=host)) as tls:
                    if tls.getpeercert(binary_form=True) == expected_der:
                        return
            except (ssl.SSLError, OSError):
                pass
        raise Refused('certificate reload check failed')


def _active_host(state_dir, cert_id):
    raw = read(state_dir / 'routes.json')
    routes = read_json(raw).get('routes', {}) if raw is not None else {}
    return next((n for n, r in sorted(routes.items())
                 if isinstance(r, dict) and r.get('kind') != 'private' and r.get('certificate') == cert_id), None)


def _capture(cert_path, backup_dir=None):
    if cert_path.is_symlink() or not cert_path.exists():
        return {'link': os.readlink(cert_path) if cert_path.is_symlink() else None}
    require(cert_path.is_dir() and {p.name for p in cert_path.iterdir()} == set(PAIR), 'unexpected certificate directory')
    entries = {}
    for fname in PAIR:
        item = cert_path / fname
        if item.is_symlink():
            entries[fname] = {'link': os.readlink(item)}
        else:
            require((data := read(item, 65536)) is not None, 'invalid certificate directory')
            mode = stat.S_IMODE(item.lstat().st_mode)
            if backup_dir is not None:
                atomic(ensure_dir(backup_dir) / fname, data)
            entries[fname] = {'backup': backup_dir.name if backup_dir else None, 'mode': mode}
    return {'dir': entries}


def _restore(cert_path, saved, gens_dir):
    if 'link' in saved:
        if saved['link'] is None:
            atomic(cert_path, None)
        else:
            cert_path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            atomic_symlink(cert_path, saved['link'])
        return
    for fname, item in saved['dir'].items():
        if 'link' in item:
            atomic_symlink(cert_path / fname, item['link'])
        else:
            require((data := read(gens_dir / item['backup'] / fname, 65536)) is not None, 'backup missing')
            atomic(cert_path / fname, data)
            os.chmod(cert_path / fname, item['mode'])


def _transact(fx, apply_fn, rollback_fn, *, verify_fn=None, timer=None, commit_fn=None):
    reloaded = timer_done = False
    try:
        apply_fn()
        fx.test()
        reloaded = True
        fx.reload()
        if verify_fn:
            verify_fn()
        if timer is not None:
            timer_done = True
            fx.set_timer(timer)
        if commit_fn:
            commit_fn()
    except BaseException:
        if timer_done:
            try:
                fx.set_timer(not timer)
            except Exception:
                pass
        rollback_fn()
        try:
            fx.test()
            if reloaded:
                fx.reload()
        except Exception:
            pass
        raise


def _order_pair(zone, store, lock_fd, *, server=None, trust=True, ca=None):
    ensure_dir(store)
    issued, outcome = store / 'certificates' / (zone + '.crt'), store / 'outcome.json'
    atomic(outcome, encode({'phase': 'preflight'}))
    cfg, before = certificates.settings(), read(issued, 65536)
    with tempfile.TemporaryDirectory(dir=store) as work:
        key_path, csr_path = make_request(zone, Path(work))
        csr_data, key_data = read(csr_path, 8192), read(key_path, 8192)
        require(csr_data and key_data, 'key generation failed')
        atomic(outcome, encode({'phase': 'order'}))
        certificates.order(store, csr_path, cfg, lock_fd, server=server, cert_name=zone)
        atomic(outcome, encode({'phase': 'verify'}))
        chain_data = read(issued, 65536)
        require(chain_data and chain_data != before, 'no fresh certificate')
        certificates.check_issued(issued, zone, csr_data, ca=ca, extra_sans=('*.' + zone,),
                                  verify_hosts=(zone, 'check.' + zone), trust=trust)
        return chain_data, key_data


def _activate(zone, cert_id, lock_fd, *, link_cert, state_dir, certs_dir, route_lock, fx, ca, clock):
    live_dir = ensure_dir(ensure_dir(ensure_dir(ensure_dir(state_dir) / 'wildcard') / zone) / 'live')
    gens_dir, current, switched = ensure_dir(live_dir / 'generations'), live_dir / 'current', live_dir / 'switched.json'
    require(not (current.exists() or current.is_symlink()) or current.is_symlink(), 'invalid live link')
    require(read(state_dir / 'rollback.json', 4 << 20) is None, 'rollback pending')
    cert_path = certs_dir / cert_id
    if link_cert:
        _capture(cert_path)
    chain_data, key_data = _order_pair(zone, live_dir, lock_fd, server=None, trust=True, ca=ca)
    gen_id = f'{int(clock())}-{secrets.token_hex(4)}'
    gen_dir = ensure_dir(gens_dir / gen_id)
    atomic(gen_dir / 'privkey.pem', key_data)
    atomic(gen_dir / 'fullchain.pem', chain_data)
    expected_der, _ = certificates.openssl('x509', '-in', str(gen_dir / 'fullchain.pem'), '-outform', 'DER')
    with locked(route_lock):
        require(read(state_dir / 'rollback.json', 4 << 20) is None, 'rollback pending')
        old_current = os.readlink(current) if current.is_symlink() else None
        backup = _capture(cert_path, gens_dir / ('prior-' + gen_id)) if link_cert else None
        first_switch = link_cert and read(switched, 4096) is None

        def apply_fn():
            atomic_symlink(current, Path('generations') / gen_id)
            if link_cert:
                if 'link' in backup:
                    cert_path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                    atomic_symlink(cert_path, current)
                else:
                    for fname in PAIR:
                        atomic_symlink(cert_path / fname, current / fname)

        def rollback_fn():
            atomic_symlink(current, old_current) if old_current is not None else atomic(current, None)
            if link_cert:
                _restore(cert_path, backup, gens_dir)
            shutil.rmtree(gen_dir, ignore_errors=True)
            atomic(live_dir / 'outcome.json', encode({'phase': 'failed', 'zone': zone}))

        host = _active_host(state_dir, cert_id)
        _transact(fx, apply_fn, rollback_fn,
                  verify_fn=(lambda: fx.verify_served(host, expected_der)) if host else None,
                  timer=True if first_switch else None,
                  commit_fn=(lambda: atomic(switched, encode({'zone': zone, 'certificate': cert_id, 'previous': backup}))) if first_switch else None)
    atomic(live_dir / 'outcome.json', encode({'phase': 'active', 'zone': zone, 'certificate': cert_id, 'generation': gen_id}))
    return gen_id


def stage(zone, *, state=None, config=None, ca=None, server=STAGING_SERVER):
    cfg_dir, state_dir = config or CONFIG, state or STATE
    name, _ = preview_zone(_grants(cfg_dir), zone)
    with locked(tls_lock_path(cfg_dir)) as lock_fd:
        store = ensure_dir(ensure_dir(ensure_dir(ensure_dir(state_dir) / 'wildcard') / name) / 'staging')
        chain_data, key_data = _order_pair(name, store, lock_fd, server=server, trust=False, ca=ca)
        atomic(store / 'privkey.pem', key_data)
        atomic(store / 'fullchain.pem', chain_data)
        atomic(store / 'outcome.json', encode({'phase': 'verified', 'mode': 'staging', 'zone': name}))
        return {'mode': 'staging', 'zone': name, 'store': str(store), 'live_changed': False}


def switch(zone, *, state=None, certs=None, config=None, route_lock=None, effects=None, ca=None, clock=time.time):
    cfg_dir, state_dir = config or CONFIG, state or STATE
    name, cert_id = preview_zone(_grants(cfg_dir), zone)
    with locked(tls_lock_path(cfg_dir)) as lock_fd:
        gen_id = _activate(name, cert_id, lock_fd, link_cert=True, state_dir=state_dir,
                           certs_dir=certs or (cfg_dir / 'certs'), route_lock=route_lock or LOCK,
                           fx=effects or Nginx(), ca=ca, clock=clock)
        return {'mode': 'live', 'zone': name, 'certificate': cert_id, 'generation': gen_id}


def revert(zone, *, state=None, certs=None, config=None, route_lock=None, effects=None):
    cfg_dir, state_dir = config or CONFIG, state or STATE
    certs_dir, fx = certs or (cfg_dir / 'certs'), effects or Nginx()
    name, cert_id = preview_zone(_grants(cfg_dir), zone)
    live_dir = state_dir / 'wildcard' / name / 'live'
    switched, gens_dir = live_dir / 'switched.json', live_dir / 'generations'
    require((raw := read(switched, 4096)) is not None, 'zone not switched')
    record = read_json(raw)
    require(record.get('zone') == name and record.get('certificate') == cert_id, 'invalid switch record')
    cert_path = certs_dir / cert_id
    with locked(route_lock or LOCK):
        require(read(state_dir / 'rollback.json', 4 << 20) is None, 'rollback pending')
        current_saved = _capture(cert_path, gens_dir / 'revert-tmp')
        host = _active_host(state_dir, cert_id)
        others = [p for p in (state_dir / 'wildcard').glob('*/live/switched.json') if p != switched]

        def verify_fn():
            if host and (cert_path / 'fullchain.pem').exists():
                der, _ = certificates.openssl('x509', '-in', str(cert_path / 'fullchain.pem'), '-outform', 'DER')
                fx.verify_served(host, der)

        _transact(fx, lambda: _restore(cert_path, record['previous'], gens_dir),
                  lambda: _restore(cert_path, current_saved, gens_dir),
                  verify_fn=verify_fn, timer=False if not others else None,
                  commit_fn=lambda: atomic(switched, None))
    return {'mode': 'reverted', 'zone': name, 'certificate': cert_id}


def renew(zone=None, *, state=None, certs=None, config=None, route_lock=None,
          effects=None, ca=None, renew_before=RENEW_BEFORE, clock=time.time):
    cfg_dir, state_dir, certs_dir = config or CONFIG, state or STATE, certs or ((config or CONFIG) / 'certs')
    grants = _grants(cfg_dir)
    targets = ([preview_zone(grants, zone)] if zone is not None else
               [preview_zone(grants, k[2:]) for k in sorted(grants)
                if k.startswith('*.') and is_active_zone(k[2:], grants[k]['certificate'], state=state_dir, certs=certs_dir)])
    if zone is not None:
        require(is_active_zone(*targets[0], state=state_dir, certs=certs_dir), 'zone not active')
    results = []
    for name, cert_id in targets:
        chain = state_dir / 'wildcard' / name / 'live' / 'current' / 'fullchain.pem'
        if not needs_renewal(chain, name, renew_before=renew_before):
            results.append({'zone': name, 'action': 'skip'})
            continue
        with locked(tls_lock_path(cfg_dir)) as lock_fd:
            require(is_active_zone(name, cert_id, state=state_dir, certs=certs_dir), 'zone not active')
            if not needs_renewal(chain, name, renew_before=renew_before):
                results.append({'zone': name, 'action': 'skip'})
                continue
            gen_id = _activate(name, cert_id, lock_fd, link_cert=False, state_dir=state_dir, certs_dir=certs_dir,
                               route_lock=route_lock or LOCK, fx=effects or Nginx(), ca=ca, clock=clock)
            results.append({'zone': name, 'action': 'renewed', 'generation': gen_id})
    return {'mode': 'renew', 'zones': results}


def main(argv=None):
    for sig in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, lambda *_: (_ for _ in ()).throw(Refused('interrupted')))
    os.umask(0o077)
    try:
        require(os.geteuid() == 0, 'root required')
        parser = argparse.ArgumentParser(prog='ce-edge-wildcard')
        sub = parser.add_subparsers(dest='command', required=True)
        for cmd in ('stage', 'switch', 'revert'):
            sub.add_parser(cmd).add_argument('zone')
        sub.add_parser('renew').add_argument('zone', nargs='?')
        args = parser.parse_args(argv)
        result = {'stage': stage, 'switch': switch, 'revert': revert, 'renew': renew}[args.command](args.zone)
        print(json.dumps({'ok': True, 'result': result}, separators=(',', ':')))
        return 0
    except Refused as error:
        reason = str(error)
    except BlockingIOError:
        reason = 'busy'
    except Exception:
        reason = 'operation failed'
    print(json.dumps({'ok': False, 'error': reason}, separators=(',', ':')))
    return 1


if __name__ == '__main__':
    sys.exit(main())
