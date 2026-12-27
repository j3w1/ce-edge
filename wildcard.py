"""Root-only wildcard certificate staging, live switch, revert and daily renewal."""
import argparse
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import certificates
from gateway import (CONFIG, LOCK, STATE, Refused, atomic, encode, hostname,
                     load_paths, locked, read, read_json, require, validate_grants)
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
    return load_paths(read, config)['tls_lock']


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
    return (current.is_symlink() and all((current.resolve() / f).is_file() for f in PAIR)
            and _points_to((certs or CONFIG / 'certs') / cert_id, current))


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
    certificates.check_chain(chain_path, zone, seconds=None, extra_sans=('*.' + zone,), trust=False)
    try:
        proc = subprocess.run(['openssl', 'x509', '-in', str(chain_path), '-noout', '-checkend', str(renew_before)],
                              input=b'', capture_output=True, env=certificates.ENV, timeout=10)
    except subprocess.SubprocessError:
        raise Refused('certificate check failed') from None
    require(proc.returncode in (0, 1), 'certificate check failed')
    return proc.returncode == 1


class Nginx(rpc.Effects):
    def test(self):
        rpc.run(['nginx', '-t'])

    def reload(self):
        rpc.run(['systemctl', 'reload', 'nginx'])
        rpc.run(['systemctl', 'is-active', '--quiet', 'nginx'])

    def set_timer(self, enabled):
        rpc.run(['systemctl', 'enable' if enabled else 'disable', TIMER])
        rpc.run(['systemctl', 'start' if enabled else 'stop', TIMER])

    def verify_served(self, host, expected_der):
        self.observe({'hostname': host, 'certificate': expected_der})


def _active_host(state_dir, cert_id):
    raw = read(state_dir / 'routes.json')
    routes = read_json(raw).get('routes', {}) if raw is not None else {}
    return next((n for n, r in sorted(routes.items())
                 if isinstance(r, dict) and r.get('kind') != 'private' and r.get('certificate') == cert_id), None)


def _set_link(path, target):
    if target is None:
        atomic(path, None)
    else:
        path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        atomic_symlink(path, target)


def _read_link(cert_path):
    require(cert_path.is_symlink() or not cert_path.exists(), 'certificate path must be a symlink')
    return os.readlink(cert_path) if cert_path.is_symlink() else None


def _transact(fx, apply_fn, rollback_fn, *, verify_fn=None, timer=None,
              restore_timer=True, commit_fn=None, rollback_done_fn=None):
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
        saved_sigs = {s: signal.signal(s, signal.SIG_IGN) for s in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM)}
        try:
            if timer_done and restore_timer:
                try:
                    fx.set_timer(not timer)
                except Exception:
                    pass
            rollback_fn()
            try:
                fx.test()
                if reloaded:
                    fx.reload()
            except Exception as err:
                raise Refused('rollback incomplete') from err
            if rollback_done_fn:
                rollback_done_fn()
        finally:
            for s, handler in saved_sigs.items():
                signal.signal(s, handler)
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


def _read_switch(path, zone, cert_id):
    if (raw := read(path, 4096)) is None:
        return None
    record = read_json(raw)
    previous = record.get('previous')
    require(record.get('zone') == zone and record.get('certificate') == cert_id
            and 'previous' in record and (previous is None or (isinstance(previous, str) and previous)),
            'invalid switch record')
    return record


def _activate(zone, cert_id, lock_fd, *, link_cert, state_dir, certs_dir, route_lock, fx, ca, clock):
    live_dir = ensure_dir(ensure_dir(ensure_dir(ensure_dir(state_dir) / 'wildcard') / zone) / 'live')
    gens_dir, current, switched = ensure_dir(live_dir / 'generations'), live_dir / 'current', live_dir / 'switched.json'
    require(current.is_symlink() or not current.exists(), 'invalid live link')
    require(read(state_dir / 'rollback.json', 4 << 20) is None, 'rollback pending')
    cert_path = certs_dir / cert_id
    if link_cert:
        _read_link(cert_path)
        if _read_switch(switched, zone, cert_id) is None:
            require(not _points_to(cert_path, current), 'invalid live link')
    chain_data, key_data = _order_pair(zone, live_dir, lock_fd, server=None, trust=True, ca=ca)
    gen_id = f'{int(clock())}-{secrets.token_hex(4)}'
    gen_dir = ensure_dir(gens_dir / gen_id)
    atomic(gen_dir / 'privkey.pem', key_data)
    atomic(gen_dir / 'fullchain.pem', chain_data)
    expected_der, _ = certificates.openssl('x509', '-in', str(gen_dir / 'fullchain.pem'), '-outform', 'DER')
    try:
        with locked(route_lock):
            require(read(state_dir / 'rollback.json', 4 << 20) is None, 'rollback pending')
            old_current = os.readlink(current) if current.is_symlink() else None
            old_link = _read_link(cert_path) if link_cert else None
            prior_record = _read_switch(switched, zone, cert_id) if link_cert else None
            if link_cert and prior_record is None:
                require(not _points_to(cert_path, current), 'invalid live link')
            orig_previous = prior_record['previous'] if prior_record is not None else old_link
            others = [p for p in (state_dir / 'wildcard').glob('*/live/switched.json') if p != switched]

            def apply_fn():
                if link_cert and prior_record is None:
                    atomic(switched, encode({'zone': zone, 'certificate': cert_id,
                                             'previous': orig_previous, 'phase': 'pending'}))
                atomic_symlink(current, Path('generations') / gen_id)
                if link_cert:
                    _set_link(cert_path, current)

            def rollback_fn():
                _set_link(current, old_current)
                if link_cert:
                    _set_link(cert_path, old_link)
                shutil.rmtree(gen_dir, ignore_errors=True)
                atomic(live_dir / 'outcome.json', encode({'phase': 'failed', 'zone': zone}))

            host = _active_host(state_dir, cert_id)
            _transact(
                fx, apply_fn, rollback_fn,
                verify_fn=(lambda: fx.verify_served(host, expected_der)) if host else None,
                timer=True if link_cert else None,
                restore_timer=prior_record is None and not others,
                commit_fn=(lambda: atomic(switched, encode({
                    'zone': zone, 'certificate': cert_id, 'previous': orig_previous, 'phase': 'active',
                }))) if link_cert else None,
                rollback_done_fn=(lambda: atomic(switched, None)) if (link_cert and prior_record is None) else None,
            )
    except BaseException:
        if not (current.is_symlink() and current.resolve() == gen_dir.resolve()):
            shutil.rmtree(gen_dir, ignore_errors=True)
        raise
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
    switched = state_dir / 'wildcard' / name / 'live' / 'switched.json'
    require((record := _read_switch(switched, name, cert_id)) is not None, 'zone not switched')
    cert_path = certs_dir / cert_id
    with locked(route_lock or LOCK):
        require(read(state_dir / 'rollback.json', 4 << 20) is None, 'rollback pending')
        current_link = _read_link(cert_path)
        host = _active_host(state_dir, cert_id)
        others = [p for p in (state_dir / 'wildcard').glob('*/live/switched.json') if p != switched]

        def verify_fn():
            if host and (cert_path / 'fullchain.pem').exists():
                der, _ = certificates.openssl('x509', '-in', str(cert_path / 'fullchain.pem'), '-outform', 'DER')
                fx.verify_served(host, der)

        def rollback_revert():
            atomic(switched, encode(record))
            _set_link(cert_path, current_link)

        _transact(fx, lambda: _set_link(cert_path, record['previous']),
                  rollback_revert,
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
