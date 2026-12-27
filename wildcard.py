"""Root-only wildcard certificate staging, live switch, revert and daily renewal."""
import argparse
from collections import Counter
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import certificates
from gateway import (CONFIG, LOCK, STATE, Refused, atomic, encode, hostname,
                     load_paths, locked, read, read_json, require, validate_grants)
import rpc

STAGING_SERVER = 'https://acme-staging-v02.api.letsencrypt.org/directory'
TIMER, RENEW_BEFORE, PAIR = 'gateway-wildcard.timer', 30 * 86400, ('fullchain.pem', 'privkey.pem')
DNS_SCHEMA = 'ce-edge-dns-records/v1'
DNS_RESPONSE_LIMIT = 2 << 20
NAMECHEAP_URL = 'https://api.namecheap.com/xml.response'
NAMECHEAP_NS = 'http://api.namecheap.com/xml.response'
IP_ECHO_URLS = ('https://api.ipify.org', 'https://ipv4.icanhazip.com')
CGNAT = ipaddress.IPv4Network('100.64.0.0/10')


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, 'redirect refused', headers, fp)


def _https_opener(context=None):
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}), _NoRedirect(),
        urllib.request.HTTPSHandler(context=context or ssl.create_default_context()))


def _public_ipv4(text):
    try:
        addr = ipaddress.IPv4Address(text)
    except ValueError:
        return None
    ok = (addr.is_global and not (addr.is_private or addr.is_loopback or addr.is_link_local
                                  or addr.is_multicast or addr.is_reserved) and addr not in CGNAT)
    return str(addr) if ok else None


def discover_client_ip(api_url=NAMECHEAP_URL, *, opener=None, echo_urls=IP_ECHO_URLS):
    if host := urllib.parse.urlparse(api_url).hostname:
        try:
            if infos := socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_DGRAM):
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.connect(infos[0][4])
                    if local := _public_ipv4(sock.getsockname()[0]):
                        return local
        except OSError:
            pass
    http = opener or _https_opener()
    for url in echo_urls:
        if urllib.parse.urlparse(url).scheme != 'https':
            continue
        try:
            with http.open(urllib.request.Request(url, method='GET'), timeout=10) as resp:
                if resp.status == 200 and len(raw := resp.read(65)) <= 64:
                    if found := _public_ipv4(raw.decode('ascii', errors='strict').strip()):
                        return found
        except (OSError, urllib.error.URLError, ValueError):
            continue
    raise Refused('dns client ip failed')


def find_domain(zone, resolvers):
    labels = hostname(zone).split('.')
    require(isinstance(resolvers, list) and resolvers, 'dns domain lookup failed')
    for idx in range(len(labels) - 1):
        candidate, answered = '.'.join(labels[idx:]), False
        for resolver in resolvers:
            try:
                proc = subprocess.run(
                    ['dig', '@' + resolver.split(':', 1)[0], '+time=3', '+tries=1',
                     '+noall', '+answer', '+comments', candidate, 'SOA'],
                    input=b'', capture_output=True, env=certificates.ENV, timeout=5)
            except (OSError, subprocess.SubprocessError):
                continue
            if proc.returncode != 0 or (b'status: NOERROR,' not in proc.stdout and b'status: NXDOMAIN,' not in proc.stdout):
                continue
            answered = True
            for line in proc.stdout.decode('ascii', errors='replace').splitlines():
                parts = line.split()
                if (len(parts) >= 5 and not line.startswith(';') and parts[0].rstrip('.').lower() == candidate
                        and parts[2].upper() == 'IN' and parts[3].upper() == 'SOA'):
                    return candidate
            break
        require(answered, 'dns domain lookup failed')
    raise Refused('dns domain lookup failed')


def challenge_host_name(zone, domain):
    zone, domain = hostname(zone), hostname(domain)
    if zone == domain:
        return '_acme-challenge'
    require(zone.endswith('.' + domain), 'dns domain mismatch')
    sub = zone[:-len(domain) - 1]
    require(sub and not sub.startswith('.') and not sub.endswith('.'), 'dns domain mismatch')
    return '_acme-challenge.' + sub


def _xml_tag(elem):
    if elem.tag.startswith('{'):
        ns, _, local = elem.tag[1:].partition('}')
        require(ns == NAMECHEAP_NS, 'dns record read failed')
        return local
    return elem.tag


def _record_key(rec):
    return (rec['name'], rec['type'], rec['address'], rec['ttl'],
            -1 if rec['mx_pref'] is None else rec['mx_pref'], rec['is_active'])


def _validate_record(rec):
    require(isinstance(rec, dict) and set(rec) == {'name', 'type', 'address', 'ttl', 'mx_pref', 'is_active'}
            and isinstance(rec['name'], str) and rec['name'] != '' and rec['name'] == rec['name'].strip().lower()
            and isinstance(rec['type'], str) and rec['type'] != '' and rec['type'] == rec['type'].strip().upper()
            and isinstance(rec['address'], str) and type(rec['ttl']) is int and rec['ttl'] >= 0
            and type(rec['is_active']) is bool
            and ((type(rec['mx_pref']) is int and rec['mx_pref'] >= 0) if rec['type'] == 'MX' else rec['mx_pref'] is None),
            'invalid dns record')
    return rec


def _parse_host_elem(elem):
    raw_name, raw_type, raw_addr, raw_ttl = (elem.attrib.get(k) for k in ('Name', 'Type', 'Address', 'TTL'))
    require(isinstance(raw_name, str) and raw_name != '' and raw_name == raw_name.strip()
            and isinstance(raw_type, str) and raw_type != '' and raw_type == raw_type.strip()
            and isinstance(raw_addr, str) and isinstance(raw_ttl, str) and re.fullmatch(r'[0-9]+', raw_ttl),
            'dns record read failed')
    rtype, mx_pref = raw_type.upper(), None
    if rtype == 'MX':
        raw_mx = elem.attrib.get('MXPref')
        require(isinstance(raw_mx, str) and re.fullmatch(r'[0-9]+', raw_mx), 'dns record read failed')
        mx_pref = int(raw_mx)
    raw_active = elem.attrib.get('IsActive', 'true').lower()
    require(raw_active in ('true', 'false'), 'dns record read failed')
    return {'name': raw_name.lower(), 'type': rtype, 'address': raw_addr,
            'ttl': int(raw_ttl), 'mx_pref': mx_pref, 'is_active': raw_active == 'true'}


def parse_namecheap_hosts(xml_bytes, expected_domain):
    expected = hostname(expected_domain)
    require(isinstance(xml_bytes, (bytes, bytearray)) and 0 < len(xml_bytes) <= DNS_RESPONSE_LIMIT,
            'dns record read failed')
    upper = bytes(xml_bytes).upper()
    require(b'<!DOCTYPE' not in upper and b'<!ENTITY' not in upper, 'dns record read failed')
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        raise Refused('dns record read failed') from None
    require(_xml_tag(root) == 'ApiResponse' and root.attrib.get('Status', '').upper() == 'OK', 'dns record read failed')
    cmds = []
    for child in root:
        local = _xml_tag(child)
        if local == 'Errors':
            require(not any(_xml_tag(err) == 'Error' for err in child), 'dns record read failed')
        elif local == 'CommandResponse':
            cmds.append(child)
    require(len(cmds) == 1 and cmds[0].attrib.get('Type', '').lower() == 'namecheap.domains.dns.gethosts',
            'dns record read failed')
    results = [el for el in cmds[0] if _xml_tag(el) == 'DomainDNSGetHostsResult']
    require(len(results) == 1 and results[0].attrib.get('Domain', '').strip().rstrip('.').lower() == expected,
            'dns record read failed')
    res = results[0]
    if 'IsUsingOurDNS' in res.attrib:
        require(res.attrib['IsUsingOurDNS'].strip().lower() == 'true', 'domain not using provider dns')
    records = sorted((_parse_host_elem(el) for el in res if _xml_tag(el) == 'host'), key=_record_key)
    return {'domain': expected, 'email_type': (res.attrib.get('EmailType') or '').strip().upper(), 'records': records}


def read_dns_records(zone, cfg, creds, *, domain=None, api_url=NAMECHEAP_URL, client_ip=None, opener=None):
    target_domain = hostname(domain) if domain is not None else find_domain(zone, cfg['resolvers'])
    challenge_host_name(zone, target_domain)
    sld, tld = target_domain.split('.', 1)
    require(urllib.parse.urlparse(api_url).scheme == 'https', 'dns record read failed')
    require(isinstance(creds, dict) and set(creds) == {'NAMECHEAP_API_USER', 'NAMECHEAP_API_KEY'}
            and all(isinstance(v, str) and v for v in creds.values()), 'invalid credentials')
    http = opener or _https_opener()
    if client_ip is None:
        ip = discover_client_ip(api_url, opener=http)
    else:
        try:
            ip = str(ipaddress.IPv4Address(client_ip))
        except ValueError:
            raise Refused('dns client ip failed') from None
    body = urllib.parse.urlencode({
        'ApiUser': creds['NAMECHEAP_API_USER'], 'ApiKey': creds['NAMECHEAP_API_KEY'],
        'UserName': creds['NAMECHEAP_API_USER'], 'ClientIp': ip,
        'Command': 'namecheap.domains.dns.getHosts', 'SLD': sld, 'TLD': tld,
    }).encode('utf-8')
    req = urllib.request.Request(api_url, data=body, method='POST',
                                 headers={'Content-Type': 'application/x-www-form-urlencoded'})
    try:
        with http.open(req, timeout=30) as resp:
            require(resp.status == 200 and len(raw := resp.read(DNS_RESPONSE_LIMIT + 1)) <= DNS_RESPONSE_LIMIT,
                    'dns record read failed')
    except Refused:
        raise
    except (OSError, urllib.error.URLError, ValueError):
        raise Refused('dns record read failed') from None
    return parse_namecheap_hosts(raw, target_domain)


def save_dns_records(store, zone, snapshot, *, clock=time.time):
    dns_dir, domain = ensure_dir(store / 'dns'), hostname(snapshot['domain'])
    challenge_host_name(zone, domain)
    require(isinstance(snapshot.get('email_type'), str), 'invalid dns record')
    records = sorted((_validate_record(dict(r)) for r in snapshot['records']), key=_record_key)
    data = encode({'schema': DNS_SCHEMA, 'zone': hostname(zone), 'domain': domain,
                   'saved_at': int(clock()), 'email_type': snapshot['email_type'], 'records': records})
    for _ in range(8):
        path = dns_dir / f'{int(clock())}-{secrets.token_hex(6)}.json'
        if not path.exists():
            atomic(path, data)
            return path
    raise Refused('dns snapshot failed')


def load_saved_dns_records(path, zone):
    require((raw := read(path, DNS_RESPONSE_LIMIT)) is not None, 'saved dns list missing')
    try:
        doc = read_json(raw)
    except ValueError:
        raise Refused('invalid saved dns list') from None
    require(isinstance(doc, dict)
            and set(doc) == {'schema', 'zone', 'domain', 'saved_at', 'email_type', 'records'}
            and doc['schema'] == DNS_SCHEMA and doc['zone'] == hostname(zone)
            and type(doc['saved_at']) is int and isinstance(doc['email_type'], str)
            and isinstance(doc['records'], list), 'invalid saved dns list')
    challenge_host_name(zone, doc['domain'])
    doc['records'] = [_validate_record(r) for r in doc['records']]
    return doc


def diff_dns_records(saved, current, *, challenge_host=None):
    before_c = Counter(_record_key(r) for r in saved['records'])
    after_c = Counter(_record_key(r) for r in current['records'])
    missing_c, added_c = before_c - after_c, after_c - before_c
    if challenge_host is not None:
        for key in [k for k in added_c if k[0] == challenge_host and k[1] == 'TXT' and k[5] is True]:
            del added_c[key]

    def _group(counts):
        grouped = {}
        for k in sorted(counts):
            rec = {'name': k[0], 'type': k[1], 'address': k[2], 'ttl': k[3],
                   'mx_pref': None if k[4] < 0 else k[4], 'is_active': k[5]}
            grouped.setdefault((k[0], k[1]), []).extend([rec] * counts[k])
        return grouped

    missing_g, added_g, lost, changed, added = _group(missing_c), _group(added_c), [], [], []
    for pair in sorted(missing_g.keys() | added_g.keys()):
        m_list, a_list = missing_g.get(pair, []), added_g.get(pair, [])
        n = min(len(m_list), len(a_list))
        changed.extend(zip(m_list[:n], a_list[:n]))
        lost.extend(m_list[n:])
        added.extend(a_list[n:])
    diff = {}
    if saved['email_type'] != current['email_type']:
        diff['email_type'] = (saved['email_type'], current['email_type'])
    for name, rows in (('lost', lost), ('changed', changed), ('added', added)):
        if rows:
            diff[name] = rows
    return diff


def _record_detail(rec):
    clean = ''.join(ch if 32 <= ord(ch) < 127 else '?' for ch in rec['address'])
    parts = [clean if len(clean) <= 48 else clean[:45] + '...', f"ttl={rec['ttl']}"]
    if rec['mx_pref'] is not None:
        parts.append(f"mx={rec['mx_pref']}")
    if not rec['is_active']:
        parts.append('inactive')
    return ', '.join(parts)


def format_dns_error(prefix, diff, saved_path):
    items = [f'email_type {diff["email_type"][0] or "none"} -> {diff["email_type"][1] or "none"}'] if 'email_type' in diff else []
    items.extend(f"lost {r['type']} {r['name']} ({_record_detail(r)})" for r in diff.get('lost', ()))
    items.extend(f"changed {o['type']} {o['name']} ({_record_detail(o)} -> {_record_detail(n)})"
                 for o, n in diff.get('changed', ()))
    items.extend(f"added {r['type']} {r['name']} ({_record_detail(r)})" for r in diff.get('added', ()))
    shown = items[:10] + ([f'and {len(items) - 10} more'] if len(items) > 10 else [])
    return f"{prefix}: {'; '.join(shown)} (saved: {saved_path})"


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


def _order_pair(zone, store, lock_fd, *, server=None, trust=True, ca=None, cfg_dir=None, clock=time.time):
    ensure_dir(store)
    issued, outcome = store / 'certificates' / (zone + '.crt'), store / 'outcome.json'
    atomic(outcome, encode({'phase': 'preflight'}))
    cfg, before = certificates.settings(), read(issued, 65536)
    creds = certificates.credentials(cfg_dir)
    dns_before = read_dns_records(zone, cfg, creds)
    saved_path = save_dns_records(store, zone, dns_before, clock=clock)
    with tempfile.TemporaryDirectory(dir=store) as work:
        key_path, csr_path = make_request(zone, Path(work))
        csr_data, key_data = read(csr_path, 8192), read(key_path, 8192)
        require(csr_data and key_data, 'key generation failed')
        saved_copy = load_saved_dns_records(saved_path, zone)
        try:
            dns_ready = read_dns_records(zone, cfg, creds, domain=saved_copy['domain'])
        except Refused as err:
            atomic(outcome, encode({'phase': 'dns-check-failed', 'dns_saved': str(saved_path)}))
            raise Refused(f'{err} before order (saved: {saved_path})') from None
        pre_diff = diff_dns_records(saved_copy, dns_ready, challenge_host=None)
        if pre_diff:
            atomic(outcome, encode({'phase': 'dns-changed-before-order', 'dns_saved': str(saved_path)}))
            raise Refused(format_dns_error('dns records changed before order', pre_diff, saved_path))
        atomic(outcome, encode({'phase': 'order', 'dns_saved': str(saved_path)}))
        order_err = None
        try:
            certificates.order(store, csr_path, cfg, lock_fd, server=server, cert_name=zone)
        except Exception as err:
            order_err = err
        try:
            dns_after = read_dns_records(zone, cfg, creds, domain=saved_copy['domain'])
        except Refused as err:
            atomic(outcome, encode({'phase': 'dns-check-failed', 'dns_saved': str(saved_path)}))
            prefix = f'order failed; {err}' if order_err else str(err)
            raise Refused(f'{prefix} (saved: {saved_path})') from None
        challenge = challenge_host_name(zone, saved_copy['domain'])
        post_diff = diff_dns_records(saved_copy, dns_after, challenge_host=challenge)
        if post_diff:
            atomic(outcome, encode({'phase': 'dns-changed-after-order', 'dns_saved': str(saved_path)}))
            prefix = 'order failed; dns records changed after order' if order_err else 'dns records changed after order'
            raise Refused(format_dns_error(prefix, post_diff, saved_path))
        if order_err is not None:
            raise order_err
        atomic(outcome, encode({'phase': 'verify', 'dns_saved': str(saved_path)}))
        chain_data = read(issued, 65536)
        require(chain_data and chain_data != before, 'no fresh certificate')
        certificates.check_issued(issued, zone, csr_data, ca=ca, extra_sans=('*.' + zone,),
                                  verify_hosts=(zone, 'check.' + zone), trust=trust)
        return chain_data, key_data, saved_path


def _read_switch(path, zone, cert_id):
    if (raw := read(path, 4096)) is None:
        return None
    record = read_json(raw)
    previous = record.get('previous')
    require(record.get('zone') == zone and record.get('certificate') == cert_id
            and 'previous' in record and (previous is None or (isinstance(previous, str) and previous)),
            'invalid switch record')
    return record


def _activate(zone, cert_id, lock_fd, *, link_cert, state_dir, certs_dir, route_lock, fx, ca, clock, cfg_dir=None):
    live_dir = ensure_dir(ensure_dir(ensure_dir(ensure_dir(state_dir) / 'wildcard') / zone) / 'live')
    gens_dir, current, switched = ensure_dir(live_dir / 'generations'), live_dir / 'current', live_dir / 'switched.json'
    require(current.is_symlink() or not current.exists(), 'invalid live link')
    require(read(state_dir / 'rollback.json', 4 << 20) is None, 'rollback pending')
    cert_path = certs_dir / cert_id
    if link_cert:
        _read_link(cert_path)
        if _read_switch(switched, zone, cert_id) is None:
            require(not _points_to(cert_path, current), 'invalid live link')
    chain_data, key_data, saved_path = _order_pair(zone, live_dir, lock_fd, server=None, trust=True, ca=ca,
                                                   cfg_dir=cfg_dir, clock=clock)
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
    atomic(live_dir / 'outcome.json', encode({'phase': 'active', 'zone': zone, 'certificate': cert_id,
                                              'generation': gen_id, 'dns_saved': str(saved_path)}))
    return gen_id, saved_path


def stage(zone, *, state=None, config=None, ca=None, server=STAGING_SERVER, clock=time.time):
    cfg_dir, state_dir = config or CONFIG, state or STATE
    name, _ = preview_zone(_grants(cfg_dir), zone)
    with locked(tls_lock_path(cfg_dir)) as lock_fd:
        store = ensure_dir(ensure_dir(ensure_dir(ensure_dir(state_dir) / 'wildcard') / name) / 'staging')
        chain_data, key_data, saved_path = _order_pair(name, store, lock_fd, server=server, trust=False, ca=ca,
                                                       cfg_dir=config, clock=clock)
        atomic(store / 'privkey.pem', key_data)
        atomic(store / 'fullchain.pem', chain_data)
        atomic(store / 'outcome.json', encode({'phase': 'verified', 'mode': 'staging', 'zone': name,
                                               'dns_saved': str(saved_path)}))
        return {'mode': 'staging', 'zone': name, 'store': str(store), 'live_changed': False,
                'dns_saved': str(saved_path)}


def switch(zone, *, state=None, certs=None, config=None, route_lock=None, effects=None, ca=None, clock=time.time):
    cfg_dir, state_dir = config or CONFIG, state or STATE
    name, cert_id = preview_zone(_grants(cfg_dir), zone)
    with locked(tls_lock_path(cfg_dir)) as lock_fd:
        gen_id, saved_path = _activate(name, cert_id, lock_fd, link_cert=True, state_dir=state_dir,
                                       certs_dir=certs or (cfg_dir / 'certs'), route_lock=route_lock or LOCK,
                                       fx=effects or Nginx(), ca=ca, clock=clock, cfg_dir=config)
        return {'mode': 'live', 'zone': name, 'certificate': cert_id, 'generation': gen_id,
                'dns_saved': str(saved_path)}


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
            gen_id, saved_path = _activate(name, cert_id, lock_fd, link_cert=False, state_dir=state_dir, certs_dir=certs_dir,
                                           route_lock=route_lock or LOCK, fx=effects or Nginx(), ca=ca, clock=clock,
                                           cfg_dir=config)
            results.append({'zone': name, 'action': 'renewed', 'generation': gen_id, 'dns_saved': str(saved_path)})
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
