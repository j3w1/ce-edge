"""The route list and its two projections. Call under the shared nginx lock."""
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import time

API = 'ce-edge/v1'
SCHEMA = 'ce-edge-routes/v1'
# Reserve 4 KiB per name in each 1 MiB file, including room to undo a removal.
NAME_LIMIT = 256
CONFIG = Path('/etc/ce-edge')
STATE = Path('/var/lib/ce-edge')
LOCK = Path('/run/ce-edge.lock')
RETIRED_LOCKS = frozenset({'/run/ce-preview-edge.lock'})
PATHS_FILE = '/etc/ce-edge/paths.json'
PATH_KEYS = frozenset({'tls_lock', 'wildcard_certificate', 'renewal_timer'})
KINDS = {'route.preview.set': 'preview', 'route.site.set': 'site', 'route.private.set': 'private'}
LABEL = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'


class Refused(ValueError):
    """Only fixed diagnostics cross the wire."""


def require(condition, reason='invalid request'):
    if not condition:
        raise Refused(reason)


def hostname(value):
    require(isinstance(value, str) and len(value) <= 253 and
            re.fullmatch(rf'(?:{LABEL}\.)+[a-z][a-z0-9-]*[a-z0-9]?', value)
            and len(value.split('.')[-1]) <= 63 and not value.endswith('-'), 'invalid name')
    return value


def caller_id(value):
    require(isinstance(value, str) and re.fullmatch(LABEL, value), 'invalid caller')
    return value


def socket_path(value):
    require(isinstance(value, str) and len(value) < 108 and
            re.fullmatch(r'/run/(?:[a-zA-Z0-9_-]+/)+[a-zA-Z0-9_-]+\.sock', value),
            'invalid socket')
    return value


def read_json(data):
    def unique(items):
        result = dict(items)
        require(len(result) == len(items), 'duplicate key')
        return result
    return json.loads(data, object_pairs_hook=unique, parse_constant=lambda _: require(False))


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode() + b'\n'


def digest(value):
    return hashlib.sha256(encode(value)).hexdigest()


def read(path, limit=2**20):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid in (0, os.geteuid())
                and not info.st_mode & 0o022, 'untrusted file')
        data = stream.read(limit + 1)
        require(len(data) <= limit, 'file too large')
        return data


def load_paths(reader=read, config=CONFIG):
    try:
        raw = reader(config / 'paths.json', 4096)
    except (OSError, Refused):
        raise Refused(f'{PATHS_FILE}: unreadable or untrusted (tls_lock required)') from None
    require(raw is not None, f'{PATHS_FILE}: missing (tls_lock required)')
    try:
        doc = read_json(raw)
    except ValueError:
        raise Refused(f'{PATHS_FILE}: malformed JSON (tls_lock required)') from None
    require(isinstance(doc, dict), f'{PATHS_FILE}: expected JSON object (tls_lock required)')
    require(set(doc) <= PATH_KEYS,
            f'{PATHS_FILE}: unknown key (allowed: tls_lock, wildcard_certificate, renewal_timer)')
    require('tls_lock' in doc and doc['tls_lock'] is not None,
            f'{PATHS_FILE}: missing required tls_lock')
    lock = doc['tls_lock']
    require(isinstance(lock, str) and len(lock) <= 256 and '..' not in lock and
            re.fullmatch(r'/run/(?:[A-Za-z0-9][A-Za-z0-9._-]*/)*[A-Za-z0-9][A-Za-z0-9._-]*\.lock', lock),
            f'{PATHS_FILE}: invalid tls_lock')
    require(lock != str(LOCK) and lock not in RETIRED_LOCKS,
            f'{PATHS_FILE}: tls_lock cannot use reserved route lock {lock}')
    wildcard = doc.get('wildcard_certificate')
    if wildcard is not None:
        require(isinstance(wildcard, str) and len(wildcard) <= 256 and '..' not in wildcard and
                re.fullmatch(r'/(?:[A-Za-z0-9][A-Za-z0-9._-]*/)+[A-Za-z0-9][A-Za-z0-9._-]*\.(?:pem|crt)', wildcard),
                f'{PATHS_FILE}: invalid wildcard_certificate')
    renewal = doc.get('renewal_timer')
    if renewal is not None:
        base = renewal[:-6] if isinstance(renewal, str) and renewal.endswith('.timer') else ''
        require(isinstance(renewal, str) and len(renewal) <= 128 and '..' not in renewal and
                re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.@-]*\.timer', renewal) and
                base.count('@') <= 1 and not base.endswith(('.', '@')) and '@.' not in base,
                f'{PATHS_FILE}: invalid renewal_timer')
    return dict(tls_lock=Path(lock),
                wildcard_certificate=None if wildcard is None else Path(wildcard),
                renewal_timer=renewal)


def atomic(path, data):
    if data is None:
        path.unlink(missing_ok=True)
    else:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
            try:
                out.write(data)
                out.flush()
                os.fsync(out)
                os.replace(out.name, path)
            finally:
                Path(out.name).unlink(missing_ok=True)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextlib.contextmanager
def locked(path, *, skip_busy=False):
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, 'r+b'):
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and not info.st_mode & 0o022, 'untrusted lock')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if not skip_busy:
                raise
            yield None
        else:
            yield fd


def health_path(value):
    require(isinstance(value, str) and re.fullmatch(r'/[A-Za-z0-9/_.-]{0,255}', value)
            and '..' not in value
            and Path('/' + value.lstrip('/')) != Path('/.well-known/gateway-configuration'))
    return value


def lookup(policy, name):
    """An exact entry, even if disabled, always shadows its parent zone."""
    label, _, parent = hostname(name).partition('.')
    if name in policy or '*.' + name in policy:
        return policy.get(name)
    zone = policy.get('*.' + parent)
    return zone if zone and '.' in parent and label not in zone.get('reserved', []) else None


def validate_grants(grants):
    require(isinstance(grants, dict) and 0 < len(grants) <= 200, 'invalid policy')
    zones = {}
    for name, grant in grants.items():
        if name.startswith('*.'):
            zone = hostname(name[2:])
            require(isinstance(grant, dict) and set(grant) ==
                    {'kind', 'owner', 'host', 'ports', 'reserved', 'certificate'})
            require(grant['kind'] == 'preview' and isinstance(grant['host'], str))
            ipaddress.IPv4Address(grant['host'])
            hostname(grant['certificate'])
            ports = grant['ports']
            require(isinstance(ports, list) and len(ports) == 2 and all(type(p) is int for p in ports)
                    and 20000 <= ports[0] <= ports[1] <= 20999)
            require(isinstance(grant['reserved'], list))
            for label in grant['reserved']:
                caller_id(label)
            owner = caller_id(grant['owner'])
            for other, holder in zones.items():
                if zone.endswith('.' + other) or other.endswith('.' + zone):
                    require(owner == holder, 'nested zones have different owners')
            zones[zone] = owner
            continue
        hostname(name)
        if grant == {'kind': 'reserved', 'owner': None}:
            continue
        require(isinstance(grant, dict) and set(grant) == {'owner', 'kind', 'targets', 'health_path'})
        caller_id(grant['owner'])
        kind = grant['kind']
        require(kind in KINDS.values() and isinstance(grant['targets'], list) and grant['targets'])
        health_path(grant['health_path'])
        if kind == 'private':
            require(len(grant['targets']) == 1, 'one fixed socket per private name')
            socket_path(grant['targets'][0])
            continue
        for target in grant['targets']:
            addr, _, port = target.partition(':')
            ipaddress.IPv4Address(addr)
            require(re.fullmatch('[1-9][0-9]{0,4}', port) and int(port) <= 65535)
            if kind == 'preview':
                require(20000 <= int(port) <= 20999)
    return grants


def entry(name, grant, target, expiry, path=None):
    kind = grant['kind']
    if 'ports' in grant:
        require(isinstance(target, str))
        port = target.removeprefix(grant['host'] + ':')
        low, high = grant['ports']
        require(re.fullmatch('[0-9]{5}', port) and low <= int(port) <= high, 'destination not granted')
        target = grant['host'] + ':' + port
        path = health_path('/' if path is None else path)
    else:
        if kind == 'preview' and isinstance(target, str) and re.fullmatch('[0-9]{5}', target):
            matches = [item for item in grant['targets'] if item.endswith(':' + target)]
            require(len(matches) == 1, 'no unique grant for port')
            target = matches[0]
        require(target in grant['targets'], 'destination not granted')
        require(path is None or path == grant['health_path'], 'health path not granted')
        path = grant['health_path']
    require((type(expiry) is int and expiry > 0) if kind == 'preview' else expiry is None)
    return dict(id=name, hostname=name, owner=grant['owner'], kind=kind,
                visibility='tailscale' if kind == 'private' else 'public',
                target=target, health_path=path, expires_at=expiry,
                certificate=grant.get('certificate', name), dns={'mode': 'external'})


def expiry_guard(expiry):
    """Fail closed at the deadline even when the timer is down."""
    if expiry is None:
        return ''
    digits = str(expiry)
    earlier = [digits[:i] + '[0-' + str(int(digit) - 1) + ']' + '[0-9]' * (len(digits) - i - 1)
               for i, digit in enumerate(digits) if digit != '0']
    pattern = '^(' + '|'.join(earlier) + ')[.]'
    return f'if ($msec !~ "{pattern}") {{ return 410; }}'


def render(routes, certs=CONFIG / 'certs'):
    blocks = []
    for name, row in sorted(routes.items()):
        if row['kind'] == 'private':
            continue
        robots = ('add_header X-Robots-Tag "noindex, nofollow, noarchive" always;'
                  if row['kind'] == 'preview' else '')
        blocks.append(f'''server {{
    listen 80;
    listen [::]:80;
    server_name {name};
    return 308 https://{name}$request_uri;
}}
server {{
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name {name};
    if ($ssl_server_name != "{name}") {{ return 444; }}
    if ($host != "{name}") {{ return 444; }}
    ssl_certificate {certs / row['certificate']}/fullchain.pem;
    ssl_certificate_key {certs / row['certificate']}/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    {robots}
    add_header X-Content-Type-Options nosniff always;
    proxy_hide_header X-Gateway-Route;
    add_header X-Gateway-Route "{digest(row)}" always;
    client_max_body_size 32m;
    location ~ /\\.(?!well-known/) {{ deny all; }}
    location = /.well-known/gateway-configuration {{ return 204; }}
    location / {{
        {expiry_guard(row['expires_at'])}
        proxy_pass http://{row['target']};
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $gateway_connection;
        proxy_connect_timeout 10s;
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
    }}
}}
''')
    return ''.join(blocks).encode() or None


class Gateway:
    def __init__(self, state, conf, grants, effects, clock=time.time, *,
                 doors=CONFIG / 'door.d', certs=CONFIG / 'certs'):
        self.registry = state / 'routes.json'
        self.conf = conf / '70-gateway.conf'
        self.pending, self.permit = state / 'rollback.json', state / 'approved.json'
        self.grants = validate_grants(grants)
        self.effects, self.clock = effects, clock
        self.doors, self.certs = doors, certs

    def valid(self, name, row):
        grant = lookup(self.grants, name)
        require(grant and grant['kind'] != 'reserved' and isinstance(row, dict) and
                row == entry(name, grant, row['target'], row['expires_at'], row['health_path']), 'route outside policy')

    def load(self):
        require(read(self.pending, 4 << 20) is None, 'rollback pending')
        require((raw := read(self.registry)) is not None, 'route list missing')
        doc = read_json(raw)
        require(set(doc) == {'schema', 'routes', 'previous'} and doc['schema'] == SCHEMA,
                'invalid registry')
        for name, row in doc['routes'].items():
            self.valid(name, row)
        require(isinstance(doc['previous'], dict))
        require(read(self.conf) == render(doc['routes'], self.certs), 'nginx drift')
        return doc

    def projection(self, name, row):
        return row and encode(dict(name=name, certificate=row['certificate'], socket=row['target']))

    def door_path(self, name):
        return self.doors / ('gateway-' + digest(name) + '.json')

    def require_unique_door(self, name):
        managed = self.door_path(name)
        require(all(read_json(read(path, 4096)).get('name') != name for path in self.doors.iterdir()
                    if path.suffix == '.json' and path != managed), 'door drift')

    def rollback(self):
        backup = read_json(read(self.pending, 4 << 20))
        name = hostname(backup['name'])
        require(backup.get('registry') is not None, 'route list missing')
        previous = read_json(backup['registry'])['routes'].get(name)
        if backup.get('door') is not None:
            self.require_unique_door(name)
        atomic(self.registry, backup['registry'].encode())
        for key, path in [('nginx', self.conf), ('door', self.door_path(name))]:
            if key in backup:
                atomic(path, None if backup[key] is None else backup[key].encode())
        self.effects.reload()
        if 'door' not in backup:
            self.effects.confirm(name, False, previous)
        atomic(self.pending, None)

    def commit(self, doc, name, old, new, approval):
        changes = {'registry': (self.registry, encode(doc)),
                   'nginx': (self.conf, render(doc['routes'], self.certs))}
        if (old or new)['kind'] == 'private':
            changes['door'] = self.door_path(name), self.projection(name, new)
        else:
            self.effects.confirm(name, False, old)
        backup = {'name': name}
        for key, (path, data) in changes.items():
            require(data is None or len(data) <= 2**20)
            require((before := read(path)) is not None or key != 'registry', 'route list missing')
            backup[key] = None if before is None else before.decode()
        if approval is not None:
            require(read(self.permit) == approval.encode(), 'approval required')
            atomic(self.permit, None)
        atomic(self.pending, encode(backup))
        try:
            for path, data in changes.values():
                atomic(path, data)
            self.effects.reload()
            if 'door' not in changes:
                self.effects.probe(old, new)
                if new:
                    doc['previous'][name]['verified_at'] = int(self.clock())
                    require(len(verified := encode(doc)) <= 2**20, 'route list full')
                    atomic(self.registry, verified)
            atomic(self.pending, None)
        except BaseException:
            if self.pending.exists():
                try:
                    self.rollback()
                except BaseException as error:
                    raise Refused('rollback pending') from error
            raise

    def request(self, caller, request, *, summary_lock=None):
        caller_id(caller)
        require(any(g['owner'] == caller for g in self.grants.values()), 'unknown caller')
        require(isinstance(request, dict) and set(request) <= {'api_version', 'op', 'params', 'check'}
                and request.get('api_version') == API)
        op, params, check = request.get('op'), request.get('params'), request.get('check', False)
        require(isinstance(op, str) and isinstance(params, dict) and type(check) is bool)
        if op == 'cert.sign':
            require(set(params) == {'hostname', 'csr'})
            name = hostname(params['hostname'])
            grant = self.grants.get(name)
            require(grant and grant['owner'] == caller and grant['kind'] == 'private', 'not granted')
            return self.effects.sign(name, params['csr'], check)
        if op == 'edge.health' and not params:
            try:
                # Only the inventory snapshot needs the shared lock, never system probes.
                with locked(summary_lock) if summary_lock else contextlib.nullcontext():
                    routes = self.load()['routes']
                    names = sorted(routes)
                    refs = {key: row['certificate'] for key, row in routes.items()}
            except (OSError, ValueError, TypeError, KeyError, AttributeError):
                names = refs = None
            if check:
                from health import summary
                return summary(names, check=True)
            return self.effects.summary(names, refs)
        doc = self.load()
        routes, history = doc['routes'], doc['previous']
        if op == 'route.list':
            require(not params)
            return {'routes': list(routes.values()),
                    'last_verified': {key: history.get(key, {}).get('verified_at') for key in routes}}
        name = hostname(params.get('hostname'))
        grant = lookup(self.grants, name)
        require(grant and grant['owner'] == caller, 'not granted')
        old = routes.get(name)
        if grant['kind'] == 'private':
            require(read(self.door_path(name)) == self.projection(name, old), 'door drift')
        if op == 'edge.health':
            require(set(params) == {'hostname'} and old)
            tested = not check and old['kind'] != 'private'
            if tested:
                self.effects.probe(old, old)
            return {'route': old, 'tested': tested}
        if op in KINDS:
            require(KINDS[op] == grant['kind'])
            preview = grant['kind'] == 'preview'
            require(set(params) - ({'health_path', 'ttl_hours'} if preview else set()) == {'hostname', 'target'})
            expiry = None
            if preview:
                ttl = params.get('ttl_hours')
                require(type(ttl) is int and 1 <= ttl <= 168)
                expiry = int(self.clock()) + ttl * 3600
            path = health_path(params['health_path']) if 'health_path' in params else None
            new = entry(name, grant, params['target'], expiry, path)
        else:
            require(set(params) == {'hostname'})
            if op == 'route.undo':
                require(name in history and history[name]['owner'] == caller, 'no prior route')
                new = history[name]['route']
            else:
                require(op == 'route.remove' or
                        (op == 'route.preview.close' and grant['kind'] == 'preview'))
                require(old, 'no route')
                new = None
        require(old != new, 'no change')
        if new:
            self.valid(name, new)
            if new['kind'] == 'private':
                self.require_unique_door(name)
            require(new['expires_at'] is None or new['expires_at'] > self.clock(), 'expired')
            require(not any(key != name and row['target'] == new['target']
                            for key, row in routes.items()), 'destination already in use')
        for key, prior in list(history.items()):
            saved = prior['route']
            if key not in routes and saved and saved['kind'] == 'preview' and saved['expires_at'] <= self.clock():
                del history[key]
        if new and name not in routes and name not in history:
            require(len(routes.keys() | history.keys()) < NAME_LIMIT, 'route list full')
        plan = dict(operation=op, before=old, after=new, undo='route.undo')
        if grant['kind'] == 'site':
            plan['approval'] = encode(plan).decode()
        if check:
            return plan
        if 'approval' in plan:
            require(read(self.permit) == plan['approval'].encode(), 'approval required')
        if new:
            if new['kind'] != 'private':
                self.effects.upstream(new)
            routes[name] = new
        else:
            del routes[name]
        history[name] = {'owner': caller, 'route': old}
        self.commit(doc, name, old, new, plan.get('approval'))
        tested = ['nginx'] if grant['kind'] == 'private' else ['nginx', 'gateway']
        return dict(changed=name, tested=tested, undo='route.undo', after=new)

    def expire(self):
        failed = []
        for name, row in self.load()['routes'].items():
            if row['kind'] == 'preview' and row['expires_at'] <= self.clock():
                try:
                    self.request(row['owner'], dict(api_version=API, op='route.preview.close',
                                                   params={'hostname': name}))
                except Exception:
                    failed.append(name)
        require(not failed, 'expiry failed')
