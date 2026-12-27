"""Fixed, read-only gateway observations. Each unreadable fact is independent."""
import json
import os
from pathlib import Path
import re
import ssl
import subprocess

from gateway import CONFIG, load_paths, read

VERSION = Path('/usr/local/lib/ce-edge/VERSION')
UNIT_SUCCESS = '7ad2d189f7e94e70a38c781354912448'


def command(*args):
    return subprocess.run(args, check=True, capture_output=True, timeout=3,
                          stdin=subprocess.DEVNULL, env={'PATH': '/usr/bin:/usr/sbin', 'LANG': 'C'}).stdout


def version():
    value = read(VERSION, 64).decode('ascii').strip()
    if re.fullmatch(r'[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}', value):
        return value


def active(unit):
    raw = command('systemctl', 'show', '-p', 'LoadState,ActiveState', unit)
    fields = dict(line.split('=', 1) for line in raw.decode().splitlines())
    if fields.get('LoadState') == 'loaded':
        return {'active': True, 'failed': False, 'inactive': False}.get(fields.get('ActiveState'))


def last_success(unit):
    # Request only the most recent successful service completion from the service manager.
    raw = command('journalctl', '--quiet', '--no-pager', '-n', '1', '-o', 'json',
                  '--output-fields=__REALTIME_TIMESTAMP', '_PID=1', 'MESSAGE_ID=' + UNIT_SUCCESS,
                  'UNIT=' + unit)
    stamp = json.loads(raw)['__REALTIME_TIMESTAMP']
    if isinstance(stamp, str) and re.fullmatch('[1-9][0-9]{6,17}', stamp):
        return int(stamp) // 1000000


def config_valid():
    try:
        if command('nginx', '-t', '-q') == b'':
            return True
    except subprocess.CalledProcessError as error:
        if error.returncode == 1 and b'test failed' in error.stderr:
            return False
        raise


def end_date(path, name=None):
    raw = command('openssl', 'x509', '-in', str(path), '-noout', '-enddate', '-ext', 'subjectAltName')
    expiry, header, sans = raw.decode('ascii').strip().splitlines()
    if not expiry.startswith('notAfter=') or not header.startswith('X509v3 Subject Alternative Name:'):
        return None
    names = {word.strip()[4:] for word in sans.split(',') if word.strip().startswith('DNS:')}
    if name is None:
        if not any(item.startswith('*.') for item in names):
            return None
    elif name not in names and '*.' + name.partition('.')[2] not in names:
        return None
    return ssl.cert_time_to_seconds(expiry[9:])


def kernel_pending(root=Path('/usr/lib/modules')):
    installed = {item.name for item in root.iterdir() if item.is_dir()}
    if installed:
        return os.uname().release not in installed


def match(left, right, op='=='):
    return {'match': {'op': op, 'left': left, 'right': right}}


def payload(proto, field, value):
    return match({'payload': {'protocol': proto, 'field': field}}, value)


def dhcpv6_input():
    return [payload('udp', 'sport', 547), payload('udp', 'dport', 546), {'accept': None}]


def expected_input():
    accept = {'accept': None}
    state = {'ct': {'key': 'state'}}
    interface = {'meta': {'key': 'iifname'}}
    return [
        [match(interface, 'lo'), accept],
        [match(state, ['established', 'related'], 'in'), accept],
        [match(state, 'invalid', 'in'), {'drop': None}],
        [payload('ip', 'protocol', 'icmp'), accept],
        [match({'meta': {'key': 'l4proto'}}, 'ipv6-icmp'), accept],
        [payload('udp', 'sport', 67), payload('udp', 'dport', 68), accept],
        dhcpv6_input(),
        [match(interface, 'tailscale0'), payload('tcp', 'dport', 22), accept],
        [payload('tcp', 'dport', {'set': [80, 443]}), accept],
        [payload('udp', 'dport', 41641), accept],
    ]


def input_matches(expressions):
    expected = expected_input()
    if expressions[:3] != expected[:3]:
        return False

    # The remaining rules only accept. Each can match at most once.
    remaining = expected[3:]
    for expr in expressions[3:]:
        try:
            remaining.remove(expr)
        except ValueError:
            return False
    return not remaining or remaining == [dhcpv6_input()]


def firewall_loaded():
    items = json.loads(command('nft', '-j', 'list', 'tables'))['nftables']
    if not isinstance(items, list) or not items:
        return None
    if not any(item.get('table', {}).get('name') == 'ce_edge' and
               item['table']['family'] == 'inet' for item in items):
        return False
    rows = json.loads(command('nft', '-j', 'list', 'table', 'inet', 'ce_edge'))['nftables']
    chains = [item['chain'] for item in rows if 'chain' in item]
    rules = [item['rule'] for item in rows if 'rule' in item]
    expected = {'input': 'drop', 'output': 'accept', 'forward': 'drop'}
    return (len(chains) == 3 and {c['name']: c['policy'] for c in chains} == expected
            and all(c['hook'] == c['name'] and c['type'] == 'filter' and c['prio'] == 10 for c in chains)
            and all(r['chain'] == 'input' for r in rules)
            and input_matches([r['expr'] for r in rules]))


def summary(names, check=False, *, refs=None):
    def observe(func, *args):
        if check:
            return None
        try:
            return func(*args)
        except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError, subprocess.SubprocessError):
            return None

    def timer(base):
        if base is None:
            return dict(active=None, last_success=None)
        return dict(active=observe(active, base + '.timer'),
                    last_success=observe(last_success, base + '.service'))

    def managed_wildcard():
        try:
            import wildcard
        except ImportError:
            return None, None
        return wildcard.active_wildcard()

    paths = observe(load_paths, read, CONFIG) or {}
    wildcard_cert = paths.get('wildcard_certificate')
    renewal_timer = paths.get('renewal_timer')
    renewal_base = None if renewal_timer is None else renewal_timer.removesuffix('.timer')
    managed = observe(managed_wildcard)
    if managed is None:
        wildcard_cert = renewal_base = None
    elif managed[1] is not None:
        wildcard_cert, renewal_base = managed

    return dict(version=observe(version),
                nginx_running=observe(active, 'nginx.service'),
                nginx_config_valid=observe(config_valid),
                certificates=None if names is None else [
                    dict(hostname=name, expires_at=observe(end_date, CONFIG / 'certs' / (refs or {}).get(name, name) / 'fullchain.pem', name))
                    for name in names],
                wildcard_expires_at=None if wildcard_cert is None else observe(end_date, wildcard_cert),
                renewal=timer(renewal_base), expiry=timer('gateway-expire'),
                firewall_loaded=observe(firewall_loaded),
                kernel_restart_pending=observe(kernel_pending))
