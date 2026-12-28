"""Private-name CSR signing. The caller keeps the key. The gateway keeps DNS credentials."""
import base64
import ipaddress
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import tempfile

from gateway import CONFIG, STATE, Refused, atomic, encode, hostname, load_paths, locked, read, read_json, require

ENV = {'PATH': '/usr/local/bin:/usr/bin', 'HOME': '/root', 'LANG': 'C'}


def tls_lock():
    return load_paths(read, CONFIG)['tls_lock']


def openssl(*args, data=b''):
    try:
        process = subprocess.run(['openssl', *args], input=data, capture_output=True,
                                 check=True, env=ENV, timeout=10)
    except subprocess.SubprocessError:
        raise Refused('certificate check failed') from None
    return process.stdout, process.stderr


def validate_request(name, pem):
    hostname(name)
    require(isinstance(pem, str) and len(pem) <= 8192 and pem.isascii(), 'invalid CSR')
    match = re.fullmatch(r'-----BEGIN CERTIFICATE REQUEST-----\r?\n([A-Za-z0-9+/=\r\n]+)'
                         r'-----END CERTIFICATE REQUEST-----\r?\n?', pem)
    require(match, 'expected one CSR')
    data = pem.encode()
    der, _ = openssl('req', '-outform', 'DER', data=data)
    require(der == base64.b64decode(''.join(match[1].split()), validate=True), 'invalid CSR')
    out, err = openssl('req', '-noout', '-verify', '-subject', '-nameopt', 'RFC2253', data=data)
    # OpenSSL 3 reports verification on stderr. OpenSSL 4 places it before the subject on stdout.
    verified = b'Certificate request self-signature verify OK'
    lines = err.splitlines() + out.splitlines()
    require(out and len(lines) == 2 and lines[0] == verified
            and lines[1] in (b'subject=', b'subject=CN=' + name.encode()),
            'CSR signature or subject mismatch')
    text, _ = openssl('req', '-noout', '-text', data=data)
    lines = [line.strip() for line in text.decode('ascii').splitlines()]
    require('Public Key Algorithm: id-ecPublicKey' in lines
            and {'NIST CURVE: P-256', 'ASN1 OID: prime256v1'} & set(lines), 'P-256 required')
    start = lines.index('Attributes:') + 1
    end = next(i for i, line in enumerate(lines) if line.startswith('Signature Algorithm:'))
    require(lines[start:end] in [
        ['Requested Extensions:', 'X509v3 Subject Alternative Name:' + suffix, 'DNS:' + name]
        for suffix in ('', ' critical')], 'one matching SAN required')
    return data


def check_chain(chain, name, seconds=86400, ca=None, *, extra_sans=(), verify_hosts=None, trust=True):
    args = ['x509', '-in', str(chain), '-noout']
    san, _ = openssl(*args, '-ext', 'subjectAltName')
    lines = [line.strip() for line in san.decode().splitlines()]
    expected = ['DNS:' + hostname(name), *('DNS:' + item for item in extra_sans)]
    found = [item.strip() for line in lines[1:] for item in line.split(',')] if len(lines) == 2 else []
    require(len(found) == len(expected) and set(found) == set(expected), 'certificate name mismatch')
    if seconds is not None:
        openssl(*args, '-checkend', str(seconds))
    if trust or ca is not None:
        for host in (verify_hosts or (name,)):
            openssl('verify', '-purpose', 'sslserver', '-verify_hostname', host,
                    *(['-CAfile', str(ca)] if ca else []), '-untrusted', str(chain), str(chain))


def check_issued(chain, name, csr, ca=None, **kwargs):
    check_chain(chain, name, ca=ca, **kwargs)
    cert_key, _ = openssl('x509', '-in', str(chain), '-noout', '-pubkey')
    request_key, _ = openssl('req', '-noout', '-pubkey', data=csr)
    require(cert_key and cert_key == request_key, 'certificate key mismatch')


def settings():
    cfg = read_json(read(CONFIG / 'tls.json'))
    require(set(cfg) == {'email', 'resolvers'} and re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', cfg['email']))
    require(isinstance(cfg['resolvers'], list) and 1 <= len(cfg['resolvers']) <= 3)
    for resolver in cfg['resolvers']:
        ip, _, port = resolver.partition(':')
        require(port == '53' and str(ipaddress.IPv4Address(ip)) == ip)
    return cfg


def credentials(config=None):
    path = (config or CONFIG) / 'credentials.json'
    try:
        info = path.lstat()
    except FileNotFoundError:
        raise Refused('credentials missing') from None
    require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600,
            'unsafe credential permissions')
    values = read_json(read(path, 4096))
    require(set(values) == {'NAMECHEAP_API_USER', 'NAMECHEAP_API_KEY'}
            and all(isinstance(v, str) and v for v in values.values()), 'invalid credentials')
    return values


def order(store, csr, cfg, lock_fd, *, server=None, cert_name=None):
    version = subprocess.run(['lego', '--version'], capture_output=True, check=True,
                             env=ENV, timeout=10).stdout
    require(re.search(rb'\bv?5\.', version), 'requires lego 5')
    for resolver in cfg['resolvers']:
        reply = subprocess.run(['dig', '@' + resolver.split(':')[0], '+time=3', '+tries=1',
                                '.', 'NS'], capture_output=True, check=True, timeout=5, env=ENV)
        require(b'status: NOERROR,' in reply.stdout and re.search(rb'ANSWER: [1-9]', reply.stdout),
                'resolver failed')
    cmd = ['lego', 'run', '--accept-tos', '--email', cfg['email'], '--dns', 'namecheap',
           '--key-type', 'EC256', '--path', str(store), '--csr', str(csr), '--ari-disable']
    if server:
        cmd.extend(['--server', server])
    if (store / 'certificates' / ((cert_name or store.name) + '.crt')).exists():
        cmd.append('--renew-force')
    env = dict(ENV, **credentials(), LEGO_DNS_RESOLVERS=','.join(cfg['resolvers']))
    # Inherit the open file description. A lost parent cannot unlock a live DNS writer.
    with subprocess.Popen(cmd, env=env, start_new_session=True, pass_fds=(lock_fd,), stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as child:
        try:
            require(child.wait(timeout=7200) == 0, 'order failed')
        except BaseException:
            if child.poll() is None:
                os.killpg(child.pid, signal.SIGINT)
                try:
                    child.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait()
            raise


def sign(name, pem, check):
    data = validate_request(name, pem)
    lock = tls_lock()
    if check:
        return {'checked': name, 'ordered': False}
    with locked(lock) as lock_fd:
        store = STATE / 'signer' / name
        store.mkdir(mode=0o700, parents=True, exist_ok=True)
        issued = store / 'certificates' / (name + '.crt')
        outcome = store / 'outcome.json'
        atomic(outcome, encode({'phase': 'preflight'}))
        cfg = settings()
        before = read(issued, 65536)
        with tempfile.TemporaryDirectory(dir=store) as work:
            path = Path(work) / 'request.csr'
            atomic(path, data)
            atomic(outcome, encode({'phase': 'order'}))
            order(store, path, cfg, lock_fd)
            atomic(outcome, encode({'phase': 'verify'}))
            chain = read(issued, 65536)
            require(chain and chain != before, 'no fresh certificate')
            check_issued(issued, name, data)
            atomic(outcome, encode({'phase': 'verified'}))
            return {'hostname': name, 'chain': chain.decode('ascii')}
