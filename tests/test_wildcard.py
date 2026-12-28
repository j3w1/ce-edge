"""Unit tests for root-only wildcard certificate staging, live switch and renewal."""
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import certificates
import gateway
import health
import rpc
import wildcard

ZONE = 'preview.example.com'
WILDCARD_KEY = '*.' + ZONE
CERT_ID = 'wildcard.example.com'


def run(*args):
    subprocess.run(args, check=True, capture_output=True, timeout=10)


def make_ca(root, name='Test Issuer'):
    ca = root / (name.lower().replace(' ', '-') + '.crt')
    key = root / (name.lower().replace(' ', '-') + '.key')
    run('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
        '-nodes', '-keyout', str(key), '-out', str(ca), '-days', '120',
        '-subj', '/CN=' + name,
        '-addext', 'basicConstraints=critical,CA:TRUE',
        '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
        '-addext', 'subjectKeyIdentifier=hash')
    return ca, key


def sign_csr(csr, ca, ca_key, out, days=60, extra_san=None):
    if extra_san is None:
        run('openssl', 'x509', '-req', '-in', str(csr), '-CA', str(ca), '-CAkey', str(ca_key),
            '-days', str(days), '-copy_extensions', 'copy', '-out', str(out))
    else:
        ext = out.parent / 'ext.cnf'
        ext.write_text(f'subjectAltName={extra_san}\n')
        run('openssl', 'x509', '-req', '-in', str(csr), '-CA', str(ca), '-CAkey', str(ca_key),
            '-days', str(days), '-extfile', str(ext), '-out', str(out))
        ext.unlink()
    os.chmod(out, 0o644)


def sign_expired_csr(csr, ca, ca_key, out):
    work = out.parent / 'ca-expired'
    work.mkdir(exist_ok=True)
    (work / 'index.txt').write_text('')
    (work / 'serial').write_text('1000\n')
    cfg = work / 'ca.cnf'
    cfg.write_text(f'''[ca]
default_ca = test_ca
[test_ca]
dir = {work}
database = $dir/index.txt
new_certs_dir = $dir
certificate = {ca}
private_key = {ca_key}
serial = $dir/serial
default_days = 1
default_md = sha256
policy = policy_any
copy_extensions = copy
[policy_any]
commonName = supplied
''')
    run('openssl', 'ca', '-batch', '-notext', '-config', str(cfg),
        '-startdate', '200101000000Z', '-enddate', '200102000000Z',
        '-in', str(csr), '-out', str(out))
    os.chmod(out, 0o644)


def issue_pair(folder, ca, ca_key, zone=ZONE, days=60):
    folder.mkdir(parents=True, exist_ok=True)
    key, csr = wildcard.make_request(zone, folder)
    chain = folder / 'fullchain.pem'
    sign_csr(csr, ca, ca_key, chain, days=days)
    csr.unlink()
    return chain, key


class WildcardTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.config = self.root / 'etc'
        self.state = self.root / 'state'
        self.certs = self.config / 'certs'
        self.legacy = self.root / 'legacy' / 'current'
        self.sites = self.root / 'sites'
        self.configured_lock = Path('/run/example-tls.lock')
        self.lock = self.root / 'tls.lock'
        self.route_lock = self.root / 'route.lock'
        for d in (self.config, self.state, self.certs, self.sites):
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.enterContext(patch.object(wildcard, 'locked', side_effect=self._redirect_lock))

        self.live_ca, self.live_ca_key = make_ca(self.root, 'Live CA')
        self.staging_ca, self.staging_ca_key = make_ca(self.root, 'Staging CA')

        self.grants = {
            WILDCARD_KEY: dict(kind='preview', owner='team', host='192.0.2.1',
                               ports=[20001, 20099], reserved=['admin'], certificate=CERT_ID),
            'web.example.com': dict(kind='preview', owner='team',
                                    targets=['192.0.2.1:20000'], health_path='/ready'),
        }
        gateway.atomic(self.config / 'grants.json', gateway.encode(self.grants))
        gateway.atomic(self.config / 'paths.json', gateway.encode({
            'tls_lock': str(self.configured_lock),
            'wildcard_certificate': str(self.legacy / 'fullchain.pem'),
            'renewal_timer': 'legacy-tls.timer',
        }))
        self.tls_cfg = {'email': 'admin@example.com', 'resolvers': ['192.0.2.53:53']}
        gateway.atomic(self.config / 'tls.json', gateway.encode(self.tls_cfg))
        creds_path = self.config / 'credentials.json'
        gateway.atomic(creds_path, gateway.encode({'NAMECHEAP_API_USER': 'testuser', 'NAMECHEAP_API_KEY': 'testkey'}))
        os.chmod(creds_path, 0o600)
        self.enterContext(patch.object(wildcard, 'read_dns_records', side_effect=self._default_dns))

        issue_pair(self.legacy, self.live_ca, self.live_ca_key, days=5)
        os.symlink(str(self.legacy), self.certs / CERT_ID)
        self.unmanaged = self.sites / '10-site.conf'
        self.unmanaged.write_text('server { listen 80; server_name site.example.com; return 204; }\n')

    def _redirect_lock(self, path, **kw):
        return gateway.locked(self.lock if path == self.configured_lock else path, **kw)

    def _default_dns(self, zone, cfg, creds, *, domain=None, **kw):
        return {
            'domain': domain or 'example.com', 'email_type': 'MX',
            'records': [
                {'name': '@', 'type': 'A', 'address': '192.0.2.1', 'ttl': 1800, 'mx_pref': None},
                {'name': '*.preview', 'type': 'A', 'address': '192.0.2.1', 'ttl': 1800, 'mx_pref': None},
            ],
        }

    def fingerprint(self, path):
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode):
            return ('symlink', os.readlink(path), info.st_ino, info.st_ctime_ns)
        return ('file', hashlib.sha256(path.read_bytes()).hexdigest(),
                stat.S_IMODE(info.st_mode), info.st_ino, info.st_ctime_ns)

    def fake_order(self, ca, ca_key, *, days=60, extra_san=None, expect_server=None,
                   check_lock=True, fail=None, use_other_key=False):
        calls = []

        def _order(store, csr, cfg, lock_fd, *, server=None, cert_name=None):
            calls.append(dict(store=store, csr=csr, cfg=cfg, lock_fd=lock_fd,
                              server=server, cert_name=cert_name))
            self.assertEqual(server, expect_server)
            self.assertEqual(cert_name, ZONE)
            if check_lock:
                with self.assertRaises(BlockingIOError), gateway.locked(self.lock):
                    self.fail('tls_lock was not held during order')
            if fail is not None:
                raise fail
            out_dir = store / 'certificates'
            out_dir.mkdir(parents=True, exist_ok=True)
            target = out_dir / (cert_name + '.crt')
            signing_csr = csr
            if use_other_key:
                _, signing_csr = wildcard.make_request(ZONE, out_dir)
            sign_csr(signing_csr, ca, ca_key, target, days=days, extra_san=extra_san)
            if use_other_key:
                signing_csr.unlink()
                (out_dir / 'privkey.pem').unlink()

        return _order, calls

    def test_root_only_cli(self):
        with patch('os.geteuid', return_value=1000), patch('sys.stdout', new_callable=io.StringIO) as out, \
                patch.object(wildcard, 'stage') as stage_fn:
            rc = wildcard.main(['stage', ZONE])
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(out.getvalue()), {'ok': False, 'error': 'root required'})
        stage_fn.assert_not_called()

    def test_paths_lock_required_without_default(self):
        self.assertEqual(wildcard.tls_lock_path(self.config), self.configured_lock)
        (self.config / 'paths.json').unlink()
        with self.assertRaisesRegex(gateway.Refused, r'paths\.json: missing'):
            wildcard.tls_lock_path(self.config)
        for bad in [{}, {'tls_lock': ''}, {'tls_lock': 'relative.lock'}, {'tls_lock': '/tmp/bad.lock'},
                    {'tls_lock': '/run/../etc/shadow'}, {'tls_lock': str(self.configured_lock), 'extra': 1}]:
            gateway.atomic(self.config / 'paths.json', gateway.encode(bad))
            with self.subTest(bad=bad), self.assertRaises(gateway.Refused):
                wildcard.tls_lock_path(self.config)

    def test_zone_validation_and_single_certificate_owner(self):
        self.assertEqual(wildcard.preview_zone(self.grants, ZONE), (ZONE, CERT_ID))
        for bad in ('unknown.example.com', 'web.example.com', WILDCARD_KEY, 'bad..example.com'):
            with self.subTest(bad=bad), self.assertRaises(gateway.Refused):
                wildcard.preview_zone(self.grants, bad)
        shared = dict(self.grants)
        shared['*.other.example.com'] = dict(self.grants[WILDCARD_KEY])
        with self.assertRaisesRegex(gateway.Refused, 'shared certificate'):
            wildcard.preview_zone(shared, ZONE)
        colliding = dict(self.grants)
        colliding[CERT_ID] = dict(kind='site', owner='team', targets=['192.0.2.2:8080'], health_path='/')
        with self.assertRaisesRegex(gateway.Refused, 'shared certificate'):
            wildcard.preview_zone(colliding, ZONE)
        bare_ok = dict(self.grants)
        bare_ok[WILDCARD_KEY] = dict(self.grants[WILDCARD_KEY], certificate=ZONE)
        bare_ok[ZONE] = dict(kind='site', owner='team', targets=['192.0.2.2:8080'], health_path='/')
        self.assertEqual(wildcard.preview_zone(bare_ok, ZONE), (ZONE, ZONE))

    def test_certificates_order_staging_server_and_cert_name(self):
        store = self.state / 'wildcard' / ZONE / 'staging'
        store.mkdir(parents=True)
        csr = store / 'request.csr'
        csr.write_text('csr')
        with patch('subprocess.run', side_effect=[
                Mock(stdout=b'lego version v5.1'), Mock(stdout=b'status: NOERROR, ANSWER: 1'),
                Mock(stdout=b'lego version v5.1'), Mock(stdout=b'status: NOERROR, ANSWER: 1')]), \
                patch.object(certificates, 'credentials', return_value={'NAMECHEAP_API_USER': 'u', 'NAMECHEAP_API_KEY': 'k'}), \
                patch('subprocess.Popen') as popen:
            popen.return_value.__enter__.return_value.wait.return_value = 0
            certificates.order(store, csr, self.tls_cfg, 7, server=wildcard.STAGING_SERVER, cert_name=ZONE)
            first_cmd = popen.call_args.args[0]
            self.assertEqual(first_cmd[:2], ['lego', 'run'])
            self.assertGreater(first_cmd.index('--server'), first_cmd.index('run'))
            self.assertEqual(first_cmd[first_cmd.index('--server') + 1], wildcard.STAGING_SERVER)
            self.assertNotIn('--renew-force', first_cmd)
            self.assertEqual(popen.call_args.kwargs['pass_fds'], (7,))

            (store / 'certificates').mkdir()
            (store / 'certificates' / (ZONE + '.crt')).write_text('existing')
            certificates.order(store, csr, self.tls_cfg, 7, server=wildcard.STAGING_SERVER, cert_name=ZONE)
            second_cmd = popen.call_args.args[0]
            self.assertIn('--renew-force', second_cmd)

    def test_stage_writes_only_into_staging_store_and_leaves_live_untouched(self):
        watched = [
            self.legacy / 'fullchain.pem',
            self.legacy / 'privkey.pem',
            self.certs / CERT_ID,
            self.unmanaged,
            self.config / 'grants.json',
            self.config / 'paths.json',
            self.config / 'tls.json',
        ]
        before = [self.fingerprint(p) for p in watched]
        order_fn, calls = self.fake_order(self.staging_ca, self.staging_ca_key,
                                          days=90, expect_server=wildcard.STAGING_SERVER)
        with patch.object(certificates, 'settings', return_value=self.tls_cfg), \
                patch.object(certificates, 'order', side_effect=order_fn), \
                patch.object(rpc, 'run') as run_cmd:
            result = wildcard.stage(ZONE, state=self.state, config=self.config)
        self.assertEqual(result['mode'], 'staging')
        self.assertIs(result['live_changed'], False)
        self.assertEqual(len(calls), 1)
        run_cmd.assert_not_called()

        self.assertEqual([self.fingerprint(p) for p in watched], before)
        staging = self.state / 'wildcard' / ZONE / 'staging'
        self.assertFalse((self.state / 'wildcard' / ZONE / 'live').exists())
        self.assertEqual(stat.S_IMODE((staging / 'privkey.pem').lstat().st_mode), 0o600)
        self.assertNotEqual((staging / 'privkey.pem').read_bytes(), (self.legacy / 'privkey.pem').read_bytes())
        certificates.check_chain(staging / 'fullchain.pem', ZONE, extra_sans=('*.' + ZONE,), trust=False)
        self.assertEqual(json.loads((staging / 'outcome.json').read_bytes())['phase'], 'verified')

        # Staging never makes the zone active for daily renewal.
        self.assertFalse(wildcard.is_active_zone(ZONE, CERT_ID, state=self.state, certs=self.certs))
        with patch.object(certificates, 'order') as renew_order:
            skipped = wildcard.renew(state=self.state, certs=self.certs, config=self.config)
            self.assertEqual(skipped, {'mode': 'renew', 'zones': []})
            renew_order.assert_not_called()

    def test_lock_contention_refuses_second_writer(self):
        with gateway.locked(self.lock), patch.object(certificates, 'order') as order_fn:
            with self.assertRaises(BlockingIOError):
                wildcard.stage(ZONE, state=self.state, config=self.config)
            with self.assertRaises(BlockingIOError):
                wildcard.switch(ZONE, state=self.state, certs=self.certs, config=self.config,
                                route_lock=self.route_lock, effects=Mock(), ca=self.live_ca)
            order_fn.assert_not_called()

    def test_switch_refuses_non_symlink_and_rolls_back_on_failures(self):
        cert_target = self.certs / CERT_ID
        cert_target.unlink()
        # Real directory and regular file are refused before ordering.
        for kind in ('dir', 'file'):
            with self.subTest(rejected=kind):
                if kind == 'dir':
                    issue_pair(cert_target, self.live_ca, self.live_ca_key, days=5)
                else:
                    cert_target.write_text('not a symlink')
                with patch.object(certificates, 'order') as order_fn, \
                        self.assertRaisesRegex(gateway.Refused, 'certificate path must be a symlink'):
                    wildcard.switch(ZONE, state=self.state, certs=self.certs, config=self.config,
                                    route_lock=self.route_lock, effects=Mock(), ca=self.live_ca)
                order_fn.assert_not_called()
                if kind == 'dir':
                    for p in cert_target.iterdir():
                        p.unlink()
                    cert_target.rmdir()
                else:
                    cert_target.unlink()

        os.symlink(str(self.legacy), cert_target)
        saved = [self.fingerprint(cert_target), self.fingerprint(self.legacy / 'fullchain.pem'),
                 self.fingerprint(self.legacy / 'privkey.pem')]
        old_chain_bytes = (cert_target / 'fullchain.pem').read_bytes()
        old_key_bytes = (cert_target / 'privkey.pem').read_bytes()

        # 1. Failed order (error, wrong SAN, wrong key, untrusted CA)
        for label, kw in [
            ('order-error', dict(fail=gateway.Refused('order failed'))),
            ('missing-bare', dict(extra_san='DNS:*.' + ZONE)),
            ('extra-san', dict(extra_san=f'DNS:{ZONE},DNS:*.{ZONE},DNS:extra.example.com')),
            ('wrong-key', dict(use_other_key=True)),
            ('untrusted-ca', dict(ca_override=(self.staging_ca, self.staging_ca_key))),
        ]:
            ca_pair = kw.pop('ca_override', (self.live_ca, self.live_ca_key))
            order_fn, _ = self.fake_order(*ca_pair, **kw)
            effects = Mock()
            with self.subTest(case=label), \
                    patch.object(certificates, 'settings', return_value=self.tls_cfg), \
                    patch.object(certificates, 'order', side_effect=order_fn), \
                    self.assertRaises(gateway.Refused):
                wildcard.switch(ZONE, state=self.state, certs=self.certs, config=self.config,
                                route_lock=self.route_lock, effects=effects, ca=self.live_ca)
            effects.test.assert_not_called()
            effects.reload.assert_not_called()
            effects.set_timer.assert_not_called()
            self.assertEqual((cert_target / 'fullchain.pem').read_bytes(), old_chain_bytes)
            self.assertEqual((cert_target / 'privkey.pem').read_bytes(), old_key_bytes)

        # 2. Failed nginx -t never calls reload or timer and restores previous symlink
        order_fn, _ = self.fake_order(self.live_ca, self.live_ca_key, days=60)
        effects = Mock()
        effects.test.side_effect = [RuntimeError('nginx -t failed'), None]
        with patch.object(certificates, 'settings', return_value=self.tls_cfg), \
                patch.object(certificates, 'order', side_effect=order_fn), \
                self.assertRaisesRegex(RuntimeError, 'nginx -t failed'):
            wildcard.switch(ZONE, state=self.state, certs=self.certs, config=self.config,
                            route_lock=self.route_lock, effects=effects, ca=self.live_ca)
        effects.reload.assert_not_called()
        effects.set_timer.assert_not_called()
        self.assertEqual(os.readlink(cert_target), str(self.legacy))
        self.assertEqual([self.fingerprint(self.legacy / 'fullchain.pem'),
                          self.fingerprint(self.legacy / 'privkey.pem')], saved[1:])

        # 3. Failed reload restores previous symlink and never enables timer
        order_fn, _ = self.fake_order(self.live_ca, self.live_ca_key, days=60)
        effects = Mock()
        effects.reload.side_effect = [RuntimeError('reload failed'), None]
        with patch.object(certificates, 'settings', return_value=self.tls_cfg), \
                patch.object(certificates, 'order', side_effect=order_fn), \
                self.assertRaisesRegex(RuntimeError, 'reload failed'):
            wildcard.switch(ZONE, state=self.state, certs=self.certs, config=self.config,
                            route_lock=self.route_lock, effects=effects, ca=self.live_ca)
        effects.set_timer.assert_not_called()
        self.assertEqual(os.readlink(cert_target), str(self.legacy))
        self.assertFalse((self.state / 'wildcard' / ZONE / 'live' / 'switched.json').exists())

        # 4. rpc.Effects.observe verifies served certificate DER and rejects mismatch or unrecognized name.
        import ssl
        from unittest.mock import MagicMock
        ctx = MagicMock()
        live = wildcard.Nginx(context=ctx)
        with patch('socket.create_connection'), patch('time.sleep'):
            ctx.wrap_socket.return_value.getpeercert.return_value = b'expected-der'
            live.verify_served('demo.' + ZONE, b'expected-der')
            ctx.wrap_socket.return_value.getpeercert.return_value = b'old-der'
            with self.assertRaisesRegex(gateway.Refused, 'gateway test failed'):
                live.verify_served('demo.' + ZONE, b'expected-der')
            alert = ssl.SSLError()
            alert.reason = 'TLSV1_UNRECOGNIZED_NAME'
            ctx.wrap_socket.side_effect = alert
            with self.assertRaisesRegex(gateway.Refused, 'gateway test failed'):
                live.verify_served('demo.' + ZONE, b'expected-der')

    def test_pending_route_rollback_blocks_before_ordering(self):
        gateway.atomic(self.state / 'rollback.json', b'{}\n')
        with patch.object(certificates, 'order') as order_fn, \
                self.assertRaisesRegex(gateway.Refused, 'rollback pending'):
            wildcard.switch(ZONE, state=self.state, certs=self.certs, config=self.config,
                            route_lock=self.route_lock, effects=Mock(), ca=self.live_ca)
        order_fn.assert_not_called()

    def test_switch_and_daily_renew_when_due_and_not_due(self):
        effects = Mock()
        # Switch with a 10-day cert (within 30-day renewal window)
        order_fn, calls = self.fake_order(self.live_ca, self.live_ca_key, days=10)
        with patch.object(certificates, 'settings', return_value=self.tls_cfg), \
                patch.object(certificates, 'order', side_effect=order_fn):
            switched = wildcard.switch(ZONE, state=self.state, certs=self.certs, config=self.config,
                                       route_lock=self.route_lock, effects=effects, ca=self.live_ca,
                                       clock=lambda: 1800000000)
        self.assertEqual(switched['mode'], 'live')
        self.assertTrue(wildcard.is_active_zone(ZONE, CERT_ID, state=self.state, certs=self.certs))
        self.assertEqual([c[0] for c in effects.mock_calls], ['test', 'reload', 'set_timer'])
        effects.set_timer.assert_called_once_with(True)
        first_end = health.end_date(self.certs / CERT_ID / 'fullchain.pem')
        self.assertIsNotNone(first_end)
        self.assertEqual(wildcard.active_wildcard(state=self.state, certs=self.certs),
                         (self.certs / CERT_ID / 'fullchain.pem', 'gateway-wildcard'))

        # Not due when renew_before is 2 days (< 10 days left)
        effects.reset_mock()
        with patch.object(certificates, 'order') as no_order:
            skipped = wildcard.renew(state=self.state, certs=self.certs, config=self.config,
                                     route_lock=self.route_lock, effects=effects,
                                     ca=self.live_ca, renew_before=2 * 86400)
            self.assertEqual(skipped, {'mode': 'renew', 'zones': [{'zone': ZONE, 'action': 'skip'}]})
            no_order.assert_not_called()
            effects.assert_not_called()

        # Due when renew_before is 30 days (> 10 days left): renews to 60-day cert
        order_fn2, calls2 = self.fake_order(self.live_ca, self.live_ca_key, days=60)
        with patch.object(certificates, 'settings', return_value=self.tls_cfg), \
                patch.object(certificates, 'order', side_effect=order_fn2):
            renewed = wildcard.renew(state=self.state, certs=self.certs, config=self.config,
                                     route_lock=self.route_lock, effects=effects,
                                     ca=self.live_ca, clock=lambda: 1800000100)
        self.assertEqual(len(calls2), 1)
        self.assertEqual(renewed['zones'][0]['action'], 'renewed')
        self.assertNotEqual(renewed['zones'][0]['generation'], switched['generation'])
        second_end = health.end_date(self.certs / CERT_ID / 'fullchain.pem')
        self.assertGreater(second_end, first_end)

        # Second daily run with default 30-day window skips the fresh 60-day cert
        with patch.object(certificates, 'order') as no_order:
            again = wildcard.renew(state=self.state, certs=self.certs, config=self.config,
                                   route_lock=self.route_lock, effects=effects, ca=self.live_ca)
            self.assertEqual(again, {'mode': 'renew', 'zones': [{'zone': ZONE, 'action': 'skip'}]})
            no_order.assert_not_called()

        # When an active public route uses the certificate, verify_served failure rolls back live/current.
        gateway.atomic(self.state / 'routes.json', gateway.encode({
            'schema': gateway.SCHEMA,
            'routes': {'demo.' + ZONE: dict(id='demo.' + ZONE, hostname='demo.' + ZONE, owner='team',
                                            kind='preview', visibility='public', target='192.0.2.1:20001',
                                            health_path='/', expires_at=1900000000, certificate=CERT_ID,
                                            dns={'mode': 'external'})},
            'previous': {},
        }))
        before_target = os.readlink(self.state / 'wildcard' / ZONE / 'live' / 'current')
        effects.reset_mock()
        effects.verify_served.side_effect = gateway.Refused('certificate reload check failed')
        order_fn3, _ = self.fake_order(self.live_ca, self.live_ca_key, days=70)
        with patch.object(certificates, 'settings', return_value=self.tls_cfg), \
                patch.object(certificates, 'order', side_effect=order_fn3), \
                self.assertRaisesRegex(gateway.Refused, 'certificate reload check failed'):
            wildcard.renew(state=self.state, certs=self.certs, config=self.config,
                           route_lock=self.route_lock, effects=effects,
                           ca=self.live_ca, renew_before=90 * 86400, clock=lambda: 1800000200)
        self.assertEqual(os.readlink(self.state / 'wildcard' / ZONE / 'live' / 'current'), before_target)
        self.assertEqual(health.end_date(self.certs / CERT_ID / 'fullchain.pem'), second_end)
        self.assertEqual(effects.verify_served.call_args.args[0], 'demo.' + ZONE)
        self.assertEqual(effects.reload.call_count, 2)

    def test_revert_restores_previous_target_disables_timer_and_updates_health(self):
        legacy_before = [self.fingerprint(self.legacy / 'fullchain.pem'),
                         self.fingerprint(self.legacy / 'privkey.pem')]
        legacy_end = health.end_date(self.legacy / 'fullchain.pem')
        effects = Mock()
        order_fn, _ = self.fake_order(self.live_ca, self.live_ca_key, days=60)
        with patch.object(certificates, 'settings', return_value=self.tls_cfg), \
                patch.object(certificates, 'order', side_effect=order_fn):
            wildcard.switch(ZONE, state=self.state, certs=self.certs, config=self.config,
                            route_lock=self.route_lock, effects=effects, ca=self.live_ca)
        switched_end = health.end_date(self.certs / CERT_ID / 'fullchain.pem')
        self.assertGreater(switched_end, legacy_end)

        def fake_health():
            def run_cmd(*args):
                if args[0] == 'openssl':
                    return subprocess.run(args, check=True, capture_output=True).stdout
                if args[0] == 'systemctl':
                    return b'LoadState=loaded\nActiveState=' + (b'active' if 'gateway-wildcard' in args[-1] else b'inactive')
                raise OSError

            with patch.object(wildcard, 'STATE', self.state), patch.object(wildcard, 'CONFIG', self.config), \
                    patch.object(health, 'CONFIG', self.config), \
                    patch.object(health, 'VERSION', self.root / 'missing-version'), \
                    patch.object(health, 'command', side_effect=run_cmd), \
                    patch.object(health, 'kernel_pending', return_value=None):
                return health.summary(['demo.' + ZONE], refs={'demo.' + ZONE: CERT_ID})

        # Health automatically reports switched live cert and gateway-wildcard timer without editing settings.
        switched_health = fake_health()
        self.assertEqual(switched_health['wildcard_expires_at'], switched_end)
        self.assertIs(switched_health['renewal']['active'], True)

        # Failed revert (nginx -t fails) leaves switched link, switched.json, and timer intact.
        bad = Mock()
        bad.test.side_effect = [RuntimeError('nginx -t failed'), None]
        with self.assertRaisesRegex(RuntimeError, 'nginx -t failed'):
            wildcard.revert(ZONE, state=self.state, certs=self.certs, config=self.config,
                            route_lock=self.route_lock, effects=bad)
        bad.reload.assert_not_called()
        bad.set_timer.assert_not_called()
        self.assertTrue(wildcard.is_active_zone(ZONE, CERT_ID, state=self.state, certs=self.certs))
        self.assertTrue((self.state / 'wildcard' / ZONE / 'live' / 'switched.json').exists())

        # Successful revert restores prior link, disables timer, never writes into legacy store, and health follows.
        effects.reset_mock()
        reverted = wildcard.revert(ZONE, state=self.state, certs=self.certs, config=self.config,
                                   route_lock=self.route_lock, effects=effects)
        self.assertEqual(reverted, {'mode': 'reverted', 'zone': ZONE, 'certificate': CERT_ID})
        self.assertEqual([c[0] for c in effects.mock_calls], ['test', 'reload', 'set_timer'])
        effects.set_timer.assert_called_once_with(False)
        self.assertEqual(os.readlink(self.certs / CERT_ID), str(self.legacy))
        self.assertFalse((self.state / 'wildcard' / ZONE / 'live' / 'switched.json').exists())
        self.assertEqual([self.fingerprint(self.legacy / 'fullchain.pem'),
                          self.fingerprint(self.legacy / 'privkey.pem')], legacy_before)

        reverted_health = fake_health()
        self.assertEqual(reverted_health['wildcard_expires_at'], legacy_end)
        self.assertIs(reverted_health['renewal']['active'], False)

    def test_revert_refuses_when_previous_target_is_missing(self):
        effects = Mock()
        order_fn, _ = self.fake_order(self.live_ca, self.live_ca_key, days=60)
        with patch.object(certificates, 'settings', return_value=self.tls_cfg), \
                patch.object(certificates, 'order', side_effect=order_fn):
            wildcard.switch(ZONE, state=self.state, certs=self.certs, config=self.config,
                            route_lock=self.route_lock, effects=effects, ca=self.live_ca)
        live_dir = self.state / 'wildcard' / ZONE / 'live'
        switched_file = live_dir / 'switched.json'
        switched_end = health.end_date(self.certs / CERT_ID / 'fullchain.pem')
        saved_record = switched_file.read_bytes()

        def fake_health():
            def run_cmd(*args):
                if args[0] == 'openssl':
                    return subprocess.run(args, check=True, capture_output=True).stdout
                if args[0] == 'systemctl':
                    return b'LoadState=loaded\nActiveState=' + (b'active' if 'gateway-wildcard' in args[-1] else b'inactive')
                raise OSError

            with patch.object(wildcard, 'STATE', self.state), patch.object(wildcard, 'CONFIG', self.config), \
                    patch.object(health, 'CONFIG', self.config), \
                    patch.object(health, 'VERSION', self.root / 'missing-version'), \
                    patch.object(health, 'command', side_effect=run_cmd), \
                    patch.object(health, 'kernel_pending', return_value=None):
                return health.summary(['demo.' + ZONE], refs={'demo.' + ZONE: CERT_ID})

        def assert_refused(label):
            fx = Mock()
            before_record = switched_file.read_bytes()
            with self.subTest(case=label), \
                    self.assertRaisesRegex(gateway.Refused, 'previous certificate target missing'):
                wildcard.revert(ZONE, state=self.state, certs=self.certs, config=self.config,
                                route_lock=self.route_lock, effects=fx)
            fx.test.assert_not_called()
            fx.reload.assert_not_called()
            fx.verify_served.assert_not_called()
            fx.set_timer.assert_not_called()
            self.assertTrue(wildcard.is_active_zone(ZONE, CERT_ID, state=self.state, certs=self.certs))
            self.assertEqual(os.readlink(self.certs / CERT_ID), str(live_dir / 'current'))
            self.assertEqual(switched_file.read_bytes(), before_record)
            self.assertEqual(health.end_date(self.certs / CERT_ID / 'fullchain.pem'), switched_end)
            status = fake_health()
            self.assertEqual(status['wildcard_expires_at'], switched_end)
            self.assertIs(status['renewal']['active'], True)

        # 1. Recorded previous directory removed (both with no active route and with an active route).
        moved = self.root / 'moved-legacy'
        self.legacy.rename(moved)
        try:
            assert_refused('missing-dir-no-route')
            gateway.atomic(self.state / 'routes.json', gateway.encode({
                'schema': gateway.SCHEMA,
                'routes': {'demo.' + ZONE: {'kind': 'preview', 'certificate': CERT_ID}},
                'previous': {},
            }))
            assert_refused('missing-dir-active-route')
        finally:
            moved.rename(self.legacy)
            (self.state / 'routes.json').unlink(missing_ok=True)

        # 2. Directory exists but fullchain.pem or privkey.pem is missing, a broken symlink,
        # or indirectly depends on certs/<id> (which would self-reference after revert).
        for missing in ('fullchain.pem', 'privkey.pem'):
            src = self.legacy / missing
            bak = self.root / (missing + '.bak')
            src.rename(bak)
            try:
                assert_refused('missing-' + missing)
                os.symlink(str(self.root / 'nowhere.pem'), src)
                assert_refused('dangling-' + missing)
                src.unlink()
                os.symlink(str(self.certs / CERT_ID / missing), src)
                assert_refused('indirect-self-' + missing)
                src.unlink()
            finally:
                bak.rename(src)

        # 3. Recorded previous target is a regular file, broken symlink, non-dir parent,
        # or 1-hop / 2-hop symlink back to certs/<id>.
        not_a_dir = self.root / 'not-a-dir'
        not_a_dir.write_text('x')
        broken_link = self.root / 'broken-link'
        os.symlink(str(self.root / 'absent-dir'), broken_link)
        back_link = self.root / 'back-link'
        os.symlink(str(self.certs / CERT_ID), back_link)
        hop2_link = self.root / 'hop2-link'
        os.symlink(str(back_link), hop2_link)
        for label, target in [
            ('regular-file', str(not_a_dir)),
            ('not-a-dir-parent', str(not_a_dir) + '/../legacy/current'),
            ('broken-symlink', str(broken_link)),
            ('missing-relative', '../absent-legacy'),
            ('self-relative', CERT_ID),
            ('back-symlink', str(back_link)),
            ('two-hop-back-symlink', str(hop2_link)),
        ]:
            gateway.atomic(switched_file, gateway.encode({
                'zone': ZONE, 'certificate': CERT_ID, 'previous': target, 'phase': 'active',
            }))
            assert_refused(label)
        gateway.atomic(switched_file, saved_record)

        # 3b. If the legacy pair disappears during nginx reload (even with no active route),
        # verify_fn fails and rolls back to the switched live certificate and keeps switched.json.
        moved_reload = self.root / 'moved-during-reload'
        fx_race = Mock()
        def move_on_reload():
            if self.legacy.exists():
                self.legacy.rename(moved_reload)
        fx_race.reload.side_effect = move_on_reload
        try:
            with self.assertRaisesRegex(gateway.Refused, 'previous certificate target missing'):
                wildcard.revert(ZONE, state=self.state, certs=self.certs, config=self.config,
                                route_lock=self.route_lock, effects=fx_race)
            self.assertEqual(fx_race.reload.call_count, 2)
            fx_race.set_timer.assert_not_called()
            self.assertTrue(wildcard.is_active_zone(ZONE, CERT_ID, state=self.state, certs=self.certs))
            self.assertEqual(os.readlink(self.certs / CERT_ID), str(live_dir / 'current'))
            self.assertEqual(switched_file.read_bytes(), saved_record)
        finally:
            if moved_reload.exists():
                moved_reload.rename(self.legacy)

        # 4. Zone switched when no prior symlink existed (previous: null) also refuses revert.
        second_zone, second_cert = 'fresh.example.com', 'fresh-wildcard.example.com'
        self.grants['*.' + second_zone] = dict(self.grants[WILDCARD_KEY], certificate=second_cert)
        gateway.atomic(self.config / 'grants.json', gateway.encode(self.grants))
        self.assertFalse((self.certs / second_cert).exists())

        def second_order(store, csr, cfg, lock_fd, *, server=None, cert_name=None):
            out = store / 'certificates'
            out.mkdir(parents=True, exist_ok=True)
            sign_csr(csr, self.live_ca, self.live_ca_key, out / (cert_name + '.crt'), days=60)

        with patch.object(certificates, 'settings', return_value=self.tls_cfg), \
                patch.object(certificates, 'order', side_effect=second_order):
            wildcard.switch(second_zone, state=self.state, certs=self.certs, config=self.config,
                            route_lock=self.route_lock, effects=Mock(), ca=self.live_ca, clock=lambda: 1800000010)
        second_switched = self.state / 'wildcard' / second_zone / 'live' / 'switched.json'
        self.assertIsNone(json.loads(second_switched.read_bytes())['previous'])
        fx_fresh = Mock()
        with self.assertRaisesRegex(gateway.Refused, 'previous certificate target missing'):
            wildcard.revert(second_zone, state=self.state, certs=self.certs, config=self.config,
                            route_lock=self.route_lock, effects=fx_fresh)
        fx_fresh.test.assert_not_called()
        fx_fresh.reload.assert_not_called()
        fx_fresh.set_timer.assert_not_called()
        self.assertTrue(wildcard.is_active_zone(second_zone, second_cert, state=self.state, certs=self.certs))
        self.assertTrue(second_switched.exists())

        # 5. Valid relative previous target through symlink/.. with the same basename as CERT_ID
        # and symlinked archive files (certbot layout) reverts cleanly via real switch record.
        alt_root = self.root / 'alt-certs'
        alt_sub = alt_root / 'sub'
        alt_sub.mkdir(parents=True)
        archive_dir = self.root / 'archive'
        issue_pair(archive_dir, self.live_ca, self.live_ca_key, days=30)
        alt_target = alt_root / CERT_ID
        alt_target.mkdir()
        for fname in ('fullchain.pem', 'privkey.pem'):
            os.symlink(os.path.relpath(archive_dir / fname, alt_target), alt_target / fname)
        os.symlink(str(alt_sub), self.certs / 'linkdir')
        rel_target = f'linkdir/../{CERT_ID}'
        # Switch cleanly from rel_target so switched.json is produced by wildcard.switch itself.
        wildcard.revert(ZONE, state=self.state, certs=self.certs, config=self.config,
                        route_lock=self.route_lock, effects=Mock())
        wildcard.atomic_symlink(self.certs / CERT_ID, rel_target)
        order_fn2, _ = self.fake_order(self.live_ca, self.live_ca_key, days=60)
        with patch.object(certificates, 'settings', return_value=self.tls_cfg), \
                patch.object(certificates, 'order', side_effect=order_fn2):
            wildcard.switch(ZONE, state=self.state, certs=self.certs, config=self.config,
                            route_lock=self.route_lock, effects=Mock(), ca=self.live_ca, clock=lambda: 1800000020)
        self.assertEqual(json.loads(switched_file.read_bytes())['previous'], rel_target)
        fx_ok = Mock()
        reverted = wildcard.revert(ZONE, state=self.state, certs=self.certs, config=self.config,
                                   route_lock=self.route_lock, effects=fx_ok)
        self.assertEqual(reverted, {'mode': 'reverted', 'zone': ZONE, 'certificate': CERT_ID})
        self.assertEqual(os.readlink(self.certs / CERT_ID), rel_target)
        self.assertFalse(switched_file.exists())
        fx_ok.test.assert_called_once_with()
        fx_ok.reload.assert_called_once_with()

    def test_renew_recovers_already_expired_live_certificate(self):
        effects = Mock()
        order_fn, _ = self.fake_order(self.live_ca, self.live_ca_key, days=10)
        with patch.object(certificates, 'settings', return_value=self.tls_cfg), \
                patch.object(certificates, 'order', side_effect=order_fn):
            wildcard.switch(ZONE, state=self.state, certs=self.certs, config=self.config,
                            route_lock=self.route_lock, effects=effects, ca=self.live_ca, clock=lambda: 1800000000)
        live_dir = self.state / 'wildcard' / ZONE / 'live'
        expired_dir = live_dir / 'generations' / 'expired-gen'
        expired_dir.mkdir(mode=0o700, parents=True)
        _, csr = wildcard.make_request(ZONE, expired_dir)
        sign_expired_csr(csr, self.live_ca, self.live_ca_key, expired_dir / 'fullchain.pem')
        csr.unlink()
        wildcard.atomic_symlink(live_dir / 'current', Path('generations') / 'expired-gen')

        self.assertTrue(wildcard.needs_renewal(live_dir / 'current' / 'fullchain.pem', ZONE))
        order_fn2, calls = self.fake_order(self.live_ca, self.live_ca_key, days=60)
        effects.reset_mock()
        with patch.object(certificates, 'settings', return_value=self.tls_cfg), \
                patch.object(certificates, 'order', side_effect=order_fn2):
            renewed = wildcard.renew(state=self.state, certs=self.certs, config=self.config,
                                     route_lock=self.route_lock, effects=effects,
                                     ca=self.live_ca, clock=lambda: 1800000100)
        self.assertEqual(len(calls), 1)
        self.assertEqual(renewed['zones'][0]['action'], 'renewed')
        self.assertFalse(wildcard.needs_renewal(live_dir / 'current' / 'fullchain.pem', ZONE))

    def test_pending_switch_survives_interruption_and_masks_signals_on_rollback(self):
        import signal
        live_dir = self.state / 'wildcard' / ZONE / 'live'
        switched = live_dir / 'switched.json'
        observed_before_test = {}
        rollback_signals = {}

        def check_pending_during_test():
            observed_before_test['record'] = json.loads(switched.read_bytes())
            observed_before_test['link'] = os.readlink(self.certs / CERT_ID)

        effects = Mock()
        effects.test.side_effect = check_pending_during_test
        order_fn, _ = self.fake_order(self.live_ca, self.live_ca_key, days=60)
        with patch.object(certificates, 'settings', return_value=self.tls_cfg), \
                patch.object(certificates, 'order', side_effect=order_fn):
            wildcard.switch(ZONE, state=self.state, certs=self.certs, config=self.config,
                            route_lock=self.route_lock, effects=effects, ca=self.live_ca, clock=lambda: 1800000000)
        self.assertEqual(observed_before_test['record'], {
            'zone': ZONE, 'certificate': CERT_ID, 'previous': str(self.legacy), 'phase': 'pending',
        })
        self.assertEqual(observed_before_test['link'], str(live_dir / 'current'))
        self.assertEqual(json.loads(switched.read_bytes())['phase'], 'active')

        # Simulate interrupted switch (pending record left with certs/<id> pointing to live/current):
        # re-switch preserves original previous and completes; revert on pending restores original previous.
        gateway.atomic(switched, gateway.encode({
            'zone': ZONE, 'certificate': CERT_ID, 'previous': str(self.legacy), 'phase': 'pending',
        }))
        self.assertEqual(wildcard.active_wildcard(state=self.state, certs=self.certs),
                         (self.certs / CERT_ID / 'fullchain.pem', 'gateway-wildcard'))
        effects2 = Mock()
        order_fn2, _ = self.fake_order(self.live_ca, self.live_ca_key, days=60)
        with patch.object(certificates, 'settings', return_value=self.tls_cfg), \
                patch.object(certificates, 'order', side_effect=order_fn2):
            wildcard.switch(ZONE, state=self.state, certs=self.certs, config=self.config,
                            route_lock=self.route_lock, effects=effects2, ca=self.live_ca, clock=lambda: 1800000100)
        self.assertEqual(json.loads(switched.read_bytes()), {
            'zone': ZONE, 'certificate': CERT_ID, 'previous': str(self.legacy), 'phase': 'active',
        })
        effects2.set_timer.assert_called_once_with(True)

        # Revert also honours a pending record directly.
        gateway.atomic(switched, gateway.encode({
            'zone': ZONE, 'certificate': CERT_ID, 'previous': str(self.legacy), 'phase': 'pending',
        }))
        effects3 = Mock()
        wildcard.revert(ZONE, state=self.state, certs=self.certs, config=self.config,
                        route_lock=self.route_lock, effects=effects3)
        self.assertEqual(os.readlink(self.certs / CERT_ID), str(self.legacy))
        self.assertFalse(switched.exists())

        # Refuses if certs/<id> points to live/current without a switch record.
        wildcard.atomic_symlink(self.certs / CERT_ID, live_dir / 'current')
        with patch.object(certificates, 'order') as no_order, \
                self.assertRaisesRegex(gateway.Refused, 'invalid live link'):
            wildcard.switch(ZONE, state=self.state, certs=self.certs, config=self.config,
                            route_lock=self.route_lock, effects=Mock(), ca=self.live_ca)
        no_order.assert_not_called()
        wildcard.atomic_symlink(self.certs / CERT_ID, self.legacy)

        # Signals are masked during rollback, and failed rollback raises rollback incomplete keeping pending record.
        def test_then_fail_rollback():
            if not rollback_signals:
                rollback_signals['first'] = True
                raise RuntimeError('nginx -t failed')
            rollback_signals['term'] = signal.getsignal(signal.SIGTERM)
            rollback_signals['int'] = signal.getsignal(signal.SIGINT)
            raise RuntimeError('rollback test failed')

        bad = Mock()
        bad.test.side_effect = test_then_fail_rollback
        order_fn3, _ = self.fake_order(self.live_ca, self.live_ca_key, days=60)
        with patch.object(certificates, 'settings', return_value=self.tls_cfg), \
                patch.object(certificates, 'order', side_effect=order_fn3), \
                self.assertRaisesRegex(gateway.Refused, 'rollback incomplete'):
            wildcard.switch(ZONE, state=self.state, certs=self.certs, config=self.config,
                            route_lock=self.route_lock, effects=bad, ca=self.live_ca, clock=lambda: 1800000200)
        self.assertEqual(rollback_signals['term'], signal.SIG_IGN)
        self.assertEqual(rollback_signals['int'], signal.SIG_IGN)
        self.assertNotEqual(signal.getsignal(signal.SIGTERM), signal.SIG_IGN)
        self.assertTrue(switched.exists())
        self.assertEqual(json.loads(switched.read_bytes())['phase'], 'pending')

    def test_failed_second_zone_keeps_timer_busy_cleans_gen_and_corrupt_record_fails_closed(self):
        # Switch first zone, then fail second zone during set_timer(True): timer is NOT disabled.
        second_zone, second_cert = 'second.example.com', 'second-wildcard.example.com'
        self.grants['*.' + second_zone] = dict(self.grants[WILDCARD_KEY], certificate=second_cert)
        gateway.atomic(self.config / 'grants.json', gateway.encode(self.grants))
        os.symlink(str(self.legacy), self.certs / second_cert)

        order_fn, _ = self.fake_order(self.live_ca, self.live_ca_key, days=60)
        with patch.object(certificates, 'settings', return_value=self.tls_cfg), \
                patch.object(certificates, 'order', side_effect=order_fn):
            wildcard.switch(ZONE, state=self.state, certs=self.certs, config=self.config,
                            route_lock=self.route_lock, effects=Mock(), ca=self.live_ca, clock=lambda: 1800000000)

        def second_order(store, csr, cfg, lock_fd, *, server=None, cert_name=None):
            out = store / 'certificates'
            out.mkdir(parents=True, exist_ok=True)
            sign_csr(csr, self.live_ca, self.live_ca_key, out / (cert_name + '.crt'), days=60)

        fx_second = Mock()
        fx_second.set_timer.side_effect = RuntimeError('timer failed')
        with patch.object(certificates, 'settings', return_value=self.tls_cfg), \
                patch.object(certificates, 'order', side_effect=second_order), \
                self.assertRaisesRegex(RuntimeError, 'timer failed'):
            wildcard.switch(second_zone, state=self.state, certs=self.certs, config=self.config,
                            route_lock=self.route_lock, effects=fx_second, ca=self.live_ca, clock=lambda: 1800000050)
        self.assertEqual([c.args for c in fx_second.set_timer.call_args_list], [(True,)])

        # Busy route lock removes the unactivated generation directory.
        gens = self.state / 'wildcard' / second_zone / 'live' / 'generations'
        before_gens = set(gens.iterdir())
        with gateway.locked(self.route_lock), \
                patch.object(certificates, 'settings', return_value=self.tls_cfg), \
                patch.object(certificates, 'order', side_effect=second_order), \
                self.assertRaises(BlockingIOError):
            wildcard.switch(second_zone, state=self.state, certs=self.certs, config=self.config,
                            route_lock=self.route_lock, effects=Mock(), ca=self.live_ca, clock=lambda: 1800000060)
        self.assertEqual(set(gens.iterdir()), before_gens)

        # Unreadable/corrupt switched.json fails closed to null in health.summary (never falls back to legacy).
        gateway.atomic(self.state / 'wildcard' / ZONE / 'live' / 'switched.json', b'{bad json\n')

        def live_cmd(*args):
            if args[0] == 'openssl':
                return subprocess.run(args, check=True, capture_output=True).stdout
            if args[0] == 'systemctl':
                return b'LoadState=loaded\nActiveState=active\n'
            raise OSError

        with patch.object(wildcard, 'STATE', self.state), patch.object(wildcard, 'CONFIG', self.config), \
                patch.object(health, 'CONFIG', self.config), \
                patch.object(health, 'VERSION', self.root / 'missing-version'), \
                patch.object(health, 'command', side_effect=live_cmd), \
                patch.object(health, 'kernel_pending', return_value=None):
            summary = health.summary(['demo.' + ZONE], refs={'demo.' + ZONE: CERT_ID})
        self.assertIsNone(summary['wildcard_expires_at'])
        self.assertEqual(summary['renewal'], {'active': None, 'last_success': None})

    def test_no_new_caller_op_no_new_credential_and_daily_timer(self):
        client = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'ce-edge'))
        self.assertEqual(set(client['OPS'].values()), {
            'route.preview.set', 'route.preview.close', 'route.site.set', 'route.private.set',
            'route.list', 'edge.health', 'route.remove', 'route.undo', 'cert.sign',
        })
        root = Path(__file__).resolve().parents[1]
        service = (root / 'gateway-wildcard.service').read_text()
        timer = (root / 'gateway-wildcard.timer').read_text()
        self.assertIn('ExecStart=/usr/bin/python3 -I /usr/local/lib/ce-edge/wildcard.py renew', service)
        self.assertIn('UMask=0077', service)
        self.assertIn('OnCalendar=daily', timer)


def _xml_escape(value):
    return (str(value).replace('&', '&amp;').replace('<', '&lt;')
            .replace('>', '&gt;').replace('"', '&quot;'))


def _namecheap_xml(domain, hosts, *, email_type='MX', status='OK', using_our_dns='true', errors=()):
    err_xml = ''.join(f'<Error Number="101">{_xml_escape(e)}</Error>' for e in errors)
    rows = []
    for idx, h in enumerate(hosts, start=1):
        attrs = [
            f'HostId="{h.get("host_id", idx)}"',
            f'Name="{_xml_escape(h["name"])}"',
            f'Type="{_xml_escape(h["type"])}"',
            f'Address="{_xml_escape(h["address"])}"',
            f'MXPref="{_xml_escape(h.get("mx_pref", 10) if h.get("mx_pref") is not None else 10)}"',
            f'TTL="{_xml_escape(h["ttl"])}"',
            'AssociatedAppTitle=""',
            'FriendlyName=""',
            f'IsActive="{"true" if h.get("is_active", True) else "false"}"',
            'IsDDNSEnabled="false"',
        ]
        rows.append('<host ' + ' '.join(attrs) + ' />')
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<ApiResponse Status="{_xml_escape(status)}" xmlns="http://api.namecheap.com/xml.response">'
        f'<Errors>{err_xml}</Errors><Warnings />'
        '<RequestedCommand>namecheap.domains.dns.getHosts</RequestedCommand>'
        '<CommandResponse Type="namecheap.domains.dns.getHosts">'
        f'<DomainDNSGetHostsResult Domain="{_xml_escape(domain)}" '
        f'EmailType="{_xml_escape(email_type)}" IsUsingOurDNS="{_xml_escape(using_our_dns)}">'
        + ''.join(rows) +
        '</DomainDNSGetHostsResult></CommandResponse></ApiResponse>'
    ).encode('utf-8')


class _FakeNamecheapServer:
    """Real local HTTPS server speaking Namecheap's XML getHosts interface."""

    def __init__(self, root, ca, ca_key):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import ssl
        import threading
        import urllib.parse

        provider_dir = root / 'provider'
        provider_dir.mkdir(mode=0o700, exist_ok=True)
        key, csr = wildcard.make_request('localhost', provider_dir)
        cert = provider_dir / 'provider.crt'
        sign_csr(csr, ca, ca_key, cert, days=30, extra_san='IP:127.0.0.1,DNS:localhost')
        csr.unlink()

        self.requests = []
        self.ip_requests = 0
        self.ip_reply = (200, {'Content-Type': 'text/plain'}, b'192.0.2.10\n')
        self.handler_fn = None
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == '/getip':
                    parent.ip_requests += 1
                    status, headers, body = parent.ip_reply
                else:
                    status, headers, body = 404, {}, b'not found'
                self.send_response(status)
                for hk, hv in headers.items():
                    self.send_header(hk, hv)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                length = int(self.headers.get('Content-Length', '0'))
                raw = self.rfile.read(length).decode('utf-8')
                form = {k: v[0] if len(v) == 1 else v for k, v in urllib.parse.parse_qs(raw, keep_blank_values=True).items()}
                parent.requests.append({'path': self.path, 'form': form})
                status, headers, body = parent.handler_fn(form)
                self.send_response(status)
                for hk, hv in headers.items():
                    self.send_header(hk, hv)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        srv = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
        srv.socket = server_ctx.wrap_socket(srv.socket, server_side=True)
        self.server = srv
        self.url = f'https://127.0.0.1:{srv.server_address[1]}/xml.response'
        self.ip_url = f'https://127.0.0.1:{srv.server_address[1]}/getip'
        self.client_ctx = ssl.create_default_context(cafile=str(ca))
        self.opener = wildcard._https_opener(self.client_ctx)
        self.thread = threading.Thread(target=srv.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class WildcardDnsListTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.config = self.root / 'etc'
        self.state = self.root / 'state'
        self.certs = self.config / 'certs'
        self.legacy = self.root / 'legacy' / 'current'
        self.configured_lock = Path('/run/example-tls.lock')
        self.lock = self.root / 'tls.lock'
        self.route_lock = self.root / 'route.lock'
        for d in (self.config, self.state, self.certs):
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.enterContext(patch.object(wildcard, 'locked', side_effect=self._redirect_lock))

        self.live_ca, self.live_ca_key = make_ca(self.root, 'Live CA')
        self.staging_ca, self.staging_ca_key = make_ca(self.root, 'Staging CA')
        self.grants = {
            WILDCARD_KEY: dict(kind='preview', owner='team', host='192.0.2.1',
                               ports=[20001, 20099], reserved=['admin'], certificate=CERT_ID),
        }
        gateway.atomic(self.config / 'grants.json', gateway.encode(self.grants))
        gateway.atomic(self.config / 'paths.json', gateway.encode({'tls_lock': str(self.configured_lock)}))
        self.tls_cfg = {'email': 'admin@example.com', 'resolvers': ['192.0.2.53:53']}
        gateway.atomic(self.config / 'tls.json', gateway.encode(self.tls_cfg))
        self.secret_user = 'SECRET_API_USER_991'
        self.secret_key = 'SECRET_API_KEY_992'
        creds_path = self.config / 'credentials.json'
        gateway.atomic(creds_path, gateway.encode({
            'NAMECHEAP_API_USER': self.secret_user,
            'NAMECHEAP_API_KEY': self.secret_key,
        }))
        os.chmod(creds_path, 0o600)
        issue_pair(self.legacy, self.live_ca, self.live_ca_key, days=5)
        os.symlink(str(self.legacy), self.certs / CERT_ID)

        self.provider = _FakeNamecheapServer(self.root, self.live_ca, self.live_ca_key)
        self.addCleanup(self.provider.close)

    def _redirect_lock(self, path, **kw):
        return gateway.locked(self.lock if path == self.configured_lock else path, **kw)

    def _base_hosts(self):
        return [
            {'host_id': 10, 'name': '@', 'type': 'A', 'address': '192.0.2.1', 'ttl': 1800},
            {'host_id': 11, 'name': 'www', 'type': 'CNAME', 'address': 'example.com.', 'ttl': 1800},
            {'host_id': 12, 'name': '@', 'type': 'MX', 'address': 'mail.example.com.', 'mx_pref': 10, 'ttl': 300},
            {'host_id': 13, 'name': '*.preview', 'type': 'A', 'address': '192.0.2.1', 'ttl': 300},
            {'host_id': 14, 'name': '_acme-challenge.preview', 'type': 'TXT', 'address': 'preexisting-txt', 'ttl': 60},
        ]

    def _fake_dig_soa(self, apex='example.com'):
        real_run = subprocess.run

        def _run(cmd, **kw):
            if cmd[0] == 'dig':
                qname = cmd[-2]
                if qname == apex:
                    out = (f';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n'
                           f'{apex}.\t3600\tIN\tSOA\tdns1.example.net. hostmaster.example.net. 1 3600 600 86400 300\n').encode()
                else:
                    out = b';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n'
                return Mock(returncode=0, stdout=out, stderr=b'')
            return real_run(cmd, **kw)
        return _run

    def _wire_provider(self):
        real_read = wildcard.read_dns_records

        def _read(zone, cfg, creds, *, domain=None, **kw):
            return real_read(zone, cfg, creds, domain=domain, api_url=self.provider.url,
                             ip_url=self.provider.ip_url, opener=self.provider.opener)

        return _read

    def _sign_order(self, ca, ca_key, *, days=60, on_order=None, fail=None):
        calls = []

        def _order(store, csr, cfg, lock_fd, *, server=None, cert_name=None):
            calls.append(store)
            if on_order:
                on_order(store)
            if fail is not None:
                raise fail
            out_dir = store / 'certificates'
            out_dir.mkdir(parents=True, exist_ok=True)
            sign_csr(csr, ca, ca_key, out_dir / (cert_name + '.crt'), days=days)

        return _order, calls

    def test_dns_list_saved_before_order_for_stage_switch_and_renew(self):
        state_hosts = {'rows': self._base_hosts()}
        self.provider.handler_fn = lambda form: (
            200, {'Content-Type': 'text/xml'},
            _namecheap_xml(f'{form["SLD"]}.{form["TLD"]}', state_hosts['rows']),
        )

        observed = []

        def check_saved_and_simulate_lego(store):
            dns_files = sorted((store / 'dns').glob('*.json'))
            self.assertEqual(len(dns_files), 1)
            self.assertEqual(stat.S_IMODE(dns_files[0].lstat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((store / 'dns').lstat().st_mode), 0o700)
            saved_doc = json.loads(dns_files[0].read_bytes())
            self.assertEqual(saved_doc['domain'], 'example.com')
            self.assertEqual(saved_doc['zone'], ZONE)
            self.assertEqual(saved_doc['email_type'], 'MX')
            self.assertEqual(len(saved_doc['records']), 5)
            observed.append((store.name, len(self.provider.requests), dns_files[0]))
            # Simulate Namecheap setHosts rewriting all HostIds, reordering hosts,
            # and leaving this order's two _acme-challenge.preview TXT records behind.
            reordered = [dict(h, host_id=h['host_id'] + 500) for h in reversed(state_hosts['rows'])]
            reordered.append({'host_id': 901, 'name': '_acme-challenge.preview', 'type': 'TXT',
                              'address': 'order-challenge-1', 'ttl': 60})
            reordered.append({'host_id': 902, 'name': '_acme-challenge.preview', 'type': 'TXT',
                              'address': 'order-challenge-2', 'ttl': 60})
            state_hosts['rows'] = reordered

        with patch.object(certificates, 'settings', return_value=self.tls_cfg), \
                patch.object(wildcard, 'read_dns_records', side_effect=self._wire_provider()), \
                patch('wildcard.subprocess.run', side_effect=self._fake_dig_soa()):
            # 1. Stage
            order_stage, calls_stage = self._sign_order(self.staging_ca, self.staging_ca_key,
                                                        on_order=check_saved_and_simulate_lego)
            with patch.object(certificates, 'order', side_effect=order_stage):
                wildcard.stage(ZONE, state=self.state, config=self.config, clock=lambda: 1800000000)
            self.assertEqual(len(calls_stage), 1)
            self.assertEqual(observed[0][1], 2)  # save + pre-order check before order
            self.assertEqual(len(self.provider.requests), 3)  # + post-order check

            # 2. Switch (reset hosts to clean baseline)
            state_hosts['rows'] = self._base_hosts()
            order_switch, calls_switch = self._sign_order(self.live_ca, self.live_ca_key, days=10,
                                                          on_order=check_saved_and_simulate_lego)
            with patch.object(certificates, 'order', side_effect=order_switch):
                wildcard.switch(ZONE, state=self.state, certs=self.certs, config=self.config,
                                route_lock=self.route_lock, effects=Mock(), ca=self.live_ca,
                                clock=lambda: 1800000100)
            self.assertEqual(len(calls_switch), 1)

            # 3. Renew (live/dns already has switch snapshot, so check newest saved file)
            state_hosts['rows'] = self._base_hosts()

            def check_renew_saved(store):
                dns_files = sorted((store / 'dns').glob('*.json'))
                self.assertEqual(len(dns_files), 2)

            order_renew, calls_renew = self._sign_order(self.live_ca, self.live_ca_key, days=60,
                                                        on_order=check_renew_saved)
            with patch.object(certificates, 'order', side_effect=order_renew):
                wildcard.renew(state=self.state, certs=self.certs, config=self.config,
                               route_lock=self.route_lock, effects=Mock(), ca=self.live_ca,
                               clock=lambda: 1800000200)
            self.assertEqual(len(calls_renew), 1)

        # Verify every provider request used Namecheap getip + getHosts with credentials and never called setHosts.
        self.assertEqual(self.provider.ip_requests, 9)
        self.assertEqual(len(self.provider.requests), 9)
        for req in self.provider.requests:
            self.assertEqual(req['form']['Command'], 'namecheap.domains.dns.getHosts')
            self.assertEqual(req['form']['ApiUser'], self.secret_user)
            self.assertEqual(req['form']['UserName'], self.secret_user)
            self.assertEqual(req['form']['ApiKey'], self.secret_key)
            self.assertEqual(req['form']['ClientIp'], '192.0.2.10')
            self.assertEqual(req['form']['SLD'], 'example')
            self.assertEqual(req['form']['TLD'], 'com')

    def test_change_before_order_refuses_without_calling_order(self):
        cases = [
            ('lost-record', lambda rows: rows[1:], 'MX', 'lost A @'),
            ('changed-address', lambda rows: [dict(rows[0], address='192.0.2.99'), *rows[1:]], 'MX', 'changed A @'),
            ('changed-ttl', lambda rows: [dict(rows[0], ttl=60), *rows[1:]], 'MX', 'changed A @'),
            ('changed-mx-pref', lambda rows: [*rows[:2], dict(rows[2], mx_pref=20), *rows[3:]], 'MX', 'changed MX @'),
            ('changed-email-type', lambda rows: rows, 'NONE', 'changed EmailType MX -> NONE'),
            ('added-challenge-before-order', lambda rows: [*rows, {
                'host_id': 99, 'name': '_acme-challenge.preview', 'type': 'TXT', 'address': 'concurrent', 'ttl': 60,
            }], 'MX', 'added TXT _acme-challenge.preview'),
        ]
        for label, mutate, email_after, expected_text in cases:
            with self.subTest(case=label):
                call_num = {'n': 0}

                def reply(form):
                    call_num['n'] += 1
                    base = self._base_hosts()
                    if call_num['n'] == 1:
                        return 200, {'Content-Type': 'text/xml'}, _namecheap_xml('example.com', base, email_type='MX')
                    return (200, {'Content-Type': 'text/xml'},
                            _namecheap_xml('example.com', mutate(base), email_type=email_after))

                self.provider.handler_fn = reply
                with patch.object(certificates, 'settings', return_value=self.tls_cfg), \
                        patch.object(wildcard, 'read_dns_records', side_effect=self._wire_provider()), \
                        patch('wildcard.subprocess.run', side_effect=self._fake_dig_soa()), \
                        patch.object(certificates, 'order') as order_fn:
                    with self.assertRaises(gateway.Refused) as ctx:
                        wildcard.stage(ZONE, state=self.state, config=self.config, clock=lambda: 1800001000)
                order_fn.assert_not_called()
                msg = str(ctx.exception)
                self.assertIn('dns records changed before order', msg)
                self.assertIn(expected_text, msg)
                self.assertIn('(saved: ', msg)
                saved = msg.split('(saved: ', 1)[1].rstrip(')')
                self.assertTrue(Path(saved).is_file())
                outcome = json.loads((self.state / 'wildcard' / ZONE / 'staging' / 'outcome.json').read_bytes())
                self.assertEqual(outcome['phase'], 'dns-changed-before-order')

        # Tampered saved file before ordering also refuses without calling order.
        self.provider.handler_fn = lambda form: (
            200, {'Content-Type': 'text/xml'}, _namecheap_xml('example.com', self._base_hosts()))
        real_make_req = wildcard.make_request

        def tamper_saved(zone, work):
            res = real_make_req(zone, work)
            newest = sorted((self.state / 'wildcard' / ZONE / 'staging' / 'dns').glob('*.json'))[-1]
            gateway.atomic(newest, b'{bad json\n')
            return res

        with patch.object(certificates, 'settings', return_value=self.tls_cfg), \
                patch.object(wildcard, 'read_dns_records', side_effect=self._wire_provider()), \
                patch('wildcard.subprocess.run', side_effect=self._fake_dig_soa()), \
                patch.object(wildcard, 'make_request', side_effect=tamper_saved), \
                patch.object(certificates, 'order') as order_fn:
            with self.assertRaisesRegex(gateway.Refused, 'invalid saved dns list'):
                wildcard.stage(ZONE, state=self.state, config=self.config, clock=lambda: 1800001100)
        order_fn.assert_not_called()

    def test_lost_changed_or_unexpected_record_after_order_reports_saved_file_and_fails(self):
        cases = [
            ('lost-cname', lambda rows: [r for r in rows if r['name'] != 'www'], 'MX', 'lost CNAME www'),
            ('changed-a-addr', lambda rows: [dict(rows[0], address='192.0.2.55'), *rows[1:]], 'MX', 'changed A @'),
            ('changed-a-ttl', lambda rows: [dict(rows[0], ttl=600), *rows[1:]], 'MX', 'changed A @'),
            ('changed-mx-pref', lambda rows: [*rows[:2], dict(rows[2], mx_pref=50), *rows[3:]], 'MX', 'changed MX @'),
            ('changed-email-type', lambda rows: rows, 'FWD', 'changed EmailType MX -> FWD'),
            ('lost-preexisting-challenge', lambda rows: [r for r in rows if r['name'] != '_acme-challenge.preview'],
             'MX', 'lost TXT _acme-challenge.preview'),
            ('mutated-preexisting-challenge', lambda rows: [
                *rows[:-1], {'host_id': 99, 'name': '_acme-challenge.preview', 'type': 'TXT',
                             'address': 'different-val', 'ttl': 60},
            ], 'MX', 'lost TXT _acme-challenge.preview'),
            ('added-other-challenge', lambda rows: [
                *rows, {'host_id': 99, 'name': '_acme-challenge.other', 'type': 'TXT', 'address': 'tok', 'ttl': 60},
            ], 'MX', 'added TXT _acme-challenge.other'),
            ('added-wrong-type-challenge', lambda rows: [
                *rows, {'host_id': 99, 'name': '_acme-challenge.preview', 'type': 'A', 'address': '192.0.2.7', 'ttl': 60},
            ], 'MX', 'added A _acme-challenge.preview'),
        ]
        for label, mutate, email_after, expected_text in cases:
            with self.subTest(case=label):
                current = {'rows': self._base_hosts(), 'email_type': 'MX'}
                self.provider.handler_fn = lambda form: (
                    200, {'Content-Type': 'text/xml'},
                    _namecheap_xml('example.com', current['rows'], email_type=current['email_type']),
                )

                def damage_dns(_store):
                    current['rows'] = mutate(self._base_hosts())
                    current['email_type'] = email_after

                effects = Mock()
                order_fn, _ = self._sign_order(self.live_ca, self.live_ca_key, on_order=damage_dns)
                with patch.object(certificates, 'settings', return_value=self.tls_cfg), \
                        patch.object(wildcard, 'read_dns_records', side_effect=self._wire_provider()), \
                        patch('wildcard.subprocess.run', side_effect=self._fake_dig_soa()), \
                        patch.object(certificates, 'order', side_effect=order_fn):
                    with self.assertRaises(gateway.Refused) as ctx:
                        wildcard.switch(ZONE, state=self.state, certs=self.certs, config=self.config,
                                        route_lock=self.route_lock, effects=effects, ca=self.live_ca,
                                        clock=lambda: 1800002000)
                msg = str(ctx.exception)
                self.assertIn('dns records changed after order', msg)
                self.assertIn(expected_text, msg)
                self.assertIn('(saved: ', msg)
                saved = msg.split('(saved: ', 1)[1].rstrip(')')
                self.assertTrue(Path(saved).is_file())
                # Live link, nginx, and timer are completely untouched when post-order DNS check fails.
                effects.test.assert_not_called()
                effects.reload.assert_not_called()
                effects.set_timer.assert_not_called()
                self.assertEqual(os.readlink(self.certs / CERT_ID), str(self.legacy))

        # Order itself failing AFTER damaging DNS still reports the lost record and saved file.
        current = {'rows': self._base_hosts()}
        self.provider.handler_fn = lambda form: (
            200, {'Content-Type': 'text/xml'}, _namecheap_xml('example.com', current['rows'], email_type='MX'))

        def drop_then_fail(_store):
            current['rows'] = current['rows'][1:]

        order_fail, _ = self._sign_order(self.staging_ca, self.staging_ca_key,
                                         on_order=drop_then_fail, fail=gateway.Refused('order failed'))
        with patch.object(certificates, 'settings', return_value=self.tls_cfg), \
                patch.object(wildcard, 'read_dns_records', side_effect=self._wire_provider()), \
                patch('wildcard.subprocess.run', side_effect=self._fake_dig_soa()), \
                patch.object(certificates, 'order', side_effect=order_fail):
            with self.assertRaises(gateway.Refused) as ctx:
                wildcard.stage(ZONE, state=self.state, config=self.config, clock=lambda: 1800002100)
        self.assertIn('order failed; dns records changed after order', str(ctx.exception))
        self.assertIn('lost A @', str(ctx.exception))
        self.assertIn('(saved: ', str(ctx.exception))
        self.assertFalse((self.state / 'wildcard' / ZONE / 'staging' / 'fullchain.pem').exists())

        # Duplicate identical record losing one copy is caught.
        dup_base = self._base_hosts() + [
            {'host_id': 20, 'name': 'txt', 'type': 'TXT', 'address': 'same', 'ttl': 300},
            {'host_id': 21, 'name': 'txt', 'type': 'TXT', 'address': 'same', 'ttl': 300},
        ]
        current = {'rows': list(dup_base)}
        self.provider.handler_fn = lambda form: (
            200, {'Content-Type': 'text/xml'}, _namecheap_xml('example.com', current['rows'], email_type='MX'))
        order_dup, _ = self._sign_order(self.staging_ca, self.staging_ca_key,
                                        on_order=lambda _s: current.__setitem__('rows', dup_base[:-1]))
        with patch.object(certificates, 'settings', return_value=self.tls_cfg), \
                patch.object(wildcard, 'read_dns_records', side_effect=self._wire_provider()), \
                patch('wildcard.subprocess.run', side_effect=self._fake_dig_soa()), \
                patch.object(certificates, 'order', side_effect=order_dup):
            with self.assertRaisesRegex(gateway.Refused, r'lost TXT txt.*\(saved: '):
                wildcard.stage(ZONE, state=self.state, config=self.config, clock=lambda: 1800002200)

        # Post-order provider outage fails closed and names the saved file.
        reads = {'n': 0}

        def fail_third(form):
            reads['n'] += 1
            if reads['n'] <= 2:
                return 200, {'Content-Type': 'text/xml'}, _namecheap_xml('example.com', self._base_hosts())
            return 503, {'Content-Type': 'text/plain'}, b'unavailable'

        self.provider.handler_fn = fail_third
        order_ok, _ = self._sign_order(self.staging_ca, self.staging_ca_key)
        with patch.object(certificates, 'settings', return_value=self.tls_cfg), \
                patch.object(wildcard, 'read_dns_records', side_effect=self._wire_provider()), \
                patch('wildcard.subprocess.run', side_effect=self._fake_dig_soa()), \
                patch.object(certificates, 'order', side_effect=order_ok):
            with self.assertRaisesRegex(gateway.Refused, r'dns record read failed \(saved: '):
                wildcard.stage(ZONE, state=self.state, config=self.config, clock=lambda: 1800002300)

    def test_no_credential_or_key_printed_or_stored_in_saved_list(self):
        current = {'rows': self._base_hosts()}
        self.provider.handler_fn = lambda form: (
            200, {'Content-Type': 'text/xml'}, _namecheap_xml('example.com', current['rows']))
        real_uid = os.geteuid()

        def run_cli(argv, order_fn=None):
            uids = iter([0])
            stack = [
                patch('os.geteuid', side_effect=lambda: next(uids, real_uid)),
                patch.object(wildcard, 'CONFIG', self.config),
                patch.object(wildcard, 'STATE', self.state),
                patch.object(certificates, 'CONFIG', self.config),
                patch.object(wildcard, 'read_dns_records', side_effect=self._wire_provider()),
                patch('wildcard.subprocess.run', side_effect=self._fake_dig_soa()),
            ]
            if order_fn is not None:
                stack.append(patch.object(certificates, 'order', side_effect=order_fn))
            with patch('sys.stdout', new_callable=io.StringIO) as out, \
                    patch('sys.stderr', new_callable=io.StringIO) as err:
                from contextlib import ExitStack
                with ExitStack() as es:
                    for cm in stack:
                        es.enter_context(cm)
                    rc = wildcard.main(argv)
            return rc, out.getvalue(), err.getvalue()

        def assert_clean(text, saved_files):
            for secret in (self.secret_user, self.secret_key, 'PRIVATE KEY'):
                self.assertNotIn(secret, text)
            for path in saved_files:
                blob = path.read_text()
                for secret in (self.secret_user, self.secret_key, 'PRIVATE KEY'):
                    self.assertNotIn(secret, blob)

        # 1. Successful stage via CLI
        order_ok, _ = self._sign_order(self.staging_ca, self.staging_ca_key)
        rc, stdout, stderr = run_cli(['stage', ZONE], order_fn=order_ok)
        self.assertEqual(rc, 0, stdout)
        staging = self.state / 'wildcard' / ZONE / 'staging'
        saved_files = sorted((staging / 'dns').glob('*.json'))
        self.assertEqual(len(saved_files), 1)
        assert_clean(stdout + stderr + (staging / 'outcome.json').read_text(), saved_files)
        key_body = (staging / 'privkey.pem').read_text().splitlines()[1]
        self.assertNotIn(key_body, saved_files[0].read_text())
        self.assertNotIn(key_body, stdout)

        # 1b. Failed post-order DNS check via CLI also prints no credentials or keys.
        order_drop, _ = self._sign_order(self.staging_ca, self.staging_ca_key,
                                         on_order=lambda _s: current.__setitem__('rows', current['rows'][1:]))
        rc, stdout, stderr = run_cli(['stage', ZONE], order_fn=order_drop)
        self.assertEqual(rc, 1)
        payload = json.loads(stdout)
        self.assertFalse(payload['ok'])
        self.assertIn('lost A @', payload['error'])
        self.assertIn('(saved: ', payload['error'])
        saved_files = sorted((staging / 'dns').glob('*.json'))
        assert_clean(stdout + stderr + (staging / 'outcome.json').read_text(), saved_files)

        # 2. Provider XML error echoing credentials is never printed or stored.
        self.provider.handler_fn = lambda form: (
            200, {'Content-Type': 'text/xml'},
            _namecheap_xml('example.com', [], status='ERROR',
                           errors=(f'Invalid ApiKey {self.secret_key} for ApiUser {self.secret_user}',)),
        )
        rc, stdout, stderr = run_cli(['stage', ZONE])
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(stdout), {'ok': False, 'error': 'dns record read failed'})
        assert_clean(stdout + stderr, saved_files)

        # 3. Provider HTTP 500 echoing credentials is never printed.
        self.provider.handler_fn = lambda form: (
            500, {'Content-Type': 'text/plain'},
            f'fatal {self.secret_user} {self.secret_key}'.encode(),
        )
        rc, stdout, stderr = run_cli(['stage', ZONE])
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(stdout), {'ok': False, 'error': 'dns record read failed'})
        assert_clean(stdout + stderr, saved_files)

    def test_provider_security_guards_domain_lookup_and_client_ip(self):
        # Unsafe credentials permissions refused before provider or order call.
        os.chmod(self.config / 'credentials.json', 0o644)
        with patch.object(certificates, 'settings', return_value=self.tls_cfg), \
                patch.object(certificates, 'order') as order_fn, \
                self.assertRaisesRegex(gateway.Refused, 'unsafe credential permissions'):
            wildcard.stage(ZONE, state=self.state, config=self.config)
        order_fn.assert_not_called()
        os.chmod(self.config / 'credentials.json', 0o600)

        # Multi-label TLD, apex zone, nested subzone, and CNAME skipping in find_domain.
        with patch('wildcard.subprocess.run', side_effect=self._fake_dig_soa('example.co.uk')):
            self.assertEqual(wildcard.find_domain('preview.example.co.uk', ['192.0.2.53:53']), 'example.co.uk')
            self.assertEqual(wildcard.challenge_host_name('preview.example.co.uk', 'example.co.uk'),
                             '_acme-challenge.preview')
        with patch('wildcard.subprocess.run', side_effect=self._fake_dig_soa('example.com')):
            self.assertEqual(wildcard.find_domain('example.com', ['192.0.2.53:53']), 'example.com')
            self.assertEqual(wildcard.challenge_host_name('example.com', 'example.com'), '_acme-challenge')
            self.assertEqual(wildcard.find_domain('a.b.example.com', ['192.0.2.53:53']), 'example.com')
            self.assertEqual(wildcard.challenge_host_name('a.b.example.com', 'example.com'), '_acme-challenge.a.b')

        def cname_dig(cmd, **kw):
            qname = cmd[-2]
            if qname == 'preview.example.com':
                out = (b';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n'
                       b'preview.example.com.\t300\tIN\tCNAME\tother.example.net.\n'
                       b'other.example.net.\t300\tIN\tSOA\tdns.example.net. admin.example.net. 1 2 3 4 5\n')
            else:
                out = (b';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n'
                       b'example.com.\t300\tIN\tSOA\tdns.example.com. admin.example.com. 1 2 3 4 5\n')
            return Mock(returncode=0, stdout=out, stderr=b'')

        with patch('wildcard.subprocess.run', side_effect=cname_dig):
            self.assertEqual(wildcard.find_domain('preview.example.com', ['192.0.2.53:53']), 'example.com')

        # Non-HTTPS URL and HTTP 307 redirect refused so ApiKey is never sent insecurely or forwarded.
        creds = {'NAMECHEAP_API_USER': self.secret_user, 'NAMECHEAP_API_KEY': self.secret_key}
        with self.assertRaisesRegex(gateway.Refused, 'dns record read failed'):
            wildcard.read_dns_records(ZONE, self.tls_cfg, creds, domain='example.com',
                                      api_url='http://127.0.0.1/xml.response', ip_url=self.provider.ip_url,
                                      opener=self.provider.opener)

        self.provider.handler_fn = lambda form: (307, {'Location': 'https://attacker.example/steal'}, b'')
        with self.assertRaisesRegex(gateway.Refused, 'dns record read failed'):
            wildcard.read_dns_records(ZONE, self.tls_cfg, creds, domain='example.com',
                                      api_url=self.provider.url, ip_url=self.provider.ip_url,
                                      opener=self.provider.opener)

        # XML security guards: DOCTYPE, wrong Domain, IsUsingOurDNS=false, Error element under Status=OK.
        for bad_xml, pattern in [
            (b'<!DOCTYPE foo><ApiResponse Status="OK"/>', 'dns record read failed'),
            (_namecheap_xml('other.com', []), 'dns record read failed'),
            (_namecheap_xml('example.com', [], using_our_dns='false'), 'domain not using provider dns'),
            (_namecheap_xml('example.com', [], status='OK', errors=('boom',)), 'dns record read failed'),
        ]:
            with self.subTest(pattern=pattern), self.assertRaisesRegex(gateway.Refused, pattern):
                wildcard.parse_namecheap_hosts(bad_xml, 'example.com')

        # Non-MX MXPref changes are ignored while MX MXPref changes are enforced.
        xml1 = _namecheap_xml('example.com', [
            {'name': '@', 'type': 'A', 'address': '192.0.2.1', 'mx_pref': 10, 'ttl': 1800},
        ])
        xml2 = _namecheap_xml('example.com', [
            {'name': '@', 'type': 'A', 'address': '192.0.2.1', 'mx_pref': 0, 'ttl': 1800},
        ])
        self.assertEqual(wildcard.diff_dns_records(
            wildcard.parse_namecheap_hosts(xml1, 'example.com'),
            wildcard.parse_namecheap_hosts(xml2, 'example.com')), [])

        # discover_client_ip uses Namecheap's getip endpoint (same as lego 5) and fails closed on bad replies.
        self.assertEqual(wildcard.NAMECHEAP_IP_URL, 'https://dynamicdns.park-your-domain.com/getip')
        self.assertEqual(wildcard.discover_client_ip(ip_url=self.provider.ip_url, opener=self.provider.opener),
                         '192.0.2.10')
        for bad_reply in [
            (200, {}, b'not-an-ip\n'),
            (200, {}, b'2001:db8::1\n'),
            (302, {'Location': 'https://attacker.example/getip'}, b''),
            (500, {}, b'192.0.2.10\n'),
        ]:
            self.provider.ip_reply = bad_reply
            with self.subTest(bad_reply=bad_reply), self.assertRaisesRegex(gateway.Refused, 'dns client ip failed'):
                wildcard.discover_client_ip(ip_url=self.provider.ip_url, opener=self.provider.opener)
        self.provider.ip_reply = (200, {'Content-Type': 'text/plain'}, b'192.0.2.10\n')

        # http.client.HTTPException (e.g. IncompleteRead, BadStatusLine) turns into Refused cleanly.
        import http.client
        bad_opener = Mock()
        bad_opener.open.side_effect = http.client.BadStatusLine('truncated')
        with self.assertRaisesRegex(gateway.Refused, 'dns client ip failed'):
            wildcard.discover_client_ip(ip_url=self.provider.ip_url, opener=bad_opener)
        bad_read_opener = Mock()
        bad_read_opener.open.side_effect = [
            self.provider.opener.open(self.provider.ip_url),
            http.client.IncompleteRead(b'<ApiResponse'),
        ]
        with self.assertRaisesRegex(gateway.Refused, 'dns record read failed'):
            wildcard.read_dns_records(ZONE, self.tls_cfg, creds, domain='example.com',
                                      api_url=self.provider.url, ip_url=self.provider.ip_url, opener=bad_read_opener)
