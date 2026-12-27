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

        issue_pair(self.legacy, self.live_ca, self.live_ca_key, days=5)
        os.symlink(str(self.legacy), self.certs / CERT_ID)
        self.unmanaged = self.sites / '10-site.conf'
        self.unmanaged.write_text('server { listen 80; server_name site.example.com; return 204; }\n')

    def _redirect_lock(self, path, **kw):
        return gateway.locked(self.lock if path == self.configured_lock else path, **kw)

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
