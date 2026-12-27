from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import health


class GatewayHealth(unittest.TestCase):
    def firewall_result(self, expressions, *, input_policy='drop', rule_chain='input'):
        tables = [{'table': {'family': 'inet', 'name': 'ce_edge'}}]
        chains = [{'chain': dict(name=name, policy=policy, hook=name, type='filter', prio=10)}
                  for name, policy in [('input', input_policy), ('output', 'accept'), ('forward', 'drop')]]
        rules = [{'rule': {'chain': rule_chain, 'expr': expr}} for expr in expressions]
        with patch.object(health, 'command', side_effect=[
                json.dumps({'nftables': tables}), json.dumps({'nftables': tables + chains + rules})]):
            return health.firewall_loaded()

    def test_firewall_accept_order_and_optional_dhcpv6(self):
        prefix = health.expected_input()[:3]
        icmp, icmpv6, dhcp, dhcpv6, ssh, web, wireguard = health.expected_input()[3:]
        for name, permits in (
                ('shipped', [icmp, icmpv6, dhcp, dhcpv6, ssh, web, wireguard]),
                ('reordered', [icmp, icmpv6, dhcp, dhcpv6, ssh, wireguard, web]),
                ('no DHCPv6', [icmp, icmpv6, dhcp, ssh, web, wireguard]),
                ('both allowances', [icmp, icmpv6, dhcp, ssh, wireguard, web])):
            with self.subTest(name=name):
                self.assertIs(self.firewall_result(prefix + permits), True)

    def test_firewall_rejects_rule_and_policy_drift(self):
        rules = health.expected_input()
        wider_web = deepcopy(rules)
        wider_web[8][0]['match']['right']['set'].append(8080)
        wider_ssh = deepcopy(rules)
        del wider_ssh[7][0]
        changed_dhcpv6 = deepcopy(rules)
        changed_dhcpv6[6][0]['match']['right'] = 548
        for name, altered in (
                ('additional', rules + [[{'accept': None}]]),
                ('wider web ports', wider_web),
                ('SSH on all interfaces', wider_ssh),
                ('missing SSH', rules[:7] + rules[8:]),
                ('missing web', rules[:8] + rules[9:]),
                ('duplicate required', rules + [rules[8]]),
                ('duplicate optional', rules + [rules[6]]),
                ('changed optional', changed_dhcpv6),
                ('moved drop', rules[:2] + [rules[3], rules[2]] + rules[4:]),
                ('missing drop', rules[:2] + rules[3:])):
            with self.subTest(name=name):
                self.assertIs(self.firewall_result(altered), False)
        self.assertIs(self.firewall_result(rules, input_policy='accept'), False)
        self.assertIs(self.firewall_result(rules, rule_chain='forward'), False)

    def test_missing_inputs_stay_unknown(self):
        with patch.object(health, 'command', side_effect=OSError), \
                patch.object(health, 'read', side_effect=OSError), \
                patch.object(health, 'kernel_pending', side_effect=OSError):
            result = health.summary(['web.example.com'])
        timer = {'active': None, 'last_success': None}
        self.assertEqual(result, dict(version=None, nginx_running=None, nginx_config_valid=None,
                                     certificates=[dict(hostname='web.example.com', expires_at=None)],
                                     wildcard_expires_at=None, renewal=timer, expiry=timer,
                                     firewall_loaded=None, kernel_restart_pending=None))

    def test_real_shapes_and_no_raw_output(self):
        def run(*args):
            if args[0] == 'systemctl':
                return b'LoadState=loaded\nActiveState=' + (b'inactive' if 'expire' in args[-1] else b'active')
            if args[0] == 'journalctl':
                return b'{"__REALTIME_TIMESTAMP":"1800000000000000","MESSAGE":"private"}'
            if args[0] == 'nginx':
                return b''
            if args[0] == 'openssl':
                return b'notAfter=Jan  1 00:00:00 2030 GMT\nX509v3 Subject Alternative Name:\n DNS:*.example.com'
            if args[0] == 'nft':
                return b'{"nftables":[{"metainfo":{"version":"test"}}]}'
            self.fail(args)

        with patch.object(health, 'command', side_effect=run), \
                patch.object(health, 'read', return_value=b'1.2.3\n'), \
                patch.object(health, 'kernel_pending', return_value=True):
            result = health.summary(['web.example.com'])
        self.assertEqual(result['version'], '1.2.3')
        self.assertEqual(result['renewal'], dict(active=True, last_success=1800000000))
        self.assertEqual(result['expiry'], dict(active=False, last_success=1800000000))
        self.assertIs(result['nginx_running'], True)
        self.assertIs(result['nginx_config_valid'], True)
        self.assertIs(result['firewall_loaded'], False)
        self.assertIs(result['kernel_restart_pending'], True)
        self.assertEqual(result['wildcard_expires_at'], 1893456000)
        self.assertEqual(result['certificates'][0]['expires_at'], 1893456000)
        self.assertNotIn('private', json.dumps(result))

    def test_invalid_output_and_missing_kernel(self):
        with patch.object(health, 'command', return_value=b'unreadable'), \
                patch.object(health, 'read', return_value=b'not a version'), \
                tempfile.TemporaryDirectory() as work:
            with patch.object(health, 'kernel_pending', side_effect=OSError):
                self.assertEqual(health.summary(['a.example.com']), health.summary(['a.example.com'], check=True))
            root = Path(work)
            self.assertIsNone(health.kernel_pending(root))
            (root / 'other').mkdir()
            self.assertTrue(health.kernel_pending(root))
            (root / health.os.uname().release).mkdir()
            self.assertFalse(health.kernel_pending(root))

    def test_partial_firewall_is_not_loaded(self):
        tables = {'nftables': [{'table': {'family': 'inet', 'name': 'ce_edge'}}]}
        chains = [{'chain': dict(name=name, policy=policy, hook=name, type='filter', prio=10)}
                  for name, policy in [('input', 'drop'), ('output', 'accept'), ('forward', 'drop')]]
        partial = {'nftables': chains + [{'rule': {'chain': 'input', 'expr': [{'accept': None}]}}]}
        with patch.object(health, 'command', side_effect=[json.dumps(tables), json.dumps(partial)]):
            self.assertIs(health.firewall_loaded(), False)

    def test_loaded_gateway_table(self):
        tables = {'nftables': [{'table': {'family': 'inet', 'name': 'ce_edge'}}]}
        chains = [{'chain': dict(name=name, policy=policy, hook=name, type='filter', prio=10)}
                  for name, policy in [('input', 'drop'), ('output', 'accept'), ('forward', 'drop')]]
        rules = [{'rule': {'chain': 'input', 'expr': expr}} for expr in health.expected_input()]
        with patch.object(health, 'command', side_effect=[json.dumps(tables), json.dumps({'nftables': chains + rules})]):
            self.assertIs(health.firewall_loaded(), True)
