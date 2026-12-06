import contextlib
import importlib.util
import os
from pathlib import Path
import sys
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import patch

if os.name == 'nt':
    sys.modules.setdefault('fcntl', ModuleType('fcntl'))

file = Path(__file__).resolve().parents[1] / 'fwguard-firewalld.py'
spec = importlib.util.spec_from_file_location('firewalld_candidate', file)
f = importlib.util.module_from_spec(spec)
spec.loader.exec_module(f)
CFG = {'port': 22222, 'rollback': 300}
LISTS = {'4': ['192.0.2.0/24'], '6': ['2001:db8::/32']}


class FirewalldTests(unittest.TestCase):
    def test_distinguishes_actual_iptables_rules(self):
        self.assertFalse(f.meaningful_iptables('*filter\n:INPUT ACCEPT [4:3]\nCOMMIT'))
        self.assertTrue(f.meaningful_iptables(':FORWARD DROP [0:0]'))
        self.assertTrue(f.meaningful_iptables('-A POSTROUTING -j MASQUERADE'))

    def test_foreign_table_is_a_hard_stop(self):
        with patch.object(f, 'tables', return_value={('ip', 'docker-bridges')}), patch.object(f, 'unit', return_value='inactive'):
            with self.assertRaisesRegex(f.Error, 'Docker'):
                f.inspect()

    def test_clean_config_is_prepared_offline_before_start(self):
        def command(binary, *args):
            self.assertEqual(binary, 'firewall-offline-cmd')
            if '--list-services' in args:
                return 'ssh dhcpv6-client'
            if '--list-ports' in args:
                return '9090/tcp'
            return ''
        with patch.object(f, 'run', side_effect=command) as run, patch.object(f, 'fw') as fw, patch.object(f, 'add_members'):
            f.apply_conf('public', CFG, LISTS, clean=True, offline=True)
            fw.assert_not_called()
            flat = [str(c) for c in run.call_args_list]
            self.assertTrue(any('--remove-port=9090/tcp' in c for c in flat))
            self.assertTrue(any('--remove-service-from-zone=ssh' in c for c in flat))
            self.assertTrue(any('--remove-service-from-zone=dhcpv6-client' in c for c in flat))
            self.assertFalse(any('--remove-service=' in c for c in flat))
            self.assertTrue(any('--set-target=DROP' in c for c in flat))
            self.assertTrue(any('--check-config' in c for c in flat))

    def test_existing_port_is_preserved(self):
        with patch.object(f, 'fw', return_value='') as fw, patch.object(f, 'add_members'):
            fw.side_effect = lambda *a, **k: 'ssh https' if '--list-services' in a else ('9090/tcp' if '--list-ports' in a else '')
            f.apply_conf('public', CFG, LISTS, clean=False)
            flat = [str(c) for c in fw.call_args_list]
            self.assertTrue(any('--remove-service=ssh' in c for c in flat))
            self.assertFalse(any('--remove-port=' in c or '--remove-service=https' in c or '--remove-service-from-zone=' in c for c in flat))
            self.assertTrue(any('--add-egress-zone=HOST' in c for c in flat))
            self.assertFalse(any('FORWARD' in c or '--add-masquerade' in c for c in flat))

    def test_ssh_allow_before_deny_and_no_broad_business_allow(self):
        for v in (4, 6):
            self.assertIn('priority="-120"', f.rich(v, 22222, True))
            self.assertIn(f'source ipset="fwguard-ssh{v}"', f.rich(v, 22222, True))
            self.assertIn('priority="-110"', f.rich(v, 22222, False))
            self.assertTrue(f.rich(v, 22222, False).endswith('protocol="tcp" drop'))

    def test_cannot_confirm_using_preexisting_socket(self):
        old = ('192.0.2.10', 40100, '192.0.2.1', 22222)
        s = {'boot': 'boot', 'deadline': 100, 'first': None, 'existing': [list(old)], 'config': CFG}
        with patch.object(f.core, 'boot_id', return_value='boot'), patch.object(f.time, 'monotonic', return_value=1), patch.object(f, 'ssh_tuple', return_value=old):
            with self.assertRaisesRegex(f.Error, '新的'):
                f.confirm(s)

    def test_failed_candidate_does_not_delete_old_table(self):
        old = {'active': True, 'old': {'config': CFG}, 'old_units': {f.OLD[0]: 'enabled'}}
        txn = {'backup': '/state/switch-test', 'old_units': old['old_units'], 'deadline': 1000}
        with contextlib.ExitStack() as cs:
            def m(name, **kwargs):
                return cs.enter_context(patch.object(f, name, **kwargs))
            cs.enter_context(patch.object(f.sys.stdin, 'isatty', return_value=True))
            cs.enter_context(patch('builtins.input', return_value='FIREWALLD'))
            cs.enter_context(patch.object(f.shutil, 'which', return_value='/bin/mock'))
            cs.enter_context(patch.object(f.time, 'monotonic', return_value=1))
            m('inspect', return_value=old)
            m('zone_inventory', return_value='public')
            m('fw', return_value='9090/tcp')
            m('port_config', return_value=CFG)
            m('allowlists', return_value=LISTS)
            m('ssh_tuple', return_value=None)
            m('snapshot', return_value=txn)
            m('install_runner')
            m('write')
            m('apply_conf')
            m('verify', side_effect=f.Error('verify failed'))
            rollback = m('rollback')
            run = m('run')
            with self.assertRaisesRegex(f.Error, 'verify failed'):
                f.apply(SimpleNamespace(execute=True))
            rollback.assert_called_once_with(txn)
            self.assertFalse(any(c.args[:2] == ('nft', 'delete') for c in run.call_args_list))


if __name__ == '__main__':
    unittest.main()
