import argparse
import copy
import importlib.util
import os
from pathlib import Path
import sys
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import patch

if os.name == 'nt':
    sys.modules.setdefault('fcntl', ModuleType('fcntl'))
file = Path(__file__).resolve().parents[1] / 'fwguard-nft.py'
spec = importlib.util.spec_from_file_location('fwguard_nft', file)
f = importlib.util.module_from_spec(spec)
spec.loader.exec_module(f)


def slot(ipv6=True, mode='none', port=22222, mss=True):
    sets = {'cn4': ['203.0.113.0/24'], 'cf4': ['192.0.2.0/24'], 'sshcn4': []}
    if ipv6:
        sets.update(cn6=['2001:db8:2::/48'], cf6=['2001:db8:1::/48'], sshcn6=[])
    if mode == 'all':
        sets.update(sshcn4=sets['cn4'])
        if ipv6:
            sets.update(sshcn6=sets['cn6'])
    elif mode == 'province':
        sets.update(sshcn4=['203.0.113.128/25'])
    return dict(config=dict(ipv6=ipv6, mode=mode, port=port, mss_on=mss, rollback=300), sets=sets,
                asns=['AS13335'], mss=({'4': 1440, **({'6': 1420} if ipv6 else {})} if mss else {}), digest='known')


class Policy(unittest.TestCase):
    def test_old_rule_order_and_443_ssh_precedence(self):
        text = f.render(slot(port=443))
        order = ['ct state established,related', 'iifname "lo"', 'tcp dport 443 counter jump ssh_guard',
                 'tcp dport 443 counter accept', 'meta l4proto tcp ip saddr @cn4 counter drop',
                 'meta l4proto tcp ip6 saddr @cn6 counter drop', 'meta l4proto tcp counter accept',
                 'meta l4proto icmp ip saddr @cn4 counter drop', 'meta l4proto icmp counter accept',
                 'meta l4proto ipv6-icmp ip6 saddr @cn6 counter drop', 'meta l4proto ipv6-icmp counter accept',
                 'meta l4proto udp counter accept', '    counter drop\n  }']
        self.assertEqual([text.index(x) for x in order], sorted(text.index(x) for x in order))
        self.assertNotIn('hook forward', text)
        self.assertNotIn('nd-neighbor', text)
        self.assertIn('meta nfproto ipv4 tcp flags', text)
        self.assertIn('tcp option maxseg size > 1420 counter tcp option maxseg size set 1420', text)

    def test_ipv4_only_gates_ipv6_before_any_filter_and_mss(self):
        text = f.render(slot(ipv6=False))
        self.assertLess(text.index('meta nfproto ipv6 return'), text.index('ct state'))
        self.assertNotIn('ipv6_addr', text)
        self.assertNotIn('meta nfproto ipv6 tcp', text)
        self.assertNotIn('chain mss_postrouting', f.render(slot(mss=False)))

    def test_refresh_diff_does_not_replace_table_or_mss(self):
        old = slot()['sets']
        new = dict(old, cf4=['192.0.2.128/25'], sshcn4=['203.0.113.128/25'])
        text = f.update_sets_text(old, new)
        self.assertEqual(2, text.count('flush set'))
        self.assertEqual(2, text.count('add element'))
        self.assertNotIn('cn6', text)
        self.assertNotIn('chain', text)
        self.assertEqual('', f.update_sets_text(old, old))

    def test_invalid_or_dangerously_wide_input_is_rejected(self):
        for bad in ('0.0.0.0/0', '::/0', '192.0.2.1/24', '127.0.0.0/8', '192.0.2.0/24 }; flush ruleset'):
            with self.subTest(bad=bad), self.assertRaises(f.Error):
                f.networks([bad])
        data = f.networks(['192.0.2.0/25', '192.0.2.128/25'], 4)
        self.assertEqual(['192.0.2.0/24'], f.collapsed(data[4]))

    def test_explicit_mtu_is_fixed_and_mss_is_bounded(self):
        with patch.dict(os.environ, {'PMTU_MTU': '1480'}, clear=True), patch.object(f, 'measure') as probe:
            self.assertEqual({'4': 1440, '6': 1420}, f.mss_values(slot()['config'], {}))
            probe.assert_not_called()
        with patch.dict(os.environ, {}, clear=True), patch.object(f, 'measure', return_value=0):
            self.assertEqual({'4': 1410, '6': 1420}, f.mss_values(slot()['config'], {'4': 1410}))

    def test_province_mapping_and_proxy_validation(self):
        a = f.arguments(['apply', '--ssh-port', '2022', '--cn-mode', 'province', '--provinces', '广东，hubei',
                         '--ipv4-only', '--proxy', 'socks5h://127.0.0.1:1080'])
        with patch.dict(os.environ, {}, clear=True):
            config = f.configure(a, {})
        self.assertEqual(['420000', '440000'], config['provinces'])
        self.assertFalse(config['ipv6'])
        with self.assertRaises(f.Error):
            f.checked_proxy('http://user:pass@127.0.0.1:1080')

    def test_get_lists_all_province_and_download_failure(self):
        a = f.arguments(['apply', '--ssh-port', '22', '--cn-mode', 'province', '--provinces', '广东'])
        with patch.dict(os.environ, {'CLOUDFLARE_ASN_AUTO_UPDATE': '0', 'CLOUDFLARE_ASNS': 'AS13335'}, clear=True):
            cfg = f.configure(a, {})
        def sample(url, proxy):
            if 'resource=AS' in url:
                return '{"data":{"prefixes":[{"prefix":"192.0.2.0/24"},{"prefix":"2001:db8:1::/48"}]}}'
            if '440000' in url:
                return '203.0.113.0/25\n'
            return '2001:db8:2::/48\n' if 'ipv6' in url else '203.0.113.0/24\n'
        with patch.object(f, 'fetch', side_effect=sample):
            sets, _ = f.get_lists(cfg)
            self.assertEqual(['203.0.113.0/25'], sets['sshcn4'])
            self.assertEqual([], sets['sshcn6'])
            sets, _ = f.get_lists(dict(cfg, mode='all'))
            self.assertEqual(sets['cn6'], sets['sshcn6'])
        with patch.object(f, 'fetch', side_effect=f.Error('network')), self.assertRaises(f.Error):
            f.get_lists(cfg)


class Operations(unittest.TestCase):
    def st(self, good=None, pending=None):
        return dict(good=good, previous=None, pending=pending)

    def test_counter_and_handles_do_not_trigger_repair_but_verdict_changes_do(self):
        rows = [{'metainfo': {'version':'1'}}, {'rule': {'handle': 12, 'expr': [{'counter': {'packets': 0, 'bytes': 0}}, {'accept': None}]}}]
        altered = copy.deepcopy(rows)
        altered[1]['rule']['handle'] = 47
        altered[1]['rule']['expr'][0]['counter']['packets'] = 20
        self.assertEqual(f.digest(rows), f.digest(altered))
        altered[1]['rule']['expr'][1] = {'drop': None}
        self.assertNotEqual(f.digest(rows), f.digest(altered))

    def test_check_failure_blocks_actual_write(self):
        with patch.object(f, 'cmd', side_effect=f.Error('failed')) as run, self.assertRaises(f.Error):
            f.transact('example')
        run.assert_called_once_with('nft', '-c', '-f', '-', data='example')

    def test_first_apply_arms_guard_before_any_firewall_write(self):
        s, calls = self.st(), []
        with patch.object(f, 'install_units', side_effect=lambda: calls.append('install')), \
             patch.object(f, 'boot_id', return_value='one'), patch.object(f, 'save', side_effect=lambda s: calls.append('persist')), \
             patch.object(f, 'cmd', side_effect=lambda *a, **k: calls.append('guard')), \
             patch.object(f, 'replace', side_effect=lambda s: calls.append('write') or 'hash'):
            f.commit_apply(s, slot())
        self.assertEqual(['install', 'persist', 'guard', 'write', 'persist'], calls)
        self.assertEqual('hash', s['pending']['candidate']['digest'])
        self.assertIsNone(s['good'])

    def test_guard_failure_never_writes_rule(self):
        s = self.st()
        with patch.object(f, 'install_units'), patch.object(f, 'boot_id', return_value='one'), patch.object(f, 'save'), \
             patch.object(f, 'cmd', side_effect=f.Error('timer failed')), patch.object(f, 'replace') as write:
            with self.assertRaises(f.Error):
                f.commit_apply(s, slot())
        write.assert_not_called()
        self.assertIsNone(s['pending'])

    def test_confirm_rejects_table_drift(self):
        s = self.st(pending={'candidate': slot()})
        with patch.object(f, 'expired', return_value=False), patch.object(f, 'current_table', return_value=None), \
             patch.object(f, 'save') as save, self.assertRaises(f.Error):
            f.confirm(s)
        self.assertIsNotNone(s['pending'])
        save.assert_not_called()

    def test_60_second_repair_skips_pending_and_rolls_back_on_reboot(self):
        original = slot()
        s = self.st(good=original, pending={'candidate': slot(port=22)})
        with patch.object(f, 'expired', return_value=False), patch.object(f, 'replace', return_value='new-hash') as write, patch.object(f, 'save') as save:
            f.repair(s)
            write.assert_not_called()
            f.repair(s, on_boot=True)
        write.assert_called_once_with(original)
        self.assertIsNone(s['pending'])
        save.assert_called_once()
        self.assertNotIn('fwguard-nft-repair.timer', f.services())
        self.assertNotIn('fwguard-nft-repair.service', f.services())

    def test_drift_repairs_only_when_needed(self):
        original = slot()
        s = self.st(good=original)
        with patch.object(f, 'current_table', return_value=[]), patch.object(f, 'digest', return_value='known'), \
             patch.object(f, 'replace') as write, patch.object(f, 'save'):
            f.repair(s)
            write.assert_not_called()
        with patch.object(f, 'current_table', return_value=None), patch.object(f, 'replace', return_value='known') as write:
            f.repair(s)
            write.assert_called_once_with(original)

    def test_refresh_keeps_mss_and_previous_confirmed_slot(self):
        s = self.st(good=slot())
        vals = dict(s['good']['sets'], cf4=['192.0.2.128/25'])
        with patch.object(f, 'repair'), patch.object(f, 'transact') as txn, patch.object(f, 'save'), patch.object(f, 'verified_digest', return_value='new'):
            f.commit_refresh(s, vals, ['AS13335'])
        self.assertIn('add element', txn.call_args.args[0])
        self.assertEqual({'4': 1440, '6': 1420}, s['good']['mss'])
        self.assertIsNone(s['previous'])

    def test_refresh_failed_download_never_touches_rules(self):
        s = self.st(good=slot())
        with patch.object(f, 'state', return_value=s), patch.object(f, 'get_lists', side_effect=f.Error('offline')), \
             patch.object(f, 'transact') as txn, self.assertRaises(f.Error):
            f.refresh()
        txn.assert_not_called()

    def test_existing_input_requires_explicit_confirmation(self):
        with patch.object(f, 'cmd', return_value=SimpleNamespace(returncode=1)), patch.object(f, 'foreign_input', return_value=['inet x input']):
            with self.assertRaises(f.Error):
                f.preflight(False)
            f.preflight(True)


if __name__ == '__main__':
    if sys.argv[1:] == ['--fixture']:
        print(f.render(slot(mode='province')), end='')
    elif sys.argv[1:] == ['--fixture-v4']:
        print(f.render(slot(ipv6=False, mode='all', port=443)), end='')
    else:
        unittest.main()
