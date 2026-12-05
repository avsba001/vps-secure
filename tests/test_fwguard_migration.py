import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch, Mock

spec = importlib.util.spec_from_file_location('fixture', Path(__file__).with_name('test_fwguard_nft.py'))
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)
f = fixture.f

SAVED = '''*filter
:INPUT DROP [12:30]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
:DOCKER-USER - [0:0]
-A INPUT -p tcp -m tcp -s 192.0.2.0/24 --dport 8080 -j ACCEPT
-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
-A FORWARD -j DOCKER-USER
COMMIT
*nat
:PREROUTING ACCEPT [0:0]
-A PREROUTING -p tcp -m tcp --dport 444 -j REDIRECT --to-ports 644
COMMIT
*mangle
:POSTROUTING ACCEPT [0:0]
:VPSC_MSS - [0:0]
-A POSTROUTING -p udp -j ACCEPT
-A POSTROUTING -j VPSC_MSS
-A POSTROUTING -p tcp -j ACCEPT
-A VPSC_MSS -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1440
COMMIT
'''


def entry():
    return dict(version=4, flavor='legacy', save='iptables-legacy-save', restore='iptables-legacy-restore', raw=SAVED, scope=f.old_rule_scope(SAVED))


class Migration(unittest.TestCase):
    def test_whole_host_refuses_to_touch_forward_and_nat(self):
        inv = {'snapshots': [entry()], 'persisted': []}
        with self.assertRaises(f.Error) as error:
            f.require_whole_host_safe(inv)
        self.assertIn('FORWARD', str(error.exception))
        self.assertIn('PREROUTING', str(error.exception))
        self.assertIn('--to-ports 644', str(error.exception))

    def test_persisted_nat_blocks_even_if_runtime_empty(self):
        inv = {'snapshots': [], 'persisted': [{'path': '/etc/iptables/rules.v6', 'text': SAVED}]}
        with self.assertRaisesRegex(f.Error, 'rules.v6'):
            f.require_whole_host_safe(inv)

    def test_supported_legacy_only_input_and_mss(self):
        safe = '''*filter
:INPUT DROP [0:0]
:FORWARD ACCEPT [0:0]
:FWGUARD_INPUT - [0:0]
-A INPUT -j FWGUARD_INPUT
-A FWGUARD_INPUT -j DROP
COMMIT
*mangle
:POSTROUTING ACCEPT [0:0]
:VPSC_MSS - [0:0]
-A POSTROUTING -j VPSC_MSS
-A VPSC_MSS -j ACCEPT
COMMIT
'''
        self.assertEqual([], f.whole_host_blockers(safe))
        with patch.object(f, 'old_frontends', return_value=[dict(entry(), raw=safe, scope=f.old_rule_scope(safe))]):
            with self.assertRaisesRegex(f.Error, 'iptables-legacy-save'):
                f.verify_cutover()

    def test_clear_and_restore_scope_leave_unrelated_tables_intact(self):
        scope = f.old_rule_scope(SAVED)
        self.assertEqual('DROP', scope['policy'])
        self.assertEqual(2, len(scope['rules']))
        self.assertEqual([[2, '-A POSTROUTING -j VPSC_MSS']], scope['mss'])
        for restore in (True, False):
            batch = f.old_batch(scope, restore)
            self.assertNotIn('FORWARD', batch)
            self.assertNotIn('*nat', batch)
        self.assertIn('-I POSTROUTING 2 -j VPSC_MSS', f.old_batch(scope, True))
        self.assertIn('-D POSTROUTING -j VPSC_MSS', f.old_batch(scope, False))
        after = f.clean_persisted(SAVED)
        self.assertFalse(f.has_old_scope(f.old_rule_scope(after)))
        self.assertIn('-A FORWARD -j DOCKER-USER', after)
        self.assertIn('--to-ports 644', after)
        self.assertIn('-A POSTROUTING -p tcp -j ACCEPT', after)

    def test_retain_only_individually_approved_safe_tcp_rules(self):
        inv = {'snapshots': [entry()]}
        slot = fixture.slot(port=22)
        self.assertEqual([], f.keep_tcp([], slot['config'], inv))
        slot['kept_tcp'] = f.keep_tcp(['192.0.2.0/24@8080'], slot['config'], inv)
        text = f.render(slot)
        self.assertLess(text.index('dport 22 counter jump'), text.index('saddr 192.0.2.0/24 tcp dport 8080'))
        self.assertLess(text.index('saddr 192.0.2.0/24 tcp dport 8080'), text.index('saddr @cn4 counter drop'))
        for invalid in ('0.0.0.0/0@22', '192.0.2.0/24@8081'):
            with self.assertRaises(f.Error):
                f.keep_tcp([invalid], slot['config'], inv)

    def test_preview_calls_only_validation_and_does_not_download_or_commit(self):
        inv = {'snapshots': [entry()], 'persisted': [], 'units': {}}
        args = f.arguments(['migrate-nft', '--ssh-port', '22', '--cn-mode', 'none'], _historical_migration=True)
        with patch.object(f, 'state', return_value={'good': None, 'pending': None}), patch.object(f, 'current_table', return_value=None), \
             patch.object(f, 'migration_inventory', return_value=inv), patch.object(f, 'legacy_batch') as validation, \
             patch.object(f, 'migration_backup') as backup, patch.object(f, 'get_lists') as download, patch.object(f, 'commit_apply') as commit:
            f.migrate_nft(args)
        self.assertEqual([True, True], [c.kwargs['test'] for c in validation.call_args_list])
        for op in (backup, download, commit):
            op.assert_not_called()

    def test_pending_rollback_restores_legacy_before_removing_nft(self):
        s = {'pending': {'migration': 'backup'}, 'good': None}
        trace = Mock()
        with patch.object(f, 'restore_migration', trace.restore), patch.object(f, 'replace', trace.replace), patch.object(f, 'save', trace.save):
            f.rollback_pending(s)
        self.assertEqual(['restore', 'replace', 'save'], [call[0] for call in trace.mock_calls])
        self.assertIsNone(s['pending'])

    def test_failed_legacy_restore_keeps_nft_protection(self):
        s = {'pending': {'migration': 'backup'}, 'good': None}
        with patch.object(f, 'restore_migration', side_effect=f.Error('external drift')), patch.object(f, 'replace') as replace:
            with self.assertRaises(f.Error):
                f.rollback_pending(s)
        replace.assert_not_called()
        self.assertIsNotNone(s['pending'])

    def test_only_completed_migration_can_be_confirmed(self):
        s = {'pending': {'migration': 'backup', 'migration_ready': False}, 'good': None}
        with patch.object(f, 'expired', return_value=False), self.assertRaises(f.Error):
            f.confirm(s)

    def test_normal_native_apply_refuses_legacy_inbound(self):
        with patch.object(f, 'old_frontends', return_value=[entry()]), self.assertRaises(f.Error):
            f.check_old_ownership()

    def test_restore_output_includes_noflush(self):
        with patch.object(f, 'cmd', return_value=SimpleNamespace(stdout='')) as run:
            f.legacy_batch(entry(), 'clear', test=True)
        self.assertEqual(('iptables-legacy-restore', '--wait', '5', '--noflush', '--test'), run.call_args.args)


if __name__ == '__main__':
    unittest.main()
