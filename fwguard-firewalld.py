#!/usr/bin/python3
"""Manage fwguard's SSH allowlist through firewalld, not raw nft rules."""
import argparse
from contextlib import contextmanager
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

import importlib.util

_spec = importlib.util.spec_from_file_location("fwguard_native_helpers", Path(__file__).with_name("fwguard-nft.py"))
core = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(core)

ROOT = Path('/var/lib/fwguard-firewalld')
BIN = Path('/usr/local/lib/fwguard-firewalld')
ETC = Path('/etc/firewalld')
UNITS = Path('/etc/systemd/system')
FWD = 'firewalld.service'
POLICY = 'fwguard-ssh'
SETS = {4: 'fwguard-ssh4', 6: 'fwguard-ssh6'}
OLD = tuple('fwguard-nft-' + name for name in (
    'load.service', 'refresh.timer', 'refresh.service', 'repair.timer', 'repair.service'))
BOOT = 'fwguard-firewalld-recovery.service'
REFRESH = 'fwguard-firewalld-refresh'
PENDING = ROOT / 'pending.json'
GOOD = ROOT / 'confirmed.json'
MARK = '# Managed by fwguard-firewalld\n'
Error = core.Error


def run(*args, data=None, timeout=90):
    return core.cmd(*map(str, args), data=data, timeout=timeout).stdout.strip()


def system(*args):
    return run('systemctl', *args)


def unit(name, key):
    return system('show', '--property=' + key, '--value', name)


def fw(*args, permanent=False):
    return run('firewall-cmd', *(['--permanent'] if permanent else []), *args)


def read(path):
    return json.loads(path.read_text(encoding='utf-8')) if path.exists() else None


def write(path, value):
    core.atomic(path, json.dumps(value, ensure_ascii=False), 0o600)


@contextmanager
def lock():
    ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (ROOT / 'lock').open('a') as fd:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield


def tables():
    return {(r['table']['family'], r['table']['name']) for r in core.nft_json('list', 'tables') if 'table' in r}


def meaningful_iptables(text):
    return any(l.startswith('-A ') or re.match(r'^:\S+\s+(DROP|REJECT)(?:\s|$)', l) for l in text.splitlines())


def inspect():
    ts = tables()
    active = unit(FWD, 'ActiveState') == 'active'
    old_table = ('inet', core.TABLE) in ts
    foreign = ts - {('inet', core.TABLE), ('inet', 'firewalld')}
    if foreign:
        raise Error('发现不属于本次迁移的 nft 表（可能包含 Docker/NAT），停止：' + str(sorted(foreign)))
    for row in core.old_frontends():
        if meaningful_iptables(row['raw']):
            raise Error('存在活动 iptables 规则，本脚本不接管。')
    for p in (Path('/etc/iptables/rules.v4'), Path('/etc/iptables/rules.v6')):
        if p.exists() and meaningful_iptables(p.read_text(encoding='utf-8')):
            raise Error(f'{p} 含持久化规则，本脚本不接管。')
    for name in ('nftables.service', 'fwguard-firewall-repair.timer', 'fwguard-ipset-refresh.timer', 'docker.service'):
        if unit(name, 'ActiveState') == 'active' or unit(name, 'UnitFileState') in ('enabled', 'enabled-runtime'):
            raise Error(f'{name} 仍在运行或开机启用，无法保证替换边界。')
    if active != (('inet', 'firewalld') in ts):
        raise Error('firewalld 运行状态与内核的 inet firewalld 表不一致。')
    cfg_file = ETC / 'firewalld.conf'
    backend = re.findall(r'^\s*FirewallBackend\s*=\s*(\S+)\s*$', cfg_file.read_text(encoding='utf-8'), re.M) if cfg_file.exists() else []
    if backend and backend[-1] != 'nftables':
        raise Error('firewalld 配置未使用 nftables 后端。')
    custom = [p for p in ETC.rglob('*.xml')] if ETC.is_dir() else []
    if not active and custom:
        raise Error('firewalld 未运行，但已有自定义配置；请先人工核对。')
    if unit(FWD, 'ActiveState') not in ('active', 'inactive') or unit(FWD, 'UnitFileState') not in ('', 'not-found', 'enabled', 'disabled'):
        raise Error('firewalld 服务状态不适合自动管理。')
    state = core.STATE_DIR / 'state.json'
    old = read(state)
    old_enabled = {}
    for name in OLD:
        p = UNITS / name
        flags = unit(name, 'UnitFileState')
        if flags not in ('', 'not-found', 'enabled', 'disabled', 'static'):
            raise Error(f'无法安全备份旧单元状态：{name}: {flags}')
        if p.exists() or p.is_symlink():
            if p.is_symlink() or not p.read_text(encoding='utf-8').startswith(core.OWNER + '\n'):
                raise Error(f'无法确认旧单元的归属：{p}')
            old_enabled[name] = flags
        elif flags not in ('', 'not-found'):
            raise Error(f'旧单元不在预期目录：{name}')
    if old and (old.get('pending') or old.get('migration_backup')):
        raise Error('旧版仍有待确认操作，或存在历史跨后端迁移记录；先用旧程序处理。')
    if old_table or old_enabled:
        good = (old or {}).get('good')
        if not (good and old_table and good.get('digest') == core.digest(core.current_table())):
            raise Error('旧表或持久化状态与旧版已确认记录不一致，拒绝删除。')
    else:
        if old and old.get('good') and not GOOD.exists():
            raise Error('发现旧原生配置但未加载；无法验证旧规则归属。')
        good = None
    return {'active': active, 'enabled': unit(FWD, 'UnitFileState') == 'enabled',
            'old_units': old_enabled, 'old': good}


def normalized(text):
    return sorted(set(line.strip() for line in text.splitlines() if line.strip()))


def check_saved(*args):
    if normalized(fw(*args)) != normalized(fw(*args, permanent=True)):
        raise Error('firewalld 运行和永久配置不一致，请先核对并保存：' + ' '.join(args))


def zone_inventory():
    default = fw('--get-default-zone')
    active = [l for l in fw('--get-active-zones').splitlines() if l and not l[0].isspace()]
    if set(active) - {default}:
        raise Error('存在额外活动区域，无法安全确定公网入站策略。')
    for flag in ('--get-zones', '--get-policies', '--get-ipsets'):
        check_saved(flag)
    items = {'zone': fw('--get-zones').split(), 'policy': fw('--get-policies').split(),
             'ipset': fw('--get-ipsets').split()}
    if set(items['policy']) - {'allow-host-ipv6', POLICY}:
        raise Error('存在其他 firewalld 策略，可能改变入站处理；请先人工核对。')
    for key, names in items.items():
        for name in names:
            # Only the active flag differs for otherwise identical objects.
            args = (f'--info-{key}={name}',)
            strip = lambda text: normalized(re.sub(r' \(active\)$', '', text, flags=re.M))
            if strip(fw(*args)) != strip(fw(*args, permanent=True)):
                raise Error(f'firewalld {key} {name} 有未保存的改动。')
    for op in ('--get-all-rules', '--get-all-passthroughs', '--get-all-chains'):
        if fw('--direct', op) or fw('--direct', op, permanent=True):
            raise Error('存在 firewalld direct 配置，无法安全接管。')
    for zone in items['zone']:
        if fw(f'--zone={zone}', '--list-sources') or (zone != default and fw(f'--zone={zone}', '--list-interfaces')):
            raise Error('存在来源绑定或其他区域绑定，拒绝自动替换。')
    info = fw(f'--info-zone={default}')
    if not re.search(r'^\s*target: (default|DROP)$', info, re.M):
        raise Error('默认区域含不同的显式策略，拒绝覆盖。')
    if (re.search(r'^\s*masquerade: yes$', info, re.M)
            or re.search(r'^\s*forward-ports:[ \t]*\S', info, re.M)
            or re.search(r'\b(?:masquerade|forward-port)\b', fw(f'--zone={default}', '--list-rich-rules'))):
        raise Error('默认区域负责转发/NAT，拒绝更改其默认策略。')
    return default


def allowlists(cfg):
    lists, _ = core.get_lists(cfg)
    result = {}
    for v in (4, 6):
        key = str(v)
        ns = [ipaddress.ip_network(p) for prefix in ('cf', 'sshcn') for p in lists.get(prefix + key, [])]
        result[key] = core.collapsed(ns)
        if not result[key] or len(result[key]) > 65000:
            raise Error(f'IPv{v} 白名单为空或过大。')
    return result


def rich(v, port, accept):
    family = f'family="ipv{v}" '
    if accept:
        return f'rule {family}priority="-120" source ipset="{SETS[v]}" port port="{port}" protocol="tcp" accept'
    return f'rule {family}priority="-110" port port="{port}" protocol="tcp" drop'


def port_config(args, old):
    args.ipv4_only, args.no_mss = False, True
    cfg = core.configure(args, (old or {}).get('config', {}))
    cfg.update(ipv6=True, ipv6_env=1, mss_on=False, mss_env=0)
    if cfg['rollback'] < 120:
        raise Error('回滚窗口至少需要 120 秒。')
    listeners = run('ss', '-H', '-ltnp', f'( sport = :{cfg["port"]} )')
    if '"sshd"' not in listeners and '"sshd-session"' not in listeners:
        raise Error('指定端口未检测到 sshd 监听。')
    return cfg


def apply_conf(zone, cfg, lists, clean, offline=False):
    def p(*a):
        return run('firewall-offline-cmd', *a) if offline else fw(*a, permanent=True)
    if POLICY in p('--get-policies').split() or set(SETS.values()) & set(p('--get-ipsets').split()):
        raise Error('发现同名 firewalld 对象，拒绝覆盖。')
    remove_service = '--remove-service-from-zone' if offline else '--remove-service'
    for entry in p(f'--zone={zone}', '--list-services').split():
        if clean or entry == 'ssh':
            p(f'--zone={zone}', f'{remove_service}={entry}')
    for entry in p(f'--zone={zone}', '--list-ports').split():
        if clean:
            p(f'--zone={zone}', f'--remove-port={entry}')
    p(f'--zone={zone}', '--set-target=DROP')
    for v, name in SETS.items():
        p(f'--new-ipset={name}', '--type=hash:net', '--option=family=' + ('inet' if v == 4 else 'inet6'), '--option=maxelem=65536')
        add_members(name, lists[str(v)], edit=p)
    p(f'--new-policy={POLICY}')
    a = f'--policy={POLICY}'
    for option in ('--add-ingress-zone=ANY', '--add-egress-zone=HOST', '--set-priority=-500', '--set-target=CONTINUE'):
        p(a, option)
    for v in (4, 6):
        for allow in (True, False):
            p(a, '--add-rich-rule=' + rich(v, cfg['port'], allow))
    if offline:
        p('--check-config')
    else:
        fw('--check-config')
        fw('--reload')


def add_members(name, rows, edit=None):
    if not rows:
        return
    with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=ROOT, delete=False) as fd:
        fn = Path(fd.name)
        fd.write('\n'.join(rows) + '\n')
    try:
        if edit is None:
            fw(f'--ipset={name}', f'--add-entries-from-file={fn}', permanent=True)
        else:
            edit(f'--ipset={name}', f'--add-entries-from-file={fn}')
    finally:
        fn.unlink(missing_ok=True)


def verify(zone, cfg, lists):
    if ('inet', 'firewalld') not in tables() or not re.search(r'^\s*target: DROP$', fw(f'--info-zone={zone}'), re.M):
        raise Error('未验证到 nftables 后端或区域默认 DROP。')
    a = f'--policy={POLICY}'
    info = fw(f'--info-policy={POLICY}')
    if not all(re.search(r'^\s*' + field + r'$', info, re.M) for field in ('priority: -500', 'ingress-zones: ANY', 'egress-zones: HOST')):
        raise Error('SSH policy 未在预期位置生效。')
    for v, name in SETS.items():
        for yes in (True, False):
            fw(a, '--query-rich-rule=' + rich(v, cfg['port'], yes))
        live = {ipaddress.ip_network(x) for x in fw(f'--ipset={name}', '--get-entries').split()}
        if live != set(map(ipaddress.ip_network, lists[str(v)])):
            raise Error(f'IPv{v} 生效的 SSH 白名单与候选不一致。')


def install_runner():
    BIN.mkdir(parents=True, exist_ok=True)
    for name in ('fwguard-firewalld.py', 'fwguard-nft.py'):
        target = BIN / name
        if target.resolve() != Path(__file__).with_name(name).resolve():
            core.atomic(target, Path(__file__).with_name(name).read_text(encoding='utf-8'), 0o755)
    cmd = f'/usr/bin/python3 {BIN / "fwguard-firewalld.py"}'
    units = {
        BOOT: '[Unit]\nDescription=Recover an unconfirmed fwguard switch after restart\nAfter=firewalld.service\nBefore=multi-user.target\n[Service]\nType=oneshot\nExecStart=' + cmd + ' recover\n[Install]\nWantedBy=multi-user.target\n',
        REFRESH + '.service': '[Unit]\nDescription=Refresh fwguard SSH addresses\nWants=network-online.target\nAfter=network-online.target firewalld.service\n[Service]\nType=oneshot\nTimeoutStartSec=15min\nExecStart=' + cmd + ' refresh\n',
        REFRESH + '.timer': '[Unit]\nDescription=Daily SSH allowlist refresh\n[Timer]\nOnCalendar=daily\nRandomizedDelaySec=30min\nPersistent=true\n[Install]\nWantedBy=timers.target\n',
    }
    for name, payload in units.items():
        dest = UNITS / name
        if dest.is_symlink() or (dest.exists() and not dest.read_text(encoding='utf-8').startswith(MARK)):
            raise Error(f'拒绝覆盖非本项目单元：{dest}')
        core.atomic(dest, MARK + payload, 0o644)
    system('daemon-reload')
    system('enable', BOOT)


def ssh_tuple():
    val = os.getenv('SSH_CONNECTION', '').split()
    if len(val) != 4:
        return None
    return (str(ipaddress.ip_address(val[0])), int(val[1]), str(ipaddress.ip_address(val[2])), int(val[3]))


def connections_at(port):
    pairs = []
    for line in run('ss', '-H', '-tn', 'state', 'established', f'( sport = :{port} )').splitlines():
        ends = line.split()[-2:]
        if len(ends) != 2:
            continue
        def unpack(endpoint):
            address, _, number = endpoint.rpartition(':')
            return str(ipaddress.ip_address(address.strip('[]').split('%')[0])), int(number)
        local, peer = map(unpack, ends)
        pairs.append(list(peer + local))
    return pairs


def snapshot(info, cfg, lists):
    tmp = Path(tempfile.mkdtemp(prefix='switch-', dir=ROOT))
    if ETC.exists():
        shutil.copytree(ETC, tmp / 'config', symlinks=True)
    if info['old']:
        text = run('nft', '-n', 'list', 'table', 'inet', core.TABLE)
        run('nft', '-c', '-f', '-', data='delete table inet ' + core.TABLE + '\n' + text + '\n')
        (tmp / 'old.nft').write_text(text + '\n', encoding='utf-8')
    for name in info['old_units']:
        shutil.copy2(UNITS / name, tmp / name)
    return {'backup': str(tmp), 'config': cfg, 'lists': lists, 'old_units': info['old_units'],
            'active': info['active'], 'enabled': info['enabled'], 'first': ssh_tuple(), 'existing': connections_at(cfg['port']), 'boot': core.boot_id(),
            'zone': None, 'deadline': time.monotonic() + cfg['rollback']}


def rollback(s):
    tmp = Path(s['backup'])
    if (tmp / 'old.nft').exists():
        old = (tmp / 'old.nft').read_text(encoding='utf-8')
        if ('inet', core.TABLE) not in tables():
            run('nft', '-f', '-', data=old)
        for name in s['old_units']:
            core.atomic(UNITS / name, (tmp / name).read_text(encoding='utf-8'), 0o644)
        system('daemon-reload')
        for name, flag in s['old_units'].items():
            if flag == 'enabled':
                system('enable', *(['--now'] if name.endswith('.timer') else []), name)
    if ETC.exists():
        # Keep a forensic copy rather than removing a whole configuration directory.
        ETC.rename(Path(tempfile.mkdtemp(prefix='.fwguard-rollback-', dir=ETC.parent)) / 'candidate')
    if (tmp / 'config').exists():
        shutil.copytree(tmp / 'config', ETC, symlinks=True)
    system('unmask', '--runtime', FWD)
    if s['active']:
        if unit(FWD, 'ActiveState') == 'active':
            fw('--reload')
        else:
            system('start', FWD)
    elif unit(FWD, 'LoadState') == 'loaded':
        system('stop', FWD)
    if unit(FWD, 'LoadState') == 'loaded':
        system('enable' if s['enabled'] else 'disable', FWD)
    PENDING.unlink(missing_ok=True)
    print('已回滚；备份：' + str(tmp))


def apply(args):
    for binary in ('nft', 'ss', 'systemctl'):
        if not shutil.which(binary):
            raise Error(f'缺少只读预检所需命令 {binary}，未应用规则。')
    before = inspect()
    if GOOD.exists():
        raise Error('本项目已安装；请用 firewalld 开关业务端口，名单用 refresh。')
    if PENDING.exists():
        raise Error('另一次替换待确认，先 confirm 或 rollback。')
    zone = zone_inventory() if before['active'] else None
    cfg = port_config(args, before['old'])
    print(f'预览：{"启用 firewalld" if not before["active"] else "使用已运行的 firewalld"}；'
          f'{"撤下旧 inet fwguard_nft 表和旧加载任务" if before["old"] else "没有旧原生表"}；'
          f'SSH {cfg["port"]}/tcp 白名单；公网区域其余显式未开放端口 DROP；不写 FORWARD/NAT。')
    if before['active']:
        print(f'区域 {zone} 现有显式端口：{fw(f"--zone={zone}", "--list-ports") or "无"}；保留这些端口。')
    if before['old']:
        print('将停用并在确认后移除：' + (', '.join(before['old_units']) or '无旧单元'))
        print('旧表内的固定 MSS 调整一并撤下；不等价迁移 MSS。')
    if not args.execute:
        return
    if not sys.stdin.isatty() or input('确认云控制台可用、能从白名单新开 SSH，输入 FIREWALLD：').strip() != 'FIREWALLD':
        raise Error('未确认，未应用。')
    lists = allowlists(cfg)
    source = ssh_tuple()
    if source:
        addr = ipaddress.ip_address(source[0])
        if not any(addr in ipaddress.ip_network(net) for net in lists[str(addr.version)]):
            raise Error('当前 SSH 来源不在候选白名单；请改从已核对的白名单入口或云控制台操作。')
    if before != inspect() or (zone and zone != zone_inventory()):
        raise Error('预览后环境发生变化，请重试。')
    install_runner()
    s = snapshot(before, cfg, lists)
    write(PENDING, s)
    try:
        run('systemd-run', '--quiet', f'--unit=fwguard-firewalld-expire-{Path(s["backup"]).name}',
            f'--on-active={cfg["rollback"]}s', '--timer-property=AccuracySec=1s',
            '/usr/bin/python3', BIN / 'fwguard-firewalld.py', 'recover', '--transaction', Path(s['backup']).name)
        if not before['active']:
            if not shutil.which('firewall-cmd'):
                system('mask', '--runtime', FWD)
                run('apt-get', 'update', timeout=180)
                run('apt-get', 'install', '-y', 'firewalld', timeout=300)
                system('unmask', '--runtime', FWD)
            zone = run('firewall-offline-cmd', '--get-default-zone')
            apply_conf(zone, cfg, lists, clean=True, offline=True)
            system('start', FWD)
        else:
            apply_conf(zone, cfg, lists, clean=False)
        verify(zone, cfg, lists)
        if time.monotonic() + 20 >= s['deadline']:
            raise Error('剩余验证时间不足；未切换，建议增加回滚窗口。')
        s['zone'] = zone
        write(PENDING, s)
        if before['old']:
            for name in s['old_units']:
                if name.endswith('.timer') or name == OLD[0]:
                    system('disable', '--now', name)
                else:
                    system('stop', name)
            run('nft', 'delete', 'table', 'inet', core.TABLE)
        print(f'待确认。{cfg["rollback"]} 秒内用白名单来源新开 SSH，再运行：')
        print(f'/usr/bin/python3 {BIN / "fwguard-firewalld.py"} confirm')
    except BaseException:
        rollback(s)
        raise


def confirm(s):
    if s['boot'] != core.boot_id() or time.monotonic() >= s['deadline']:
        raise Error('确认窗口已过；请先回滚。')
    new = ssh_tuple()
    if (not new or list(new) == s['first'] or list(new) in s.get('existing', [])
            or new[3] != s['config']['port'] or list(new) not in connections_at(s['config']['port'])):
        raise Error('确认必须在新的目标端口 SSH 会话中运行。')
    ip = ipaddress.ip_address(new[0])
    if not any(ip in ipaddress.ip_network(p) for p in s['lists'][str(ip.version)]):
        raise Error('新 SSH 会话来源不在候选白名单。')
    verify(s['zone'], s['config'], s['lists'])
    if ('inet', core.TABLE) in tables():
        raise Error('检测到旧表重新出现，拒绝确认。')
    for name in s['old_units']:
        p = UNITS / name
        if p.is_symlink() or not p.read_text(encoding='utf-8').startswith(core.OWNER + '\n'):
            raise Error(f'旧单元归属变化：{name}')
        p.unlink()
    system('daemon-reload')
    system('enable', FWD)
    write(GOOD, {'config': s['config'], 'lists': s['lists'], 'zone': s['zone']})
    try:
        system('enable', '--now', REFRESH + '.timer')
    except Exception:
        GOOD.unlink(missing_ok=True)
        raise
    PENDING.unlink()
    print('已确认。旧表和旧加载任务已撤下；业务端口由 firewalld 管理。')


def refresh(good):
    if not good or PENDING.exists():
        raise Error('没有可刷新的已确认配置。')
    cfg, zone, old = good['config'], good['zone'], good['lists']
    lists = allowlists(cfg)
    if lists == old:
        print('SSH 地址名单没有变化。')
        return
    if zone_inventory() != zone:
        raise Error('活动区域已变化；不刷新。')
    verify(zone, cfg, old)
    saved = {v: (ETC / 'ipsets' / (name + '.xml')).read_bytes() for v, name in SETS.items()}
    try:
        for v, name in SETS.items():
            flag = f'--ipset={name}'
            extra = sorted(set(lists[str(v)]) - set(old[str(v)]))
            removed = sorted(set(old[str(v)]) - set(lists[str(v)]))
            if removed:
                with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=ROOT, delete=False) as fd:
                    fn = Path(fd.name)
                    fd.write('\n'.join(removed) + '\n')
                try:
                    fw(flag, f'--remove-entries-from-file={fn}', permanent=True)
                finally:
                    fn.unlink(missing_ok=True)
            add_members(name, extra)
        fw('--check-config')
        fw('--reload')
        verify(zone, cfg, lists)
        write(GOOD, dict(good, lists=lists))
    except BaseException:
        for v, name in SETS.items():
            core.atomic(ETC / 'ipsets' / (name + '.xml'), saved[v].decode('utf-8'), 0o640)
        fw('--reload')
        raise
    print('已刷新 SSH 地址名单；没有修改区域的业务端口。')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    a = sub.add_parser('apply', help='默认仅预览')
    a.add_argument('--execute', action='store_true')
    for opt in ('ssh-port', 'cn-mode', 'provinces', 'proxy', 'rollback-seconds'):
        a.add_argument('--' + opt)
    for op in ('confirm', 'rollback', 'refresh'):
        sub.add_parser(op)
    diag = sub.add_parser('diagnose')
    diag.add_argument('--ip')
    diag.add_argument('--sample-limit', type=int, default=0)
    sub.add_parser('recover').add_argument('--transaction')
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise Error('请在 root 会话中运行。')
    if args.action == 'apply':
        if args.execute:
            with lock():
                apply(args)
        else:
            apply(args)
        return
    if args.action == 'diagnose':
        print(json.dumps(inspect(), ensure_ascii=False, default=str)[:1000])
        if unit(FWD, 'ActiveState') == 'active':
            print(fw('--get-active-zones'))
            print(fw('--list-all'))
            installed = set(fw('--get-ipsets').split())
            addr = ipaddress.ip_address(args.ip) if args.ip else None
            for v, name in SETS.items():
                if name not in installed:
                    continue
                entries = fw(f'--ipset={name}', '--get-entries').split()
                print(f'{name}: {len(entries)} 条前缀')
                if addr and addr.version == v:
                    print(f'{addr}: ' + ('命中名单' if any(addr in ipaddress.ip_network(n) for n in entries) else '未命中名单'))
                for row in entries[:max(0, min(9999, args.sample_limit))]:
                    print('  ' + row)
        return
    with lock():
        s = read(PENDING)
        if args.action == 'refresh':
            return refresh(read(GOOD))
        if args.action == 'recover':
            if s and (s['boot'] != core.boot_id() or (args.transaction == Path(s['backup']).name and time.monotonic() >= s['deadline'])):
                rollback(s)
        elif not s:
            raise Error('没有待确认事务。')
        elif args.action == 'rollback':
            rollback(s)
        else:
            confirm(s)


if __name__ == '__main__':
    try:
        main()
    except (Error, OSError, ValueError, RuntimeError, subprocess.SubprocessError, KeyError, EOFError) as exc:
        print(f'错误：{exc}', file=sys.stderr)
        raise SystemExit(1)
