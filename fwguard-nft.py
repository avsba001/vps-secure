#!/usr/bin/python3
"""Native nftables fwguard for Debian 12/13."""
import argparse
import copy
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from urllib.parse import urlsplit

VERSION = '1.0.1'
TABLE = 'fwguard_nft'
STATE_DIR = Path('/var/lib/fwguard-nft')
UNIT_DIR = Path('/etc/systemd/system')
INSTALL = Path('/usr/local/sbin/fwguard-nft')
OWNER = '# Managed by fwguard-nft'
DEFAULT_ASNS = 'AS13335 AS14789 AS132892 AS133877 AS202623 AS203898 AS209242 AS394536 AS395747 AS400095 AS402542'
CN4 = 'https://www.ipdeny.com/ipblocks/data/countries/cn.zone'
CN6 = 'https://www.ipdeny.com/ipv6/ipaddresses/blocks/cn.zone'
PROVINCE_URL = 'https://metowolf.github.io/iplist/data/cncity/%s.txt'
RIPE_SEARCH = 'https://stat.ripe.net/data/searchcomplete/data.json'
RIPE_PREFIX = 'https://stat.ripe.net/data/announced-prefixes/data.json'
PROVINCES = '''110000 beijing 北京
120000 tianjin 天津
130000 hebei 河北
140000 shanxi 山西
150000 neimenggu 内蒙古 內蒙古
210000 liaoning 辽宁 遼寧
220000 jilin 吉林
230000 heilongjiang 黑龙江 黑龍江
310000 shanghai 上海
320000 jiangsu 江苏 江蘇
330000 zhejiang 浙江
340000 anhui 安徽
350000 fujian 福建
360000 jiangxi 江西
370000 shandong 山东 山東
410000 henan 河南
420000 hubei 湖北
430000 hunan 湖南
440000 guangdong 广东 廣東
450000 guangxi 广西 廣西
460000 hainan 海南
500000 chongqing 重庆 重慶
510000 sichuan 四川
520000 guizhou 贵州 貴州
530000 yunnan 云南 雲南
540000 xizang 西藏
610000 shaanxi 陕西 陝西
620000 gansu 甘肃 甘肅
630000 qinghai 青海
640000 ningxia 宁夏 寧夏
650000 xinjiang 新疆
710000 taiwan 台湾 台灣
810000 hongkong xianggang 香港
820000 macau macao aomen 澳门 澳門'''
PROVINCE_CODES = {name: row[0] for line in PROVINCES.splitlines() for row in [line.split()] for name in row}
# For documented source lists, reject default routes, suspiciously broad CIDRs,
# and special-use networks entirely before rendering native nft syntax.
MIN_PREFIX = {4: 8, 6: 16}


class Error(Exception):
    pass


def say(text):
    print(text, flush=True)


def cmd(*argv, data=None, check=True, timeout=75):
    r = subprocess.run(argv, input=data, text=True, encoding='utf-8', errors='replace',
                       capture_output=True, timeout=timeout)
    if check and r.returncode:
        detail = (r.stderr.strip() or r.stdout.strip())[:1800]
        raise Error(f'{argv[0]} 执行失败（{r.returncode}）：{detail}')
    return r


def atomic(path, text, mode=0o600):
    fd, temp = tempfile.mkstemp(prefix='.fwguard-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(text.encode('utf-8'))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


@contextmanager
def locked(create=False):
    if create:
        STATE_DIR.mkdir(mode=0o700, exist_ok=True)
    if not STATE_DIR.exists():
        yield
        return
    with (STATE_DIR / 'lock').open('a') as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        yield


def state():
    path = STATE_DIR / 'state.json'
    if not path.exists():
        return {'schema': 1, 'good': None, 'previous': None, 'pending': None}
    obj = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(obj, dict) or obj.get('schema') != 1 or not all(k in obj for k in ('good', 'previous', 'pending')):
        raise Error('状态文件格式未知；停止操作，不覆盖现有规则。')
    return obj


def save(s):
    atomic(STATE_DIR / 'state.json', json.dumps(s, ensure_ascii=False, indent=2) + '\n')


def boot_id():
    return Path('/proc/sys/kernel/random/boot_id').read_text().strip()


def expired(p):
    return p['boot'] != boot_id() or p['deadline'] <= time.monotonic()


def getenv(name, old, key, default=None):
    return os.environ.get(name, old.get(key, default))


def bounded(value, low, high, name):
    if not re.fullmatch(r'[0-9]{1,6}', str(value)) or not low <= int(value) <= high:
        raise Error(f'{name} 必须为 {low}–{high} 的整数。')
    return int(value)


def flag(value, name):
    return bool(bounded(value, 0, 1, name))


def asn_list(raw):
    out = sorted(set(str(raw).upper().replace(',', ' ').split()))
    if not out or len(out) > 100 or any(not re.fullmatch(r'AS[1-9]\d{0,9}', a) or int(a[2:]) > 4294967295 for a in out):
        raise Error('Cloudflare ASN 清单无效。')
    return out


def checked_url(raw):
    p = urlsplit(raw)
    if p.scheme != 'https' or not p.hostname or p.username is not None or p.password is not None or any(c.isspace() for c in raw):
        raise Error('数据源地址必须是无凭证的 HTTPS URL。')
    return raw


def checked_proxy(raw):
    if not raw:
        return ''
    p = urlsplit(raw)
    if (p.scheme not in ('socks5h', 'socks5') or not p.hostname or not p.port or p.username is not None
            or p.password is not None or p.path or p.query or p.fragment or any(c.isspace() for c in raw)):
        raise Error('代理仅接受无凭证的 socks5h://主机:端口 或 socks5://主机:端口。')
    return raw


def configure(a, old):
    port = a.ssh_port if a.ssh_port is not None else getenv('SSH_PORT', old, 'port')
    mode = a.cn_mode if a.cn_mode is not None else getenv('SSH_CN_WHITELIST_MODE', old, 'mode')
    areas = a.provinces if a.provinces is not None else getenv('SSH_CN_PROVINCES', old, 'provinces_text', '')
    if port is None:
        if not sys.stdin.isatty():
            raise Error('非交互运行必须指定 --ssh-port 或 SSH_PORT。')
        port = input('请输入 sshd 实际监听的端口（必填）：').strip()
    if mode is None:
        if sys.stdin.isatty():
            mode = input('中国 SSH 白名单 [none/all/province，默认 none]：').strip()
        mode = mode or 'none'
    if mode not in ('none', 'all', 'province'):
        raise Error('中国 SSH 白名单模式只能是 none、all 或 province。')
    codes = []
    if mode == 'province':
        if not areas and sys.stdin.isatty():
            areas = input('请输入省份名称、拼音或六位代码（空格分隔）：').strip()
        for item in re.split(r'[\s,，]+', areas.strip()):
            code = PROVINCE_CODES.get(item.lower())
            if not code:
                raise Error(f'无效或未指定的省份：{item}')
            codes.append(code)
    v6 = flag(getenv('ENABLE_IPV6', old, 'ipv6_env', '1'), 'ENABLE_IPV6')
    if a.ipv4_only:
        v6 = False
    proxy = a.proxy if a.proxy is not None else getenv('FWGUARD_PROXY', old, 'proxy', '')
    asns = asn_list(getenv('CLOUDFLARE_ASNS', old, 'asn_text', DEFAULT_ASNS))
    province_url = checked_url(getenv('CN_PROVINCE_URL_TEMPLATE', old, 'province_url', PROVINCE_URL))
    if province_url.count('%s') != 1:
        raise Error('省份数据源模板必须含一个 %s。')
    rollback = a.rollback_seconds if a.rollback_seconds is not None else getenv('ROLLBACK_SECONDS', old, 'rollback', '300')
    mss_on = flag(getenv('ENABLE_MSS', old, 'mss_env', '1'), 'ENABLE_MSS') and not a.no_mss
    return {
        'port': bounded(port, 1, 65535, 'SSH_PORT'), 'mode': mode,
        'provinces': sorted(set(codes)), 'provinces_text': areas,
        'ipv6': v6, 'ipv6_env': int(v6), 'mss_on': mss_on, 'mss_env': int(mss_on),
        'rollback': bounded(rollback, 30, 3600, 'ROLLBACK_SECONDS'), 'proxy': checked_proxy(proxy),
        'asn_text': ' '.join(asns), 'auto_asn': flag(os.environ.get('CLOUDFLARE_ASN_AUTO_UPDATE', '1' if old.get('auto_asn', True) else '0'), 'CLOUDFLARE_ASN_AUTO_UPDATE'),
        'cn4': checked_url(getenv('CN_URL', old, 'cn4', CN4)),
        'cn6': checked_url(getenv('CN_IPV6_URL', old, 'cn6', CN6)), 'province_url': province_url,
        'ripe_search': checked_url(getenv('RIPESTAT_ASN_SEARCH_URL', old, 'ripe_search', RIPE_SEARCH)),
        'ripe_prefix': checked_url(getenv('RIPESTAT_ANNOUNCED_PREFIXES_URL', old, 'ripe_prefix', RIPE_PREFIX)),
    }


def fetch(url, proxy):
    argv = ['curl', '-q', '--fail', '--silent', '--show-error', '--location', '--max-redirs', '4',
            '--proto', '=https', '--proto-redir', '=https', '--connect-timeout', '10',
            '--max-time', '25', '--retry', '1', '--retry-max-time', '35', '--max-filesize', '12000000']
    if proxy:
        argv += ['--proxy', proxy, '--noproxy', '']
    return cmd(*argv, '--', checked_url(url), timeout=62).stdout


def networks(rows, version=None, label='地址列表'):
    out = {4: set(), 6: set()}
    for raw in rows:
        if not isinstance(raw, str):
            raise Error(f'{label} 含非文本条目。')
        value = raw.strip()
        if not value or value.startswith('#'):
            continue
        if '/' not in value or not re.fullmatch(r'[0-9A-Fa-f:.]+/[0-9]{1,3}', value):
            raise Error(f'{label} 含无效 CIDR。')
        try:
            net = ipaddress.ip_network(value, strict=True)
        except ValueError as e:
            raise Error(f'{label} 含无效或未对齐的 CIDR：{value}') from e
        if ((version and version != net.version) or net.prefixlen < MIN_PREFIX[net.version]
                or net.is_multicast or net.is_loopback or net.is_link_local or net.is_unspecified):
            raise Error(f'{label} 含不接受的 CIDR：{value}')
        out[net.version].add(net)
        if len(out[net.version]) > 200000:
            raise Error(f'{label} 超过 200000 条限制。')
    return out


def collapsed(values):
    result = list(ipaddress.collapse_addresses(values))
    if any(n.prefixlen < MIN_PREFIX[n.version] for n in result):
        raise Error('地址合并后出现过宽网段，拒绝提交。')
    return [str(n) for n in result]


def ripe(url, query, proxy):
    return json.loads(fetch(url + ('&' if '?' in url else '?') + query, proxy))['data']


def get_lists(c):
    proxy = c['proxy']
    asns = asn_list(c['asn_text'])
    if c['auto_asn']:
        data = ripe(c['ripe_search'], 'resource=Cloudflare', proxy)
        found = {str(s['value']).upper() for group in data['categories'] if group.get('category') == 'ASNs'
                 for s in group.get('suggestions', []) if 'cloudflare' in str(s.get('description', '')).lower()
                 and re.fullmatch(r'AS[0-9]+', str(s.get('value', '')).upper())}
        if len(found) < 2 or 'AS13335' not in found:
            raise Error('RIPEstat 返回的 Cloudflare ASN 自动发现结果不完整。')
        asns = asn_list(' '.join(found))
    sets = {'cn4': collapsed(networks(fetch(c['cn4'], proxy).splitlines(), 4, '中国 IPv4')[4])}
    if c['ipv6']:
        sets['cn6'] = collapsed(networks(fetch(c['cn6'], proxy).splitlines(), 6, '中国 IPv6')[6])
    cf = {4: set(), 6: set()}
    for asn in asns:
        data = ripe(c['ripe_prefix'], 'resource=' + asn, proxy)
        rows = data['prefixes']
        if not isinstance(rows, list):
            raise Error(f'{asn} 前缀字段格式无效。')
        found = networks((entry['prefix'] for entry in rows), label=asn)
        for v in cf:
            cf[v].update(found[v])
    for v in ([4, 6] if c['ipv6'] else [4]):
        sets[f'cf{v}'] = collapsed(cf[v])
        for name in (f'cf{v}', f'cn{v}'):
            if not sets[name]:
                raise Error(f'必要地址集合 {name} 为空，拒绝提交。')
        sets[f'sshcn{v}'] = sets[f'cn{v}'] if c['mode'] == 'all' else []
    if c['mode'] == 'province':
        selected = set()
        for code in c['provinces']:
            rows = fetch(c['province_url'].replace('%s', code), proxy).splitlines()
            parsed = networks(rows, 4, code)[4]
            if not parsed:
                raise Error(f'省份 {code} 数据为空。')
            selected.update(parsed)
        sets['sshcn4'] = collapsed(selected)
    return sets, asns


def measure(version, targets):
    minimum, headers = (576, 28) if version == 4 else (1280, 48)
    parsed = [ipaddress.ip_address(s) for s in targets.split()]
    if not parsed or len(parsed) > 4 or any(p.version != version for p in parsed):
        raise Error(f'IPv{version} MTU 探测目标必须是 1–4 个同版本 IP 字面量。')
    best = 0
    for target in parsed:
        low, high = max(minimum, best + 1), 9000
        while low <= high:
            mid = (low + high) // 2
            r = cmd('ping', f'-{version}', '-M', 'do', '-c', '1', '-W', '1', '-s', str(mid - headers), str(target), check=False, timeout=4)
            if r.returncode == 0:
                best, low = mid, mid + 1
            else:
                high = mid - 1
    return best


def mss_values(c, previous):
    if not c['mss_on']:
        return {}
    fallback = bounded(os.environ.get('PMTU_FALLBACK_MTU', '1480'), 1280, 65535, 'PMTU_FALLBACK_MTU')
    result = {}
    for v, minimum, overhead, target in [(4, 576, 40, '223.5.5.5 119.29.29.29'), (6, 1280, 60, '2400:3200::1 2402:4e00::')]:
        if v == 6 and not c['ipv6']:
            continue
        mt = os.environ.get('PMTU_MTU') or os.environ.get(f'PMTU_IPV{v}_MTU')
        if mt:
            mtu = bounded(mt, minimum, 65535, f'IPv{v} MTU')
        else:
            mtu = measure(v, os.environ.get(f'PMTU_IPV{v}_TARGETS', target))
            if not mtu:
                prior = previous.get(str(v))
                mtu = prior + overhead if prior else fallback
                say(f'IPv{v} MTU 探测无结果：{"复用上次值" if prior else "使用回退值"} {mtu}。')
        result[str(v)] = mtu - overhead
    return result


def render(slot):
    c, sets, mss = (slot[k] for k in ('config', 'sets', 'mss'))
    parts = [f'table inet {TABLE} {{']
    for name, values in sorted(sets.items()):
        kind = 'ipv4_addr' if name.endswith('4') else 'ipv6_addr'
        parts += [f'  set {name} {{', f'    type {kind}', '    flags interval', '    auto-merge']
        if values:
            parts += ['    elements = { ' + ',\n      '.join(values) + ' }']
        parts += ['  }']
    parts += ['  chain input {', '    type filter hook input priority -10; policy accept;']
    if not c['ipv6']:
        parts += ['    meta nfproto ipv6 return']
    parts += ['    ct state established,related counter accept', '    iifname "lo" counter accept',
              f'    tcp dport {c["port"]} counter jump ssh_guard', '    tcp dport 443 counter accept']
    for rule in slot.get('kept_tcp', []):
        cidr = ipaddress.ip_network(rule['cidr'])
        port = bounded(rule['port'], 1, 65535, '保留规则端口')
        if cidr.version == 6 and not c['ipv6']:
            continue
        parts += [f'    {"ip" if cidr.version == 4 else "ip6"} saddr {cidr} tcp dport {port} counter accept']
    parts += ['    meta l4proto tcp ip saddr @cn4 counter drop']
    if c['ipv6']:
        parts += ['    meta l4proto tcp ip6 saddr @cn6 counter drop']
    parts += ['    meta l4proto tcp counter accept', '    meta l4proto icmp ip saddr @cn4 counter drop',
              '    meta l4proto icmp counter accept']
    if c['ipv6']:
        parts += ['    meta l4proto ipv6-icmp ip6 saddr @cn6 counter drop', '    meta l4proto ipv6-icmp counter accept']
    parts += ['    meta l4proto udp counter accept', '    counter drop', '  }', '  chain ssh_guard {',
              '    ip saddr @cf4 counter accept', '    ip saddr @sshcn4 counter accept']
    if c['ipv6']:
        parts += ['    ip6 saddr @cf6 counter accept', '    ip6 saddr @sshcn6 counter accept']
    parts += ['    counter drop', '  }']
    if mss:
        parts += ['  chain mss_postrouting {', '    type filter hook postrouting priority -150; policy accept;']
        for v, proto in [('4', 'ipv4'), ('6', 'ipv6')]:
            if v in mss:
                value = mss[v]
                parts += [f'    meta nfproto {proto} tcp flags & (syn | rst) == syn tcp option maxseg size > {value} counter tcp option maxseg size set {value}']
        parts += ['  }']
    return '\n'.join(parts + ['}', ''])


def update_sets_text(old, new):
    lines = []
    for name, values in sorted(new.items()):
        if values == old[name]:
            continue
        lines += [f'flush set inet {TABLE} {name}']
        if values:
            lines += [f'add element inet {TABLE} {name} {{ ' + ',\n  '.join(values) + ' }']
    return '\n'.join(lines) + '\n' if lines else ''


def nft_json(*words):
    return json.loads(cmd('nft', '-j', '-n', *words).stdout)['nftables']


def current_table():
    for row in nft_json('list', 'tables'):
        t = row.get('table', {})
        if t.get('family') == 'inet' and t.get('name') == TABLE:
            return nft_json('list', 'table', 'inet', TABLE)
    return None


def digest(table):
    if table is None:
        return None
    def clean(x):
        if isinstance(x, list):
            return [clean(v) for v in x]
        if isinstance(x, dict):
            y = {k: clean(v) for k, v in x.items() if k != 'handle'}
            if isinstance(y.get('counter'), dict):
                y['counter'] = {k: v for k, v in y['counter'].items() if k not in ('packets', 'bytes')}
            if isinstance(y.get('elem'), list):
                y['elem'] = sorted(y['elem'], key=lambda i: json.dumps(i, sort_keys=True))
            return y
        return x
    text = json.dumps(clean([x for x in table if 'metainfo' not in x]), sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(text.encode()).hexdigest()


def transact(text):
    if text:
        cmd('nft', '-c', '-f', '-', data=text)
        cmd('nft', '-f', '-', data=text)


def replace(slot):
    present = current_table() is not None
    text = f'delete table inet {TABLE}\n' if present else ''
    if slot is not None:
        text += render(slot)
    transact(text)
    return verified_digest() if slot is not None else None


def verified_digest():
    # Do not save a missing or obviously incomplete table as the expected state.
    table = current_table()
    chains = {r['chain']['name'] for r in table or [] if 'chain' in r}
    if not {'input', 'ssh_guard'} <= chains:
        raise Error('提交后未发现预期的本脚本规则，可能有其他管理器同时修改。')
    return digest(table)


def foreign_input():
    found = []
    for row in nft_json('list', 'chains'):
        x = row.get('chain', {})
        if x.get('hook') == 'input' and not (x.get('family') == 'inet' and x.get('table') == TABLE):
            found.append(f"{x.get('family')} {x.get('table')} {x.get('name')} priority={x.get('prio')} policy={x.get('policy', '?')}")
    for name in ('ip_tables_names', 'ip6_tables_names'):
        p = Path('/proc/net') / name
        if p.exists() and p.read_text().strip():
            found.append(f'内核还存在 legacy 表（/proc/net/{name}）')
    return sorted(found)


def active_old_timer():
    for unit in OLD_TIMERS:
        if any(cmd('systemctl', action, '--quiet', unit, check=False).returncode == 0
               for action in ('is-active', 'is-enabled')):
            return unit
    return None


def preflight(allow):
    unit = active_old_timer()
    if unit:
        raise Error(f'旧版定时器 {unit} 仍在运行或启用；请继续用 iptables 脚本管理现有规则，不并行接管。')
    other = foreign_input()
    if other:
        say('发现其他入站基础链或 legacy 表：\n  ' + '\n  '.join(other))
        if not allow:
            raise Error('未改防火墙规则。确认要共存后，显式加 --allow-existing-input；其他链仍可能丢弃白名单流量。')


def services():
    load = '''[Unit]
Description=Load confirmed fwguard nftables configuration
DefaultDependencies=no
Wants=network-pre.target
After=local-fs.target nftables.service
Before=network-pre.target shutdown.target
Conflicts=shutdown.target
[Service]
Type=oneshot
ExecStart={exe} boot
[Install]
WantedBy=multi-user.target
'''
    out = {'fwguard-nft-load.service': load.format(exe=INSTALL)}
    for task, startup, interval, accuracy in [('refresh', '10min', '1d', '1min')]:
        out[f'fwguard-nft-{task}.service'] = (f'[Unit]\nDescription=fwguard-nft {task}\nAfter=fwguard-nft-load.service\n'
            + ('Wants=network-online.target\nAfter=network-online.target\n' if task == 'refresh' else '')
            + f'[Service]\nType=oneshot\nTimeoutStartSec=2h\nExecStart={INSTALL} {task}\n')
        out[f'fwguard-nft-{task}.timer'] = (f'[Unit]\nDescription=Schedule fwguard-nft {task}\n[Timer]\n'
            f'OnBootSec={startup}\nOnUnitInactiveSec={interval}\nAccuracySec={accuracy}\n[Install]\nWantedBy=timers.target\n')
    return {k: OWNER + '\n' + v for k, v in out.items()}


def installed_owned():
    return INSTALL.is_file() and '"""Native nftables fwguard for Debian 12/13."""' in INSTALL.read_text(encoding='utf-8', errors='replace')[:200]


RETIRED_REPAIR = ('fwguard-nft-repair.timer', 'fwguard-nft-repair.service')


def retire_repair_units():
    removed = False
    for name in RETIRED_REPAIR:
        p = UNIT_DIR / name
        if p.is_symlink() or (p.exists() and not p.read_text(encoding='utf-8').startswith(OWNER + '\n')):
            raise Error(f'拒绝删除非本脚本管理的单元：{p}')
        if name.endswith('.timer'):
            if p.exists() or any(cmd('systemctl', action, '--quiet', name, check=False).returncode == 0
                                 for action in ('is-active', 'is-enabled')):
                cmd('systemctl', 'disable', '--now', name)
        elif p.exists() or cmd('systemctl', 'is-active', '--quiet', name, check=False).returncode == 0:
            # The retired worker may be waiting for our state lock. Stop it without queuing a repair.
            cmd('systemctl', 'stop', name)
        if p.exists():
            p.unlink()
            removed = True
    if removed:
        cmd('systemctl', 'daemon-reload')


def install_units():
    units = services()
    for name in units:
        p = UNIT_DIR / name
        if p.is_symlink() or (p.exists() and not p.read_text(encoding='utf-8').startswith(OWNER + '\n')):
            raise Error(f'拒绝覆盖非本脚本管理的单元：{p}')
    if INSTALL.is_symlink() or (INSTALL.exists() and not installed_owned()):
        raise Error(f'拒绝覆盖已有程序：{INSTALL}')
    retire_repair_units()
    atomic(INSTALL, Path(__file__).read_text(encoding='utf-8'), 0o755)
    for name, unit in units.items():
        atomic(UNIT_DIR / name, unit, 0o644)
    cmd('systemctl', 'daemon-reload')
    cmd('systemctl', 'enable', 'fwguard-nft-load.service')
    cmd('systemctl', 'enable', '--now', 'fwguard-nft-refresh.timer')


def rollback_pending(s):
    if s['pending'] and s['pending'].get('migration'):
        restore_migration(s['pending']['migration'])
    good = s['good']
    observed = replace(good)
    if good:
        good['digest'] = observed
    s['pending'] = None
    save(s)
    say('已回滚未确认规则；其他防火墙的表未修改。')


def check_apply(a, s):
    if s['pending']:
        raise Error('已有待确认的应用；先 confirm 或 rollback。')
    if s['good'] is None and current_table() is not None:
        raise Error(f'发现未登记的 inet {TABLE} 表；拒绝覆盖，请先核对归属。')
    preflight(a.allow_existing_input)
    check_old_ownership()


def apply(a):
    with locked(create=not a.check_only):
        initial = state()
        check_apply(a, initial)
    prior = initial['good'] or {}
    c = configure(a, prior.get('config', {}))
    say('下载并校验候选地址数据；目前尚未修改防火墙。')
    # Network work must not hold the repair / rollback lock.
    sets, asns = get_lists(c)
    mss = mss_values(c, prior.get('mss', {}))
    candidate = {'config': c, 'sets': sets, 'asns': asns, 'mss': mss,
                 'kept_tcp': prior.get('kept_tcp', []), 'digest': None}
    with locked(create=not a.check_only):
        s = state()
        if s != initial:
            raise Error('下载期间已确认状态发生变化，请重新执行 apply。')
        check_apply(a, s)
        text = (f'delete table inet {TABLE}\n' if current_table() is not None else '') + render(candidate)
        cmd('nft', '-c', '-f', '-', data=text)
        if a.check_only:
            say(f'检查通过：SSH TCP/{c["port"]}；固定 MSS={mss}；未应用、未安装定时器。')
            return
        commit_apply(s, candidate)


def commit_apply(s, candidate, migration=None):
    c, mss = candidate['config'], candidate['mss']
    install_units()
    token = secrets.token_hex(8)
    p = {'token': token, 'boot': boot_id(), 'deadline': time.monotonic() + c['rollback'], 'candidate': candidate}
    if migration:
        p.update(migration=migration, migration_ready=False)
    s['pending'] = p
    save(s)
    try:
        cmd('systemd-run', '--quiet', f'--unit=fwguard-nft-expire-{token}', f'--on-active={c["rollback"]}s',
            '--timer-property=AccuracySec=1s', str(INSTALL), 'expire', token)
    except Exception:
        s['pending'] = None
        save(s)
        raise
    try:
        candidate['digest'] = replace(candidate)
        save(s)
    except Exception:
        rollback_pending(s)
        raise
    say(f'已暂时应用 SSH TCP/{c["port"]}，固定 MSS={mss}。请保留当前会话，从白名单来源新开 SSH 连接。')
    say(f'验证后在 {c["rollback"]} 秒窗口内运行 sudo {INSTALL} confirm；未确认将自动回滚。')


def confirm(s):
    p = s['pending']
    if not p:
        raise Error('没有待确认的候选规则。')
    if expired(p):
        rollback_pending(s)
        raise Error('确认窗口已过期。')
    if p.get('migration') and not p.get('migration_ready'):
        raise Error('旧规则清理尚未完成，不允许确认迁移。')
    if p.get('migration') and p.get('migration_ready'):
        verify_cutover()
    candidate = p['candidate']
    if not candidate['digest'] or digest(current_table()) != candidate['digest']:
        raise Error('候选表与应用时不一致；不允许确认，请检查或回滚。')
    s.update(previous=s['good'], good=candidate, pending=None)
    if p.get('migration'):
        s['migration_backup'] = p['migration']
    save(s)
    say('已确认；此版本将用于重启加载。')


def repair(s, on_boot=False):
    if s['pending']:
        if on_boot or expired(s['pending']):
            rollback_pending(s)
        return
    good = s['good']
    if not good:
        return
    observed = digest(current_table())
    if observed == good['digest'] and observed is not None:
        return
    if observed is not None and not good['digest']:
        raise Error('缺少已确认规则摘要，拒绝自动覆盖，请人工核对。')
    got = replace(good)
    if got != good['digest']:
        good['digest'] = got
        save(s)
    say('已恢复本脚本的已确认 nftables 表。')


def refresh():
    with locked():
        initial = state()
    good = initial['good']
    if initial['pending'] or not good:
        say('没有可刷新的已确认规则，或应用仍待确认；跳过。')
        return
    sets, asns = get_lists(good['config'])
    with locked():
        s = state()
        if s != initial:
            say('下载期间已确认状态发生变化，本次不写入，请稍后刷新。')
            return
        commit_refresh(s, sets, asns)


def commit_refresh(s, sets, asns):
    good = s['good']
    repair(s)
    candidate = copy.deepcopy(good)
    candidate.update(sets=sets, asns=asns)
    text = update_sets_text(good['sets'], sets)
    if not text and asns == good['asns']:
        say('地址数据未变化。')
        return
    transact(text)
    try:
        if text:
            candidate['digest'] = verified_digest()
        s['good'] = candidate
        save(s)
    except Exception:
        if text:
            replace(good)
        raise
    say('地址集合已更新；规则顺序和固定 MSS 未改变。')


def rollback(s):
    if s['pending']:
        rollback_pending(s)
        return
    if not s['good']:
        raise Error('没有可回滚的已确认规则。')
    previous = s['previous']
    if previous is None and s.get('migration_backup'):
        restore_migration(s['migration_backup'])
        del s['migration_backup']
    got = replace(previous)
    if previous:
        previous['digest'] = got
    s.update(good=previous, previous=None)
    save(s)
    say('已回到上一份确认配置；若不存在上一份配置，则仅撤销本脚本的表。')


def uninstall(s):
    if s['pending'] and s['pending'].get('migration'):
        raise Error('迁移待确认，请先完成 rollback 或 confirm，再卸载。')
    if s['good'] and s.get('migration_backup'):
        raise Error('存在已确认的旧规则迁移；请先从控制台使用 rollback 恢复旧防火墙，再卸载。')
    exists = (STATE_DIR / 'state.json').is_file()
    if not exists and current_table() is not None:
        raise Error('没有归属记录，拒绝删除现有同名表。')
    retire_repair_units()
    owned = [p for name in services() if (p := UNIT_DIR / name).is_file() and not p.is_symlink()
             and p.read_text(encoding='utf-8').startswith(OWNER + '\n')]
    # Do not stop running oneshot workers: they may be waiting on this lock.
    for p in owned:
        if p.suffix == '.timer':
            cmd('systemctl', 'disable', '--now', p.name)
        if p.name == 'fwguard-nft-load.service':
            cmd('systemctl', 'disable', p.name)
    if exists:
        if s['good'] or s['pending']:
            replace(None)
        s.update(good=None, previous=None, pending=None)
        save(s)
    for p in owned:
        p.unlink()
    if owned:
        cmd('systemctl', 'daemon-reload')
    if not INSTALL.is_symlink() and installed_owned():
        INSTALL.unlink()
    say('已卸载本脚本管理的规则和定时任务；未改其他表的默认策略。')


def diagnose(a, s):
    t = current_table()
    p, good = s['pending'], s['good']
    slot = p['candidate'] if p else good
    say(f'fwguard-nft {VERSION}；本脚本表：{"存在" if t else "不存在"}')
    if p:
        say(f'应用待确认：{"已过期" if expired(p) else "仍在确认窗口内"}')
    if slot:
        c = slot['config']
        say(f'SSH TCP/{c["port"]}；IPv6={c["ipv6"]}；中国白名单={c["mode"]}；固定 MSS={slot["mss"]}')
        say('运行状态与记录：' + ('一致' if t and digest(t) == slot['digest'] else '不一致'))
        say('地址集合条目：' + ', '.join(f'{k}={len(v)}' for k, v in sorted(slot['sets'].items())))
    if slot and a.sample_limit:
        for name, rows in sorted(slot['sets'].items()):
            say(f'{name} 样例：' + (', '.join(rows[:a.sample_limit]) or '无'))
    if a.ip:
        ip = ipaddress.ip_address(a.ip)
        hits = [] if not slot else [k for k, rows in slot['sets'].items() if k.endswith(str(ip.version)) and any(ip in ipaddress.ip_network(row) for row in rows)]
        say(f'{ip} 对记录中集合的命中：{", ".join(hits) or "无"}；不代表端到端放行。')
    others = foreign_input()
    say('其他入站链：\n  ' + ('\n  '.join(others) if others else '未发现'))
    if shutil.which('ss'):
        listening = cmd('ss', '-ltnp', check=False).stdout.splitlines()
        port = slot['config']['port'] if slot else None
        selected = [line for line in listening if 'sshd' in line or (port and re.search(rf':{port}\s', line))]
        say('SSH 相关监听：\n  ' + ('\n  '.join(selected) if selected else '未识别，请核对 ssh / ssh.socket'))
    for task in ('load.service', 'refresh.timer'):
        status = cmd('systemctl', 'is-enabled', 'fwguard-nft-' + task, check=False).stdout.strip() or 'unknown'
        say(f'{task}: {status}')
    if t:
        for name in ('input', 'ssh_guard', 'mss_postrouting'):
            if any(row.get('chain', {}).get('name') == name for row in t):
                say(cmd('nft', '-a', 'list', 'chain', 'inet', TABLE, name).stdout.strip())


# Whole-host cutover is supported only when non-fwguard legacy traffic has
# nothing to translate. A neutral ACCEPT policy is not an old active rule.
OLD_LOADERS = ('netfilter-persistent.service', 'fwguard-ipset-restore.service')
OLD_FILTER_CHAINS = {'FWGUARD_INPUT', 'FWGUARD_INPUT_V6', 'SSH_CF_ASN_GUARD', 'SSH_CF_ASN_GUARD_V6',
                     'SSH_CF_CN_GUARD', 'SSH_CF_CN_GUARD_V6', 'CN_ICMP_DROP', 'CN_ICMP_DROP_V6'}


def whole_host_blockers(text):
    """List anything we cannot prove safe to retire without translation."""
    table = ''
    failures = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        if line.startswith('*'):
            table = line[1:]
            continue
        if line == 'COMMIT':
            table = ''
            continue
        if line.startswith(':'):
            chain, policy, *_ = line[1:].split()
            if policy == 'ACCEPT' or (table == 'filter' and chain == 'INPUT' and policy == 'DROP'):
                continue
            if policy == '-' and ((table == 'filter' and chain in OLD_FILTER_CHAINS) or
                                  (table == 'mangle' and chain == 'VPSC_MSS')):
                continue
        elif line.startswith('-A '):
            chain = line.split()[1]
            if table == 'filter' and (chain == 'INPUT' or chain in OLD_FILTER_CHAINS):
                continue
            if table == 'mangle' and (chain == 'VPSC_MSS' or (chain == 'POSTROUTING' and
                    re.fullmatch(r'-A POSTROUTING -j VPSC_MSS', line))):
                continue
        failures.append(f'{table}: {line}')
    return failures


def verify_cutover():
    for row in old_frontends():
        if has_old_scope(row['scope']) or whole_host_blockers(row['raw']):
            raise Error(f'{row["save"]} 仍有生效的旧规则，不能确认整机切换。')
    for unit in (*OLD_TIMERS, *OLD_LOADERS):
        st = system_status(unit)
        if st['is-enabled'] in ('enabled', 'enabled-runtime') or (unit in OLD_TIMERS and st['is-active'] == 'active'):
            raise Error(f'{unit} 仍可自动加载旧规则，不能确认整机切换。')


def require_whole_host_safe(inv):
    failures = []
    for source in [*inv['snapshots'], *inv['persisted']]:
        text = source.get('raw', source.get('text')) or ''
        label = source.get('save', source.get('path'))
        failures.extend(f'{label}: {line}' for line in whole_host_blockers(text))
    if failures:
        raise Error('整机切换已停止：以下旧规则尚不能安全迁移。不会修改 FORWARD、NAT 或现有配置。\n  ' +
                    '\n  '.join(failures[:30]) + (f'\n  ……另有 {len(failures) - 30} 项' if len(failures) > 30 else ''))


# Legacy rollback deliberately edits only the tables managed by this project.
OLD_TIMERS = ('fwguard-firewall-repair.timer', 'fwguard-ipset-refresh.timer')
OLD_WORKERS = ('fwguard-firewall-repair.service', 'fwguard-ipset-refresh.service')
OLD_FILES = (Path('/etc/fwguard-ipset/config'), Path('/etc/fwguard-ipset/pmtu-mss.conf'),
             Path('/etc/iptables/ipsets'), Path('/etc/iptables/ipsets.rules'),
             Path('/etc/systemd/system/netfilter-persistent.service.d/fwguard-ipset.conf'))


def old_rule_scope(text):
    table = None
    policy, rules, mss = 'ACCEPT', [], []
    post_index = 0
    for line in text.splitlines():
        if line.startswith('*'):
            table = line[1:]
        elif line == 'COMMIT':
            table = None
        elif table == 'filter' and line.startswith(':INPUT '):
            policy = line.split()[1]
            if policy not in ('ACCEPT', 'DROP'):
                raise Error('旧 INPUT 策略无法识别。')
        elif table == 'filter' and line.startswith('-A INPUT '):
            rules.append(line)
        elif table == 'mangle' and line.startswith('-A POSTROUTING '):
            post_index += 1
            if re.search(r'(?:^| )-(?:j|g) VPSC_MSS(?: |$)', line):
                mss.append([post_index, line])
    return {'policy': policy, 'rules': rules, 'mss': mss}


def has_old_scope(scope):
    return bool(scope['rules'] or scope['mss'] or scope['policy'] != 'ACCEPT')


def old_batch(scope, restore):
    lines = []
    if scope['rules'] or scope['policy'] != 'ACCEPT':
        lines.extend(['*filter', '-F INPUT', '-P INPUT ' + (scope['policy'] if restore else 'ACCEPT')])
        if restore:
            lines.extend(scope['rules'])
        lines.append('COMMIT')
    if scope['mss']:
        lines.append('*mangle')
        if restore:
            lines.extend(f'-I POSTROUTING {i} ' + line.removeprefix('-A POSTROUTING ') for i, line in scope['mss'])
        else:
            lines.extend(line.replace('-A ', '-D ', 1) for _, line in scope['mss'])
        lines.append('COMMIT')
    return '\n'.join(lines) + '\n' if lines else ''


def clean_persisted(text):
    table = None
    out = []
    for line in text.splitlines(keepends=True):
        if line.startswith('*'):
            table = line.strip()[1:]
        elif line.strip() == 'COMMIT':
            table = None
        elif table == 'filter' and line.startswith(':INPUT '):
            line = ':INPUT ACCEPT [0:0]\n'
        elif table == 'filter' and line.startswith('-A INPUT '):
            continue
        elif table == 'mangle' and line.startswith('-A POSTROUTING ') and re.search(r'(?:^| )-(?:j|g) VPSC_MSS(?:\s|$)', line):
            continue
        out.append(line)
    return ''.join(out)


def old_frontends():
    for version, base in ((4, 'iptables'), (6, 'ip6tables')):
        for suffix in ('legacy', 'nft'):
            save_cmd, restore_cmd = (f'{base}-{suffix}-{name}' for name in ('save', 'restore'))
            if not shutil.which(save_cmd):
                if suffix == 'legacy':
                    proc = Path('/proc/net') / ('ip_tables_names' if version == 4 else 'ip6_tables_names')
                    if proc.exists() and proc.read_text().strip():
                        raise Error(f'内核存在 legacy 表，但缺少 {save_cmd}；不能安全迁移。')
                continue
            # Not selecting the frontend through alternatives is intentional.
            raw = cmd(save_cmd).stdout
            scope = old_rule_scope(raw)
            if has_old_scope(scope) and not shutil.which(restore_cmd):
                raise Error(f'缺少 {restore_cmd}；不能预检和恢复。')
            yield {'version': version, 'flavor': suffix, 'save': save_cmd, 'restore': restore_cmd, 'raw': raw, 'scope': scope}


def system_status(unit):
    return {action: cmd('systemctl', action, unit, check=False).stdout.strip() for action in ('is-enabled', 'is-active')}


def legacy_file(path):
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise Error(f'拒绝自动修改或备份非普通文件：{path}')
    return {'path': str(path), 'text': path.read_text(encoding='utf-8') if path.exists() else None,
            'mode': path.stat().st_mode & 0o777 if path.exists() else 0o600}


def migration_inventory():
    snapshots = list(old_frontends())
    nft_before = nft_json('list', 'ruleset')
    if any(x.get('chain', {}).get('hook') == 'input' and
           not (x['chain'].get('family') in ('ip', 'ip6') and x['chain'].get('table') == 'filter' and
                x['chain'].get('name') == 'INPUT' and any(r['flavor'] == 'nft' and
                    r['version'] == (4 if x['chain']['family'] == 'ip' else 6) and '*filter\n' in r['raw'] for r in snapshots))
           for x in nft_before):
        raise Error('发现其他原生 nft 入站链，或无法确认归属的兼容链。请先由控制台解决共存关系。')
    for unit in ('ufw.service', 'firewalld.service', 'fail2ban.service', '1panel.service', 'docker.service',
                 'docker.socket', 'podman.service', 'podman.socket', 'libvirtd.service', 'libvirtd.socket',
                 'virtnetworkd.service', 'virtnetworkd.socket', 'kubelet.service'):
        status = system_status(unit)
        if status['is-active'] in ('active', 'activating', 'reloading') or status['is-enabled'] in ('enabled', 'enabled-runtime'):
            raise Error(f'{unit} 可能改写入站规则；本工具不接管这个服务，请先人工规划。')
    units = {unit: system_status(unit) for unit in (*OLD_TIMERS, *OLD_WORKERS, *OLD_LOADERS)}
    for unit, status in units.items():
        if status['is-enabled'] not in ('', 'not-found', 'disabled', 'enabled', 'enabled-runtime', 'static', 'masked', 'masked-runtime') or status['is-active'] not in ('', 'active', 'inactive', 'failed'):
            raise Error(f'旧单元状态不支持或仍在变化：{unit} {status}。')
    persisted = [legacy_file(Path(f'/etc/iptables/rules.v{v}')) for v in (4, 6)]
    aux = [legacy_file(path) for path in (*OLD_FILES, *(UNIT_DIR / u for u in (*OLD_TIMERS, *OLD_WORKERS, 'fwguard-ipset-restore.service')))]
    if not shutil.which('ipset') and any('--match-set' in r['raw'] for r in snapshots):
        raise Error('旧规则引用 ipset，但无法备份地址集合。')
    sets = cmd('ipset', 'save').stdout if shutil.which('ipset') else None
    inv = {'snapshots': snapshots, 'persisted': persisted, 'aux': aux, 'units': units, 'ipset': sets, 'nft': nft_before}
    require_whole_host_safe(inv)
    return inv


def migration_sources(s):
    return [r for r in s['snapshots'] if has_old_scope(r['scope'])]


def keep_tcp(values, config, inventory):
    import shlex
    approved = set()
    for row in migration_sources(inventory):
        for rule in row['scope']['rules']:
            parts = shlex.split(rule.removeprefix('-A INPUT '))
            if len(parts) % 2:
                continue
            spec = dict(zip(parts[::2], parts[1::2]))
            if (len(spec) * 2 != len(parts) or set(spec) - {'-p', '-m', '-s', '--dport', '-j'} or
                    spec.get('-p') != 'tcp' or spec.get('-m', 'tcp') != 'tcp' or spec.get('-j') != 'ACCEPT' or
                    not re.fullmatch(r'[0-9]{1,5}', spec.get('--dport', ''))):
                continue
            family = row['version']
            net = ipaddress.ip_network(spec.get('-s', '0.0.0.0/0' if family == 4 else '::/0'))
            approved.add((str(net), int(spec['--dport'])))
    result = set()
    for value in values:
        cidr, sep, port = value.rpartition('@')
        if not sep:
            raise Error('--keep-tcp 格式应为 CIDR@端口。')
        n = ipaddress.ip_network(cidr)
        p = bounded(port, 1, 65535, '保留规则端口')
        if (str(n), p) not in approved or (n.version == 6 and not config['ipv6']):
            raise Error(f'{value} 不对应可安全保留的旧 INPUT 简单 TCP ACCEPT 规则。')
        if p == config['port']:
            raise Error('不能保留会绕过 SSH 白名单的放行规则。')
        result.add((str(n), p))
    return [{'cidr': net, 'port': port} for net, port in sorted(result)]


def migration_preview(inv, cfg, retained):
    active = migration_sources(inv)
    if not active and not any(r['text'] and has_old_scope(old_rule_scope(r['text'])) for r in inv['persisted']) and not any(
            x['is-enabled'] in ('enabled', 'enabled-runtime') or x['is-active'] == 'active' for x in inv['units'].values()):
        raise Error('未发现要迁移的旧入站规则或旧任务；可使用普通 apply。')
    if not cfg['ipv6'] and (any(r['version'] == 6 for r in active) or any(
            r['path'].endswith('v6') and r['text'] and has_old_scope(old_rule_scope(r['text'])) for r in inv['persisted'])):
        raise Error('旧版有 IPv6 入站规则；必须启用 IPv6 迁移，不能先清 IPv6 再跳过保护。')
    for row in active:
        q = row['scope']
        say(f"{row['restore']}: INPUT 策略 {q['policy']} → ACCEPT（由新 nft 表过滤）；撤下以下 INPUT / MSS 规则：")
        for line in q['rules'] + [m[1] for m in q['mss']]:
            say('  ' + line)
    for row in inv['persisted']:
        if row['text'] and has_old_scope(old_rule_scope(row['text'])):
            say('将清理持久化文件中的同类规则：' + row['path'])
            old = old_rule_scope(row['text'])
            for line in old['rules'] + [m[1] for m in old['mss']]:
                say('  ' + line)
    say('原生 nft 保留的手动规则：' + (str(retained) if retained else '无'))
    say('整机切换：预检未发现必须翻译的旧 FORWARD、NAT 或其他非本项目规则。不会修改 alternatives。')


def snapshot_fingerprint(inv):
    return ([(r['save'], r['scope']) for r in inv['snapshots']], inv['persisted'],
            {k: (v['is-enabled'], v['is-active'] == 'active' if k in OLD_TIMERS else False) for k, v in inv['units'].items()})


def migration_backup(inv):
    root = STATE_DIR / ('migration-' + secrets.token_hex(10))
    root.mkdir(mode=0o700)
    atomic(root / 'backup.json', json.dumps(inv, ensure_ascii=False, indent=2) + '\n')
    say('已保存旧规则、持久化配置和服务状态：' + str(root / 'backup.json'))
    return root.name


def legacy_batch(row, action, test=False):
    text = old_batch(row['scope'], action == 'restore')
    if text:
        cmd(row['restore'], '--wait', '5', '--noflush', *(['--test'] if test else []), data=text)


def quiesce_legacy(inv):
    for unit in OLD_TIMERS:
        st = inv['units'][unit]
        if st['is-active'] == 'active' or st['is-enabled'] in ('enabled', 'enabled-runtime'):
            cmd('systemctl', 'stop', unit)
        if st['is-enabled'] in ('enabled', 'enabled-runtime'):
            cmd('systemctl', 'disable', *(['--runtime'] if st['is-enabled'] == 'enabled-runtime' else []), unit)
    for unit in OLD_WORKERS:
        if system_status(unit)['is-active'] not in ('', 'inactive', 'failed'):
            cmd('systemctl', 'stop', unit)
    for unit in OLD_LOADERS:
        status = inv['units'][unit]
        if status['is-enabled'] in ('enabled', 'enabled-runtime'):
            # Never stop netfilter-persistent: its ExecStop may flush unrelated rules.
            cmd('systemctl', 'disable', *(['--runtime'] if status['is-enabled'] == 'enabled-runtime' else []), unit)
    status = inv['units']['netfilter-persistent.service']
    if status['is-enabled'] not in ('', 'not-found', 'masked', 'masked-runtime'):
        cmd('systemctl', 'mask', 'netfilter-persistent.service')


def persist_old_scope(inv, restore):
    for row in inv['persisted']:
        old = row['text']
        if old is None or not has_old_scope(old_rule_scope(old)):
            continue
        path = Path(row['path'])
        if path.is_symlink():
            raise Error(f'持久化路径已变成链接：{path}')
        after = clean_persisted(old)
        current = path.read_text(encoding='utf-8') if path.is_file() else None
        want, expected = (old, after) if restore else (after, old)
        if current == want:
            continue
        if current != expected:
            raise Error(f'持久化配置已被外部修改：{path}；保留该文件，需人工处理。')
        atomic(path, want, row['mode'])


def restore_migration(name):
    if not re.fullmatch(r'migration-[0-9a-f]{20}', name):
        raise Error('迁移备份标识无效。')
    inv = json.loads((STATE_DIR / name / 'backup.json').read_text(encoding='utf-8'))
    # Restore only the scoped legacy changes. Avoid restoring an entire ruleset over Docker/NAT.
    for row in migration_sources(inv):
        live = old_rule_scope(cmd(row['save']).stdout)
        orig = row['scope']
        if live == orig:
            continue
        # iptables-restore commits each table separately, so a partial write is possible.
        same_filter = (live['policy'], live['rules']) == (orig['policy'], orig['rules'])
        same_mss = live['mss'] == orig['mss']
        if (not same_filter and (live['policy'] != 'ACCEPT' or live['rules'])) or (not same_mss and live['mss']):
            raise Error('旧入站规则在迁移期间被外部修改；未强制覆盖。请从控制台核对迁移备份。')
        undo = dict(row, scope={'policy': 'ACCEPT' if same_filter else orig['policy'],
                                'rules': [] if same_filter else orig['rules'], 'mss': [] if same_mss else orig['mss']})
        legacy_batch(undo, 'restore', test=True)
        legacy_batch(undo, 'restore')
        if old_rule_scope(cmd(row['save']).stdout) != orig:
            raise Error('旧入站规则未恢复到备份状态；保留 nft 防护并停止回滚。')
    persist_old_scope(inv, restore=True)
    status = inv['units'].get('netfilter-persistent.service', {})
    if status.get('is-enabled') not in (None, '', 'not-found', 'masked', 'masked-runtime') and system_status('netfilter-persistent.service')['is-enabled'] == 'masked':
        cmd('systemctl', 'unmask', 'netfilter-persistent.service')
    for unit in OLD_LOADERS:
        st = inv['units'].get(unit, {})
        if st.get('is-enabled') in ('enabled', 'enabled-runtime'):
            cmd('systemctl', 'enable', *(['--runtime'] if st['is-enabled'] == 'enabled-runtime' else []), unit)
    for unit in OLD_TIMERS:
        st = inv['units'][unit]
        if st['is-enabled'] in ('enabled', 'enabled-runtime'):
            cmd('systemctl', 'enable', *(['--runtime'] if st['is-enabled'] == 'enabled-runtime' else []), unit)
        if st['is-active'] == 'active':
            cmd('systemctl', 'start', unit)


def migrate_nft(a):
    with locked():
        initial = state()
        if initial['good'] or initial['pending'] or current_table() is not None:
            raise Error('已存在原生 fwguard 或待确认操作，不能再次迁移。')
        initial_inv = migration_inventory()
    cfg = configure(a, {})
    retained = keep_tcp(a.keep_tcp, cfg, initial_inv)
    migration_preview(initial_inv, cfg, retained)
    for row in migration_sources(initial_inv):
        legacy_batch(row, 'clear', test=True)
        legacy_batch(row, 'restore', test=True)
    if not a.execute:
        say('预览结束；没有删除或应用规则。实际迁移需加 --execute。')
        return
    if not sys.stdin.isatty() or input('已核对可用控制台和白名单入口后，输入 MIGRATE-NFT 继续：').strip() != 'MIGRATE-NFT':
        raise Error('未确认迁移；没有删除规则。')
    sets, asns = get_lists(cfg)
    candidate = {'config': cfg, 'sets': sets, 'asns': asns, 'mss': mss_values(cfg, {}), 'kept_tcp': retained, 'digest': None}
    with locked(create=True):
        s = state()
        inv = migration_inventory()
        if s != initial or current_table() is not None or snapshot_fingerprint(inv) != snapshot_fingerprint(initial_inv):
            raise Error('预览后规则或服务状态已变化，请重新预览。')
        cmd('nft', '-c', '-f', '-', data=render(candidate))
        backup = migration_backup(inv)
        commit_apply(s, candidate, migration=backup)
        try:
            quiesce_legacy(inv)
            for row in migration_sources(inv):
                if old_rule_scope(cmd(row['save']).stdout) != row['scope']:
                    raise Error('暂停旧服务后发现旧规则已变化，停止切换。')
            for row in migration_sources(inv):
                legacy_batch(row, 'clear')
                if has_old_scope(old_rule_scope(cmd(row['save']).stdout)):
                    raise Error('仍有旧入站规则或 MSS 挂接，不能确认迁移。')
            persist_old_scope(inv, restore=False)
            verify_cutover()
            s['pending']['migration_ready'] = True
            save(s)
            say('已撤下旧入站规则。请从白名单来源新建 SSH 连接验证，再确认；超时将恢复旧规则。')
        except Exception:
            rollback_pending(s)
            raise


def old_ownership_reason():
    if any(has_old_scope(r['scope']) for r in old_frontends()):
        return '仍有 iptables 入站策略'
    for path in (Path('/etc/iptables/rules.v4'), Path('/etc/iptables/rules.v6')):
        if path.is_file() and has_old_scope(old_rule_scope(path.read_text(encoding='utf-8'))):
            return f'检测到旧 iptables 持久化入站策略：{path}'
    return None


def check_old_ownership():
    reason = old_ownership_reason()
    if reason:
        raise Error(f'{reason}；请继续用 iptables 脚本管理现有规则。')


def migration_status():
    unit = active_old_timer()
    reason = f'旧版定时器 {unit} 仍在运行或启用' if unit else old_ownership_reason()
    if reason:
        print(reason, file=sys.stderr)
        return 3  # Menu protocol: the native apply is blocked by a legacy deployment.
    return 0



def arguments(argv, *, _historical_migration=False):
    p = argparse.ArgumentParser(description='原生 nftables 防火墙（不带命令只显示帮助）')
    p.add_argument('--version', action='version', version=VERSION)
    sub = p.add_subparsers(dest='action')
    a = sub.add_parser('apply', help='下载和预检后，暂时应用，等待 confirm')
    m = sub.add_parser('migrate-nft') if _historical_migration else None
    for parser in (a, m) if m else (a,):
        parser.add_argument('--ssh-port', help='实际 SSH 服务端口，非交互首次必填')
        parser.add_argument('--cn-mode', choices=['none', 'all', 'province'])
        parser.add_argument('--provinces', help='省份名称、拼音或代码，空格分隔')
        parser.add_argument('--ipv4-only', action='store_true', help='不接管 IPv6')
        parser.add_argument('--no-mss', action='store_true', help='不设置固定 MSS')
        parser.add_argument('--proxy', help='VPS 自身可用的 SOCKS5 代理；空字符串清除配置')
        parser.add_argument('--rollback-seconds')
    a.add_argument('--allow-existing-input', action='store_true', help='显式允许与其他入站链共存')
    a.add_argument('--check-only', action='store_true', help='下载、MTU 探测和 nft 预检，不改防火墙或服务')
    if m:
        m.add_argument('--execute', action='store_true', help='显式执行；仍需在终端确认，默认只预览')
        m.add_argument('--keep-tcp', action='append', default=[], metavar='CIDR@PORT', help='逐条保留已存在的简单 TCP 放行规则（不包含 SSH）')
    d = sub.add_parser('diagnose', aliases=['diag'], help='查看规则、监听和冲突，支持 --ip')
    d.add_argument('--ip')
    d.add_argument('--sample-limit', default=0, type=lambda v: bounded(v, 0, 9999, '样例数量'))
    for name, help_ in [('confirm','保留当前候选'), ('rollback','回滚候选或上一份确认前版本'),
                        ('refresh','更新地址数据'), ('repair','按已确认配置修复'), ('uninstall','卸载本脚本自己的规则和服务')]:
        sub.add_parser(name, help=help_)
    sub.add_parser('boot')
    sub.add_parser('expire').add_argument('token')
    a = p.parse_args(argv)
    if not a.action:
        p.print_help()
    return a


def main(argv=None):
    a = arguments(argv)
    if not a.action:
        return 0
    if os.geteuid() != 0:
        raise Error('此操作需要 root。')
    needed = ['nft', 'systemctl']
    if a.action in ('apply', 'refresh'):
        needed.append('curl')
    if a.action == 'apply':
        needed.append('systemd-run')
    missing = [n for n in needed if not shutil.which(n)]
    if missing:
        raise Error('缺少命令：' + ', '.join(missing) + '。请先按说明手动安装依赖。')
    if a.action == 'apply':
        apply(a)
        return 0
    if a.action == 'refresh':
        refresh()
        return 0
    with locked():
        s = state()
        if a.action in ('diagnose', 'diag'):
            diagnose(a, s)
        elif a.action in ('repair', 'boot'):
            repair(s, a.action == 'boot')
        elif a.action == 'expire':
            if s['pending'] and s['pending']['token'] == a.token and expired(s['pending']):
                rollback_pending(s)
        else:
            globals()[a.action](s)
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (Error, OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, AttributeError, EOFError) as exc:
        print(f'错误：{exc}', file=sys.stderr)
        raise SystemExit(1)
    except KeyboardInterrupt:
        print('操作中断；如已有待确认规则，自动回滚仍会运行。', file=sys.stderr)
        raise SystemExit(130)
