#!/bin/bash
set -euo pipefail

# 独立下载的脚本也需要此函数。参数为 命令:包名 或 @包名。
ensure_deps() {
  local spec cmd pkg pass
  local -A missing=()
  for pass in 1 2; do
    missing=()
    for spec in "$@"; do
      if [[ $spec == @* ]]; then
        pkg=${spec#@}
        [[ $(dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null) == 'install ok installed' ]] && continue
      else
        cmd=${spec%%:*}
        pkg=${spec##*:}
        command -v "$cmd" >/dev/null 2>&1 && continue
      fi
      missing[$pkg]=1
    done
    (( ${#missing[@]} )) || return 0
    echo "缺少依赖包：${!missing[*]}" >&2
    if (( pass == 2 || EUID != 0 )) || ! command -v apt-get >/dev/null; then
      echo '请检查 root 权限、apt-get 和 PATH。' >&2
      return 1
    fi
    local -x DEBIAN_FRONTEND=noninteractive
    apt-get update </dev/null >&2 || return 1
    apt-get install -y --no-remove "${!missing[@]}" </dev/null >&2 || return 1
    hash -r
  done
}


if [ "${EUID}" -ne 0 ]; then
    echo "请用 root 运行：sudo bash fail2ban.sh"
    exit 1
fi

export DEBIAN_FRONTEND=noninteractive

BACKUP_ROOT="/var/backups/fail2ban-installer"
TS="$(date +%F_%H-%M-%S)"
BACKUP_DIR="${BACKUP_ROOT}/${TS}"
UNINSTALL_SCRIPT="${BACKUP_DIR}/uninstall-fail2ban-enhanced.sh"
CLOUDFLARE_F2B_WHITELIST_FLAG="/etc/fail2ban/f2b-cloudflare-ipset-whitelist.enabled"

backup_file_if_exists() {
    local src="$1"
    if [ -f "${src}" ]; then
        mkdir -p "${BACKUP_DIR}$(dirname "${src}")"
        cp -a "${src}" "${BACKUP_DIR}${src}"
    fi
}

backup_existing_configs() {
    echo "===> 备份当前配置（用于卸载/回滚）"
    mkdir -p "${BACKUP_DIR}"

    backup_file_if_exists /etc/fail2ban/jail.local
    backup_file_if_exists /etc/fail2ban/filter.d/sshd-disconnect.conf
    backup_file_if_exists /etc/fail2ban/filter.d/sshd-ddos.conf
    backup_file_if_exists /etc/fail2ban/filter.d/sshd-aggressive.conf
    backup_file_if_exists /etc/fail2ban/action.d/ufw-ipset.conf
    backup_file_if_exists /etc/fail2ban/action.d/ufw-ipset-persistent.conf
    backup_file_if_exists /etc/fail2ban/f2b-cloudflare-ipset-whitelist.enabled
    backup_file_if_exists /etc/systemd/system/f2b-ipset-restore.service
    backup_file_if_exists /usr/local/bin/f2b-ipset-ensure.sh
    backup_file_if_exists /etc/ipset/f2b-ipset.rules

    if [ -d /etc/fail2ban/jail.d ]; then
        mkdir -p "${BACKUP_DIR}/etc/fail2ban"
        cp -a /etc/fail2ban/jail.d "${BACKUP_DIR}/etc/fail2ban/"
    fi

    ipset save > "${BACKUP_DIR}/ipset-all.rules" 2>/dev/null || true
    ufw status verbose > "${BACKUP_DIR}/ufw-status.txt" 2>/dev/null || true

    cat > "${UNINSTALL_SCRIPT}" <<EOS
#!/bin/bash
set -euo pipefail

if [ "\${EUID}" -ne 0 ]; then
    echo "请使用 root 运行卸载脚本"
    exit 1
fi

BACKUP_DIR="${BACKUP_DIR}"

echo "===> 使用备份恢复 fail2ban 配置: \${BACKUP_DIR}"

systemctl stop fail2ban >/dev/null 2>&1 || true
systemctl stop f2b-ipset-restore.service >/dev/null 2>&1 || true
systemctl disable f2b-ipset-restore.service >/dev/null 2>&1 || true

rm -f /etc/fail2ban/filter.d/sshd-aggressive.conf
rm -f /etc/fail2ban/action.d/ufw-ipset-persistent.conf
rm -f /etc/fail2ban/f2b-cloudflare-ipset-whitelist.enabled
rm -f /etc/systemd/system/f2b-ipset-restore.service
rm -f /usr/local/bin/f2b-ipset-ensure.sh
rm -rf /etc/ipset/f2b-counters

if [ -f "\${BACKUP_DIR}/etc/fail2ban/jail.local" ]; then
    cp -a "\${BACKUP_DIR}/etc/fail2ban/jail.local" /etc/fail2ban/jail.local
fi
if [ -f "\${BACKUP_DIR}/etc/fail2ban/filter.d/sshd-disconnect.conf" ]; then
    cp -a "\${BACKUP_DIR}/etc/fail2ban/filter.d/sshd-disconnect.conf" /etc/fail2ban/filter.d/sshd-disconnect.conf
fi
if [ -f "\${BACKUP_DIR}/etc/fail2ban/filter.d/sshd-ddos.conf" ]; then
    cp -a "\${BACKUP_DIR}/etc/fail2ban/filter.d/sshd-ddos.conf" /etc/fail2ban/filter.d/sshd-ddos.conf
fi
if [ -f "\${BACKUP_DIR}/etc/fail2ban/action.d/ufw-ipset.conf" ]; then
    cp -a "\${BACKUP_DIR}/etc/fail2ban/action.d/ufw-ipset.conf" /etc/fail2ban/action.d/ufw-ipset.conf
fi
if [ -f "\${BACKUP_DIR}/etc/fail2ban/f2b-cloudflare-ipset-whitelist.enabled" ]; then
    cp -a "\${BACKUP_DIR}/etc/fail2ban/f2b-cloudflare-ipset-whitelist.enabled" /etc/fail2ban/f2b-cloudflare-ipset-whitelist.enabled
fi
if [ -d "\${BACKUP_DIR}/etc/fail2ban/jail.d" ]; then
    rm -rf /etc/fail2ban/jail.d
    cp -a "\${BACKUP_DIR}/etc/fail2ban/jail.d" /etc/fail2ban/
fi
if [ -f "\${BACKUP_DIR}/etc/systemd/system/f2b-ipset-restore.service" ]; then
    cp -a "\${BACKUP_DIR}/etc/systemd/system/f2b-ipset-restore.service" /etc/systemd/system/f2b-ipset-restore.service
fi
if [ -f "\${BACKUP_DIR}/usr/local/bin/f2b-ipset-ensure.sh" ]; then
    cp -a "\${BACKUP_DIR}/usr/local/bin/f2b-ipset-ensure.sh" /usr/local/bin/f2b-ipset-ensure.sh
fi
if [ -f "\${BACKUP_DIR}/etc/ipset/f2b-ipset.rules" ]; then
    mkdir -p /etc/ipset
    cp -a "\${BACKUP_DIR}/etc/ipset/f2b-ipset.rules" /etc/ipset/f2b-ipset.rules
fi

systemctl daemon-reload
systemctl enable fail2ban >/dev/null 2>&1 || true
systemctl restart fail2ban >/dev/null 2>&1 || true

echo "✅ 已恢复到安装前备份（如有）"
EOS

    chmod +x "${UNINSTALL_SCRIPT}"
}

restore_from_backup() {
    echo "===> 异常恢复：执行回滚流程"
    if [ -x "${UNINSTALL_SCRIPT}" ]; then
        "${UNINSTALL_SCRIPT}" || true
    fi
}

verify_network_or_restore() {
    local ok=0
    echo "===> 网络连通性检查：ping 1.1.1.1（5秒）"
    for _ in 1 2 3 4 5; do
        if ping -c 1 -W 1 1.1.1.1 >/dev/null 2>&1; then
            ok=1
            break
        fi
    done
    if [ "${ok}" -ne 1 ]; then
        restore_from_backup
        echo "❌ 5秒内无法 ping 通 1.1.1.1，已自动恢复"
        exit 1
    fi
    echo "✅ 网络检查通过"
}

ensure_generated_files() {
    local required_files=(
        /usr/local/bin/f2b-ipset-ensure.sh
        /etc/systemd/system/f2b-ipset-restore.service
        /etc/fail2ban/action.d/ufw-ipset-persistent.conf
        /etc/fail2ban/filter.d/sshd-aggressive.conf
    )
    for f in "${required_files[@]}"; do
        if [ ! -s "${f}" ]; then
            echo "❌ 关键文件未成功生成: ${f}"
            restore_from_backup
            exit 1
        fi
    done
}

wait_for_fail2ban_ready() {
    echo "===> 等待 fail2ban 启动就绪"
    for _ in $(seq 1 15); do
        if fail2ban-client ping >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
    done
    echo "❌ fail2ban 未能在预期时间内启动，输出日志："
    systemctl status fail2ban --no-pager || true
    journalctl -u fail2ban -n 50 --no-pager || true
    restore_from_backup
    exit 1
}

cleanup_legacy_fail2ban_configs() {
    echo "===> 清理旧版残留配置"
    systemctl stop fail2ban >/dev/null 2>&1 || true
    if command -v ufw >/dev/null 2>&1; then
        ufw --force reload >/dev/null 2>&1 || true
    fi
    ipset destroy f2b-blacklist >/dev/null 2>&1 || true
    ipset destroy f2b-blacklist24 >/dev/null 2>&1 || true
    rm -f /etc/ipset/f2b-ipset.rules

    local legacy_files=(
        /etc/fail2ban/filter.d/sshd-disconnect.conf
        /etc/fail2ban/filter.d/sshd-ddos.conf
        /etc/fail2ban/action.d/ufw-ipset.conf
    )
    for f in "${legacy_files[@]}"; do
        if [ -f "${f}" ]; then rm -f "${f}"; fi
    done
    if [ -d /etc/fail2ban/jail.d ]; then
        find /etc/fail2ban/jail.d -maxdepth 1 -type f \( -name 'sshd-disconnect.conf' -o -name 'fail2ban-custom.conf' -o -name 'legacy-sshd.conf' \) -print -delete || true
    fi
}

ensure_iptables_firewall_backend() {
    local version version6 tables
    version=$(iptables -V 2>/dev/null) || exit 1
    version6=$(ip6tables -V 2>/dev/null) || exit 1
    if [[ "$version" != *legacy* || "$version6" != *legacy* ]] ||
       systemctl is-active --quiet firewalld.service nftables.service 2>/dev/null; then
        echo 'Fail2Ban 扩展需要当前 IPv4 和 IPv6 都使用 iptables-legacy，已停止。' >&2
        exit 1
    fi
    if command -v nft >/dev/null 2>&1; then
        tables=$(LC_ALL=C nft list tables) || exit 1
        if grep -Eq '^table inet (fwguard_nft|firewalld)([[:space:]]|$)' <<< "$tables"; then
            echo '检测到旧原生防火墙表，已停止。' >&2
            exit 1
        fi
    fi
}

prompt_cloudflare_fail2ban_ipset_whitelist() {
    local choice

    read -rp "是否启用 Cloudflare ASN ipset 白名单保护，避免 Fail2Ban 封禁 Cloudflare IP？(y=是 / n=否) [默认: n]: " choice
    case "${choice}" in
        [Yy])
            mkdir -p "$(dirname "${CLOUDFLARE_F2B_WHITELIST_FLAG}")"
            cat > "${CLOUDFLARE_F2B_WHITELIST_FLAG}" <<EOF
enabled=1
created_at=$(date '+%F %T %z')
EOF
            echo "✅ 已启用 Cloudflare ASN ipset 白名单保护"
            ;;
        *)
            rm -f "${CLOUDFLARE_F2B_WHITELIST_FLAG}"
            echo "===> 未启用 Cloudflare ASN ipset 白名单保护"
            ;;
    esac
}

ensure_deps iptables ip6tables:iptables systemctl:systemd grep
ensure_iptables_firewall_backend
ensure_deps rsyslogd:rsyslog ufw fail2ban-client:fail2ban ipset find:findutils awk:mawk sed
ensure_iptables_firewall_backend
mkdir -p /etc/ipset
backup_existing_configs
cleanup_legacy_fail2ban_configs
prompt_cloudflare_fail2ban_ipset_whitelist

# ==================== IPset 动态控制核心 ====================
cat > /usr/local/bin/f2b-ipset-ensure.sh << 'EOS'
#!/bin/bash
set -euo pipefail

# 彻底修复上一轮由机器翻译笔误导致的 侵害_FILE 变量错误
IPSET_FILE="/etc/ipset/f2b-ipset.rules"
IPSET_NET24="f2b-blacklist24"
IPSET_NET16="f2b-blacklist16"
CF_IPSET4="fwguard_cloudflare_ipv4"
CF_IPSET6="fwguard_cloudflare_ipv6"
CF_WHITELIST_FLAG="/etc/fail2ban/f2b-cloudflare-ipset-whitelist.enabled"
COUNTER_DIR="/etc/ipset/f2b-counters"
F2B_CHAIN="F2B_IPSET_GUARD"

ensure_sets() {
    ipset create "${IPSET_NET24}" hash:net family inet timeout 0 -exist
    ipset create "${IPSET_NET16}" hash:net family inet timeout 0 -exist
}

remove_input_f2b_jump() {
    while iptables -C INPUT -j "${F2B_CHAIN}" >/dev/null 2>&1; do
        iptables -D INPUT -j "${F2B_CHAIN}" >/dev/null 2>&1 || break
    done
}

input_insert_position() {
    local rules_count position

    rules_count="$(iptables -S INPUT 2>/dev/null | grep -c '^-A INPUT ' || true)"
    position=1
    if iptables -C INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT >/dev/null 2>&1; then
        position=2
    fi
    if iptables -S INPUT 2>/dev/null | grep -q -- '-j SSH_CF_ASN_GUARD'; then
        position=3
    fi
    if [ "${position}" -gt $((rules_count + 1)) ]; then
        position=$((rules_count + 1))
    fi
    echo "${position}"
}

ensure_firewall_rules() {
    local position

    iptables -N "${F2B_CHAIN}" >/dev/null 2>&1 || true
    iptables -F "${F2B_CHAIN}"
    iptables -A "${F2B_CHAIN}" -m set --match-set "${IPSET_NET16}" src -j DROP
    iptables -A "${F2B_CHAIN}" -m set --match-set "${IPSET_NET24}" src -j DROP
    iptables -A "${F2B_CHAIN}" -j RETURN

    remove_input_f2b_jump
    position="$(input_insert_position)"
    iptables -I INPUT "${position}" -j "${F2B_CHAIN}"
}

save_sets() {
    ipset save "${IPSET_NET16}" > "${IPSET_FILE}.16.tmp"
    ipset save "${IPSET_NET24}" > "${IPSET_FILE}.24.tmp"
    cat "${IPSET_FILE}.16.tmp" "${IPSET_FILE}.24.tmp" > "${IPSET_FILE}.tmp"
    mv "${IPSET_FILE}.tmp" "${IPSET_FILE}"
    rm -f "${IPSET_FILE}.16.tmp" "${IPSET_FILE}.24.tmp"
}

is_cloudflare_ip() {
    local ip="$1"

    [ -f "${CF_WHITELIST_FLAG}" ] || return 1
    if [[ "${ip}" == *:* ]]; then
        ipset test "${CF_IPSET6}" "${ip}" >/dev/null 2>&1
    else
        ipset test "${CF_IPSET4}" "${ip}" >/dev/null 2>&1
    fi
}

restore_sets() {
    ensure_sets
    if [ -s "${IPSET_FILE}" ]; then ipset restore -exist < "${IPSET_FILE}"; fi
}

add_ip() {
    local ip="$2"
    local slash24 slash16

    if is_cloudflare_ip "${ip}"; then
        echo "Skip Cloudflare ASN IP: ${ip}"
        exit 0
    fi

    if [[ "${ip}" == *:* ]]; then
        echo "Skip IPv6 ban because this action manages IPv4 aggregate sets only: ${ip}"
        exit 0
    fi

    slash24="$(echo "${ip}" | awk -F. '{print $1"."$2"."$3".0/24"}')"
    slash16="$(echo "${ip}" | awk -F. '{print $1"."$2".0.0/16"}')"
    ensure_sets
    mkdir -p "${COUNTER_DIR}"
    local safe_slash16="${slash16/\//_}"
    local counter_file="${COUNTER_DIR}/${safe_slash16}"

    if [ -f "${counter_file}" ]; then
        if ! grep -q "^${ip}$" "${counter_file}"; then echo "${ip}" >> "${counter_file}"; fi
    else
        echo "${ip}" >> "${counter_file}"
    fi

    local hits=$(wc -l < "${counter_file}")
    if [ "${hits}" -ge 3 ]; then
        ipset add "${IPSET_NET16}" "${slash16}" -exist
        while read -r active_ip || [ -n "${active_ip}" ]; do
            local active_s24="$(echo "${active_ip}" | awk -F. '{print $1"."$2"."$3".0/24"}')"
            ipset del "${IPSET_NET24}" "${active_s24}" 2>/dev/null || true
        done < "${counter_file}"
    else
        ipset add "${IPSET_NET24}" "${slash24}" -exist
    fi
    ensure_firewall_rules
    save_sets
}

remove_ip() {
    local ip="$2"
    local slash24 slash16

    if [[ "${ip}" == *:* ]]; then
        echo "Skip IPv6 unban because this action manages IPv4 aggregate sets only: ${ip}"
        exit 0
    fi

    slash24="$(echo "${ip}" | awk -F. '{print $1"."$2"."$3".0/24"}')"
    slash16="$(echo "${ip}" | awk -F. '{print $1"."$2".0.0/16"}')"
    ensure_sets
    mkdir -p "${COUNTER_DIR}"
    local safe_slash16="${slash16/\//_}"
    local counter_file="${COUNTER_DIR}/${safe_slash16}"

    if [ -f "${counter_file}" ]; then
        sed -i "/^${ip}$/d" "${counter_file}"
        local hits=$(wc -l < "${counter_file}")
        if [ "${hits}" -ge 3 ]; then
            ipset add "${IPSET_NET16}" "${slash16}" -exist
        elif [ "${hits}" -gt 0 ]; then
            ipset del "${IPSET_NET16}" "${slash16}" 2>/dev/null || true
            while read -r active_ip || [ -n "${active_ip}" ]; do
                local active_s24="$(echo "${active_ip}" | awk -F. '{print $1"."$2"."$3".0/24"}')"
                ipset add "${IPSET_NET24}" "${active_s24}" -exist
            done < "${counter_file}"
        else
            ipset del "${IPSET_NET16}" "${slash16}" 2>/dev/null || true
            ipset del "${IPSET_NET24}" "${slash24}" 2>/dev/null || true
            rm -f "${counter_file}"
        fi
    else
        ipset del "${IPSET_NET16}" "${slash16}" 2>/dev/null || true
        ipset del "${IPSET_NET24}" "${slash24}" 2>/dev/null || true
    fi
    save_sets
}

case "${1:-}" in
    init) ensure_sets; ensure_firewall_rules; save_sets ;;
    restore) restore_sets; ensure_firewall_rules ;;
    add) add_ip "$@" ;;
    remove) remove_ip "$@" ;;
    save) ensure_sets; save_sets ;;
    *) exit 1 ;;
esac
EOS
chmod +x /usr/local/bin/f2b-ipset-ensure.sh

cat > /etc/systemd/system/f2b-ipset-restore.service << 'EOF2'
[Unit]
Description=Restore Fail2Ban ipset blocks and INPUT chain hook
DefaultDependencies=no
After=network-pre.target ufw.service
Before=fail2ban.service
Wants=ufw.service

[Service]
Type=oneshot
ExecStart=/usr/local/bin/f2b-ipset-ensure.sh restore
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF2

cat > /etc/fail2ban/action.d/ufw-ipset-persistent.conf << 'EOF3'
[Definition]
actionstart = /usr/local/bin/f2b-ipset-ensure.sh init
actionstop  = /usr/local/bin/f2b-ipset-ensure.sh save
actioncheck = /usr/local/bin/f2b-ipset-ensure.sh init
actionban   = /usr/local/bin/f2b-ipset-ensure.sh add <ip>
actionunban = /usr/local/bin/f2b-ipset-ensure.sh remove <ip>
EOF3

# ==================== 🛠️ 完美保留您原本的 6 行正确正则 🛠️ ====================
# 使用 "__SPACE__" 作为显式前缀占位符，从而 100% 免疫终端粘贴引起的行首空格丢失问题
cat > /etc/fail2ban/filter.d/sshd-aggressive.conf << 'EOF4'
[Definition]
failregex =
__SPACE__^.*sshd(?:\[\d+\])?: Invalid user .* from <HOST>(?: port \d+)?(?: ssh\d+)?\s*$
__SPACE__^.*sshd(?:\[\d+\])?: Failed password for (?:invalid user )?.* from <HOST> port \d+(?: ssh\d+)?\s*$
__SPACE__^.*sshd(?:\[\d+\])?: Did not receive identification string from <HOST>\s*$
__SPACE__^.*sshd(?:\[\d+\])?: Connection closed by (?:invalid user )?.* <HOST> port \d+ \[preauth\]\s*$
__SPACE__^.*sshd(?:\[\d+\])?: kex_exchange_identification: .* <HOST> port \d+\s*$
__SPACE__^.*sshd(?:\[\d+\])?: banner exchange: Connection from <HOST> port \d+:.*\s*$
ignoreregex =
EOF4

# 动态将占位符统一替换为 4 个空格，完美还原 Fail2ban 的多行延续格式
sed -i 's/__SPACE__/    /g' /etc/fail2ban/filter.d/sshd-aggressive.conf

JAIL_LOCAL="/etc/fail2ban/jail.local"
if [ -f "${JAIL_LOCAL}" ]; then cp "${JAIL_LOCAL}" "${JAIL_LOCAL}.$(date +%F_%H-%M-%S).bak"; fi

cat > "${JAIL_LOCAL}" << 'EOF5'
[DEFAULT]
bantime  = 7d
findtime = 10m
maxretry = 5
ignoreip = 127.0.0.1/8
banaction = ufw-ipset-persistent

[sshd]
enabled  = true
port     = ssh
logpath  = /var/log/auth.log
backend  = auto
maxretry = 3
findtime = 15m
bantime  = 30d

[sshd-aggressive]
enabled  = true
filter   = sshd-aggressive
port     = ssh
logpath  = /var/log/auth.log
backend  = auto
maxretry = 2
findtime = 20m
bantime  = 365d
EOF5

ensure_generated_files
ufw --force enable >/dev/null 2>&1 || true
/usr/local/bin/f2b-ipset-ensure.sh init
if [ -x /usr/local/sbin/fwguard-firewall ] && [ -s /etc/fwguard-ipset/config ]; then
    echo "===> 重新排序 Cloudflare SSH 白名单链，确保其位于 UFW SSH 放行规则之前"
    /usr/local/sbin/fwguard-firewall refresh >/dev/null 2>&1 || true
fi

systemctl daemon-reload
systemctl enable f2b-ipset-restore.service >/dev/null
systemctl restart f2b-ipset-restore.service
systemctl enable fail2ban --now
systemctl restart fail2ban

echo "===> fail2ban-client 验证"
wait_for_fail2ban_ready
fail2ban-client status sshd
fail2ban-client status sshd-aggressive
verify_network_or_restore

echo "=========================================================="
echo "✅ 你的经典 6 行正则已在规避所有格式 Bug 的情况下成功部署，Fail2ban 已正常启动！"
echo "=========================================================="
