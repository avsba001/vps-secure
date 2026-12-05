#!/bin/bash
set -e

### ===== 基本信息 =====
SCRIPT_NAME="vps-secure.sh"
REPO_RAW="https://raw.githubusercontent.com/avsba001/vps-secure/main"
LOCAL_VERSION="1.0.34"

### ===== 防止无限自更新 =====
if [ "$VPS_SECURE_UPDATED" != "1" ]; then
  export VPS_SECURE_UPDATED=1

  REMOTE_VERSION="$(wget -qO- "$REPO_RAW/VERSION" || true)"
  if [ -n "$REMOTE_VERSION" ] && [ "$REMOTE_VERSION" != "$LOCAL_VERSION" ]; then
    echo "发现新版本：$REMOTE_VERSION（当前 $LOCAL_VERSION）"
    echo "正在更新脚本..."

    wget -q -O "/tmp/$SCRIPT_NAME" "$REPO_RAW/$SCRIPT_NAME" || {
      echo "更新失败，继续使用当前版本"
    }

    chmod +x "/tmp/$SCRIPT_NAME"
    echo "更新完成，重新执行新版本"
    exec "/tmp/$SCRIPT_NAME" "$@"
  fi
fi

### ===== 正常逻辑从这里开始 =====

WORKDIR="/tmp/ssh-secure"
BACKUP_ROOT="/var/backups/vps-secure"
mkdir -p "$WORKDIR" "$BACKUP_ROOT"

if [ "$EUID" -ne 0 ]; then
  echo "[ERROR] 请使用 root 运行"
  exit 1
fi

backup_paths_for_step() {
  case "$1" in
    1)
      echo "/etc/ssh/sshd_config"
      ;;
    2)
      echo "/usr/local/bin/set-cake.sh /etc/systemd/system/set-cake.service"
      ;;
    3)
      echo "/etc/fail2ban/jail.local /etc/fail2ban/filter.d/sshd-disconnect.conf /etc/fail2ban/f2b-cloudflare-ipset-whitelist.enabled"
      ;;
    6)
      echo "/usr/local/sbin/fwguard-firewall /etc/fwguard-ipset/config /etc/fwguard-ipset/pmtu-mss.conf /etc/iptables/rules.v4 /etc/iptables/rules.v6 /etc/iptables/ipsets /etc/iptables/ipsets.rules /etc/systemd/system/fwguard-ipset-restore.service /etc/systemd/system/fwguard-ipset-refresh.service /etc/systemd/system/fwguard-ipset-refresh.timer /etc/systemd/system/fwguard-firewall-repair.service /etc/systemd/system/fwguard-firewall-repair.timer /etc/systemd/system/netfilter-persistent.service.d/fwguard-ipset.conf"
      ;;
    7)
      echo "/usr/local/sbin/fwguard-firewall /etc/fwguard-ipset/config /etc/iptables/rules.v4 /etc/iptables/rules.v6 /etc/iptables/ipsets /etc/iptables/ipsets.rules /etc/systemd/system/fwguard-ipset-restore.service /etc/systemd/system/fwguard-ipset-refresh.service /etc/systemd/system/fwguard-ipset-refresh.timer /etc/systemd/system/fwguard-firewall-repair.service /etc/systemd/system/fwguard-firewall-repair.timer /etc/systemd/system/netfilter-persistent.service.d/fwguard-ipset.conf"
      ;;
    *)
      echo ""
      ;;
  esac
}

backup_step() {
  local step="$1"
  local ts dir paths
  ts="$(date +%F_%H-%M-%S)"
  dir="$BACKUP_ROOT/step${step}_$ts"
  paths="$(backup_paths_for_step "$step")"

  mkdir -p "$dir"
  if [ -n "$paths" ]; then
    for p in $paths; do
      if [ -e "$p" ]; then
        mkdir -p "$dir$(dirname "$p")"
        cp -a "$p" "$dir$p"
      fi
    done
  fi

  echo "$dir" > "$BACKUP_ROOT/step${step}_latest"
  echo "✔ 步骤 $step 备份完成：$dir"
}

restore_from_backup() {
  local step="$1"
  local marker dir
  marker="$BACKUP_ROOT/step${step}_latest"

  if [ ! -f "$marker" ]; then
    echo "[WARN] 步骤 $step 没有可用备份"
    return 1
  fi

  dir="$(cat "$marker")"
  if [ ! -d "$dir" ]; then
    echo "[WARN] 备份目录不存在：$dir"
    return 1
  fi

  case "$step" in
    1)
      [ -f "$dir/etc/ssh/sshd_config" ] && cp -a "$dir/etc/ssh/sshd_config" /etc/ssh/sshd_config
      sshd -t && (systemctl restart ssh || systemctl restart sshd)
      ;;
    2)
      systemctl stop set-cake.service >/dev/null 2>&1 || true
      systemctl disable set-cake.service >/dev/null 2>&1 || true
      [ -f "$dir/usr/local/bin/set-cake.sh" ] && cp -a "$dir/usr/local/bin/set-cake.sh" /usr/local/bin/set-cake.sh
      [ -f "$dir/etc/systemd/system/set-cake.service" ] && cp -a "$dir/etc/systemd/system/set-cake.service" /etc/systemd/system/set-cake.service
      systemctl daemon-reload
      [ -f /etc/systemd/system/set-cake.service ] && systemctl enable --now set-cake.service >/dev/null 2>&1 || true
      ;;
    3)
      [ -f "$dir/etc/fail2ban/jail.local" ] && cp -a "$dir/etc/fail2ban/jail.local" /etc/fail2ban/jail.local
      [ -f "$dir/etc/fail2ban/filter.d/sshd-disconnect.conf" ] && cp -a "$dir/etc/fail2ban/filter.d/sshd-disconnect.conf" /etc/fail2ban/filter.d/sshd-disconnect.conf
      rm -f /etc/fail2ban/f2b-cloudflare-ipset-whitelist.enabled
      [ -f "$dir/etc/fail2ban/f2b-cloudflare-ipset-whitelist.enabled" ] && cp -a "$dir/etc/fail2ban/f2b-cloudflare-ipset-whitelist.enabled" /etc/fail2ban/f2b-cloudflare-ipset-whitelist.enabled
      systemctl restart fail2ban >/dev/null 2>&1 || true
      ;;
    6)
      if [ -f "$dir/firewall-backend" ] && [ "$(cat "$dir/firewall-backend")" = nft ]; then
        if [ -x /usr/local/sbin/fwguard-nft ]; then
          /usr/local/sbin/fwguard-nft rollback
          return $?
        fi
        echo '[ERROR] 未找到已安装的 nft 防火墙回滚程序。' >&2
        return 1
      fi
      [ -f "$dir/etc/iptables/rules.v4" ] && iptables-restore < "$dir/etc/iptables/rules.v4" || true
      if command -v ip6tables-restore >/dev/null 2>&1 && [ -f "$dir/etc/iptables/rules.v6" ]; then
        ip6tables-restore < "$dir/etc/iptables/rules.v6" || true
      fi
      [ -f "$dir/etc/iptables/ipsets" ] && ipset restore -exist < "$dir/etc/iptables/ipsets" || true
      systemctl disable --now fwguard-ipset-refresh.timer >/dev/null 2>&1 || true
      systemctl disable --now fwguard-ipset-restore.service >/dev/null 2>&1 || true
      ;;
    7)
      if [ -x /usr/local/sbin/fwguard-firewall ]; then
        /usr/local/sbin/fwguard-firewall rollback
      else
        systemctl disable --now fwguard-ipset-refresh.timer >/dev/null 2>&1 || true
        systemctl disable --now fwguard-ipset-restore.service >/dev/null 2>&1 || true
        [ -f "$dir/usr/local/sbin/fwguard-firewall" ] && mkdir -p /usr/local/sbin && cp -a "$dir/usr/local/sbin/fwguard-firewall" /usr/local/sbin/fwguard-firewall
        [ -f "$dir/etc/fwguard-ipset/config" ] && mkdir -p /etc/fwguard-ipset && cp -a "$dir/etc/fwguard-ipset/config" /etc/fwguard-ipset/config
        [ -f "$dir/etc/iptables/rules.v4" ] && mkdir -p /etc/iptables && cp -a "$dir/etc/iptables/rules.v4" /etc/iptables/rules.v4
        [ -f "$dir/etc/iptables/rules.v6" ] && mkdir -p /etc/iptables && cp -a "$dir/etc/iptables/rules.v6" /etc/iptables/rules.v6
        [ -f "$dir/etc/iptables/ipsets" ] && mkdir -p /etc/iptables && cp -a "$dir/etc/iptables/ipsets" /etc/iptables/ipsets
        [ -f "$dir/etc/iptables/ipsets.rules" ] && mkdir -p /etc/iptables && cp -a "$dir/etc/iptables/ipsets.rules" /etc/iptables/ipsets.rules
        [ -f "$dir/etc/systemd/system/fwguard-ipset-restore.service" ] && cp -a "$dir/etc/systemd/system/fwguard-ipset-restore.service" /etc/systemd/system/fwguard-ipset-restore.service
        [ -f "$dir/etc/systemd/system/fwguard-ipset-refresh.service" ] && cp -a "$dir/etc/systemd/system/fwguard-ipset-refresh.service" /etc/systemd/system/fwguard-ipset-refresh.service
        [ -f "$dir/etc/systemd/system/fwguard-ipset-refresh.timer" ] && cp -a "$dir/etc/systemd/system/fwguard-ipset-refresh.timer" /etc/systemd/system/fwguard-ipset-refresh.timer
        [ -f "$dir/etc/systemd/system/fwguard-firewall-repair.service" ] && cp -a "$dir/etc/systemd/system/fwguard-firewall-repair.service" /etc/systemd/system/fwguard-firewall-repair.service
        [ -f "$dir/etc/systemd/system/fwguard-firewall-repair.timer" ] && cp -a "$dir/etc/systemd/system/fwguard-firewall-repair.timer" /etc/systemd/system/fwguard-firewall-repair.timer
        [ -f "$dir/etc/systemd/system/netfilter-persistent.service.d/fwguard-ipset.conf" ] && mkdir -p /etc/systemd/system/netfilter-persistent.service.d && cp -a "$dir/etc/systemd/system/netfilter-persistent.service.d/fwguard-ipset.conf" /etc/systemd/system/netfilter-persistent.service.d/fwguard-ipset.conf
        systemctl daemon-reload
        [ -f /etc/iptables/ipsets ] && ipset restore -exist < /etc/iptables/ipsets >/dev/null 2>&1 || true
        [ -f /etc/iptables/rules.v4 ] && iptables-restore < /etc/iptables/rules.v4 >/dev/null 2>&1 || true
        [ -f /etc/iptables/rules.v6 ] && ip6tables-restore < /etc/iptables/rules.v6 >/dev/null 2>&1 || true
        [ -f /etc/systemd/system/fwguard-ipset-restore.service ] && systemctl enable --now fwguard-ipset-restore.service >/dev/null 2>&1 || true
        [ -f /etc/systemd/system/fwguard-ipset-refresh.timer ] && systemctl enable --now fwguard-ipset-refresh.timer >/dev/null 2>&1 || true
        [ -f /etc/systemd/system/fwguard-firewall-repair.timer ] && systemctl enable --now fwguard-firewall-repair.timer >/dev/null 2>&1 || true
      fi
      ;;
    *)
      echo "[WARN] 当前仅支持回滚步骤 1/2/3/6/7"
      return 1
      ;;
  esac

  echo "✅ 步骤 $step 已从备份恢复"
}

delete_chain_references() {
  local table_cmd="$1"
  local table="$2"
  local chain="$3"
  local parent
  local spec

  for parent in INPUT FORWARD OUTPUT PREROUTING POSTROUTING; do
    while true; do
      if [ -n "$table" ]; then
        spec="$("$table_cmd" -t "$table" -S "$parent" 2>/dev/null | grep -- "-j $chain" | head -n 1 | sed "s/^-A $parent /-D $parent /" || true)"
      else
        spec="$("$table_cmd" -S "$parent" 2>/dev/null | grep -- "-j $chain" | head -n 1 | sed "s/^-A $parent /-D $parent /" || true)"
      fi
      [ -n "$spec" ] || break
      if [ -n "$table" ]; then
        # shellcheck disable=SC2086
        "$table_cmd" -t "$table" $spec >/dev/null 2>&1 || break
      else
        # shellcheck disable=SC2086
        "$table_cmd" $spec >/dev/null 2>&1 || break
      fi
    done
  done
}

delete_chain() {
  local table_cmd="$1"
  local table="$2"
  local chain="$3"

  delete_chain_references "$table_cmd" "$table" "$chain"
  if [ -n "$table" ]; then
    "$table_cmd" -t "$table" -F "$chain" >/dev/null 2>&1 || true
    "$table_cmd" -t "$table" -X "$chain" >/dev/null 2>&1 || true
  else
    "$table_cmd" -F "$chain" >/dev/null 2>&1 || true
    "$table_cmd" -X "$chain" >/dev/null 2>&1 || true
  fi
}

delete_ipset() {
  local set_name="$1"

  ipset flush "$set_name" >/dev/null 2>&1 || true
  ipset destroy "$set_name" >/dev/null 2>&1 || true
}

uninstall_cake() {
  systemctl disable --now set-cake.service >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/set-cake.service /usr/local/bin/set-cake.sh
  systemctl daemon-reload >/dev/null 2>&1 || true
  echo "✅ 已卸载 CAKE 配置"
}

uninstall_fail2ban_config() {
  systemctl disable --now f2b-ipset-restore.service >/dev/null 2>&1 || true
  delete_chain iptables "" F2B_IPSET_GUARD
  delete_ipset f2b-blacklist
  delete_ipset f2b-blacklist24
  delete_ipset f2b-blacklist16
  rm -f /usr/local/bin/f2b-ipset-ensure.sh
  rm -f /etc/systemd/system/f2b-ipset-restore.service
  rm -f /etc/fail2ban/action.d/ufw-ipset.conf
  rm -f /etc/fail2ban/action.d/ufw-ipset-persistent.conf
  rm -f /etc/fail2ban/jail.local
  rm -f /etc/fail2ban/filter.d/sshd-disconnect.conf
  rm -f /etc/fail2ban/filter.d/sshd-ddos.conf
  rm -f /etc/fail2ban/filter.d/sshd-aggressive.conf
  rm -f /etc/fail2ban/f2b-cloudflare-ipset-whitelist.enabled
  rm -f /etc/ipset/f2b-ipset.rules
  rm -rf /etc/ipset/f2b-counters
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl restart fail2ban >/dev/null 2>&1 || true
  echo "✅ 已卸载 Fail2Ban 的本项目配置，未删除 fail2ban/ufw/ipset 软件包"
}


uninstall_cloudflare_ssh() {
  if [ -x /usr/local/sbin/fwguard-nft ] && [ -x /usr/local/sbin/fwguard-firewall ]; then
    echo '[ERROR] 同时存在两个版本，请核对后单独执行所需版本的 uninstall。' >&2
    return 1
  elif [ -x /usr/local/sbin/fwguard-nft ]; then
    /usr/local/sbin/fwguard-nft uninstall
  elif [ -x /usr/local/sbin/fwguard-firewall ]; then
    /usr/local/sbin/fwguard-firewall uninstall
  else
    echo "[ERROR] Unified firewall script is not installed; use rollback step 6 to restore the previous snapshot."
    return 1
  fi
}

uninstall_menu() {
  local choice confirm

  echo
  echo "====== 卸载脚本配置菜单 ======"
  echo "说明：只删除本项目创建的配置、服务、辅助脚本和防火墙规则，不卸载依赖软件包。"
  echo "1) 卸载 CAKE 配置"
  echo "3) 卸载 Fail2Ban 本项目配置"
  echo "6) 卸载统一防火墙与 MSS 配置"
  echo "9) 卸载全部可卸载配置"
  echo "0) 返回"
  read -rp "请选择要卸载的项目: " choice

  case "$choice" in
    1) uninstall_cake ;;
    3) uninstall_fail2ban_config ;;
    6) uninstall_cloudflare_ssh ;;
    9)
      read -rp "确认卸载全部可卸载配置？这不会卸载依赖软件包。(y=确认 / n=取消) [默认: n]: " confirm
      case "${confirm:-n}" in
        [Yy])
          uninstall_cake
          uninstall_fail2ban_config
          uninstall_cloudflare_ssh
          ;;
        *)
          echo "已取消。"
          ;;
      esac
      ;;
    0) ;;
    *) echo "[WARN] 无效选择" ;;
  esac
}

rollback_menu() {
  echo
  echo "====== 撤销修改菜单 ======"
  echo "1) 撤销 SSH 安全配置"
  echo "2) 撤销 CAKE 配置"
  echo "3) 撤销 Fail2Ban 配置"
  echo "6) 撤销统一防火墙与 MSS 配置"
  echo "0) 返回"
  read -rp "请选择要撤销的步骤: " rb
  case "$rb" in
    1|2|3|6)
      restore_from_backup "$rb"
      ;;
    0)
      ;;
    *)
      echo "[WARN] 无效选择"
      ;;
  esac
}

migration_menu_interactive() { [ -t 0 ]; }

offer_nft_migration() {
  local entry="$1" port mode provinces choice marker
  local args=()
  echo '旧版规则仍由 iptables 管理。'
  if ! migration_menu_interactive; then
    echo '非交互模式不能迁移；未修改规则。' >&2
    return 1
  fi
  read -rp '1) 预览迁移到原生 nftables  0) 返回 [默认: 0]: ' choice || return 1
  [ "$choice" = 1 ] || return 0
  read -rp 'SSH 实际监听端口（必填）: ' port || return 1
  if [[ ! "$port" =~ ^[0-9]{1,5}$ ]] || (( 10#$port < 1 || 10#$port > 65535 )); then
    echo 'SSH 端口无效；没有修改规则。' >&2
    return 1
  fi
  read -rp '中国 SSH 白名单 [none/all/province，默认 none]: ' mode || return 1
  mode=${mode:-none}
  args=(--ssh-port "$port" --cn-mode "$mode")
  case "$mode" in
    none) echo 'none 只允许 Cloudflare 白名单来源新建 SSH。' ;;
    all) ;;
    province)
      read -rp '请输入省份名称、拼音或六位代码（空格分隔）: ' provinces || return 1
      [ -n "$provinces" ] || return 1
      args+=(--provinces "$provinces") ;;
    *) echo '白名单模式无效；没有修改规则。' >&2; return 1 ;;
  esac
  bash "$entry" migrate-nft "${args[@]}" || return 1
  read -rp '预览通过。确认有云控制台及白名单 SSH 入口，是否进入执行确认？[y/N]: ' choice || return 1
  [[ "$choice" == [Yy] ]] || { echo '已取消，未修改规则。'; return 0; }
  echo '迁移程序会再次要求输入 MIGRATE-NFT，且不会自动确认保留新规则。'
  bash "$entry" migrate-nft "${args[@]}" --execute || return 1
  marker=$(mktemp -d "$BACKUP_ROOT/step6_nft-migration.XXXXXXXX") || return 1
  printf '%s\n' nft > "$marker/firewall-backend" || return 1
  printf '%s\n' "$marker" > "$BACKUP_ROOT/step6_latest" || return 1
}

run_firewall() (
  set -e
  command=$1
  caller=${2:-automatic}
  bundle=$(mktemp -d)
  trap 'rm -rf -- "$bundle"' EXIT
  for part in firewall-backend.sh cloudflare-ssh.sh; do
    wget -q -O "$bundle/$part" "$REPO_RAW/$part" || return 1
  done
  backend=$(bash "$bundle/cloudflare-ssh.sh" --backend) || return 1
  echo "检测到防火墙后端：$backend"
  if [ "$command" = backend ]; then
    printf '%s\n' "$backend"
    return
  fi
  case "$backend" in
    nft) parts='cloudflare-ssh-nft.sh fwguard-nft.py' ;;
    iptables) parts='cloudflare-ssh-iptables.sh'; [ "$command" != check ] || parts="$parts ssh-whitelist-check-iptables.sh" ;;
  esac
  for part in $parts; do
    wget -q -O "$bundle/$part" "$REPO_RAW/$part" || return 1
  done
  if [ "$command" = apply ]; then
    if [ "$backend" = nft ]; then
      probe=0
      bash "$bundle/cloudflare-ssh-nft.sh" migration-status || probe=$?
      case "$probe" in
        0) ;;
        3)
          if [ "$caller" = menu ]; then
            offer_nft_migration "$bundle/cloudflare-ssh.sh"
            return $?
          fi
          echo '检测到旧版防火墙；“全部执行”不会迁移。请单独进入菜单 6 预览。' >&2
          return 1 ;;
        *) echo '无法检查旧规则状态；未应用防火墙。' >&2; return 1 ;;
      esac
    fi
    backup_step 6 || return 1
    printf '%s\n' "$backend" > "$(cat "$BACKUP_ROOT/step6_latest")/firewall-backend" || return 1
    bash "$bundle/cloudflare-ssh.sh" apply
  else
    wget -q -O "$bundle/ssh-whitelist-check.sh" "$REPO_RAW/ssh-whitelist-check.sh" || return 1
    bash "$bundle/ssh-whitelist-check.sh"
  fi
)

run_step() {
  local step="$1"
  local script="$2"

  backup_step "$step" || return 1
  echo
  echo ">>> 准备执行: $script"
  wget -q -O "$WORKDIR/$script" "$REPO_RAW/$script" || return 1
  chmod +x "$WORKDIR/$script" || return 1
  if [ "$script" = fail2ban.sh ]; then
    wget -q -O "$WORKDIR/firewall-backend.sh" "$REPO_RAW/firewall-backend.sh" || return 1
  fi
  "$WORKDIR/$script" || return $?
  echo ">>> $script 执行完成"
}

run_script_without_backup() {
  local script="$1"

  echo
  echo ">>> 准备执行: $script"
  wget -q -O "$WORKDIR/$script" "$REPO_RAW/$script"
  chmod +x "$WORKDIR/$script"
  "$WORKDIR/$script"
  echo ">>> $script 执行完成"
}

VERSION="1.0.34"

while true; do
  echo
  echo "=============================="
  echo "版本: $VERSION"
  echo " SSH Secure Toolkit"
  echo "=============================="
  echo "1) SSH 安全配置"
  echo "2) CAKE 队列配置"
  echo "3) Fail2Ban 防爆破（非常严格）"
  echo "4) XanMod Cloud 精简内核安装"
  echo "6) Cloudflare SSH 防火墙 + MTU/MSS（检测到旧版时可预览迁移）"
  echo "8) 检查当前 SSH 白名单 IP 段归属"
  echo "9) 全部执行"
  echo "10) 撤销修改（从最近备份恢复）"
  echo "11) 卸载脚本配置（保留依赖软件包）"
  echo "0) 退出"
  echo
  read -rp "请选择要执行的操作 [0-11]: " choice

  case "$choice" in
    1)
      run_step 1 "sshd-secure-setup.sh"
      ;;
    2)
      run_step 2 "cake.sh"
      ;;
    3)
      run_step 3 "fail2ban.sh" || echo "Fail2Ban 未完成；请查看上方信息。"
      ;;
    4)
      echo "[INFO] XanMod 安装不提供自动回滚，继续执行。"
      run_script_without_backup "xanmod.sh"
      ;;
    6|7)
      run_firewall apply menu || echo "防火墙未完成；请查看上方信息。"
      ;;
    8)
      run_firewall check || echo "检查未完成；请查看上方信息。"
      ;;
    9)
      run_step 1 "sshd-secure-setup.sh"
      run_step 2 "cake.sh"
      if fw_type=$(run_firewall backend | tail -n 1) && [ "$fw_type" = iptables ]; then
        run_step 3 "fail2ban.sh" || echo "Fail2Ban 未完成；继续其他项目。"
      else
        echo "跳过仅兼容 iptables-legacy 的 Fail2Ban 扩展；不会切换后端。"
      fi
      echo "[INFO] XanMod 安装不提供自动回滚，继续执行。"
      run_script_without_backup "xanmod.sh"
      run_firewall apply || echo "防火墙未完成；请查看上方信息。"
      ;;
    10)
      rollback_menu
      ;;
    11)
      uninstall_menu
      ;;
    0)
      echo "退出"
      exit 0
      ;;
    *)
      echo "[WARN] 无效选择，请重新输入"
      ;;
  esac
done
