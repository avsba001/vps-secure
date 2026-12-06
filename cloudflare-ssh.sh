#!/bin/bash
set -euo pipefail
base=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
[[ -r "$base/firewall-backend.sh" ]] || { echo '请下载完整仓库后再运行：缺少 firewall-backend.sh。' >&2; exit 1; }
source "$base/firewall-backend.sh"
case "${1:-}" in
  -h|--help|help|'')
    echo '用法：bash cloudflare-ssh.sh --backend | apply | diagnose | confirm | rollback | refresh | repair | uninstall'
    echo '自动使用当前后端：干净环境、firewalld 或旧原生 fwguard → firewalld；iptables-legacy / 现有 iptables-nft → iptables。不切换系统后端。'
    echo 'firewalld 参数：bash cloudflare-ssh-firewalld.sh apply --help（默认仅预览）'
    exit 0 ;;
  --backend) fwguard_backend; exit $? ;;
  migrate-nft|migration-status) echo "此版本不提供跨后端迁移；未修改规则。" >&2; exit 2 ;;
esac
backend=$(fwguard_backend)
echo "当前防火墙后端：$backend" >&2
case "$backend" in
  nft|firewalld) target=cloudflare-ssh-firewalld.sh ;;
  iptables) target=cloudflare-ssh-iptables.sh ;;
esac
[[ -r "$base/$target" ]] || { echo "请下载完整仓库：缺少 $target。未修改系统。" >&2; exit 1; }
exec bash "$base/$target" "$@"
