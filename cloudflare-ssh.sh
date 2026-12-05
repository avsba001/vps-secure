#!/bin/bash
set -euo pipefail
base=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
[[ -r "$base/firewall-backend.sh" ]] || { echo '请下载完整仓库后再运行：缺少 firewall-backend.sh。' >&2; exit 1; }
source "$base/firewall-backend.sh"
case "${1:-}" in
  -h|--help|help|'')
    echo '用法：sudo bash cloudflare-ssh.sh --backend | apply | migrate-nft | diagnose | confirm | rollback | refresh | repair | uninstall'
    echo '旧 iptables 迁移：migrate-nft 默认只预览；加 --execute 并在终端确认后才迁移。'
    echo '自动使用当前后端：nftables → 原生 nft；iptables-legacy → iptables。不切换系统后端。'
    echo 'nft 专用参数：bash cloudflare-ssh-nft.sh apply --help'
    exit 0 ;;
  --backend) fwguard_backend; exit $? ;;
  migrate-nft)
    exec bash "$base/cloudflare-ssh-nft.sh" "$@" ;;
esac
backend=$(fwguard_backend)
echo "当前防火墙后端：$backend" >&2
case "$backend" in
  nft) target=cloudflare-ssh-nft.sh ;;
  iptables) target=cloudflare-ssh-iptables.sh ;;
esac
[[ -r "$base/$target" ]] || { echo "请下载完整仓库：缺少 $target。未修改系统。" >&2; exit 1; }
exec bash "$base/$target" "$@"
