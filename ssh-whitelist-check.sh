#!/bin/bash
set -euo pipefail
base=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
[[ -r "$base/firewall-backend.sh" ]] || { echo '请下载完整仓库后再运行：缺少 firewall-backend.sh。' >&2; exit 1; }
source "$base/firewall-backend.sh"
args=()
while (( $# > 0 )); do
  case "$1" in
    -h|--help|help) echo '用法：bash ssh-whitelist-check.sh [--ip IP] [-n|--sample-limit 数量]'; exit 0 ;;
    --ip|-n|--sample-limit)
      [[ $# -ge 2 && -n "$2" && "$2" != -* ]] || { echo "$1 缺少参数" >&2; exit 2; }
      if [[ "$1" == -n || "$1" == --sample-limit ]]; then
        [[ "$2" =~ ^[0-9]{1,4}$ ]] || { echo '样例数量必须为 0–9999' >&2; exit 2; }
        args+=(--sample-limit "$2")
      else
        args+=(--ip "$2")
      fi
      shift 2 ;;
    *) echo "未知参数：$1" >&2; exit 2 ;;
  esac
done
backend=$(fwguard_backend)
echo "当前防火墙后端：$backend（仅检查）" >&2
if [[ "$backend" == nft || "$backend" == firewalld ]]; then
  exec bash "$base/cloudflare-ssh-firewalld.sh" diagnose "${args[@]}"
fi
exec bash "$base/ssh-whitelist-check-iptables.sh" "${args[@]}"
