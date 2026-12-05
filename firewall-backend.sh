#!/bin/bash
# Shared read-only detection for the firewall entry points and the toolkit menu.
fwguard_backend() {
  local version='' chains='' legacy=0
  if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet nftables.service 2>/dev/null; then
    printf '%s\n' nft
    return
  fi
  if command -v nft >/dev/null 2>&1 && chains=$(LC_ALL=C nft list chains 2>/dev/null); then
    if awk '/^table (inet|ip|ip6) /{ip=1; next} /^table /{ip=0} ip && /hook input([[:space:]]|;)/{found=1} END{exit !found}' <<< "$chains"; then
      printf '%s\n' nft
      return
    fi
  fi
  if command -v iptables >/dev/null 2>&1; then
    version=$(LC_ALL=C iptables -V 2>/dev/null) || version=''
    case "$version" in
      *nf_tables*) printf '%s\n' nft; return ;;
      *legacy*|iptables\ v1.[0-7].*) legacy=1 ;;
    esac
  fi
  if (( legacy )); then
    printf '%s\n' iptables
  elif command -v nft >/dev/null 2>&1 && [[ -z "$version" ]]; then
    printf '%s\n' nft
  else
    printf '%s\n' '无法识别防火墙后端：请安装 nftables 或核对当前 iptables 后端。未修改系统。' >&2
    return 1
  fi
}

