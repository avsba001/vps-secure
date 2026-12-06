#!/bin/bash
# Shared, read-only dispatch. iptables-nft rules are not native nft rules.
fwguard_backend() {
  local version='' chains='' v6_version='' legacy=0 cmd saved
  command -v iptables >/dev/null 2>&1 && version=$(LC_ALL=C iptables -V 2>/dev/null)
  command -v ip6tables >/dev/null 2>&1 && v6_version=$(LC_ALL=C ip6tables -V 2>/dev/null)
  if [[ -n "$version" && -n "$v6_version" ]] &&
     { { [[ "$version" == *nf_tables* ]] && [[ "$v6_version" != *nf_tables* ]]; } ||
       { [[ "$version" != *nf_tables* ]] && [[ "$v6_version" == *nf_tables* ]]; }; }; then
    echo 'IPv4 与 IPv6 的 iptables 后端不同；未修改规则。' >&2
    return 1
  fi
  if command -v nft >/dev/null 2>&1; then
    chains=$(LC_ALL=C nft list chains 2>/dev/null) || chains=''
    # An existing native fwguard deployment keeps its own script, even with Docker present.
    if grep -Eq '^table inet fwguard_nft([[:space:]]|$)' <<< "$chains"; then
      printf '%s\n' nft
      return
    fi
  fi
  case "$version" in
    *nf_tables*)
      for cmd in iptables-nft-save ip6tables-nft-save; do
        if ! command -v "$cmd" >/dev/null 2>&1 || ! saved=$(LC_ALL=C "$cmd" 2>/dev/null); then
          echo "无法只读检查 $cmd；请以 root 运行并检查 iptables 安装。未修改规则。" >&2
          return 1
        fi
        if grep -Eq '^(-A[[:space:]]|:[^[:space:]]+[[:space:]]+(DROP|REJECT)([[:space:]]|$))' <<< "$saved"; then
          printf '%s\n' iptables
          return
        fi
      done
      # Without an nft executable use the current iptables front end as before.
      if ! command -v nft >/dev/null 2>&1; then
        printf '%s\n' iptables
        return
      fi
      ;;
    *legacy*|iptables\ v1.[0-7].*) legacy=1 ;;
  esac
  if grep -Eq '^table inet firewalld([[:space:]]|$)' <<< "$chains"; then
    printf '%s\n' firewalld
  elif command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet nftables.service 2>/dev/null; then
    printf '%s\n' nft
  elif awk '/^table (inet|ip|ip6) /{ip=1; next} /^table /{ip=0} ip && /hook input([[:space:]]|;)/{found=1} END{exit !found}' <<< "$chains"; then
    printf '%s\n' nft
  elif (( legacy )); then
    printf '%s\n' iptables
  elif command -v nft >/dev/null 2>&1 && { [[ -z "$version" ]] || [[ "$version" == *nf_tables* ]]; }; then
    printf '%s\n' nft
  else
    echo '无法识别防火墙后端：请安装 nftables 或核对当前 iptables 后端。未修改系统。' >&2
    return 1
  fi
}
