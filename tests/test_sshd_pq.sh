#!/usr/bin/env bash
set -eu
source "$(dirname -- "${BASH_SOURCE[0]}")/../sshd-secure-setup.sh"

mock_sshd () {
  local name list category v=$version
  case "$1" in
    -V) if [[ $v == 9.2p1 ]]; then return 1; fi; printf 'OpenSSH_%s mock\n' "$v" >&2; return 0 ;;
    '-?') printf 'OpenSSH_%s mock\n' "$v" >&2; return 1 ;;
    -G) if [[ $v == 9.2p1 ]]; then return 1; fi ;;
    -T) ;;
    *) return 99 ;;
  esac
  if [[ $mode == bad-query ]]; then echo 'missing /run/sshd' >&2; return 255; fi
  if (($# == 3)) && [[ $3 == /dev/null ]]; then return 0; fi
  if (($# == 3)); then
    for category in "${CATEGORIES[@]}"; do
      list=${BASE[$category]}
      if [[ $category == KexAlgorithms && $mode == classical ]]; then list=curve25519-sha256; fi
      if [[ $category == KexAlgorithms && $mode == already-enabled ]]; then list="mlkem768x25519-sha256,$list"; fi
      if [[ $category == HostKeyAlgorithms && $mode == host-without-key ]]; then list="$HYBRID_SIG,$list"; fi
      printf '%s %s\n' "${category,,}" "$list"
    done
    if [[ $mode != host-without-key ]]; then printf 'hostkey %s\n' "$ED_HOST_KEY"; fi
    return 0
  fi
  [[ $# == 5 && $4 == -o ]] || return 99
  name=${5%%=*}
  list=${5#*=}
  case "$list" in
    *mlkem*)
      if [[ $mode == inconclusive ]]; then return 99; fi
      if [[ $v == 9.2p1 || $v == 9.3p1 || $mode == no-new ]]; then echo 'Bad SSH2 KexAlgorithms spec' >&2; return 255; fi ;;
    *ssh-mldsa44-ed25519*)
      if [[ $v != 10.6p2 ]]; then echo 'Bad key types error' >&2; return 255; fi ;;
  esac
  if [[ $list == "$SNTRUP_STANDARD" && ( $v == 9.2p1 || $v == 9.3p1 ) ]]; then
    echo 'Bad SSH2 KexAlgorithms spec' >&2; return 255
  fi
  printf '%s %s\n' "${name,,}" "$list"
}

find_sshd () { SSHD=mock_sshd; }
check_apt_upgrade () { echo '模拟 APT 检查'; return 1; }

run_case () {
  local name=$1 version=$2 mode=$3 want_status=$4 text=$5 absent=${6:-} output status=0
  output=$(main --check-pq 2>&1) || status=$?
  [[ $status == "$want_status" && $output == *"$text"* && ( -z $absent || $output != *"$absent"* ) ]] || {
    printf 'FAIL %s: status=%s\n%s\n' "$name" "$status" "$output" >&2; exit 1;
  }
  printf 'PASS %s\n' "$name"
}

run_case baseline-fallback 9.2p1 baseline 0 '当前 sshd 版本：OpenSSH_9.2p1' '9.2 后新增的'
run_case newer-with-no-new 9.3p1 baseline 0 '9.2 基线后量子算法：支持' '9.2 后新增的'
run_case version-9.9 9.9p2 baseline 0 '新增的 mlkem768x25519-sha256' '新增的 ssh-mldsa44-ed25519'
run_case version-10.6 10.6p2 baseline 0 '用户登录签名：本机支持 9.2 后新增的 ssh-mldsa44-ed25519'
run_case vendor-rejects 10.6p2 no-new 0 '本机未接受 mlkem768x25519-sha256'
run_case config-classical 10.6p2 classical 1 '密钥交换：当前配置允许 curve25519-sha256'
run_case host-without-private-key 10.6p2 host-without-key 0 '未确认有可用的混合主机密钥'
run_case query-failure 9.2p1 bad-query 2 'sshd 基线检查失败'
run_case probe-failure 9.9p2 inconclusive 2 '无法确认 KexAlgorithms 的算法 mlkem'

plan_case () (
  local name=$1 version=$2 mode=$3 answers=$4 kex=$5 host=$6 user=$7
  find_sshd
  report_capabilities >/dev/null
  remember_config
  prepare_algorithms <<< "$answers" >/dev/null
  [[ ${SELECTED[KexAlgorithms]} == "$kex" && ${SELECTED[HostKeyAlgorithms]} == "$host" &&
     ${SELECTED[PubkeyAcceptedAlgorithms]} == "$user" && ${SELECTED[Ciphers]} == "${BASE[Ciphers]}" &&
     ${SELECTED[MACs]} == "${BASE[MACs]}" ]] || { declare -p SELECTED >&2; exit 1; }
  printf 'PASS %s\n' "$name"
)

kex_with_new="mlkem768x25519-sha256,$SNTRUP_STANDARD,${BASE[KexAlgorithms]}"
kex_already="mlkem768x25519-sha256,${BASE[KexAlgorithms]}"
sig_with_new="$HYBRID_SIG,ssh-ed25519"
plan_case keep-baseline 9.2p1 baseline '' "${BASE[KexAlgorithms]}" ssh-ed25519 ssh-ed25519
plan_case decline-all 10.6p2 baseline $'\n\n\n' "${BASE[KexAlgorithms]}" ssh-ed25519 ssh-ed25519
plan_case accept-all 10.6p2 baseline $'y\ny\ny' "$kex_with_new" "$sig_with_new" "$sig_with_new"
plan_case kex-only 10.6p2 baseline $'y\nn\nn' "$kex_with_new" ssh-ed25519 ssh-ed25519
plan_case host-only 10.6p2 baseline $'n\ny\nn' "${BASE[KexAlgorithms]}" "$sig_with_new" ssh-ed25519
plan_case user-only 10.6p2 baseline $'n\nn\ny' "${BASE[KexAlgorithms]}" ssh-ed25519 "$sig_with_new"
plan_case keep-existing-mlkem 10.6p2 already-enabled $'n\nn' "$kex_already" ssh-ed25519 ssh-ed25519
plan_case host-missing-file-needs-confirmation 10.6p2 host-without-key $'n\nn\ny' "${BASE[KexAlgorithms]}" ssh-ed25519 "$sig_with_new"
