#!/usr/bin/env bash
set -eu
source "$(dirname -- "${BASH_SOURCE[0]}")/../sshd-secure-setup.sh"
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT

mock_sshd () { [[ $1 == -t && $mode != invalid-config ]]; }
SSHD=mock_sshd
apt_sshd_managed () { [[ $mode != unmanaged ]]; }
apt-cache () {
  [[ $* == 'policy openssh-server' ]] || return 99
  printf 'policy\n' >> "$calls"
  printf 'Installed: 1:9.2p1-1\n'
  if [[ $mode == none ]]; then echo 'Candidate: 1:9.2p1-1'; else echo 'Candidate: 1:10.6p2-1'; fi
}
dpkg () { [[ $* == '--compare-versions 1:10.6p2-1 gt 1:9.2p1-1' ]]; }
apt-get () {
  local kind=install
  if [[ $1 == -s ]]; then kind=simulate; shift; fi
  [[ $* == '--only-upgrade --no-remove install openssh-server=1:10.6p2-1' ]] || return 99
  printf '%s\n' "$kind" >> "$calls"
  if [[ $kind == simulate ]]; then
    if [[ $mode == held ]]; then echo 'Held'; return 100; fi
    echo 'Inst openssh-server [1:9.2p1-1] (1:10.6p2-1)'
    if [[ $mode == removes ]]; then echo 'Remv another-package'; fi
  else
    [[ $mode != broken ]] || return 100
  fi
}

run_case () {
  local mode=$1 answer=$2 expected_status=$3 expected_calls=$4 expected_output=$5 calls status=0 output
  calls="$root/$mode-$RANDOM.log"
  : > "$calls"
  output=$(offer_apt_upgrade <<< "$answer" 2>&1) || status=$?
  [[ $status == "$expected_status" && $(<"$calls") == "$expected_calls" && $output == *"$expected_output"* ]] || {
    printf 'FAIL %s: status=%s\n%s\n' "$mode" "$status" "$output" >&2; exit 1;
  }
  printf 'PASS %s\n' "$mode"
}

plan=$'policy\nsimulate'
install=$'policy\nsimulate\ninstall'
run_case unmanaged y 1 '' '跳过自动升级'
run_case none y 1 policy '未发现可用'
run_case held y 1 "$plan" '模拟未确认'
run_case removes y 1 "$plan" '模拟未确认'
run_case decline n 1 "$plan" '已跳过'
run_case invalid-config y 1 "$plan" '现有 SSH 配置校验失败'
run_case approved y 0 "$install" '重新检测'
run_case broken y 2 "$install" '升级未完成'

# Exercise the workflow end-to-end with no real package, key, or service actions.
for choice in accept decline; do
  (
    find_sshd () { :; }
    report_capabilities () {
      if [[ -e $root/upgraded ]]; then
        echo 'reprobed 10.6'
        CANDIDATES=([KexAlgorithms]=mlkem768x25519-sha256)
      else
        echo 'detected 9.2'
        CANDIDATES=()
      fi
    }
    remember_config () { echo 'remembered before upgrade'; }
    offer_apt_upgrade () {
      if [[ $choice == accept ]]; then : > "$root/upgraded"; else return 1; fi
    }
    prepare_algorithms () { printf 'planned %s\n' "${CANDIDATES[KexAlgorithms]:-baseline}"; }
    collect_hardening_settings () { SSH_PORT=22222; PERMIT_ROOT=prohibit-password; }
    confirm_yes () { return 1; }
    apply_hardening () { echo 'unexpected apply'; return 99; }
    # Call the post-probe interactive routine directly so tests do not require root.
    result=$(run_interactive)
    [[ $result == *'remembered before upgrade'* && $result == *'已取消写入'* && $result != *'unexpected apply'* ]]
    if [[ $choice == accept ]]; then
      [[ $result == *'reprobed 10.6'* && $result == *'planned mlkem768x25519-sha256'* ]]
      rm -f -- "$root/upgraded"
    else
      [[ $result != *'reprobed 10.6'* && $result == *'planned baseline'* ]]
    fi
    printf 'PASS workflow-%s\n' "$choice"
  )
done
