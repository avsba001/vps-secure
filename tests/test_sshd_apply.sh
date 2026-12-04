#!/usr/bin/env bash
set -eu
source "$(dirname -- "${BASH_SOURCE[0]}")/../sshd-secure-setup.sh"
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT

mock_sshd () {
  local line keyword
  case "$1" in
    -G)
      if [[ $3 == /dev/null ]]; then return 1; fi
      while IFS= read -r line; do
        case "$line" in
          HostKey\ *|KexAlgorithms\ *|Ciphers\ *|MACs\ *|HostKeyAlgorithms\ *|PubkeyAcceptedAlgorithms\ *)
            if [[ $mode == override && $line == KexAlgorithms\ * ]]; then line='KexAlgorithms curve25519-sha256'; fi
            keyword=${line%% *}
            printf '%s %s\n' "${keyword,,}" "${line#* }"
            ;;
        esac
      done < "$3"
      ;;
    -t)
      printf 'validate\n' >> "$calls"
      [[ $mode != invalid ]]
      ;;
    *) return 99 ;;
  esac
}

ssh-keygen () {
  case "$1" in
    -y) printf '%s fake-public-data\n' "$(<"$5")" ;;
    -lf) echo '256 SHA256:test-fingerprint (TEST)' ;;
    -q)
      [[ $2 == -t && $4 == -f && $6 == -N && -z $7 ]] || return 99
      printf 'keygen %s\n' "$3" >> "$calls"
      printf 'ssh-%s' "$3" > "$5"
      ;;
    *) return 99 ;;
  esac
}

systemctl () {
  [[ $1 == restart ]] || return 99
  printf 'restart %s\n' "$2" >> "$calls"
  if [[ $mode == restart-fail && $(<"$SSHD_CONFIG") != 'original' ]]; then return 1; fi
}

apply_case () (
  local mode=$1 allow_hybrid=$2 want=$3 output status=0 key want_log calls
  mkdir -- "$root/$mode"
  calls="$root/$mode/calls"
  : > "$calls"
  SSHD=mock_sshd
  SSHD_QUERY_FLAG=-G
  SSHD_CONFIG="$root/$mode/sshd_config"
  ED_EFFECTIVE_KEY="$root/$mode/ed25519"
  key="$root/$mode/mldsa"
  printf 'original\n' > "$SSHD_CONFIG"
  printf 'ssh-ed25519' > "$ED_EFFECTIVE_KEY"
  CHOSEN_HYBRID_KEY=
  if [[ $allow_hybrid == y ]]; then CHOSEN_HYBRID_KEY=$key; fi
  if [[ $mode == key-collision ]]; then printf 'ssh-rsa' > "$key"; fi
  SSH_PORT=22222 PERMIT_ROOT=prohibit-password USER_PASS=no KEEPALIVE=yes MAX_TRIES=3
  ALLOW_TCP_FORWARD=no GATEWAY_PORTS=no X11=no COMPRESS=no GSSAPI=no
  for category in "${CATEGORIES[@]}"; do SELECTED[$category]=${BASE[$category]}; done
  if [[ $allow_hybrid == y ]]; then SELECTED[HostKeyAlgorithms]="$HYBRID_SIG,ssh-ed25519"; fi
  output=$(apply_hardening 2>&1) || status=$?
  if [[ $status != "$want" ]]; then printf 'FAIL %s: status=%s\n%s\n' "$mode" "$status" "$output" >&2; exit 1; fi
  case "$mode" in
    baseline)
      [[ ! -e $key && $(<"$calls") == $'validate\nrestart ssh' ]]
      grep -Fxq 'hostkeyalgorithms ssh-ed25519' < <(tr '[:upper:]' '[:lower:]' < "$SSHD_CONFIG")
      ;;
    approved)
      [[ $(<"$key") == "$HYBRID_SIG" && $output == *'SHA256:test-fingerprint'* ]]
      [[ $(<"$calls") == $'keygen mldsa44-ed25519\nvalidate\nrestart ssh' ]]
      grep -Fxq "HostKey $key" "$SSHD_CONFIG"
      ;;
    override)
      [[ ! -e $key && ! -s $calls && $(<"$SSHD_CONFIG") == original && $output == *'前置 Include'* ]]
      ;;
    invalid)
      [[ $(<"$calls") == validate && $(<"$SSHD_CONFIG") == original ]]
      ;;
    key-collision)
      [[ $(<"$key") == ssh-rsa && ! -s $calls && $(<"$SSHD_CONFIG") == original ]]
      ;;
    restart-fail)
      [[ $(<"$SSHD_CONFIG") == original && $output == *'正在恢复原配置'* ]]
      [[ $(<"$calls") == $'validate\nrestart ssh\nrestart sshd\nrestart ssh' ]]
      ;;
  esac
  printf 'PASS apply-%s\n' "$mode"
)

apply_case baseline n 0
apply_case approved y 0
apply_case override y 1
apply_case invalid n 1
apply_case key-collision y 1
apply_case restart-fail n 1
