#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
extract() { sed -n '/^ensure_deps() {/,/^}/p' "$1"; }
for file in cake.sh fail2ban.sh ssh-whitelist-check.sh sshd-secure-setup.sh xanmod.sh; do
  diff -u <(extract vps-secure.sh) <(extract "$file")
done
# Exercise the root path without privilege. Only mocked commands are visible.
source <(extract cake.sh | sed 's/EUID != 0/0/')
source <(sed -n '/^apt_install_missing() {/,/^}/p' cloudflare-ssh.sh)
calls=()
apt-get() {
  calls+=("$*")
  [[ $1 != "$fail" ]] || return 1
  if [[ $1 == install && $fail != verify ]]; then
    fake_tc() { :; }
    fake_ip() { :; }
  fi
}
dpkg-query() { echo 'install ok installed'; }
PATH=/nonexistent
ensure_deps echo @ca-certificates
[[ ${#calls[@]} == 0 ]]
for fail in update install verify ''; do
  calls=()
  if ensure_deps fake_tc:iproute2 fake_ip:iproute2; then
    [[ -z $fail ]]
  else
    [[ -n $fail ]]
  fi
  [[ ${calls[0]} == update ]]
  if [[ $fail == update ]]; then
    [[ ${#calls[@]} == 1 ]]
  else
    [[ ${calls[1]} == 'install -y --no-remove iproute2' ]]
  fi
done
ensure_deps fake_ip:iproute2
[[ ${#calls[@]} == 2 ]]
DRY_RUN=1
run() { echo "$*"; }
plan=$(apt_install_missing)
[[ $plan == *findutils* && $plan == *iputils-ping* && $plan != *iptables-persistent* ]]
echo 'dependency tests: OK'
