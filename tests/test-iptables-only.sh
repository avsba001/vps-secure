#!/bin/bash
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sed -n '/^main() {/,/^main "\$@"/{ /^main "\$@"/!p; }' "$repo/cloudflare-ssh.sh" > "$work/main"
source "$work/main"
iptables() { printf 'iptables v1.8.11 (%s)\n' "$backend4"; }
ip6tables() { printf 'ip6tables v1.8.11 (%s)\n' "$backend6"; }
systemctl() { [[ "$native_active" = yes ]]; }
nft() { printf '%s\n' "$native_tables"; }
apply_rules() { echo apply; }
usage() { echo help; }
backend4=nf_tables backend6=nf_tables native_active=no native_tables='table ip filter'
[[ $(main apply) == apply ]]
backend4=legacy backend6=legacy native_tables=''
[[ $(main apply) == apply ]]
native_active=yes
if (main apply); then exit 1; fi
native_active=no native_tables='table inet fwguard_nft'
if (main apply); then exit 1; fi
native_tables='' backend6=nf_tables
if (main apply); then exit 1; fi
[[ $(main --help) == help ]]
! grep -q 'OnUnitActiveSec=60sec' "$repo/cloudflare-ssh.sh"
! grep -q 'cloudflare-ssh-firewalld.sh\|cloudflare-ssh-nft.sh' "$repo/vps-secure.sh"
grep -Fq 'LOCAL_VERSION="1.0.37"' "$repo/vps-secure.sh"
grep -Fxq '1.0.37' "$repo/VERSION"
echo 'iptables-only guard tests: OK'
