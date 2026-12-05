#!/bin/bash
set -euo pipefail
source "$(dirname "$0")/../firewall-backend.sh"
iptables() { echo "iptables v1.8.11 ($v4)"; }
ip6tables() { echo "ip6tables v1.8.11 ($v6)"; }
nft() { printf '%s\n' "$mock_chains"; }
systemctl() { [[ "$active" = yes ]]; }
iptables-nft-save() { printf '%s\n' "$rules4"; }
ip6tables-nft-save() { printf '%s\n' "$rules6"; }
expect() { [[ $(fwguard_backend) = "$1" ]]; }
v4=legacy v6=legacy mock_chains='' active=no rules4='' rules6=''
expect iptables
v4=nf_tables v6=nf_tables
expect nft
rules4=':INPUT ACCEPT [0:0]'
expect nft
rules6=':FORWARD DROP [0:0]'
expect iptables
rules6='' rules4='-A FORWARD -j DOCKER-FORWARD'
mock_chains=$'table ip remnanode {\n type filter hook input priority filter - 10; policy accept;\n}'
expect iptables
active=yes
expect iptables
mock_chains='table inet fwguard_nft {'
expect nft
mock_chains='' rules4=''
expect nft
v6=legacy
if fwguard_backend; then exit 1; fi
v6=nf_tables
iptables-nft-save() { return 1; }
if fwguard_backend; then exit 1; fi
echo 'backend dispatch: OK'
