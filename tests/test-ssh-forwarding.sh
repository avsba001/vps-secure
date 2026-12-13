#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source ./sshd-secure-setup.sh

collect_tcp_forwarding <<< '' >/dev/null
[[ $ALLOW_TCP_FORWARD == no && -z $PERMIT_OPEN ]]
collect_tcp_forwarding <<< $'local\n' >/dev/null
[[ $PERMIT_OPEN == '127.0.0.1:*' && $GATEWAY_PORTS == no ]]
collect_tcp_forwarding <<< $'2\n192.0.2.1/24\n127.0.0.1,192.0.2.0/31，::1,192.0.2.1' >/dev/null 2>&1
[[ $PERMIT_OPEN == '127.0.0.1:* 192.0.2.0:* 192.0.2.1:* [::1]:*' ]]
[[ $(expand_forward_targets '2001:db8::/127') == '[2001:db8::]:* [2001:db8::1]:*' ]]
for invalid in '0.0.0.0/0' '::/0' 'any' '*' '10.0.0.0/22,127.0.0.1' '127.0.0.1, ' '10.0.0.1/24' '127.0.0.1:22' '::1%eth0' 'a;id'; do
  if expand_forward_targets "$invalid" >/dev/null 2>&1; then echo "Accepted $invalid" >&2; exit 1; fi
done
if collect_tcp_forwarding <<< 'local' >/dev/null 2>&1; then exit 1; fi
collect_tcp_forwarding <<< $'yes\nyes' >/dev/null
[[ $ALLOW_TCP_FORWARD == yes && $GATEWAY_PORTS == clientspecified && -z $PERMIT_OPEN ]]

# Check generated files with OpenSSH without replacing the system configuration.
find_sshd
SSHD_QUERY_FLAG=-G
if ! "$SSHD" -G -f /dev/null >/dev/null 2>&1; then
  echo 'Skipping effective configuration checks (requires sshd -G).'
  exit 0
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
INCLUDE_LINE=
SSH_PORT=22222 PERMIT_ROOT=prohibit-password USER_PASS=no MAX_TRIES=3 KEEPALIVE=yes
GSSAPI=no X11=no COMPRESS=no ED_EFFECTIVE_KEY="$work/host" CHOSEN_HYBRID_KEY=
for category in "${CATEGORIES[@]}"; do SELECTED[$category]=${BASE[$category]}; done
for choice in no $'3\nno' $'local\n' $'local\n127.0.0.1,192.0.2.0/24,::1' $'local\n10.0.0.0/22'; do
  collect_tcp_forwarding <<< "$choice" >/dev/null
  write_config_candidate "$work/config"
  verify_candidate "$work/config"
  if [[ $ALLOW_TCP_FORWARD != local ]]; then
    [[ ${CURRENT[permitopen]} == any ]]
  fi
done
echo 'PermitOpen any' > "$work/override"
INCLUDE_LINE="Include $work/override"
write_config_candidate "$work/config"
if verify_candidate "$work/config" 2>/dev/null; then echo 'Missed PermitOpen override' >&2; exit 1; fi
echo 'SSH forwarding checks passed.'
