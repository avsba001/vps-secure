#!/bin/bash
set -euo pipefail
repo=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/path" "$work/repo"
cp "$repo"/{firewall-backend.sh,cloudflare-ssh.sh,ssh-whitelist-check.sh} "$work/repo/"
for name in iptables nft systemctl update-alternatives; do
  cat >"$work/path/$name" <<'MOCK'
#!/bin/bash
case "${0##*/}" in
  iptables) [[ "$*" == -V && -n "${IPT:-}" ]] || exit 1; printf 'iptables v1.8.11 (%s)\n' "$IPT" ;;
  nft) [[ "$*" == 'list chains' ]] || exit 1; printf '%s\n' "${CHAINS:-}" ;;
  systemctl) [[ "$*" == 'is-active --quiet nftables.service' ]] || { printf 'unexpected write\n' >> "$TRACE"; exit 1; }; [[ ${ACTIVE:-0} == 1 ]] ;;
  update-alternatives) printf 'unexpected backend switch\n' >> "$TRACE"; exit 1 ;;
esac
MOCK
  chmod +x "$work/path/$name"
done
for target in cloudflare-ssh-nft.sh cloudflare-ssh-iptables.sh ssh-whitelist-check-iptables.sh; do
  cat >"$work/repo/$target" <<'MOCK'
#!/bin/bash
printf '%s:' "${0##*/}"
printf ' <%s>' "$@"
printf '\n'
MOCK
done
BASH_EXE=$(command -v bash)
export TRACE="$work/trace"
export PATH="$work/path:$PATH"
main="$work/repo/cloudflare-ssh.sh"
check="$work/repo/ssh-whitelist-check.sh"
input=$'table inet test {\n chain entry {\n type filter hook input priority filter; policy accept;\n }\n}'
[[ $(IPT=nf_tables "$BASH_EXE" "$main" --backend) == nft ]]
[[ $(IPT=legacy ACTIVE=1 "$BASH_EXE" "$main" --backend) == nft ]]
[[ $(IPT=legacy CHAINS="$input" "$BASH_EXE" "$main" --backend) == nft ]]
[[ $(IPT=legacy "$BASH_EXE" "$main" --backend) == iptables ]]
[[ $("$BASH_EXE" "$main" --backend) == nft ]]
[[ $(IPT=nf_tables "$BASH_EXE" "$main" apply --ssh-port 22) == 'cloudflare-ssh-nft.sh: <apply> <--ssh-port> <22>' ]]
[[ $(IPT=legacy "$BASH_EXE" "$main" refresh) == 'cloudflare-ssh-iptables.sh: <refresh>' ]]
[[ $(IPT=nf_tables "$BASH_EXE" "$check" --ip 192.0.2.1 -n 4) == 'cloudflare-ssh-nft.sh: <diagnose> <--ip> <192.0.2.1> <--sample-limit> <4>' ]]
[[ $(IPT=legacy "$BASH_EXE" "$check" -n 0) == 'ssh-whitelist-check-iptables.sh: <--sample-limit> <0>' ]]
if IPT=legacy "$BASH_EXE" "$check" --ip; then exit 1; fi
[[ ! -e "$TRACE" ]]
printf 'PASS: backend auto-detection, dispatch, check parameters and no system backend changes\n'
