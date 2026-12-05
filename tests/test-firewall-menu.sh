#!/bin/bash
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# Import the firewall menu functions without running the root-only toolkit.
sed -n '/^migration_menu_interactive()/,/^run_step()/{ /^run_step()/!p; }' "$repo/vps-secure.sh" > "$work/functions"
source "$work/functions"
BACKUP_ROOT="$work"
REPO_RAW=https://example.invalid
export TRACE="$work/trace" PROBE=3 PREVIEW=0 BACKEND=nft
migration_menu_interactive() { return 0; }
backup_step() { echo backup >> "$TRACE"; mkdir -p "$BACKUP_ROOT/normal"; echo "$BACKUP_ROOT/normal" > "$BACKUP_ROOT/step6_latest"; }
wget() {
  case "${4##*/}" in
    cloudflare-ssh.sh)
      cat > "$3" <<'SH'
case "$1" in
  --backend) echo "$BACKEND" ;;
  migrate-nft)
    printf 'migrate %s\n' "$*" >> "$TRACE"
    if [[ "$*" != *--execute ]]; then exit "$PREVIEW"; fi ;;
  apply) echo apply >> "$TRACE" ;;
esac
SH
      ;;
    cloudflare-ssh-nft.sh) printf 'test "$1" = migration-status && exit "$PROBE"\n' > "$3" ;;
    *) touch "$3" ;;
  esac
}
reset() { : > "$TRACE"; PROBE=3; PREVIEW=0; BACKEND=nft; }
reset
run_firewall apply menu <<< '0'
[[ ! -s "$TRACE" ]]
reset
run_firewall apply menu <<< $'1\n22\nnone\nn'
[[ $(cat "$TRACE") == 'migrate migrate-nft --ssh-port 22 --cn-mode none' ]]
reset
PREVIEW=1
if run_firewall apply menu <<< $'1\n22\nall\ny'; then exit 1; fi
[[ $(cat "$TRACE") == 'migrate migrate-nft --ssh-port 22 --cn-mode all' ]]
reset
run_firewall apply menu <<< $'1\n22\nprovince\n北京 广东\ny'
grep -Fx 'migrate migrate-nft --ssh-port 22 --cn-mode province --provinces 北京 广东 --execute' "$TRACE"
[[ $(cat "$(cat "$BACKUP_ROOT/step6_latest")/firewall-backend") == nft ]]
reset
if run_firewall apply automatic <<< $'1\n22\nnone\ny'; then exit 1; fi
[[ ! -s "$TRACE" ]]
reset
PROBE=1
if run_firewall apply menu <<< '0'; then exit 1; fi
[[ ! -s "$TRACE" ]]
reset
PROBE=0
run_firewall apply menu
[[ $(cat "$TRACE") == $'backup\napply' ]]
reset
BACKEND=iptables
run_firewall apply menu
[[ $(cat "$TRACE") == $'backup\napply' ]]
echo 'PASS: menu preview, cancel, failed preview, explicit execute, and no migration from All'
