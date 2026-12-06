#!/bin/bash
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sed -n '/^fetch_firewall_part()/,/^run_step()/{ /^run_step()/!p; }' "$repo/vps-secure.sh" > "$work/functions"
source "$work/functions"
BACKUP_ROOT="$work"
REPO_RAW=https://example.invalid
export TRACE="$work/trace" BACKEND=nft
backup_step() { echo backup >> "$TRACE"; mkdir -p "$BACKUP_ROOT/normal"; echo "$BACKUP_ROOT/normal" > "$BACKUP_ROOT/step6_latest"; }
wget() {
  case "${4##*/}" in
    cloudflare-ssh.sh)
      cat > "$3" <<'SH'
case "$1" in
  --backend) echo "$BACKEND" ;;
  apply) [[ -f "${0%/*}/cloudflare-ssh-$BACKEND.sh" ]] || exit 1; echo "apply $BACKEND" >> "$TRACE" ;;
  *) exit 1 ;;
esac
SH
      ;;
    cloudflare-ssh-firewalld.sh) printf 'echo "firewalld $*" >> "$TRACE"\n' > "$3" ;;
    ssh-whitelist-check.sh) echo 'echo "check $BACKEND" >> "$TRACE"' > "$3" ;;
    *) touch "$3" ;;
  esac
}
for BACKEND in nft firewalld; do
  : > "$TRACE"
  if run_firewall apply; then exit 1; fi
  [[ ! -s "$TRACE" ]]
  run_firewall check
  grep -Fx "firewalld diagnose" "$TRACE"
done
for BACKEND in iptables; do
  : > "$TRACE"
  run_firewall apply
  [[ $(cat "$TRACE") == $'backup\n'"apply $BACKEND" ]]
  [[ $(cat "$(cat "$BACKUP_ROOT/step6_latest")/firewall-backend") == "$BACKEND" ]]
  run_firewall check
  grep -Fx "check $BACKEND" "$TRACE"
done
! grep -Eq 'OnUnitActiveSec=60sec|systemctl enable --now fwguard-firewall-repair.timer' "$repo/cloudflare-ssh-iptables.sh"
echo 'menu dispatch: OK'
