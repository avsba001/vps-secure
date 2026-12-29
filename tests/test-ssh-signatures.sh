#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source ./sshd-secure-setup.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
find_sshd
SSHD_QUERY_FLAG=-G
BASELINE_OK=1 ED_EFFECTIVE_KEY="$work/ed"
INCLUDE_LINE= SSH_PORT=22222 PERMIT_ROOT=prohibit-password USER_PASS=no
MAX_TRIES=3 KEEPALIVE=yes GSSAPI=no X11=no COMPRESS=no
ALLOW_TCP_FORWARD=no GATEWAY_PORTS=no
for category in "${CATEGORIES[@]}"; do BEFORE[$category]=${BASE[$category]}; done
host=HostKeyAlgorithms user=PubkeyAcceptedAlgorithms
version_at_least () { return 0; }
CANDIDATES[$host]=$HYBRID_SIG
CANDIDATES[$user]=$HYBRID_SIG
# Real sshd must reject unsupported strict policies, never substitute Ed25519.
if ! accepts_algorithms "$host" "$HYBRID_SIG"; then
  if prepare_algorithms <<< $'3\ny\n1' >/dev/null 2>&1; then exit 1; fi
fi
if ! accepts_algorithms "$host" "$P384_SIG"; then
  CANDIDATES[$host]=$P384_SIG
  if prepare_algorithms <<< $'5\ny\n1' >/dev/null 2>&1; then exit 1; fi
  CANDIDATES[$host]=$HYBRID_SIG
fi
accepts_algorithms () { return 0; }
options=('' ssh-ed25519 "$HYBRID_SIG,ssh-ed25519" "$HYBRID_SIG")
answers=('' 1 2 $'3\ny')
for h in 1 2 3; do
  for u in 1 2 3; do
    prepare_algorithms <<< "${answers[h]}"$'\n'"${answers[u]}" >/dev/null
    write_config_candidate "$work/config"
    grep -Fxq "$host ${options[h]}" "$work/config"
    grep -Fxq "$user ${options[u]}" "$work/config"
    if grep -Fxq "HostKey $ED_EFFECTIVE_KEY" "$work/config"; then [[ $h != 3 ]]; else [[ $h == 3 ]]; fi
    if grep -Fxq "HostKey $HYBRID_HOST_KEY" "$work/config"; then [[ $h != 1 ]]; else [[ $h == 1 ]]; fi
  done
done
reject () {
  if prepare_algorithms <<< "$1" >/dev/null 2>&1; then echo 'Unexpected policy acceptance' >&2; exit 1; fi
}
reject 4
reject $'3\nn'
reject 1
BEFORE[$host]=$HYBRID_SIG BEFORE[$user]=$HYBRID_SIG BEFORE_KEYS[$HYBRID_SIG]="$work/custom"
prepare_algorithms <<< $'\n' >/dev/null
[[ ${SELECTED[$host]} == "$HYBRID_SIG" && ${SELECTED[$user]} == "$HYBRID_SIG" ]]
[[ ${CHOSEN_KEYS[$HYBRID_SIG]} == "$work/custom" ]]
reject $'2\nn\n3'
reject $'3\n1\nn'
CANDIDATES[$user]=
reject $'3\n1'
BEFORE[$user]=ssh-ed25519
prepare_algorithms <<< '3' >/dev/null
[[ ${SELECTED[$host]} == "$HYBRID_SIG" && ${SELECTED[$user]} == ssh-ed25519 ]]
CANDIDATES[$host]=
reject ''

both="$P384_SIG,$HYBRID_SIG"
BEFORE_KEYS=()
BEFORE[$host]=ssh-ed25519 BEFORE[$user]=ssh-ed25519
CANDIDATES[$host]=$both CANDIDATES[$user]=$both
options+=("$P384_SIG,ssh-ed25519" "$P384_SIG" "$both" "$both,ssh-ed25519")
answers+=(4 $'5\ny' $'6\ny' 7)
for h in {1..7}; do
  for u in {1..7}; do
    prepare_algorithms <<< "${answers[h]}"$'\n'"${answers[u]}" >/dev/null
    write_config_candidate "$work/config"
    grep -Fxq "$host ${options[h]}" "$work/config"
    grep -Fxq "$user ${options[u]}" "$work/config"
    for pair in "ssh-ed25519 $ED_EFFECTIVE_KEY" "$P384_SIG $P384_HOST_KEY" "$HYBRID_SIG $HYBRID_HOST_KEY"; do
      if grep -Fxq "HostKey ${pair#* }" "$work/config"; then
        csv_has "${options[h]}" "${pair%% *}"
      else
        ! csv_has "${options[h]}" "${pair%% *}" || exit 1
      fi
    done
  done
done
reject $'5\nn'
BEFORE[$host]=$P384_SIG BEFORE[$user]=$P384_SIG
prepare_algorithms <<< $'\n' >/dev/null
[[ ${SELECTED[$host]} == "$P384_SIG" && ${SELECTED[$user]} == "$P384_SIG" ]]
BEFORE_KEYS[$P384_SIG]="$work/custom87"
prepare_algorithms <<< $'\n' >/dev/null
[[ ${CHOSEN_KEYS[$P384_SIG]} == "$work/custom87" ]]
for mode in 1 2 3 4 6 7; do
  reject "$mode"$'\nn\n5'
  reject $'5\n'"$mode"$'\nn'
done
CANDIDATES[$user]=$HYBRID_SIG
reject $'5\n1'
CANDIDATES[$host]=$HYBRID_SIG
reject $'1\n1'
echo 'SSH signature checks passed.'
