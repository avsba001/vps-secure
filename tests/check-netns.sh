#!/bin/sh
# Native kernel smoke test. All rule writes happen inside a throwaway netns.
set -eu
BASE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
caller=$(readlink /proc/self/ns/net)
exec unshare --net -- sh -eu -c '
  test "$(readlink /proc/self/ns/net)" != "$1"
  cd "$2"
  d=$(mktemp -d)
  trap '\''rm -rf -- "$d"'\'' EXIT
  python3 test_fwguard_nft.py --fixture > "$d/v46.nft"
  python3 test_fwguard_nft.py --fixture-v4 > "$d/v4.nft"
  nft add table inet smoke_other
  nft -c -f "$d/v46.nft"
  nft -f "$d/v46.nft"
  nft list set inet fwguard_nft cn6 >/dev/null
  nft list chain inet fwguard_nft mss_postrouting >/dev/null
  printf "%s\n" "flush set inet fwguard_nft cf4" "add element inet fwguard_nft cf4 { 198.51.100.0/24 }" > "$d/update.nft"
  nft -c -f "$d/update.nft"
  nft -f "$d/update.nft"
  nft list set inet fwguard_nft cf4 | grep -Fq "198.51.100.0/24"
  { printf "%s\n" "delete table inet fwguard_nft"; cat "$d/v4.nft"; } > "$d/replace.nft"
  nft -c -f "$d/replace.nft"
  nft -f "$d/replace.nft"
  if nft list set inet fwguard_nft cn6 >/dev/null 2>&1; then
    echo "FAIL: IPv4-only layout has an IPv6 list" >&2; exit 1
  fi
  nft list chain inet fwguard_nft input | grep -Fq "nfproto ipv6 return"
  nft delete table inet fwguard_nft
  nft list table inet smoke_other >/dev/null
  printf "%s\n" "PASS: native nft IPv4/IPv6 load, set refresh, table replacement and other-table isolation."
' smoke-netns "$caller" "$BASE"
