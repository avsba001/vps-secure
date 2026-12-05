#!/bin/sh
# Launch the native nftables implementation from the same directory.
set -eu
BASE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
exec python3 "$BASE/fwguard-nft.py" "$@"
