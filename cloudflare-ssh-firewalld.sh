#!/bin/bash
set -euo pipefail
base=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
exec python3 "$base/fwguard-firewalld.py" "$@"
