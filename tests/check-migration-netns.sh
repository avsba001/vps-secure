#!/bin/bash
set -euo pipefail
base=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
current=$(readlink /proc/self/ns/net)
exec unshare --net -- bash -euo pipefail -c '
  test "$(readlink /proc/self/ns/net)" != "$1"
  cd "$2"
  python3 - <<"PY"
import importlib.util
import shutil
spec = importlib.util.spec_from_file_location("migration_test", "test_fwguard_migration.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
f = m.f
ran = 0
for flavor in ("legacy", "nft"):
    r = m.entry()
    r.update(save=f"iptables-{flavor}-save", restore=f"iptables-{flavor}-restore")
    if not all(shutil.which(r[k]) for k in ("save", "restore")):
        print("SKIP:", flavor, "utilities not installed")
        continue
    f.cmd(r["restore"], data=m.SAVED)
    raw = f.cmd(r["save"]).stdout
    r["scope"] = f.old_rule_scope(raw)
    r["raw"] = raw
    try:
        f.require_whole_host_safe({"snapshots": [r], "persisted": []})
    except f.Error as e:
        assert "FORWARD" in str(e) and "PREROUTING" in str(e)
    else:
        raise AssertionError(flavor + " unexpectedly allowed cutover with FORWARD and NAT")
    # Ignore timestamp-only comment differences between iptables-save calls.
    meaningful = lambda s: [line for line in s.splitlines() if line and not line.startswith("#")]
    assert meaningful(raw) == meaningful(f.cmd(r["save"]).stdout)
    print("PASS:", flavor, "whole-host guard preserves existing FORWARD and NAT")
    assert len(r["scope"]["rules"]) == 2 and len(r["scope"]["mss"]) == 1
    f.legacy_batch(r, "clear", test=True)
    f.legacy_batch(r, "clear")
    after = f.cmd(r["save"]).stdout
    assert not f.has_old_scope(f.old_rule_scope(after))
    assert "-A FORWARD -j DOCKER-USER" in after and "--to-ports 644" in after
    f.legacy_batch(r, "restore", test=True)
    f.legacy_batch(r, "restore")
    after = f.cmd(r["save"]).stdout
    assert f.old_rule_scope(after) == r["scope"]
    assert "-A FORWARD -j DOCKER-USER" in after and "--to-ports 644" in after
    print("PASS:", flavor, "native kernel clear and restore; FORWARD/NAT unchanged")
    ran += 1
assert ran, "iptables utilities unavailable"
PY
' migration-smoke "$current" "$base"
