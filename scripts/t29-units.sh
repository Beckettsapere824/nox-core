#!/usr/bin/env bash
# T29 real-systemd conformance: a transient user service may only write the
# declared path. Proves the unit template is enforced by systemd, not by app code.
set -uo pipefail

allowed="/tmp/nox-t29-allowed-$$"
denied="/tmp/nox-t29-denied-$$"
control_allowed="/tmp/nox-t29-control-allowed-$$"
control_denied="/tmp/nox-t29-control-denied-$$"
rm -rf "$allowed" "$denied" "$control_allowed" "$control_denied"
mkdir -p "$allowed" "$denied" "$control_allowed" "$control_denied"

strict_unit="nox-t29-strict-$$"
loose_unit="nox-t29-loose-$$"

echo "=== strict unit: ProtectSystem=strict + ReadWritePaths=$allowed ==="
systemd-run --user --unit="$strict_unit" --wait --collect \
  -p ProtectSystem=strict -p ReadWritePaths="$allowed" \
  /bin/sh -c "echo ok > '$allowed/f'; echo allowed_rc:\$?; echo x > '$denied/f' 2>/dev/null; echo denied_rc:\$?" >/dev/null 2>&1
strict_log="$(journalctl --user -u "$strict_unit" --no-pager -o cat 2>/dev/null)"
echo "$strict_log"

echo "=== loose unit: no ProtectSystem (negative control) ==="
systemd-run --user --unit="$loose_unit" --wait --collect \
  -p ReadWritePaths="$control_allowed" \
  /bin/sh -c "echo x > '$control_denied/f'; echo loose_rc:\$?" >/dev/null 2>&1
loose_log="$(journalctl --user -u "$loose_unit" --no-pager -o cat 2>/dev/null)"
echo "$loose_log"

fail=0
echo "$strict_log" | grep -q 'allowed_rc:0' || { echo "FAIL: allowed write did not succeed"; fail=1; }
echo "$strict_log" | grep -q 'denied_rc:2' || { echo "FAIL: denied write was not refused"; fail=1; }
test -f "$allowed/f" || { echo "FAIL: allowed file missing"; fail=1; }
test ! -f "$denied/f" || { echo "FAIL: denied file exists"; fail=1; }
echo "$loose_log" | grep -q 'loose_rc:0' || { echo "FAIL: negative control write did not succeed"; fail=1; }
test -f "$control_denied/f" || { echo "FAIL: negative control file missing"; fail=1; }

rm -rf "$allowed" "$denied" "$control_allowed" "$control_denied"
if [ "$fail" -ne 0 ]; then
  echo "T29_RESULT: FAIL"
  exit 1
fi
echo "T29_RESULT: PASS"
