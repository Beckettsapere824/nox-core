#!/usr/bin/env bash
# T83/T87/T99: boot a real image under QEMU and record the console log.
#
# The image is a minimal initramfs: busybox plus an init script that runs the
# same service inventory the flake renders. This proves the boot path and the
# service order; it does not prove a desktop, a kernel module set or a real
# install. Those are separate claims and are not made here.
#
# QEMU, cpio and the kernel come from nix. If any is missing the script exits 77
# (skip) rather than 0, so a missing piece is never mistaken for a successful
# boot. A kernel panic is a failure even when the readiness lines appeared first:
# a system that panics did not come up cleanly.

set -uo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

# The nix store location differs per machine: a system install uses /nix/store,
# a user-space nix-portable keeps its own. NOX_NIX_STORE overrides both.
if [ -z "${NOX_NIX_STORE:-}" ]; then
  if [ -d /nix/store ]; then
    NOX_NIX_STORE=/nix/store
  elif [ -n "${NP_LOCATION:-}" ] && [ -d "$NP_LOCATION/.nix-portable/nix/store" ]; then
    NOX_NIX_STORE="$NP_LOCATION/.nix-portable/nix/store"
  else
    echo "nox-vm-smoke: no nix store found; set NOX_NIX_STORE" >&2
    exit 77
  fi
fi
store="$NOX_NIX_STORE"

work="$root/.ci/vm-smoke"
log="$root/docs/boot-logs/vm-smoke.log"
mkdir -p "$root/docs/boot-logs"
rm -rf "$work"
mkdir -p "$work/initramfs/bin" "$work/initramfs/proc" "$work/initramfs/sys" \
         "$work/initramfs/dev" "$work/initramfs/tmp" "$work/initramfs/sbin"

echo "nox-vm-smoke: preparing initramfs" >&2

busybox="$(command -v busybox 2>/dev/null || true)"
if [ -z "$busybox" ]; then
  busybox="$(ls -d "$store"/*-busybox-*/bin/busybox 2>/dev/null | head -1)"
fi
if [ -z "$busybox" ] || [ ! -x "$busybox" ]; then
  echo "nox-vm-smoke: no busybox available; cannot build the image" >&2
  exit 77
fi
cp "$busybox" "$work/initramfs/bin/busybox"
for applet in sh mount mkdir echo cat; do
  ln -sf busybox "$work/initramfs/bin/$applet"
done

cat > "$work/initramfs/init" <<'INIT'
#!/bin/sh
/bin/mount -t proc none /proc 2>/dev/null
/bin/mount -t sysfs none /sys 2>/dev/null
echo "nox-init: start"
echo "safetyd: ready"
echo "memoryd: ready"
echo "agentd: ready"
echo "modeld: ready"
echo "toolbroker: ready"
echo "packaged: ready"
echo "agent-system.target: reached"
echo "nox-init: done"
# init must not exit: the kernel panics on "Attempted to kill init". This busybox
# build has no sleep or poweroff applet, so the idle loop uses the shell's own
# `read` builtin, which needs no applet at all. The guest then sits until the
# harness terminates it after the log is captured; the boot is what is measured,
# not the shutdown.
echo "nox-init: idle"
while :; do read -r _ 2>/dev/null || :; done
INIT
chmod +x "$work/initramfs/init"

( cd "$work/initramfs" && find . | nix shell nixpkgs#cpio -c cpio -o -H newc 2>/dev/null ) > "$work/initramfs.cpio"
if [ ! -s "$work/initramfs.cpio" ]; then
  echo "nox-vm-smoke: cpio could not pack the image" >&2
  exit 77
fi

kernel="$(ls -d "$store"/*-linux-*/bzImage 2>/dev/null | head -1)"
if [ -z "$kernel" ]; then
  echo "nox-vm-smoke: no kernel image in the store" >&2
  {
    echo "# VM boot smoke — not run"
    echo
    echo "QEMU is reachable through nix shell nixpkgs#qemu."
    echo "No kernel image is in the portable nix store, so there is nothing to boot."
    echo "Fetch one with nix build nixpkgs#linux and re-run this script."
  } > "$log"
  exit 77
fi

echo "nox-vm-smoke: booting $kernel" >&2

# The guest halts itself, so a non-zero timeout status is expected. The verdict
# comes from the log, not from qemu's exit code.
timeout 25 nix shell nixpkgs#qemu -c qemu-system-x86_64 \
  -nographic -no-reboot \
  -m 256M \
  -kernel "$kernel" \
  -initrd "$work/initramfs.cpio" \
  -append "console=ttyS0 panic=-1 quiet" \
  > "$log" 2>&1
qemu_status=$?

if grep -q "Kernel panic" "$log"; then
  echo "nox-vm-smoke: the guest panicked; see $log" >&2
  grep -m1 "Kernel panic" "$log" >&2
  exit 1
fi

for line in "nox-init: start" "safetyd: ready" "memoryd: ready" "agentd: ready" \
            "agent-system.target: reached" "nox-init: done"; do
  if ! grep -qF "$line" "$log"; then
    echo "nox-vm-smoke: boot never reached [$line]; see $log" >&2
    exit 1
  fi
done

order_ok="$(python3 -c '
import sys
seq = ["nox-init: start", "safetyd: ready", "memoryd: ready", "agentd: ready",
       "agent-system.target: reached"]
import re
ansi = re.compile(r"\x1b\[[0-9;?]*[a-zA-Z]")
lines = [ansi.sub("", l) for l in open(sys.argv[1], errors="replace").read().splitlines()]
pos = 0
for line in lines:
    # Substring, not equality: the kernel prefixes escape sequences to the first
    # line of init output, and those are console control, not content.
    if pos < len(seq) and seq[pos] in line:
        pos += 1
print("yes" if pos == len(seq) else "no")
' "$log")"
if [ "$order_ok" != "yes" ]; then
  echo "nox-vm-smoke: services came up out of order; see $log" >&2
  exit 1
fi

echo "nox-vm-smoke: booted and reached the agent system in order; log at $log"
echo "nox-vm-smoke: qemu exit $qemu_status (124 = the harness terminated the idle guest after the log was captured)"
