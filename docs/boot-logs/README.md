# Boot logs

`vm-smoke.log` is the full console output of the last `scripts/vm-boot-smoke.sh`
run. `vm-smoke-excerpt.txt` is the part that matters: the guest reached
`agent-system.target: reached` with the services in the declared order.

Regenerate with:

```sh
./scripts/vm-boot-smoke.sh
```

The script exits 77 when a piece is missing (no kernel, no busybox, no cpio), 1
when the guest panics or comes up out of order, and 0 when the boot reached the
agent system. A qemu exit of 124 is expected: the guest idles after boot and the
harness terminates it once the log is captured.
