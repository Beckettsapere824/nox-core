# Nox

**A capability-mediated runtime for autonomous agents on Linux.** Pre-release,
`v0.1.0-alpha`. Not an operating system you can install.

Every action an agent takes passes through a process it does not control: a
capability it was granted, a budget reserved before the call, an event log that
records intent before effect, and an independent check before anything is called
done. The agent can be wrong; it cannot grant itself permission.

## What this is

The system layer, as a Rust workspace:

| Crate | What it does |
|---|---|
| `nox-lang` | A small typed language for agent programs: effects, capability constraints, taint, compiled to enforcement profiles. |
| `safetyd` | The authority. Capability registry with attenuation, revocation epochs, budget ledger, policy evaluation. |
| `agentd` | Instance lifecycle, durable step log, spawn with delegated budget, crash recovery, supervisor, evidence gate. |
| `memoryd` | Append-only event log on SQLite WAL with a hash chain, content-addressed objects, namespaces, context compiler, correction chain, deletion proofs. |
| `modeld` | Backend registry with identity checks, privacy-before-budget routing, oracle step records and replay. |
| `toolbroker` | Tool manifests and sink policy, workspace-scoped builtin tools, credential injection boundary, device leases. |
| `packaged` | `.nox` package format, OCI layout and signature checks, atomic install transactions, capability diff, trial gate, rollback. |
| `nox-core`, `nox-events`, `nox-ipc`, `nox-policy`, `nox-enforce`, `nox-config`, `nox-doctor`, `nox-conformance`, `nox-acceptance` | Shared types, event envelope, IPC framing, policy compilation, enforcement profiles, state layout, environment probes, invariant map, end-to-end tests. |

## What this is not

- **Not an OS.** No kernel, no init system of its own, no installer, no desktop.
- **Not production-ready.** Pre-release. Interfaces change without notice.
- **Not complete.** Six named gaps below are open and not hidden.
- **Not a model.** No model is bundled. The registry ships a deterministic mock
  backend; a BYOK cloud adapter has identity and pricing but no transport yet.

## Quick start

Requires Rust 1.85 or newer. Nix is optional.

```bash
git clone https://github.com/Beckettsapere824/nox-core
cd nox-core
cargo test --workspace
```

With Nix, the same thing in a pinned shell:

```bash
nix develop -c cargo test --workspace
```

Expected: 506 tests pass. About a minute on a warm cache.

To see the system work rather than just pass, run one of the demo binaries:

```bash
cargo run -p memoryd --bin memoryd-context-demo -- /tmp/ctx
cargo run -p toolbroker --bin toolbroker-demo -- /tmp/tb
cargo run -p packaged --bin packaged-demo -- /tmp/pkg
```

Each prints what it did on a real directory. Each takes a `--flag` that
reproduces the bug the code is written against, so the fix is visible rather
than asserted.

## Verified

These are proven by tests in this repository. Every one names its test in
[`EVIDENCE.md`](EVIDENCE.md).

- A child capability is a per-dimension subset of its parent; a widening
  delegation is refused with a witness.
- An independent checker completes a task; the worker checking its own work does
  not.
- A revoked capability fails the next call, including from a running instance.
- A completed step returns its recorded outcome after a restart instead of
  re-running, and committed budget is not reset.
- A write outside the workspace is refused before any IO, including through a
  symlink.
- An untrusted recipient is escalated; an injected tool name is not a tool.
- An exhausted account refuses new work.
- A package upgrade that expands capability requires approval; a rejection
  leaves the old version running.
- A real Linux kernel boots in QEMU with the services in the declared order. Log
  in [`docs/boot-logs/`](docs/boot-logs/).

## Not done — read this before trusting anything above

| | Gap | What it means |
|---|---|---|
| **B6** | Token counting is an ASCII approximation | `bytes.div_ceil(4)`, not a real tokenizer. Budget truncation is pessimistic, not accurate. Belongs in `modeld` and is not done. |
| **B7** | Correction reaches context, not policy | A correction can exclude a claim and add an instruction. It cannot yet change policy, roll back a package, or change routing; the enum values exist without an execution path. |
| **B8** | Deletion does not reach backups | A deletion proof lists a backup exception honestly instead of claiming the copy is gone. Needs real backup media to close. |
| **B10** | Flake snapshots the git index | A new file that is not `git add`ed fails the flake with an unhelpful `E0583`. Documented, not fixed. |
| **—** | No complete NixOS image | The boot smoke boots a real kernel with an initramfs. A full distro image needs binaries the portable store cannot execute directly. |
| **—** | No real benchmark numbers | No model key was used, so no number here comes from a real model. The harness exists; the runs do not. |

B9 (VM carrier) was reported as blocked earlier and was wrong: QEMU, cpio and a
kernel are all reachable through `nix shell`, and the boot is real.

## How the invariants are checked

`crates/conformance/src/invariants.rs` maps eight invariants to the tests that
prove them. Validation fails on an invariant with no test, a test name that no
longer exists, or an entry whose assertion is blank. The map is a claim about
coverage, not proof of it; the tests passing is the proof.

## Layout

```
crates/       the workspace
scripts/      CI and the VM boot smoke
docs/         boot logs
```

## License

Apache-2.0. See [`LICENSE`](LICENSE).

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md). The short version: one change per
commit, a test that fails before and passes after, and no claim in a document
that a command cannot reproduce.
