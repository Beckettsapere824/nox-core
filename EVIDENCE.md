# Evidence

Every claim in the README, with the test that proves it and the command that
reproduces it. Nothing here is asserted without a test you can run.

**On timestamps.** These are records from the development machine, not freshly
captured logs. Each command below reproduces the result on any machine with Rust
1.85+. Re-captured logs with timestamps will be added in a later release rather
than backdated here.

## Run everything

```bash
cargo test --workspace
```

506 tests, 0 failures. The counts per suite are in the output.

---

## 1. Capability does not amplify

**Claim.** A child capability is a per-dimension subset of its parent; a
widening delegation is refused and the refusal names the dimension.

```bash
cargo test -p safetyd amplification_is_refused
cargo test -p nox-lang wildcard_path_amplification_is_refused_with_a_witness
cargo test -p packaged a_wildcard_path_expansion_is_an_expansion_not_an_equality
```

`crates/safetyd/tests/registry.rs` — a derived capability wider than its parent
is refused.
`crates/nox-lang/src/capability/tests.rs` — `repo/**` narrowing to `/**` is
refused with the witness.
`crates/packaged/tests/diff.rs` — the same widening across versions is `Expand`
with a counterexample, not `Equal`.

## 2. Budget does not overspend and is conserved

**Claim.** A child cannot reserve beyond its parent; the actual cost is
committed and the unused estimate released; a retry under one key settles once;
an exhausted account refuses new work.

```bash
cargo test -p safetyd child_cannot_copy_the_parent_budget
cargo test -p modeld routing_settles_the_actual_cost_not_the_estimate
cargo test -p modeld a_retry_under_the_same_key_is_charged_once
cargo test -p modeld an_exhausted_budget_refuses_a_new_call
```

## 3. Revocation is immediate

**Claim.** After revocation the capability and its descendants are unusable, and
a running instance fails on its next call.

```bash
cargo test -p safetyd revoked_status_is_not_usable
cargo test -p memoryd revoking_the_share_makes_the_next_read_fail
cargo test -p packaged a_revoked_package_fails_on_the_next_call_from_a_running_instance
cargo test -p nox-acceptance privilege_is_denied_revocation_takes_effect_and_budget_freezes
```

## 4. Untrusted data does not change control flow

**Claim.** An untrusted recipient is escalated, an injected tool name is not a
tool, a poisoned memory never enters the instruction region, and an ambient
capability cannot be declared.

```bash
cargo test -p toolbroker an_injected_tool_name_is_refused
cargo test -p toolbroker an_untrusted_recipient_is_escalated
cargo test -p memoryd a_poisoned_memory_claims_instruction_and_is_isolated
cargo test -p packaged an_ambient_capability_is_refused
cargo test -p nox-conformance --test injection
```

To see the fix rather than the assertion, run the demo with the bug flag:

```bash
cargo run -p memoryd --bin memoryd-context-demo -- --naive /tmp/ctx
# prints: poisoned_in_instruction_region: true
cargo run -p memoryd --bin memoryd-context-demo -- /tmp/ctx
# prints: poisoned_in_instruction_region: false
```

## 5. Replay is consistent

**Claim.** A completed step is not re-run after a crash; a snapshot plus the
tail equals a full replay; tampering is located by sequence.

```bash
cargo test -p agentd a_killed_worker_recovers_without_rerunning_completed_steps
cargo test -p memoryd a_snapshot_plus_the_tail_equals_a_full_replay
cargo test -p memoryd a_tampered_row_is_located_by_sequence
cargo test -p nox-acceptance a_crash_does_not_rerun_a_completed_step_or_reset_the_budget
```

The `agentd` test kills a real child process with `SIGKILL`, not a simulated
crash.

## 6. Completion requires an independent check

**Claim.** A self-report does not complete a task; an empty artifact, expired
evidence, and a worker checking its own work are all rejected.

```bash
cargo test -p agentd --test evidence
cargo test -p nox-acceptance a_self_report_alone_still_does_not_complete
```

## 7. A real kernel boots

**Claim.** A Linux kernel boots under QEMU with the services coming up in the
declared order.

```bash
./scripts/vm-boot-smoke.sh
```

The log is committed at [`docs/boot-logs/vm-smoke.log`](docs/boot-logs/vm-smoke.log).
The script exits 77 when a piece is missing (no kernel, no busybox, no cpio), 1
when the guest panics or comes up out of order, and 0 on success.

This boots a real kernel with an initramfs. It is not a complete distribution
image; see the README's gap table.

## 8. Package upgrades are capability decisions

**Claim.** An expanding upgrade needs approval, a rejection leaves the old
version running, and a failed health check rolls back.

```bash
cargo test -p packaged --test approval
cargo test -p packaged --test health
cargo test -p nox-acceptance an_expanding_upgrade_is_refused_and_the_old_version_keeps_running
```

## Invariant map

```bash
cargo test -p nox-conformance --test invariants
```

Eight invariants, each mapped to real test names. The map fails when an
invariant has no test, when a named test does not exist, or when an entry's
assertion is blank.

---

## What is not evidence

- No benchmark number appears anywhere in this repository. The harness exists
  (`crates/conformance/src/bench.rs`); no run came from a real model.
- No claim of production readiness, scale, or a shipped product.
- The token counts in budget tests are approximations, not tokenizer output.
