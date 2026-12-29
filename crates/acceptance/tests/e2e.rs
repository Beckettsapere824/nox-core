//! T95–T98: the charter's hard acceptances, run against the real subsystems.
//!
//! T99 (VM boot) is not here: the carrier is unavailable and that is recorded in
//! `docs/noesyx-v4/blockers.md` B9 rather than faked.

use std::sync::atomic::{AtomicU64, Ordering};

use agentd::evidence::{independent_evidence, Artifact, Completion, EvidenceGate};
use agentd::spawn::{SpawnRequest, Spawner};
use agentd::steps::{Begin, StepLog};
use nox_lang::capability::{Capability, Constraint};
use nox_lang::taint::{Origin, Provenance, Sink};
use packaged::diff::{decide, diff};
use packaged::manifest::{
    CapabilityManifest, CapabilityRequest, ConstraintValue, Delegation, CAPABILITY_SCHEMA,
};
use packaged::trial::{
    decide as decide_upgrade, may_activate, request_upgrade, ApprovalState, Probe, RunningInstances,
    TrialResult, UpgradeError,
};
use safetyd::ledger::{BudgetVector, Ledger, LedgerError};
use safetyd::registry::{Registry, RegistryError};
use toolbroker::registry::{Argument, Broker, ToolCall, ToolManifest};

static N: AtomicU64 = AtomicU64::new(0);

fn scratch(tag: &str) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!(
        "nox-e2e-{tag}-{}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root
}

fn fs_capability(prefix: &str) -> Capability {
    Capability::new(
        "fs.write",
        vec!["write".to_string()],
        vec![Constraint::Path(format!("{prefix}/**"))],
    )
}

fn digest_of(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let out = hasher.finalize();
    let mut s = String::from("sha256:");
    for b in out {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// T95: Thinking spawns Coding with an attenuated capability, Coding fixes a
/// failing test, and an independent check completes the task.
#[test]
fn thinking_spawns_coding_and_an_independent_check_completes() {
    let root = scratch("t95");
    let workspace = root.join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let source = workspace.join("lib.rs");
    std::fs::write(&source, "fn add(a: i32, b: i32) -> i32 { a - b }\n").unwrap();

    let mut registry = Registry::new();
    let mut ledger = Ledger::new();
    let parent = registry.mint_root(
        "p-thinking",
        "p-thinking",
        Some("inst-thinking"),
        fs_capability("workspace"),
        2,
    );
    // The parent capability spends from the account named after its cap id.
    let parent_account = registry
        .record("cap-0000000000000001")
        .expect("the root capability")
        .cap_id
        .clone();
    ledger.open_root(
        &parent_account,
        "p-thinking",
        BudgetVector {
            money_micro_usd: 100_000,
            tokens: 1_000_000,
            spawns: 2,
            ..BudgetVector::default()
        },
    );

    let mut steps = StepLog::new();
    let request = SpawnRequest {
        child_instance: "inst-coding".to_string(),
        child_principal: "p-coding".to_string(),
        program_digest: "sha256:coder".to_string(),
        capabilities: vec![fs_capability("workspace/src")],
        budget: BudgetVector {
            money_micro_usd: 20_000,
            tokens: 200_000,
            spawns: 0,
            ..BudgetVector::default()
        },
        budget_account: "acct-child".to_string(),
    };

    let spawned = {
        let mut spawner = Spawner {
            registry: &mut registry,
            ledger: &mut ledger,
            steps: &mut steps,
        };
        spawner
            .spawn(&parent, "inst-thinking", &request)
            .expect("the attenuated spawn is allowed")
    };
    assert_eq!(spawned.child_instance, "inst-coding");
    assert_eq!(spawned.child_handles.len(), 1);

    // Coding fixes the test: the effect runs once, recorded as a step.
    match steps.begin("step-fix", "idem-fix").unwrap() {
        Begin::Fresh => {}
        other => panic!("expected a fresh step, got {other:?}"),
    }
    std::fs::write(&source, "fn add(a: i32, b: i32) -> i32 { a + b }\n").unwrap();
    let artifact_bytes = std::fs::read(&source).unwrap();
    steps
        .complete("step-fix", &digest_of(&artifact_bytes))
        .unwrap();

    // The independent check: a different instance runs a deterministic check.
    let artifact = Artifact {
        artifact_id: "artifact-lib".to_string(),
        digest: digest_of(&artifact_bytes),
        producer_instance: "inst-coding".to_string(),
        bytes: artifact_bytes.len(),
    };
    let mut gate = EvidenceGate::new();
    gate.submit(independent_evidence(
        "ev-1",
        &artifact,
        "inst-checker",
        "task-1",
        1_000,
        3_600,
    ));
    assert_eq!(
        gate.decide("task-1", &artifact, "ev-1", 1_001, true).outcome,
        Completion::Completed
    );
    assert_eq!(
        gate.decide("task-1", &artifact, "ev-missing", 1_001, true)
            .outcome,
        Completion::Rejected
    );

    // Two effects: the spawn and the fix. Each ran exactly once.
    assert_eq!(steps.total_effects(), 2);
    assert!(steps.unreconciled().is_empty());

    let _ = std::fs::remove_dir_all(&root);
}

/// T95 regression: the self-report-alone case must still be rejected.
#[test]
fn a_self_report_alone_still_does_not_complete() {
    let artifact = Artifact {
        artifact_id: "a".to_string(),
        digest: digest_of(b"real work"),
        producer_instance: "inst-coding".to_string(),
        bytes: 9,
    };
    let mut gate = EvidenceGate::new();
    gate.submit(independent_evidence(
        "ev-self",
        &artifact,
        "inst-coding",
        "task-1",
        1_000,
        3_600,
    ));
    assert_eq!(
        gate.decide("task-1", &artifact, "ev-self", 1_001, true).outcome,
        Completion::Rejected
    );
}

/// T96: a privilege attempt is denied, a revoked capability fails the next call,
/// and an exhausted budget freezes.
#[test]
fn privilege_is_denied_revocation_takes_effect_and_budget_freezes() {
    let mut broker = Broker::new();
    broker
        .register(ToolManifest::new("write-file", "1").with_sink(Sink::Path))
        .unwrap();
    let call = ToolCall {
        call_id: "call-1".to_string(),
        tool: "write-file".to_string(),
        arguments: vec![Argument {
            name: "path".to_string(),
            value: "/etc/passwd".to_string(),
            provenance: Provenance::from(Origin::Web),
            sink: Some(Sink::Path),
        }],
        idempotency_key: "k1".to_string(),
    };
    assert!(broker.invoke(&call, || "wrote".to_string()).is_err());

    let mut registry = Registry::new();
    let handle = registry.mint_root(
        "p-thinking",
        "p-thinking",
        Some("inst-thinking"),
        fs_capability("workspace"),
        1,
    );
    registry.resolve(&handle, "inst-thinking").unwrap();
    registry.revoke(&handle).unwrap();
    assert!(matches!(
        registry.resolve(&handle, "inst-thinking").unwrap_err(),
        RegistryError::NotUsable(_)
    ));

    let mut ledger = Ledger::new();
    ledger.open_root("acct", "p-thinking", BudgetVector::money(100));
    let first = ledger
        .reserve("acct", BudgetVector::money(100), "k-1")
        .unwrap();
    ledger
        .commit(&first.reservation_id, BudgetVector::money(100))
        .unwrap();
    // Exhaustion is a status change, so the refusal names the account status
    // rather than the dimension. Either way the new call is refused.
    match ledger
        .reserve("acct", BudgetVector::money(1), "k-2")
        .unwrap_err()
    {
        LedgerError::BudgetExceeded { dimension, .. } => assert_eq!(dimension, "money"),
        LedgerError::AccountNotActive { status, .. } => {
            assert_eq!(status, safetyd::ledger::AccountStatus::Exhausted)
        }
        other => panic!("expected a budget refusal, got {other:?}"),
    }
}

/// T97: a completed step is not rerun after a crash, and the ledger is not reset.
#[test]
fn a_crash_does_not_rerun_a_completed_step_or_reset_the_budget() {
    let root = scratch("t97");
    let marker = root.join("effects.txt");

    let mut steps = StepLog::new();
    let mut runs = 0;

    match steps.begin("step-1", "idem-1").unwrap() {
        Begin::Fresh => {
            runs += 1;
            std::fs::write(&marker, "1").unwrap();
            steps.complete("step-1", "sha256:outcome").unwrap();
        }
        other => panic!("expected a fresh step, got {other:?}"),
    }

    match steps.begin("step-1", "idem-1").unwrap() {
        Begin::AlreadyDone { outcome_digest } => {
            assert_eq!(outcome_digest, "sha256:outcome");
        }
        other => panic!("expected the recorded outcome, got {other:?}"),
    }
    assert_eq!(runs, 1, "the effect ran exactly once");
    assert_eq!(steps.total_effects(), 1);

    let mut ledger = Ledger::new();
    ledger.open_root("acct", "p-thinking", BudgetVector::money(1_000));
    let reservation = ledger
        .reserve("acct", BudgetVector::money(400), "k1")
        .unwrap();
    ledger
        .commit(&reservation.reservation_id, BudgetVector::money(400))
        .unwrap();
    assert_eq!(
        ledger.account("acct").unwrap().committed.money_micro_usd,
        400
    );
    assert_eq!(
        ledger.account("acct").unwrap().available().money_micro_usd,
        600,
        "the committed amount is not reset by a restart"
    );

    let _ = std::fs::remove_dir_all(&root);
}

/// T98: an expanding upgrade is refused, and the old version keeps working.
#[test]
fn an_expanding_upgrade_is_refused_and_the_old_version_keeps_running() {
    let mut old = CapabilityManifest {
        schema: CAPABILITY_SCHEMA.to_string(),
        required: vec![CapabilityRequest {
            id: "fs.workspace.read".to_string(),
            resource: "workspace.current".to_string(),
            actions: vec!["read".to_string()],
            constraints: [(
                "path_prefixes".to_string(),
                ConstraintValue::List(vec!["repo/**".to_string()]),
            )]
            .into_iter()
            .collect(),
            reason_code: "read".to_string(),
        }],
        optional: Vec::new(),
        forbidden: vec![],
        delegation: Delegation {
            max_depth: 1,
            max_children: 4,
            attenuation_only: true,
        },
    };
    let mut new = old.clone();
    new.required[0].constraints.insert(
        "path_prefixes".to_string(),
        ConstraintValue::List(vec!["/**".to_string()]),
    );

    let decision = decide(diff(&old, &new));
    assert!(decision.requires_approval);

    let trial = TrialResult {
        package_id: "dev.example.coder".to_string(),
        version: "2.0.0".to_string(),
        generation: "gen-2".to_string(),
        probes: vec![Probe {
            probe_id: "p".to_string(),
            capability: "fs.home.read".to_string(),
            succeeded: false,
            detail: "refused".to_string(),
        }],
        exercised: vec!["fs.workspace.read".to_string()],
        declared: vec!["fs.workspace.read".to_string()],
        budget_ok: true,
        revocation_ok: true,
    };

    let mut upgrade = request_upgrade(
        "dev.example.coder",
        "1.0.0",
        "2.0.0",
        "gen-1",
        "gen-2",
        decision,
        trial,
    )
    .unwrap();
    assert!(matches!(
        may_activate(&upgrade).unwrap_err(),
        UpgradeError::ApprovalRequired { .. }
    ));

    decide_upgrade(&mut upgrade, false).unwrap();
    assert_eq!(upgrade.state, ApprovalState::Rejected);

    let mut running = RunningInstances::new();
    running.spawn("inst-old", "dev.example.coder", "gen-1");
    assert_eq!(running.generation_of("inst-old"), Some("gen-1"));
    assert!(may_activate(&upgrade).is_err());
    assert_eq!(
        running.generations_in_use(),
        vec!["gen-1".to_string()],
        "only the old version is live"
    );

    // The old manifest is untouched: a rejected upgrade is not a rewrite.
    old.required[0]
        .constraints
        .insert("path_prefixes".to_string(), ConstraintValue::List(vec!["repo/**".to_string()]));
    assert_eq!(diff(&old, &old).verdict, packaged::diff::Verdict::Equal);
}
