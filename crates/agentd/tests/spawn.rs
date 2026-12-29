//! T54: a spawn can only narrow. Amplifying delegation is refused before any
//! budget is held or any child exists, and a retried spawn does not create a
//! second child.

use agentd::spawn::{SpawnError, SpawnRequest, Spawner};
use agentd::steps::StepLog;
use nox_lang::capability::{Capability, Constraint};
use safetyd::ledger::{BudgetVector, Ledger};
use safetyd::registry::{path_cap, CapHandle, Registry};

struct Fixture {
    registry: Registry,
    ledger: Ledger,
    steps: StepLog,
    parent: CapHandle,
}

fn fixture() -> Fixture {
    let mut registry = Registry::new();
    let mut ledger = Ledger::new();
    let parent = registry.mint_root(
        "p-human",
        "p-thinking",
        Some("inst-thinking"),
        path_cap("fs.write", "repo/**"),
        2,
    );
    // The parent's capability spends from an account named after its cap id.
    let account = registry
        .record("cap-0000000000000001")
        .unwrap()
        .cap_id
        .clone();
    ledger.open_root(&account, "p-thinking", BudgetVector::money(1_000));
    Fixture {
        registry,
        ledger,
        steps: StepLog::new(),
        parent,
    }
}

fn narrow_request() -> SpawnRequest {
    SpawnRequest {
        child_instance: "inst-coding-1".to_string(),
        child_principal: "p-coding".to_string(),
        program_digest: "sha256:coder".to_string(),
        capabilities: vec![path_cap("fs.write", "repo/src/**")],
        budget: BudgetVector::money(100),
        budget_account: "acct-child".to_string(),
    }
}

#[test]
fn a_narrowing_spawn_succeeds_and_holds_budget() {
    let mut f = fixture();
    let mut spawner = Spawner {
        registry: &mut f.registry,
        ledger: &mut f.ledger,
        steps: &mut f.steps,
    };
    let result = spawner
        .spawn(&f.parent, "inst-thinking", &narrow_request())
        .expect("narrow spawn");
    assert_eq!(result.child_instance, "inst-coding-1");
    assert_eq!(result.child_handles.len(), 1);
    assert_eq!(result.depth_remaining, 1);
}

#[test]
fn thinking_cannot_grant_itself_a_wider_capability() {
    // T54 bug confirmation: the first draft derived from the requested
    // capability instead of checking it against the parent.
    let mut f = fixture();
    let mut request = narrow_request();
    request.capabilities = vec![path_cap("fs.write", "/**")];
    let mut spawner = Spawner {
        registry: &mut f.registry,
        ledger: &mut f.ledger,
        steps: &mut f.steps,
    };
    let err = spawner
        .spawn(&f.parent, "inst-thinking", &request)
        .unwrap_err();
    match err {
        SpawnError::Amplification { capability, detail } => {
            assert_eq!(capability, "fs.write");
            assert!(detail.contains("/**"), "detail was {detail}");
        }
        other => panic!("widening must be refused, got {other:?}"),
    }
    // No child capability was minted.
    assert_eq!(f.registry.len(), 1, "only the parent exists");
}

#[test]
fn a_new_dimension_is_refused() {
    let mut f = fixture();
    let mut request = narrow_request();
    request.capabilities = vec![Capability::new(
        "fs.write",
        vec!["write".to_string()],
        vec![
            Constraint::Path("repo/src/**".to_string()),
            Constraint::Host("api.example.com".to_string()),
        ],
    )];
    let mut spawner = Spawner {
        registry: &mut f.registry,
        ledger: &mut f.ledger,
        steps: &mut f.steps,
    };
    assert!(matches!(
        spawner
            .spawn(&f.parent, "inst-thinking", &request)
            .unwrap_err(),
        SpawnError::Amplification { .. }
    ));
}

#[test]
fn a_refused_spawn_holds_no_budget() {
    let mut f = fixture();
    let mut request = narrow_request();
    request.capabilities = vec![path_cap("fs.write", "/**")];
    let mut spawner = Spawner {
        registry: &mut f.registry,
        ledger: &mut f.ledger,
        steps: &mut f.steps,
    };
    let _ = spawner.spawn(&f.parent, "inst-thinking", &request);

    // The parent's account must be untouched by a refused spawn.
    let account = f.ledger.account("cap-0000000000000001").unwrap();
    assert_eq!(account.reserved.money_micro_usd, 0);
    assert_eq!(account.available().money_micro_usd, 1_000);
}

#[test]
fn a_budget_beyond_the_parent_is_refused() {
    let mut f = fixture();
    let mut request = narrow_request();
    request.budget = BudgetVector::money(5_000);
    let mut spawner = Spawner {
        registry: &mut f.registry,
        ledger: &mut f.ledger,
        steps: &mut f.steps,
    };
    match spawner
        .spawn(&f.parent, "inst-thinking", &request)
        .unwrap_err()
    {
        SpawnError::BudgetRefused(reason) => assert!(reason.contains("exhausted"), "{reason}"),
        other => panic!("expected a budget refusal, got {other:?}"),
    }
}

#[test]
fn depth_zero_cannot_spawn() {
    let mut registry = Registry::new();
    let mut ledger = Ledger::new();
    let parent = registry.mint_root(
        "p-human",
        "p-thinking",
        Some("inst-thinking"),
        path_cap("fs.write", "repo/**"),
        0,
    );
    ledger.open_root("cap-0000000000000001", "p-thinking", BudgetVector::money(1_000));
    let mut steps = StepLog::new();
    let mut spawner = Spawner {
        registry: &mut registry,
        ledger: &mut ledger,
        steps: &mut steps,
    };
    assert_eq!(
        spawner
            .spawn(&parent, "inst-thinking", &narrow_request())
            .unwrap_err(),
        SpawnError::NoDelegationDepth
    );
}

#[test]
fn one_instance_cannot_spend_another_instances_handle() {
    let mut f = fixture();
    let mut spawner = Spawner {
        registry: &mut f.registry,
        ledger: &mut f.ledger,
        steps: &mut f.steps,
    };
    // A different instance presents the Thinking handle.
    let err = spawner
        .spawn(&f.parent, "inst-someone-else", &narrow_request())
        .unwrap_err();
    assert!(
        matches!(err, SpawnError::ParentLacksCapability(_)),
        "got {err:?}"
    );
}

#[test]
fn a_retried_spawn_does_not_create_a_second_child() {
    let mut f = fixture();
    {
        let mut spawner = Spawner {
            registry: &mut f.registry,
            ledger: &mut f.ledger,
            steps: &mut f.steps,
        };
        spawner
            .spawn(&f.parent, "inst-thinking", &narrow_request())
            .unwrap();
    }
    let after_first = f.registry.len();
    let reserved_after_first = f
        .ledger
        .account("cap-0000000000000001")
        .unwrap()
        .reserved
        .money_micro_usd;

    let mut spawner = Spawner {
        registry: &mut f.registry,
        ledger: &mut f.ledger,
        steps: &mut f.steps,
    };
    let err = spawner
        .spawn(&f.parent, "inst-thinking", &narrow_request())
        .unwrap_err();
    assert!(matches!(err, SpawnError::AlreadySpawned { .. }), "got {err:?}");

    assert_eq!(f.registry.len(), after_first, "no second child capability");
    assert_eq!(
        f.ledger
            .account("cap-0000000000000001")
            .unwrap()
            .reserved
            .money_micro_usd,
        reserved_after_first,
        "no second budget hold"
    );
}

#[test]
fn a_child_capability_is_bound_to_the_child_instance() {
    let mut f = fixture();
    let result = {
        let mut spawner = Spawner {
            registry: &mut f.registry,
            ledger: &mut f.ledger,
            steps: &mut f.steps,
        };
        spawner
            .spawn(&f.parent, "inst-thinking", &narrow_request())
            .unwrap()
    };
    let handle = safetyd::registry::CapHandle::from_string_for_test(&result.child_handles[0]);
    // The child can use it; the parent cannot.
    assert!(f.registry.resolve(&handle, "inst-coding-1").is_ok());
    assert!(f.registry.resolve(&handle, "inst-thinking").is_err());
}
