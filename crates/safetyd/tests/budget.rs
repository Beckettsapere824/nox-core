use safetyd::ledger::{AccountStatus, BudgetVector, Ledger, LedgerError};

#[test]
fn reserve_commit_conserves_the_budget() {
    let mut ledger = Ledger::new();
    ledger.open_root("acct", "p-thinking", BudgetVector::money(1_000_000));

    let res = ledger
        .reserve("acct", BudgetVector::money(300_000), "idem-1")
        .unwrap();
    assert_eq!(
        ledger.account("acct").unwrap().available().money_micro_usd,
        700_000
    );

    ledger
        .commit(&res.reservation_id, BudgetVector::money(200_000))
        .unwrap();
    let account = ledger.account("acct").unwrap();
    // 200k spent, 100k returned from the estimate: 800k left.
    assert_eq!(account.committed.money_micro_usd, 200_000);
    assert_eq!(account.released_total.money_micro_usd, 100_000);
    assert_eq!(account.reserved.money_micro_usd, 0);
    assert_eq!(account.available().money_micro_usd, 800_000);
    // Conservation: reserved + committed + available == limit. `released_total`
    // records returned holds and is not part of that sum.
    assert_eq!(
        account.reserved.money_micro_usd
            + account.committed.money_micro_usd
            + account.available().money_micro_usd,
        account.limits.money_micro_usd
    );
}

#[test]
fn release_returns_everything() {
    let mut ledger = Ledger::new();
    ledger.open_root("acct", "p-thinking", BudgetVector::tokens(1_000));
    let res = ledger.reserve("acct", BudgetVector::tokens(400), "idem-1").unwrap();
    ledger.release(&res.reservation_id, "tool failed").unwrap();
    let account = ledger.account("acct").unwrap();
    assert_eq!(account.available().tokens, 1_000);
    assert_eq!(account.committed.tokens, 0);
}

#[test]
fn overspending_is_refused_atomically() {
    // T45 bug confirmation: two concurrent-looking reserves used to both pass
    // because the check read stale availability.
    let mut ledger = Ledger::new();
    ledger.open_root("acct", "p-thinking", BudgetVector::money(100));

    let first = ledger.reserve("acct", BudgetVector::money(80), "idem-a");
    assert!(first.is_ok());

    let second = ledger.reserve("acct", BudgetVector::money(80), "idem-b");
    match second {
        Err(LedgerError::BudgetExceeded {
            dimension,
            requested,
            available,
            ..
        }) => {
            assert_eq!(dimension, "money");
            assert_eq!(requested, 80);
            assert_eq!(available, 20);
        }
        other => panic!("second reserve must be refused, got {other:?}"),
    }

    // The refused reserve must not have debited anything.
    assert_eq!(ledger.account("acct").unwrap().reserved.money_micro_usd, 80);
}

#[test]
fn child_cannot_copy_the_parent_budget() {
    let mut ledger = Ledger::new();
    ledger.open_root("parent", "p-thinking", BudgetVector::money(1_000));
    ledger
        .open_child(
            "child-a",
            "parent",
            "p-coding",
            Some("inst-a"),
            BudgetVector::money(1_000),
        )
        .unwrap();
    ledger
        .open_child(
            "child-b",
            "parent",
            "p-coding",
            Some("inst-b"),
            BudgetVector::money(1_000),
        )
        .unwrap();

    // Both children claim the full amount, but the parent's headroom is real.
    assert!(
        ledger
            .reserve("child-a", BudgetVector::money(700), "a1")
            .is_ok()
    );
    let err = ledger
        .reserve("child-b", BudgetVector::money(700), "b1")
        .unwrap_err();
    assert!(
        matches!(err, LedgerError::BudgetExceeded { .. }),
        "child-b must be refused, got {err:?}"
    );
    // The parent's reserved reflects child-a's hold.
    assert_eq!(
        ledger.account("parent").unwrap().reserved.money_micro_usd,
        700
    );
}

#[test]
fn idempotency_key_returns_the_original_and_never_debits_twice() {
    let mut ledger = Ledger::new();
    ledger.open_root("acct", "p-thinking", BudgetVector::money(1_000));
    let first = ledger
        .reserve("acct", BudgetVector::money(100), "same-key")
        .unwrap();
    let second = ledger
        .reserve("acct", BudgetVector::money(100), "same-key")
        .unwrap();
    assert_eq!(first.reservation_id, second.reservation_id);
    assert_eq!(ledger.account("acct").unwrap().reserved.money_micro_usd, 100);

    // A different amount under the same key is a conflict, not a silent reuse.
    let err = ledger
        .reserve("acct", BudgetVector::money(200), "same-key")
        .unwrap_err();
    assert!(matches!(err, LedgerError::IdempotencyConflict { .. }));
}

#[test]
fn exhaustion_freezes_new_reserves() {
    let mut ledger = Ledger::new();
    ledger.open_root("acct", "p-thinking", BudgetVector::money(100));
    let res = ledger.reserve("acct", BudgetVector::money(100), "all").unwrap();
    ledger.commit(&res.reservation_id, BudgetVector::money(100)).unwrap();
    assert_eq!(ledger.account("acct").unwrap().status, AccountStatus::Exhausted);

    let err = ledger
        .reserve("acct", BudgetVector::money(1), "after")
        .unwrap_err();
    match err {
        LedgerError::AccountNotActive { status, .. } => {
            assert_eq!(status, AccountStatus::Exhausted)
        }
        other => panic!("exhausted account must refuse, got {other:?}"),
    }
}

#[test]
fn frozen_account_refuses_new_reserves() {
    let mut ledger = Ledger::new();
    ledger.open_root("acct", "p-thinking", BudgetVector::money(1_000));
    ledger.freeze("acct").unwrap();
    let err = ledger
        .reserve("acct", BudgetVector::money(1), "x")
        .unwrap_err();
    assert!(matches!(
        err,
        LedgerError::AccountNotActive {
            status: AccountStatus::Frozen,
            ..
        }
    ));
}

#[test]
fn committing_more_than_reserved_is_refused() {
    let mut ledger = Ledger::new();
    ledger.open_root("acct", "p-thinking", BudgetVector::money(1_000));
    let res = ledger.reserve("acct", BudgetVector::money(100), "k").unwrap();
    let err = ledger
        .commit(&res.reservation_id, BudgetVector::money(200))
        .unwrap_err();
    assert!(matches!(err, LedgerError::BudgetExceeded { .. }));
    // The hold is untouched, so the caller can retry with a correct amount.
    assert_eq!(ledger.account("acct").unwrap().reserved.money_micro_usd, 100);
}

#[test]
fn double_commit_is_refused() {
    let mut ledger = Ledger::new();
    ledger.open_root("acct", "p-thinking", BudgetVector::money(1_000));
    let res = ledger.reserve("acct", BudgetVector::money(100), "k").unwrap();
    ledger.commit(&res.reservation_id, BudgetVector::money(50)).unwrap();
    let err = ledger
        .commit(&res.reservation_id, BudgetVector::money(50))
        .unwrap_err();
    assert!(matches!(err, LedgerError::ReservationNotHeld(_)));
}

#[test]
fn many_sequential_reserves_conserve_exactly() {
    let mut ledger = Ledger::new();
    ledger.open_root("acct", "p-thinking", BudgetVector::money(10_000));
    let mut ids = Vec::new();
    for i in 0..50u64 {
        let res = ledger
            .reserve("acct", BudgetVector::money(100), &format!("k{i}"))
            .unwrap();
        ids.push(res.reservation_id);
    }
    // Commit half at 60, release the other half.
    for (i, id) in ids.iter().enumerate() {
        if i % 2 == 0 {
            ledger.commit(id, BudgetVector::money(60)).unwrap();
        } else {
            ledger.release(id, "unused").unwrap();
        }
    }
    let account = ledger.account("acct").unwrap();
    let spent = account.committed.money_micro_usd;
    assert_eq!(spent, 25 * 60);
    assert_eq!(
        account.reserved.money_micro_usd
            + spent
            + account.available().money_micro_usd,
        10_000,
        "conservation must hold exactly"
    );
    assert_eq!(account.reserved.money_micro_usd, 0);
}
