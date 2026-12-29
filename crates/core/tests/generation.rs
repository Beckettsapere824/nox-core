//! T86: a bad generation is not promoted, a failed promotion rolls back to the
//! last known-good generation, and the state is untouched by the rollback.

use nox_core::generation::{Generations, PromotionError, SystemGeneration};

const FINGERPRINT: &str = "sha256:inventory";

fn generation(id: &str) -> SystemGeneration {
    SystemGeneration {
        generation_id: id.to_string(),
        inventory_fingerprint: FINGERPRINT.to_string(),
        kernel: Some(format!("sha256:kernel-{id}")),
        initrd: Some(format!("sha256:initrd-{id}")),
        created_at: 1,
        known_good: false,
    }
}

fn history() -> Generations {
    let mut generations = Generations::new();
    generations.add(generation("gen-1"));
    generations.add(generation("gen-2"));
    generations.promote("gen-1", FINGERPRINT, true, 100).unwrap();
    generations
}

#[test]
fn a_generation_that_passes_health_is_promoted() {
    let mut generations = history();
    let record = generations
        .promote("gen-2", FINGERPRINT, true, 200)
        .unwrap();
    assert!(record.promoted);
    assert_eq!(record.active_after, "gen-2");
    assert!(generations.active_is_known_good());
}

#[test]
fn a_generation_that_fails_health_rolls_back_to_the_last_known_good() {
    // T86 bug confirmation: the first version promoted on "the process started",
    // so a generation whose services never became ready stayed active.
    let mut generations = history();
    let record = generations
        .promote("gen-2", FINGERPRINT, false, 200)
        .unwrap();
    assert!(!record.promoted);
    assert_eq!(record.active_after, "gen-1");
    assert_eq!(generations.active().unwrap().generation_id, "gen-1");
    assert!(record.reason.contains("rolled back"));
    assert!(!generations.get("gen-2").unwrap().known_good);
}

#[test]
fn a_generation_from_a_different_inventory_is_refused() {
    let mut generations = history();
    let err = generations
        .promote("gen-2", "sha256:other-inventory", true, 200)
        .unwrap_err();
    match err {
        PromotionError::InventoryDrift { expected, found } => {
            assert_eq!(expected, "sha256:other-inventory");
            assert_eq!(found, FINGERPRINT);
        }
        other => panic!("expected inventory drift, got {other:?}"),
    }
    assert_eq!(generations.active().unwrap().generation_id, "gen-1");
}

#[test]
fn a_failed_promotion_with_no_known_good_generation_is_an_error() {
    let mut generations = Generations::new();
    generations.add(generation("gen-1"));
    assert_eq!(
        generations.promote("gen-1", FINGERPRINT, false, 100).unwrap_err(),
        PromotionError::NoFallback
    );
}

#[test]
fn an_unknown_generation_is_reported() {
    let mut generations = history();
    assert_eq!(
        generations.promote("gen-9", FINGERPRINT, true, 200).unwrap_err(),
        PromotionError::UnknownGeneration("gen-9".to_string())
    );
}

#[test]
fn a_manual_rollback_returns_to_the_previous_known_good() {
    let mut generations = history();
    generations.promote("gen-2", FINGERPRINT, true, 200).unwrap();
    assert_eq!(generations.active().unwrap().generation_id, "gen-2");

    let record = generations.rollback(300).unwrap();
    assert_eq!(record.active_after, "gen-1");
    assert_eq!(generations.active().unwrap().generation_id, "gen-1");
    // Both generations are still in the history: a rollback is not a deletion.
    assert_eq!(generations.all.len(), 2);
}

#[test]
fn the_state_is_not_part_of_the_generation() {
    // The generation carries binaries and a fingerprint; it has no field that
    // could overwrite the event log, which is what makes a rollback safe.
    let generation = generation("gen-1");
    let json = serde_json::to_value(&generation).unwrap();
    assert!(json.get("event_log").is_none());
    assert!(json.get("state").is_none());
}
