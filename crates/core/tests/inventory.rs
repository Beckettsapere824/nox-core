//! T81: the service inventory is one list, the start order respects every edge,
//! and a cycle or an unknown dependency is refused.

use nox_core::inventory::{
    fingerprint, render_target, render_unit, services, start_order, validate, InventoryError,
    ServiceSpec, TARGET,
};

#[test]
fn the_inventory_is_valid() {
    validate(&services()).unwrap();
}

#[test]
fn a_duplicate_service_is_refused() {
    let mut list = services();
    list.push(list[0].clone());
    assert!(matches!(
        validate(&list).unwrap_err(),
        InventoryError::DuplicateService(_)
    ));
}

#[test]
fn an_unknown_dependency_is_refused() {
    let mut list = services();
    list[0].after.push("ghost".to_string());
    assert!(matches!(
        validate(&list).unwrap_err(),
        InventoryError::UnknownDependency { .. }
    ));
}

#[test]
fn a_dependency_cycle_is_refused() {
    // T81 bug confirmation: the first flake generated units without checking the
    // graph, so a cycle produced units that systemd refused to order and the VM
    // booted into a broken state with no diagnosis.
    let mut list = services();
    list[0].after.push("agentd".to_string()); // safetyd after agentd, agentd after safetyd
    let err = validate(&list).unwrap_err();
    match err {
        InventoryError::Cycle(cycle) => {
            assert!(cycle.len() >= 3, "the cycle names its members: {cycle:?}");
        }
        other => panic!("expected a cycle, got {other:?}"),
    }
}

#[test]
fn a_service_without_a_health_check_is_refused() {
    let mut list = services();
    list[0].health = "  ".to_string();
    assert!(matches!(
        validate(&list).unwrap_err(),
        InventoryError::MissingHealth(_)
    ));
}

#[test]
fn safetyd_starts_before_agentd() {
    let order = start_order(&services());
    let position = |name: &str| order.iter().position(|n| n == name).unwrap_or(usize::MAX);
    assert!(position("safetyd") < position("memoryd"));
    assert!(position("memoryd") < position("agentd"));
    assert!(position("safetyd") < position("agentd"));
    assert!(position("agentd") < position("toolbroker"));
}

#[test]
fn the_unit_renders_the_ordering_and_the_target() {
    let list = services();
    let agentd = list.iter().find(|s| s.name == "agentd").unwrap();
    let unit = render_unit(agentd);
    assert!(unit.contains("After=safetyd.service memoryd.service"));
    assert!(unit.contains("Requires=safetyd.service memoryd.service"));
    assert!(unit.contains("Type=notify"));
    assert!(unit.contains(&format!("WantedBy={TARGET}")));

    let target = render_target(&list);
    for service in &list {
        assert!(target.contains(&format!("{}.service", service.name)));
    }
}

#[test]
fn the_fingerprint_is_stable_and_changes_with_the_list() {
    let a = fingerprint(&services());
    let b = fingerprint(&services());
    assert_eq!(a, b, "the same list fingerprints the same");

    let mut changed = services();
    changed[0].binary = "safetyd-v2".to_string();
    assert_ne!(fingerprint(&changed), a, "a different list fingerprints differently");
}

#[test]
fn the_fingerprint_does_not_depend_on_declaration_order() {
    // The start order is what matters; listing the same services in a different
    // order is the same system.
    let mut shuffled = services();
    shuffled.reverse();
    assert_eq!(fingerprint(&shuffled), fingerprint(&services()));
}

#[test]
fn an_empty_inventory_is_refused() {
    assert_eq!(validate(&[]).unwrap_err(), InventoryError::Empty);
    let _ = ServiceSpec::new("x", "x", "x");
}
