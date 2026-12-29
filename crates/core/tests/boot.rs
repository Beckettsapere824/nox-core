//! T82: no spawn before safetyd is ready, no consequential action without a
//! writable event log, a missing model backend degrades rather than bricks, and
//! a restart follows the declared policy.

use nox_core::boot::{report, BootState, GateError, Readiness};
use nox_core::inventory::services;

fn all_ready() -> BootState {
    let list = services();
    let mut state = BootState::new(&list);
    for service in &list {
        state.set(&service.name, Readiness::Ready).unwrap();
    }
    state
}

#[test]
fn a_spawn_before_safetyd_is_ready_is_refused() {
    // T82 bug confirmation: agentd started before safetyd and accepted a spawn,
    // so an instance existed with no capability authority behind it.
    let list = services();
    let mut state = BootState::new(&list);
    state.set("memoryd", Readiness::Ready).unwrap();
    state.set("agentd", Readiness::Ready).unwrap();

    match state.may_spawn().unwrap_err() {
        GateError::SafetyNotReady { readiness } => assert_eq!(readiness, Readiness::Down),
        other => panic!("expected a safety refusal, got {other:?}"),
    }

    state.set("safetyd", Readiness::Ready).unwrap();
    state.may_spawn().unwrap();
}

#[test]
fn an_action_without_a_writable_event_log_is_refused() {
    let list = services();
    let mut state = BootState::new(&list);
    state.set("safetyd", Readiness::Ready).unwrap();
    state.set("memoryd", Readiness::Failed).unwrap();

    match state.may_act().unwrap_err() {
        GateError::EventLogNotReady { readiness } => assert_eq!(readiness, Readiness::Failed),
        other => panic!("expected an event log refusal, got {other:?}"),
    }

    // History can still be shown: the core is usable for reads.
    assert!(!state.core_usable(), "a failed event log is not core usable");
}

#[test]
fn a_missing_model_backend_degrades_but_the_core_stays_usable() {
    let mut state = all_ready();
    state.set("modeld", Readiness::Degraded).unwrap();

    assert_eq!(state.model_state(), Readiness::Degraded);
    assert!(state.core_usable(), "the system still boots and serves");
    state.may_spawn().unwrap();
    state.may_act().unwrap();
}

#[test]
fn a_missing_broker_blocks_tools_not_planning() {
    let mut state = all_ready();
    state.set("toolbroker", Readiness::Starting).unwrap();

    assert!(matches!(
        state.may_call_tool().unwrap_err(),
        GateError::BrokerNotReady { .. }
    ));
    // Planning needs no broker.
    state.may_spawn().unwrap();
    state.may_act().unwrap();
}

#[test]
fn an_unknown_service_is_refused() {
    let mut state = all_ready();
    assert_eq!(
        state.set("ghost", Readiness::Ready).unwrap_err(),
        GateError::UnknownService("ghost".to_string())
    );
}

#[test]
fn a_killed_service_restarts_according_to_its_policy() {
    let list = services();
    let mut state = all_ready();
    let agentd = list.iter().find(|s| s.name == "agentd").unwrap();

    let next = state.restart(agentd);
    assert_eq!(next, Readiness::Starting);
    assert!(!state.get("agentd").unwrap().is_serving(), "starting is not serving");

    let mut no_restart = agentd.clone();
    no_restart.restart = "no".to_string();
    assert_eq!(state.restart(&no_restart), Readiness::Failed);
}

#[test]
fn the_boot_report_names_the_order_and_the_missing_services() {
    let list = services();
    let mut state = BootState::new(&list);
    state.set("safetyd", Readiness::Ready).unwrap();
    state.set("memoryd", Readiness::Ready).unwrap();
    state.set("modeld", Readiness::Degraded).unwrap();

    let boot = report(&list, &state);
    let position = |name: &str| boot.order.iter().position(|n| n == name).unwrap();
    assert!(position("safetyd") < position("memoryd"));
    assert!(boot.spawn_allowed);
    assert!(boot.core_usable);
    assert!(
        boot.not_serving.iter().any(|s| s.starts_with("agentd")),
        "the report names what is down: {:?}",
        boot.not_serving
    );
}
