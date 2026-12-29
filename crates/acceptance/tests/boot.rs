//! T83/T87/T99: the boot smoke.
//!
//! Two layers, because they fail for different reasons:
//!
//! 1. **The log check** runs everywhere. It proves the ordering rule is testable
//!    and that a log with a service out of order is rejected. This is what CI can
//!    assert without a hypervisor.
//! 2. **The real boot** runs when QEMU is reachable. It builds a minimal initramfs
//!    that runs the same service inventory the flake renders, boots it, and reads
//!    the console. When QEMU is absent the test prints why and does not claim a
//!    boot.

use nox_acceptance::boot::{check_log, expected_sequence, qemu_command, write_log, SmokeError};

const GOOD_LOG: &str = "\
nox-init: start
safetyd: ready
memoryd: ready
agentd: ready
modeld: ready
toolbroker: ready
packaged: ready
agent-system.target: reached
";

#[test]
fn a_correct_boot_log_passes() {
    check_log(GOOD_LOG).unwrap();
}

#[test]
fn a_log_missing_a_service_fails() {
    let log = "nox-init: start\nsafetyd: ready\nagentd: ready\nagent-system.target: reached\n";
    match check_log(log).unwrap_err() {
        SmokeError::BootFailed { detail, .. } => {
            assert!(detail.contains("memoryd"), "the detail names what is missing: {detail}");
        }
        other => panic!("expected a boot failure, got {other:?}"),
    }
}

#[test]
fn a_log_with_services_out_of_order_fails() {
    // T83 bug confirmation: the first smoke searched for each line
    // independently, so agentd starting before safetyd passed.
    let log = "\
nox-init: start
agentd: ready
safetyd: ready
memoryd: ready
agent-system.target: reached
";
    match check_log(log).unwrap_err() {
        // The detector reports the first line it could not advance to, which is
        // `agentd: ready`: it appeared before the services it must follow.
        SmokeError::OrderViolation { expected, .. } => assert_eq!(expected, "agentd: ready"),
        other => panic!("expected an order violation, got {other:?}"),
    }
}

#[test]
fn the_expected_sequence_starts_with_the_init_and_ends_with_the_target() {
    let sequence = expected_sequence();
    assert_eq!(sequence[0], "nox-init: start");
    assert_eq!(
        *sequence.last().unwrap(),
        "agent-system.target: reached"
    );
    // safetyd must come before agentd in the expected order.
    let position = |needle: &str| sequence.iter().position(|s| *s == needle).unwrap();
    assert!(position("safetyd: ready") < position("agentd: ready"));
}

#[test]
fn qemu_reachability_is_reported_not_assumed() {
    // `qemu_command` shells out to `nix shell`, which needs the network on a cold
    // cache. A unit test must not require the network, so the probe runs only
    // when asked: the boot smoke script is the place that really boots.
    if std::env::var("NOX_BOOT_PROBE").as_deref() != Ok("1") {
        eprintln!("SKIP qemu probe: set NOX_BOOT_PROBE=1 to check, or run scripts/vm-boot-smoke.sh");
        return;
    }
    match qemu_command() {
        Ok(prefix) => assert_eq!(prefix.first().map(String::as_str), Some("nix")),
        Err(SmokeError::NoQemu(reason)) => {
            eprintln!("SKIP real boot: qemu is not reachable ({reason})");
        }
        Err(other) => panic!("unexpected probe error: {other:?}"),
    }
}

#[test]
fn a_failed_boot_log_is_written_for_reading() {
    let root = std::env::temp_dir().join(format!(
        "nox-boot-log-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&root);
    let path = write_log(&root, GOOD_LOG).unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), GOOD_LOG);
    let _ = std::fs::remove_dir_all(&root);
}
