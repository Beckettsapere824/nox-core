use crate::{
    agent_system_target, user_unit, ConfigError, Form, Layout, LogLevel, RestartPolicy,
    ServiceConfig, SERVICE_ORDER, STATE_SUBDIRS,
};
use std::path::Path;

#[test]
fn dev_layout_is_under_xdg_state_home() {
    let layout = Layout::resolve(Form::Dev, Some(Path::new("/tmp/xdg")));
    assert_eq!(layout.state_root, Path::new("/tmp/xdg/noesyx-dev"));
    assert_eq!(
        layout.state_dir("eventlog"),
        Path::new("/tmp/xdg/noesyx-dev/eventlog")
    );
    assert_eq!(
        layout.socket("safetyd"),
        Path::new("/tmp/xdg/noesyx-dev/run/safetyd.sock")
    );
}

#[test]
fn write_target_outside_state_root_is_rejected() {
    let layout = Layout::resolve(Form::Dev, Some(Path::new("/tmp/xdg-t29")));
    layout.create_dirs().unwrap();

    let inside = layout.state_dir("eventlog").join("events.db");
    assert!(layout.check_write_target(&inside).is_ok());

    let outside = Path::new("/tmp/not-the-state-root/evil.txt");
    let err = layout.check_write_target(outside).unwrap_err();
    assert!(matches!(err, crate::LayoutError::OutsideStateRoot { .. }));
}

#[test]
fn create_dirs_creates_every_declared_subdir() {
    let base = std::env::temp_dir().join(format!("nox-t29-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let layout = Layout::resolve(Form::Dev, Some(&base));
    layout.create_dirs().unwrap();
    for sub in STATE_SUBDIRS {
        assert!(
            layout.state_dir(sub).is_dir(),
            "missing declared subdir {sub}"
        );
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn restart_policy_cannot_be_unbounded() {
    assert_eq!(
        RestartPolicy::bounded(0, 60).unwrap_err(),
        ConfigError::UnboundedRestart
    );
    assert_eq!(
        RestartPolicy::bounded(5, 0).unwrap_err(),
        ConfigError::UnboundedRestart
    );
    let policy = RestartPolicy::bounded(5, 60).unwrap();
    assert_eq!(policy.max_restarts, 5);
}

#[test]
fn service_config_roundtrips_and_rejects_unknown_service() {
    let layout = Layout::resolve(Form::Vm, None);
    let policy = RestartPolicy::bounded(3, 30).unwrap();
    let cfg = ServiceConfig::for_service(&layout, "safetyd", LogLevel::Info, policy).unwrap();
    let json = cfg.to_json().unwrap();
    let back = ServiceConfig::from_json(&json).unwrap();
    assert_eq!(cfg, back);

    assert!(matches!(
        ServiceConfig::for_service(&layout, "not-a-service", LogLevel::Info, policy),
        Err(ConfigError::UnknownService { .. })
    ));
}

#[test]
fn unit_template_confines_writes_to_declared_paths() {
    let layout = Layout::resolve(Form::Vm, None);
    let unit = user_unit("safetyd", &layout);
    assert!(unit.contains("ProtectSystem=strict"));
    assert!(unit.contains("ReadWritePaths=/var/lib/noesyx /run/noesyx"));
    assert!(unit.contains("NoNewPrivileges=yes"));
    assert!(unit.contains("ProtectHome=read-only"));

    let target = agent_system_target();
    for service in SERVICE_ORDER {
        assert!(
            target.contains(&format!("Wants={service}.service")),
            "target missing {service}"
        );
    }
}
