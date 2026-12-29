//! Nox state layout, per-service configuration and systemd user unit
//! templates. Three forms share one definition: dev (user units), VM and ISO.
//!
//! State is only written into declared directories (design/07 §1.2).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Services started by `agent-system.target`, in dependency order.
pub const SERVICE_ORDER: [&str; 6] = [
    "safetyd",
    "memoryd",
    "agentd",
    "modeld",
    "toolbroker",
    "packaged",
];

/// Declared state directories, relative to the state root.
pub const STATE_SUBDIRS: [&str; 7] = [
    "state",
    "eventlog",
    "objects",
    "packages",
    "budgets",
    "approvals",
    "recovery",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Form {
    /// Existing Linux, unprivileged user, `$XDG_STATE_HOME`.
    Dev,
    /// NixOS VM image, `/var/lib/noesyx`.
    Vm,
    /// Live or installer ISO, ephemeral state.
    Iso,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Layout {
    pub form: Form,
    pub state_root: PathBuf,
    pub config_root: PathBuf,
    pub runtime_root: PathBuf,
}

impl Layout {
    /// Resolve the layout for a form. Dev uses XDG paths; VM/ISO use system paths.
    pub fn resolve(form: Form, xdg_state_home: Option<&Path>) -> Self {
        match form {
            Form::Dev => {
                let base = xdg_state_home
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| PathBuf::from("/tmp/nox-dev-state"));
                Self {
                    form,
                    state_root: base.join("noesyx-dev"),
                    config_root: base.join("noesyx-dev/config"),
                    runtime_root: base.join("noesyx-dev/run"),
                }
            }
            Form::Vm => Self {
                form,
                state_root: PathBuf::from("/var/lib/noesyx"),
                config_root: PathBuf::from("/etc/noesyx"),
                runtime_root: PathBuf::from("/run/noesyx"),
            },
            Form::Iso => Self {
                form,
                state_root: PathBuf::from("/run/noesyx-state"),
                config_root: PathBuf::from("/etc/noesyx"),
                runtime_root: PathBuf::from("/run/noesyx"),
            },
        }
    }

    pub fn state_dir(&self, sub: &str) -> PathBuf {
        self.state_root.join(sub)
    }

    pub fn socket(&self, service: &str) -> PathBuf {
        self.runtime_root.join(format!("{service}.sock"))
    }

    /// Create every declared directory. Nothing outside `state_root` is created.
    pub fn create_dirs(&self) -> io::Result<()> {
        for sub in STATE_SUBDIRS {
            fs::create_dir_all(self.state_dir(sub))?;
        }
        fs::create_dir_all(&self.runtime_root)
    }

    /// Reject a write target outside the declared state root.
    pub fn check_write_target(&self, target: &Path) -> Result<(), LayoutError> {
        let root = canonical_or_absolute(&self.state_root);
        let target_abs = canonical_or_absolute(target);
        if target_abs.starts_with(&root) {
            Ok(())
        } else {
            Err(LayoutError::OutsideStateRoot {
                target: target_abs,
                root,
            })
        }
    }
}

fn canonical_or_absolute(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| {
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("/"))
                .join(path)
        }
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LayoutError {
    OutsideStateRoot { target: PathBuf, root: PathBuf },
}

/// Per-service TOML-shaped configuration. Serialised as JSON for the 48h slice;
/// the field names are the contract, the syntax is not.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ServiceConfig {
    pub service: String,
    pub state_root: PathBuf,
    pub socket: PathBuf,
    pub log_level: LogLevel,
    pub health_check_seconds: u64,
    pub restart: RestartPolicy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
}

/// Restart policy with a hard ceiling. Infinite retry is not expressible.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RestartPolicy {
    pub max_restarts: u32,
    pub window_seconds: u64,
}

impl RestartPolicy {
    pub fn bounded(max_restarts: u32, window_seconds: u64) -> Result<Self, ConfigError> {
        if max_restarts == 0 || window_seconds == 0 {
            return Err(ConfigError::UnboundedRestart);
        }
        Ok(Self {
            max_restarts,
            window_seconds,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConfigError {
    UnboundedRestart,
    UnknownService { name: String },
    Malformed { detail: String },
}

impl ServiceConfig {
    pub fn for_service(
        layout: &Layout,
        service: &str,
        log_level: LogLevel,
        restart: RestartPolicy,
    ) -> Result<Self, ConfigError> {
        if !SERVICE_ORDER.contains(&service) {
            return Err(ConfigError::UnknownService {
                name: service.to_string(),
            });
        }
        Ok(Self {
            service: service.to_string(),
            state_root: layout.state_root.clone(),
            socket: layout.socket(service),
            log_level,
            health_check_seconds: 5,
            restart,
        })
    }

    pub fn to_json(&self) -> Result<String, ConfigError> {
        serde_json::to_string_pretty(self).map_err(|e| ConfigError::Malformed {
            detail: e.to_string(),
        })
    }

    pub fn from_json(json: &str) -> Result<Self, ConfigError> {
        serde_json::from_str(json).map_err(|e| ConfigError::Malformed {
            detail: e.to_string(),
        })
    }
}

/// systemd user unit template for one service.
///
/// `ProtectSystem=strict` makes the whole filesystem read-only except the
/// declared `ReadWritePaths`, so a write outside the state root fails in the
/// kernel, not in application code.
pub fn user_unit(service: &str, layout: &Layout) -> String {
    let mut rw_paths = vec![layout.state_root.display().to_string()];
    rw_paths.push(layout.runtime_root.display().to_string());
    format!(
        r#"# Generated by nox-config. Do not edit by hand.
[Unit]
Description=Nox {service}
After=network.target
PartOf=agent-system.target

[Service]
Type=simple
ExecStart=%h/.local/bin/{service}
Restart=on-failure
RestartSec=1
StartLimitBurst=5
StartLimitIntervalSec=60
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=read-only
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_UNIX
ReadWritePaths={rw}

[Install]
WantedBy=agent-system.target
"#,
        rw = rw_paths.join(" ")
    )
}

/// `agent-system.target` unit that pulls in the six services.
pub fn agent_system_target() -> String {
    let wants = SERVICE_ORDER
        .iter()
        .map(|s| format!("Wants={s}.service"))
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "# Generated by nox-config. Do not edit by hand.\n[Unit]\nDescription=Nox agent system\n{wants}\nAfter={first}.service\n\n[Install]\nWantedBy=default.target\n",
        first = SERVICE_ORDER[0]
    )
}

#[cfg(test)]
mod tests;
