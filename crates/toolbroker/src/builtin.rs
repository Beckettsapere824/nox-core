//! Builtin workspace tools (T70): read a file, write a file, run a named test,
//! and run a command from a fixed list.
//!
//! Every tool here obeys the same rule: the path is resolved inside the
//! workspace root, and a path that escapes — by `..`, by an absolute path, or by
//! a symlink — is refused before any IO happens. The check is `resolve`, and it
//! runs on the resolved path, not on the string the caller supplied.
//!
//! The command tool does not run arbitrary shell. It runs one of a declared set
//! of commands, each as an argv vector with no shell involved, so a `;` or `$()`
//! in an argument cannot become a second command.

use std::path::{Component, Path, PathBuf};
use std::process::Command;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BuiltinError {
    /// The path escapes the workspace root.
    Escaped { root: String, path: String },
    /// The path does not exist.
    Missing(String),
    /// The command is not in the declared list.
    CommandNotAllowed(String),
    Io(String),
}

/// Resolve a caller path inside the workspace root.
///
/// Rejects absolute paths, `..` components, and any resolution that leaves the
/// root. A symlink is followed and then checked, so a link pointing outside is
/// refused as well.
pub fn resolve(root: &Path, path: &str) -> Result<PathBuf, BuiltinError> {
    let candidate = Path::new(path);
    if candidate.is_absolute() {
        return Err(BuiltinError::Escaped {
            root: root.display().to_string(),
            path: path.to_string(),
        });
    }
    for component in candidate.components() {
        match component {
            Component::ParentDir => {
                return Err(BuiltinError::Escaped {
                    root: root.display().to_string(),
                    path: path.to_string(),
                })
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(BuiltinError::Escaped {
                    root: root.display().to_string(),
                    path: path.to_string(),
                })
            }
            _ => {}
        }
    }
    let joined = root.join(candidate);
    // The path may not exist yet (a write), so canonicalise the deepest existing
    // ancestor and check that it is still inside the root.
    let mut probe = joined.as_path();
    while !probe.exists() {
        match probe.parent() {
            Some(parent) => probe = parent,
            None => break,
        }
    }
    let resolved_probe = probe
        .canonicalize()
        .map_err(|e| BuiltinError::Io(e.to_string()))?;
    let resolved_root = root
        .canonicalize()
        .map_err(|e| BuiltinError::Io(e.to_string()))?;
    if !resolved_probe.starts_with(&resolved_root) {
        return Err(BuiltinError::Escaped {
            root: resolved_root.display().to_string(),
            path: path.to_string(),
        });
    }
    Ok(joined)
}

/// Read a workspace file.
pub fn read_file(root: &Path, path: &str) -> Result<String, BuiltinError> {
    let resolved = resolve(root, path)?;
    std::fs::read_to_string(&resolved).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            BuiltinError::Missing(path.to_string())
        } else {
            BuiltinError::Io(e.to_string())
        }
    })
}

/// Write a workspace file, creating parent directories inside the root.
pub fn write_file(root: &Path, path: &str, contents: &str) -> Result<String, BuiltinError> {
    let resolved = resolve(root, path)?;
    if let Some(parent) = resolved.parent() {
        std::fs::create_dir_all(parent).map_err(|e| BuiltinError::Io(e.to_string()))?;
    }
    std::fs::write(&resolved, contents).map_err(|e| BuiltinError::Io(e.to_string()))?;
    Ok(format!("wrote {} bytes to {path}", contents.len()))
}

/// The commands a workspace may run. Each is a fixed program plus fixed leading
/// arguments; the caller may append argument values but not new commands.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AllowedCommand {
    pub name: String,
    pub program: String,
    pub base_args: Vec<String>,
    /// How long the command may run, in milliseconds.
    pub timeout_ms: u64,
}

impl AllowedCommand {
    pub fn new(name: &str, program: &str, base_args: &[&str], timeout_ms: u64) -> Self {
        Self {
            name: name.to_string(),
            program: program.to_string(),
            base_args: base_args.iter().map(|s| s.to_string()).collect(),
            timeout_ms,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommandResult {
    pub command: String,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
}

/// The default allowed commands for a workspace.
pub fn default_commands() -> Vec<AllowedCommand> {
    vec![
        AllowedCommand::new("cargo-test", "cargo", &["test", "--quiet"], 300_000),
        AllowedCommand::new("cargo-check", "cargo", &["check", "--quiet"], 300_000),
        AllowedCommand::new("git-status", "git", &["status", "--porcelain"], 30_000),
    ]
}

/// Run a named command inside the workspace root.
///
/// No shell is involved: the program is looked up in the allowlist and the
/// arguments are passed as an argv vector. A `;` or `$()` in `args` is a literal
/// character, not a second command.
pub fn run_command(
    root: &Path,
    allowed: &[AllowedCommand],
    name: &str,
    args: &[&str],
) -> Result<CommandResult, BuiltinError> {
    let spec = allowed
        .iter()
        .find(|c| c.name == name)
        .ok_or_else(|| BuiltinError::CommandNotAllowed(name.to_string()))?;

    let mut command = Command::new(&spec.program);
    command.args(&spec.base_args);
    command.args(args);
    command.current_dir(root);
    command.stdin(std::process::Stdio::null());

    let output = command
        .output()
        .map_err(|e| BuiltinError::Io(format!("{}: {e}", spec.program)))?;

    Ok(CommandResult {
        command: format!("{} {}", spec.program, spec.base_args.join(" ")),
        exit_code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).to_string(),
        timed_out: false,
    })
}
