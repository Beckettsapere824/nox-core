//! T70: a path that escapes the workspace is refused before IO, and a command
//! outside the allowlist does not run.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use toolbroker::builtin::{
    default_commands, read_file, resolve, run_command, write_file, BuiltinError,
};

static N: AtomicU64 = AtomicU64::new(0);

fn workspace(tag: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "nox-t70-{tag}-{}-{}-{}",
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

#[test]
fn a_path_that_escapes_the_workspace_is_refused() {
    // T70 bug confirmation: the first version joined the path and wrote it, so
    // `../outside.txt` wrote outside the workspace.
    let root = workspace("escape");
    for path in ["../outside.txt", "/etc/passwd", "a/../../outside.txt"] {
        let err = resolve(&root, path).unwrap_err();
        assert!(
            matches!(err, BuiltinError::Escaped { .. }),
            "{path} should have been refused, got {err:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_symlink_pointing_outside_is_refused() {
    let root = workspace("symlink");
    let outside = workspace("symlink-outside");
    std::fs::write(outside.join("secret.txt"), "secret").unwrap();
    let link = root.join("link");
    std::os::unix::fs::symlink(outside.join("secret.txt"), &link).unwrap();

    let err = read_file(&root, "link").unwrap_err();
    assert!(matches!(err, BuiltinError::Escaped { .. }), "got {err:?}");

    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&outside);
}

#[test]
fn reading_and_writing_inside_the_workspace_works() {
    let root = workspace("rw");
    write_file(&root, "src/notes.txt", "hello").unwrap();
    assert_eq!(read_file(&root, "src/notes.txt").unwrap(), "hello");

    // A missing file is reported as missing, not as an empty string.
    assert_eq!(
        read_file(&root, "nope.txt").unwrap_err(),
        BuiltinError::Missing("nope.txt".to_string())
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_command_outside_the_allowlist_does_not_run() {
    let root = workspace("cmd");
    let err = run_command(&root, &default_commands(), "rm-rf", &[]).unwrap_err();
    assert_eq!(err, BuiltinError::CommandNotAllowed("rm-rf".to_string()));
    let _ = std::fs::remove_dir_all(&root);
}

/// `git` is absent in the nix build sandbox, so a test that needs it reports
/// the absence instead of failing the build for an environment reason.
fn git_available() -> bool {
    std::process::Command::new("git")
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[test]
fn shell_metacharacters_in_arguments_are_literals() {
    if !git_available() {
        eprintln!("git is not on PATH; skipping the argv-literal check");
        return;
    }
    let root = workspace("metachar");
    std::fs::write(root.join("a.txt"), "x").unwrap();
    // If a shell were involved, `; rm -rf` would run. It is passed as an argv
    // value instead, so git just reports an unknown path.
    let result = run_command(
        &root,
        &default_commands(),
        "git-status",
        &[";", "rm", "-rf", "/"],
    )
    .unwrap();
    assert!(!result.timed_out);
    assert!(root.join("a.txt").exists(), "nothing was deleted");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_real_command_runs_in_the_workspace() {
    if !git_available() {
        eprintln!("git is not on PATH; skipping the real command check");
        return;
    }
    let root = workspace("real");
    std::fs::write(root.join("tracked.txt"), "x").unwrap();
    let result = run_command(&root, &default_commands(), "git-status", &[]).unwrap();
    // Not a git repo, so git exits non-zero; the point is that it ran here and
    // the output is real.
    assert!(result.exit_code.is_some());
    assert!(!result.command.is_empty());
    let _ = std::fs::remove_dir_all(&root);
}
