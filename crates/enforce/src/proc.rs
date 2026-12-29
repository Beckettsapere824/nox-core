//! Run an external process with a hard deadline.
//!
//! Every probe that touches the host (bwrap, systemd-run, journalctl) can hang:
//! bwrap blocks instead of failing when the kernel refuses a namespace, and a
//! transient unit can wait forever. A test suite that can hang is a CI job that
//! never reports, so each call gets a deadline and the child is killed.

use std::io::{self, Read};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// Outcome of a deadline-bounded run.
#[derive(Debug)]
pub struct RunOutcome {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl RunOutcome {
    pub fn success(&self) -> bool {
        self.status.success()
    }

    pub fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).to_string()
    }

    pub fn stderr_text(&self) -> String {
        String::from_utf8_lossy(&self.stderr).to_string()
    }
}

/// Why a bounded run produced no usable outcome.
#[derive(Debug)]
pub enum RunError {
    Io(io::Error),
    /// The deadline passed and the child was killed. Its partial output is kept.
    TimedOut(RunOutcome),
}

impl From<io::Error> for RunError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Spawn `cmd`, wait at most `deadline`, and kill it if the deadline passes.
///
/// The child is placed in its own process group and the whole group is killed
/// on timeout: killing only the direct child leaves its grandchildren holding
/// the pipes, and the reader threads then block for the grandchild's lifetime.
/// Output is collected on reader threads so a child that writes more than a pipe
/// buffer cannot deadlock.
pub fn run_with_timeout(cmd: &mut Command, deadline: Duration) -> Result<RunOutcome, RunError> {
    use std::os::unix::process::CommandExt;

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: setpgid is async-signal-safe and only touches this child's group.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn()?;
    let pgid = child.id() as i32;

    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut stderr = child.stderr.take().expect("piped stderr");
    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        buf
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr.read_to_end(&mut buf);
        buf
    });

    let started = Instant::now();
    let status = loop {
        match child.try_wait()? {
            Some(status) => break Some(status),
            None => {
                if started.elapsed() >= deadline {
                    // Kill the whole group so grandchildren release the pipes.
                    // SAFETY: a negative pid means "this process group".
                    unsafe {
                        libc::kill(-pgid, libc::SIGKILL);
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    };

    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();
    match status {
        Some(status) => Ok(RunOutcome {
            status,
            stdout,
            stderr,
        }),
        None => Err(RunError::TimedOut(RunOutcome {
            status: ExitStatus::default(),
            stdout,
            stderr,
        })),
    }
}

/// True when the run finished and exited successfully. A timeout is `false`.
pub fn succeeded(cmd: &mut Command, deadline: Duration) -> bool {
    matches!(run_with_timeout(cmd, deadline), Ok(o) if o.success())
}

/// True when the command produced this text on stdout.
pub fn stdout_contains(cmd: &mut Command, deadline: Duration, needle: &str) -> bool {
    match run_with_timeout(cmd, deadline) {
        Ok(o) => o.stdout_text().contains(needle),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fast_command_finishes() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "echo hello"]);
        let outcome = run_with_timeout(&mut cmd, Duration::from_secs(5)).expect("run");
        assert!(outcome.success());
        assert!(
            outcome.stdout_text().contains("hello"),
            "stdout was {:?}",
            outcome.stdout_text()
        );
    }

    #[test]
    fn a_hanging_command_is_killed_at_the_deadline() {
        // This is the shape that hung CI: a child that never exits.
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "sleep 30"]);
        let started = Instant::now();
        let result = run_with_timeout(&mut cmd, Duration::from_millis(300));
        let elapsed = started.elapsed();
        assert!(
            matches!(result, Err(RunError::TimedOut(_))),
            "a hanging child must be killed, got {result:?}"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "the deadline must be honoured, took {elapsed:?}"
        );
    }

    #[test]
    fn a_failing_command_reports_its_status() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "exit 7"]);
        let outcome = run_with_timeout(&mut cmd, Duration::from_secs(5)).expect("run");
        assert_eq!(outcome.status.code(), Some(7));
    }

    #[test]
    fn large_output_does_not_deadlock() {
        // A child that writes more than one pipe buffer must not hang the
        // reader: this is the second shape that made CI stall.
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "yes x | head -c 2000000"]);
        let outcome = run_with_timeout(&mut cmd, Duration::from_secs(20)).expect("run");
        assert_eq!(outcome.stdout.len(), 2_000_000);
    }
}
