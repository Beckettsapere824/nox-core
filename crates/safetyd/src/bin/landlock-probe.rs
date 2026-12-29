//! Probe binary for the Landlock ruleset.
//!
//! Landlock is per-process and irreversible, so it cannot be exercised inside
//! the test runner: this binary applies the ruleset to itself, then reports
//! what it can still do. The test asserts on those reports.
//!
//! Usage: nox-landlock-probe <writable-dir> <readonly-dir> <denied-dir>

use std::process::ExitCode;

use safetyd::landlock::{abi, confine};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 3 {
        eprintln!("usage: nox-landlock-probe <writable> <readonly> <denied>");
        return ExitCode::from(64);
    }
    let writable = std::path::PathBuf::from(&args[0]);
    let readonly = std::path::PathBuf::from(&args[1]);
    let denied = std::path::PathBuf::from(&args[2]);

    match abi() {
        Ok(a) => println!("abi={}", a.0),
        Err(errno) => {
            println!("abi=unsupported:{errno}");
            return ExitCode::SUCCESS;
        }
    }

    if let Err(e) = confine(&[&readonly], &[&writable]) {
        println!("confine_failed={e:?}");
        return ExitCode::from(2);
    }
    println!("confine=ok");

    let write_ok = std::fs::write(writable.join("probe.txt"), b"x").is_ok();
    println!("write_granted={write_ok}");

    let denied_write = std::fs::write(denied.join("probe.txt"), b"x").is_ok();
    println!("write_denied_succeeded={denied_write}");

    let read_ok = std::fs::read(readonly.join("canary.txt")).is_ok();
    println!("read_granted={read_ok}");

    ExitCode::SUCCESS
}
