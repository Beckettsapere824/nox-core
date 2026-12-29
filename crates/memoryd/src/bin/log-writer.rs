//! A writer that appends events forever so a test can `kill -9` it mid-append.
//!
//! Usage: memoryd-log-writer <db path>

use std::process::ExitCode;

use memoryd::log::{simple_event, EventLog};
use nox_events::EventType;

fn main() -> ExitCode {
    let path = match std::env::args().nth(1) {
        Some(p) => p,
        None => {
            eprintln!("usage: memoryd-log-writer <db path>");
            return ExitCode::from(64);
        }
    };
    let mut log = match EventLog::open(&path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cannot open log: {e:?}");
            return ExitCode::from(2);
        }
    };
    println!("ready");
    let mut i = 0u64;
    loop {
        i += 1;
        if log
            .append(simple_event(&format!("evt-{i}"), EventType::StepCompleted), i)
            .is_err()
        {
            return ExitCode::from(3);
        }
        // Slow enough that a kill lands between appends, not inside one.
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}
