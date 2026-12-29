use std::process::ExitCode;

use memoryd::log::EventLog;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let path = args
        .iter()
        .position(|a| a == "--db")
        .and_then(|i| args.get(i + 1))
        .cloned()
        .unwrap_or_else(|| {
            let base = std::env::var("XDG_STATE_HOME").unwrap_or_else(|_| "/tmp".to_string());
            format!("{base}/noesyx-dev/eventlog/events.db")
        });

    match EventLog::open(&path) {
        Ok(log) => {
            let len = log.len().unwrap_or(0);
            let head = log.head().map(|(seq, _)| seq).unwrap_or(0);
            let verification = match log.verify() {
                Ok(()) => "ok".to_string(),
                Err(brk) => format!("BROKEN at seq {} ({})", brk.seq, brk.kind),
            };
            println!(
                "memoryd {} db={} events={} head={} chain={}",
                env!("CARGO_PKG_VERSION"),
                path,
                len,
                head,
                verification
            );
            if log.verify().is_err() {
                return ExitCode::from(2);
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("memoryd: cannot open {path}: {e:?}");
            ExitCode::FAILURE
        }
    }
}
