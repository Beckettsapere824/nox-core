use std::process::ExitCode;

use nox_doctor::probe_all;

fn main() -> ExitCode {
    let json = std::env::args().any(|a| a == "--json");
    let report = probe_all();
    if json {
        println!("{}", report.to_json());
    } else {
        print!("{}", report.to_text());
    }
    if report.blockers().is_empty() {
        ExitCode::SUCCESS
    } else {
        // A missing capability is reported, not hidden behind exit code 0.
        ExitCode::from(2)
    }
}
