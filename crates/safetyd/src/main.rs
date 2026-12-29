use std::process::ExitCode;

use safetyd::{Registry, Role, Server};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let socket = args
        .iter()
        .position(|a| a == "--socket")
        .and_then(|i| args.get(i + 1))
        .cloned()
        .unwrap_or_else(|| {
            let base = std::env::var("XDG_STATE_HOME").unwrap_or_else(|_| "/tmp".to_string());
            format!("{base}/noesyx-dev/run/safetyd.sock")
        });

    let mut registry = Registry::new();
    // The daemon registers itself as the safety principal. Real callers are
    // registered by the instance registry as they start.
    registry.register(std::process::id() as i32, "p-safety", Role::Admin);

    let server = match Server::bind(&socket, registry) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("safetyd: cannot bind {socket}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let health = server.health();
    println!(
        "safetyd {} listening on {} ({} registrations)",
        env!("CARGO_PKG_VERSION"),
        health.socket,
        health.registrations
    );

    loop {
        match server.serve_one() {
            Ok(_) => {}
            Err(e) => {
                // A malformed frame must not kill the daemon.
                eprintln!("safetyd: request error: {e:?}");
            }
        }
    }
}
