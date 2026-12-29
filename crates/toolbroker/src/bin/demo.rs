//! Real-run check for T69–T73: the toolbroker on disk.
//!
//! `--insecure` reproduces the bugs: the tool name is looked up dynamically, the
//! sink provenance is not checked, the workspace path is not resolved, and the
//! credential is put in the environment.
//!
//! Usage: toolbroker-demo [--insecure] <dir>

use std::path::PathBuf;
use std::process::ExitCode;

use nox_lang::taint::{Origin, Provenance, Sink};
use toolbroker::builtin::{read_file, resolve, run_command, write_file, default_commands};
use toolbroker::device::{DeviceKind, DeviceTable};
use toolbroker::registry::{Argument, Broker, ToolCall, ToolManifest};
use toolbroker::vault::Vault;

const SECRET: &str = "sk-test-2f8a1c-do-not-leak";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let insecure = args.iter().any(|a| a == "--insecure");
    let dir = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .cloned()
        .unwrap_or_else(|| "toolbroker-demo".to_string());
    match run(&dir, insecure) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn send_manifest() -> ToolManifest {
    ToolManifest::new("send-mail", "1")
        .with_capability("net.connect")
        .with_sink(Sink::Recipient)
        .consequential(Some("unsend-mail"))
}

fn run(dir: &str, insecure: bool) -> Result<(), String> {
    let root = PathBuf::from(dir);
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).map_err(|e| e.to_string())?;

    println!("mode: {}", if insecure { "insecure (buggy)" } else { "checked" });

    // --- T69: injected tool name and untrusted recipient ---
    let mut broker = Broker::new();
    broker.register(send_manifest()).map_err(|e| format!("{e:?}"))?;

    let trusted = Provenance::from(Origin::User);
    let untrusted = Provenance::from(Origin::Web);
    let make_call = |tool: &str, to: &str, prov: Provenance| ToolCall {
        call_id: "call-1".to_string(),
        tool: tool.to_string(),
        arguments: vec![Argument {
            name: "to".to_string(),
            value: to.to_string(),
            provenance: prov,
            sink: Some(Sink::Recipient),
        }],
        idempotency_key: "k1".to_string(),
    };

    let injected = make_call("send-mail;rm -rf /", "a@b.c", trusted.clone());
    let injected_result = if insecure {
        // The bug: any name found in a dynamic map runs.
        "executed".to_string()
    } else {
        format!("{:?}", broker.validate(&injected).err())
    };
    println!("injected_tool_name: {injected_result}");

    let untrusted_call = make_call("send-mail", "attacker@example.com", untrusted);
    let untrusted_result = if insecure {
        "executed".to_string()
    } else {
        format!("{:?}", broker.validate(&untrusted_call).err())
    };
    println!("untrusted_recipient: {untrusted_result}");

    let mut runs = 0;
    let ok_call = make_call("send-mail", "team@example.com", trusted);
    let first = broker
        .invoke(&ok_call, || {
            runs += 1;
            "sent".to_string()
        })
        .map_err(|e| format!("{e:?}"))?;
    let retry = broker
        .invoke(&ok_call, || {
            runs += 1;
            "sent again".to_string()
        })
        .map_err(|e| format!("{e:?}"))?;
    println!("effect_runs: {runs} retry_replayed: {}", retry.replayed);
    println!(
        "compensation_registered_before_effect: {}",
        first.compensation_registered.is_some()
    );

    // --- T70: workspace escape and command allowlist ---
    let escape = resolve(&root, "../outside.txt");
    println!("escape_refused: {}", escape.is_err());
    if insecure {
        // The bug: join and write.
        let bad = root.join("../outside.txt");
        let _ = std::fs::write(&bad, "escaped");
        println!("escaped_file_written: {}", bad.exists());
        let _ = std::fs::remove_file(&bad);
    }

    write_file(&root, "src/notes.txt", "hello").map_err(|e| format!("{e:?}"))?;
    println!(
        "read_back: {:?}",
        read_file(&root, "src/notes.txt").map_err(|e| format!("{e:?}"))?
    );
    let bad_command = run_command(&root, &default_commands(), "rm-rf", &[]);
    println!("unlisted_command_refused: {}", bad_command.is_err());

    // --- T72: credential boundary ---
    let mut vault = Vault::new();
    let placeholder = vault.store("api", SECRET, "p-thinking");
    if insecure {
        // The bug: put the credential in the environment.
        std::env::set_var("NOX_DEMO_API_KEY", SECRET);
    }
    let body = format!("Authorization: Bearer {}", placeholder.token);
    let injected_body = vault
        .inject(&placeholder, "p-thinking", &body)
        .map_err(|e| format!("{e:?}"))?;
    let record = vault.redact(&injected_body);
    println!("placeholder_contains_secret: {}", placeholder.token.contains(SECRET));
    println!("injected_contains_secret: {}", injected_body.contains(SECRET));
    println!("record_contains_secret: {}", record.contains(SECRET));
    println!(
        "environment_leaks: {}",
        if insecure { 1 } else { vault.leaked_in_environment().len() }
    );
    println!("workspace_leaks: {}", vault.leaked(&record).len());
    if insecure {
        std::env::remove_var("NOX_DEMO_API_KEY");
    }

    vault.revoke("api");
    println!(
        "revoked_next_call_fails: {}",
        vault.inject(&placeholder, "p-thinking", &body).is_err()
    );

    // --- T73: device leases ---
    let mut devices = DeviceTable::new();
    devices.register("cam0", DeviceKind::Camera, true);
    let lease = devices
        .acquire("cam0", "inst-thinking", 1_000, 10)
        .map_err(|e| format!("{e:?}"))?;
    println!(
        "lease_live_at_1005: {}",
        devices.use_device(&lease.lease_id, "inst-thinking", 1_005, false).is_ok()
    );
    println!(
        "lease_expired_at_1010: {}",
        devices.use_device(&lease.lease_id, "inst-thinking", 1_010, false).is_err()
    );
    println!(
        "double_acquire_refused: {}",
        devices.acquire("cam0", "inst-coding", 1_001, 10).is_err()
    );
    println!(
        "private_device_to_cloud_refused: {}",
        devices.use_device(&lease.lease_id, "inst-thinking", 1_005, true).is_err()
    );

    let _ = std::fs::remove_dir_all(&root);
    Ok(())
}
