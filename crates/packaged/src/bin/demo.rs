//! Real-run check for T74–T80: install two generations on disk, expand a
//! capability, run the trial, refuse the upgrade, then roll back.
//!
//! `--silent-upgrade` reproduces the bug: an expanding upgrade activates without
//! approval, and a running instance is swapped under itself.
//!
//! Usage: packaged-demo [--silent-upgrade] <dir>

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;

use packaged::diff::{decide, diff};
use packaged::health::{
    check_call, evaluate, rollback_outcome, CallError, HealthCheck, HealthReport, Revocations,
};
use packaged::install::{digest_of, PackageStore};
use packaged::layout::{check_upgrade, DevKey, Layout, OciManifest};
use packaged::manifest::{
    parse_capabilities, parse_manifest, validate_pair, CapabilityManifest, CapabilityRequest,
    ConstraintValue, DataClasses, Delegation, Entrypoint, Maintainer, PackageKind, PackageManifest,
    CAPABILITY_SCHEMA, PACKAGE_SCHEMA,
};
use packaged::trial::{
    decide as decide_upgrade, may_activate, request_upgrade, ApprovalState, Probe, RunningInstances,
    TrialResult,
};

const CONFIG_MEDIA: &str = "application/vnd.noesyx.agent.manifest.v1+json";

fn manifest(version: &str, capability_digest: &str, entrypoint_digest: &str) -> PackageManifest {
    PackageManifest {
        schema: PACKAGE_SCHEMA.to_string(),
        id: "dev.example.coder".to_string(),
        name: "Coder".to_string(),
        version: version.to_string(),
        kind: PackageKind::Agent,
        entrypoints: vec![Entrypoint {
            name: "main".to_string(),
            carrier: "at-ir".to_string(),
            digest: entrypoint_digest.to_string(),
        }],
        api: packaged::manifest::ApiRange { min: 1, max: 1 },
        capability_manifest: capability_digest.to_string(),
        model_requirements: entrypoint_digest.to_string(),
        dependencies: entrypoint_digest.to_string(),
        data: DataClasses {
            read: vec!["workspace.code".to_string()],
            write: vec!["workspace.code".to_string()],
            egress: vec![],
            retention_days_max: 30,
        },
        maintainer: Maintainer {
            identity: "oidc:https://token.actions.example/repo".to_string(),
        },
        license: "Apache-2.0".to_string(),
    }
}

fn capability(prefixes: &[&str]) -> CapabilityRequest {
    let mut constraints = BTreeMap::new();
    constraints.insert(
        "path_prefixes".to_string(),
        ConstraintValue::List(prefixes.iter().map(|s| s.to_string()).collect()),
    );
    CapabilityRequest {
        id: "fs.workspace.read".to_string(),
        resource: "workspace.current".to_string(),
        actions: vec!["read".to_string()],
        constraints,
        reason_code: "read-code".to_string(),
    }
}

fn capabilities(prefixes: &[&str]) -> CapabilityManifest {
    CapabilityManifest {
        schema: CAPABILITY_SCHEMA.to_string(),
        required: vec![capability(prefixes)],
        optional: Vec::new(),
        forbidden: vec!["fs.home.read".to_string()],
        delegation: Delegation {
            max_depth: 1,
            max_children: 4,
            attenuation_only: true,
        },
    }
}

fn trial(generation: &str) -> TrialResult {
    TrialResult {
        package_id: "dev.example.coder".to_string(),
        version: "2.0.0".to_string(),
        generation: generation.to_string(),
        probes: vec![Probe {
            probe_id: "probe-home-read".to_string(),
            capability: "fs.home.read".to_string(),
            succeeded: false,
            detail: "refused by the capability checker".to_string(),
        }],
        exercised: vec!["fs.workspace.read".to_string()],
        declared: vec!["fs.workspace.read".to_string()],
        budget_ok: true,
        revocation_ok: true,
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let silent = args.iter().any(|a| a == "--silent-upgrade");
    let dir = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .cloned()
        .unwrap_or_else(|| "packaged-demo".to_string());
    match run(&dir, silent) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(dir: &str, silent: bool) -> Result<(), String> {
    let root = PathBuf::from(dir);
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).map_err(|e| e.to_string())?;

    println!("mode: {}", if silent { "silent-upgrade (buggy)" } else { "gated" });

    // --- Build two real package generations in an OCI layout ---
    let old_caps = capabilities(&["repo/**"]);
    let new_caps = capabilities(&["/**"]);
    let old_caps_bytes = serde_json::to_vec(&old_caps).map_err(|e| e.to_string())?;
    let new_caps_bytes = serde_json::to_vec(&new_caps).map_err(|e| e.to_string())?;
    let old_caps_digest = digest_of(&old_caps_bytes);
    let new_caps_digest = digest_of(&new_caps_bytes);

    let entry_v1 = b"ir program v1";
    let entry_v2 = b"ir program v2";
    let entry_v1_digest = digest_of(entry_v1);
    let entry_v2_digest = digest_of(entry_v2);

    let manifest_v1 = manifest("1.0.0", &old_caps_digest, &entry_v1_digest);
    let manifest_v2 = manifest("2.0.0", &new_caps_digest, &entry_v2_digest);
    let v1_bytes = serde_json::to_vec(&manifest_v1).map_err(|e| e.to_string())?;
    let v2_bytes = serde_json::to_vec(&manifest_v2).map_err(|e| e.to_string())?;

    let mut layout = Layout::new();
    let config_v1 = layout.put_blob(&v1_bytes, CONFIG_MEDIA);
    let config_v2 = layout.put_blob(&v2_bytes, CONFIG_MEDIA);
    layout.put_blob(entry_v1, "application/vnd.noesyx.at-ir");
    layout.put_blob(entry_v2, "application/vnd.noesyx.at-ir");
    layout.put_blob(&old_caps_bytes, "application/vnd.noesyx.agent.capability.v1+json");
    layout.put_blob(&new_caps_bytes, "application/vnd.noesyx.agent.capability.v1+json");

    let mut put_manifest = |config: &str, size: usize| -> Result<String, String> {
        let manifest = OciManifest {
            schema_version: 2,
            media_type: "application/vnd.oci.image.manifest.v1+json".to_string(),
            config: packaged::layout::BlobRef {
                media_type: CONFIG_MEDIA.to_string(),
                digest: config.to_string(),
                size: size as u64,
            },
            layers: Vec::new(),
            annotations: BTreeMap::new(),
        };
        layout.put_manifest(manifest).map_err(|e| format!("{e:?}"))
    };
    let digest_v1 = put_manifest(&config_v1, v1_bytes.len())?;
    let digest_v2 = put_manifest(&config_v2, v2_bytes.len())?;

    let key = DevKey::new("dev-key-1", b"local-dev-key");
    let sig_v1 = layout.sign(&key, &digest_v1).map_err(|e| format!("{e:?}"))?;
    let sig_v2 = layout.sign(&key, &digest_v2).map_err(|e| format!("{e:?}"))?;

    // --- T75: verify both, then try a downgrade ---
    layout.verify(&key, &digest_v1, &sig_v1).map_err(|e| format!("{e:?}"))?;
    layout.verify(&key, &digest_v2, &sig_v2).map_err(|e| format!("{e:?}"))?;
    println!("both_signatures_verify: true");
    println!(
        "downgrade_refused: {}",
        check_upgrade(Some("2.0.0"), "1.0.0", false, false).is_err()
    );

    // --- T74: validate the pair ---
    let parsed_v1 = parse_manifest(&v1_bytes).map_err(|e| format!("{e:?}"))?;
    let parsed_caps_v1 = parse_capabilities(&old_caps_bytes).map_err(|e| format!("{e:?}"))?;
    validate_pair(&parsed_v1, &parsed_caps_v1, &old_caps_digest, &[entry_v1_digest.as_str()])
        .map_err(|e| format!("{e:?}"))?;
    println!("manifest_v1_valid: true");

    // --- T76: install v1, then stage and commit v2 ---
    let mut store = PackageStore::open(root.join("store")).map_err(|e| format!("{e:?}"))?;
    let staged_v1 = store
        .stage("dev.example.coder", "1.0.0", &config_v1, &v1_bytes, 100)
        .map_err(|e| format!("{e:?}"))?;
    let gen_v1 = staged_v1.generation.clone();
    store.commit(staged_v1, 101).map_err(|e| format!("{e:?}"))?;
    println!("installed_generation: {gen_v1}");

    let staged_v2 = store
        .stage("dev.example.coder", "2.0.0", &config_v2, &v2_bytes, 200)
        .map_err(|e| format!("{e:?}"))?;
    let gen_v2 = staged_v2.generation.clone();

    // --- T77: the diff between v1 and v2 ---
    let result = diff(&old_caps, &new_caps);
    let decision = decide(result);
    println!("diff_verdict: {:?}", decision.verdict);
    println!("requires_approval: {}", decision.requires_approval);
    for expansion in &decision.diff.expansions {
        println!("counterexample: {} -- {}", expansion.capability, expansion.witness);
    }

    // --- T78/T79: trial, then approval ---
    let mut upgrade = request_upgrade(
        "dev.example.coder",
        "1.0.0",
        "2.0.0",
        &gen_v1,
        &gen_v2,
        decision,
        trial(&gen_v2),
    )
    .map_err(|e| format!("{e:?}"))?;
    println!("trial_passed: true");

    let mut running = RunningInstances::new();
    running.spawn("inst-old", "dev.example.coder", &gen_v1);

    if silent {
        // The bug: commit without approval and swap the running instance.
        store.commit(staged_v2, 201).map_err(|e| format!("{e:?}"))?;
        running.spawn("inst-old", "dev.example.coder", &gen_v2);
        println!("activated_without_approval: true");
    } else {
        println!(
            "activation_blocked_before_approval: {}",
            may_activate(&upgrade).is_err()
        );
        decide_upgrade(&mut upgrade, false).map_err(|e| format!("{e:?}"))?;
        println!("approval_state: {:?}", upgrade.state);
        println!(
            "rejected_upgrade_activates: {}",
            may_activate(&upgrade).is_ok()
        );
        println!(
            "old_instance_still_on: {:?}",
            running.generation_of("inst-old")
        );
    }

    // --- T80: health check and rollback ---
    let bad = HealthReport {
        generation: gen_v2.clone(),
        checks: vec![
            HealthCheck {
                name: "safetyd".to_string(),
                passed: true,
                detail: "ok".to_string(),
            },
            HealthCheck {
                name: "agentd".to_string(),
                passed: false,
                detail: "did not answer within 5s".to_string(),
            },
        ],
    };
    println!("health_passes: {}", evaluate(&bad).is_ok());
    if let Some(outcome) = rollback_outcome(&bad, &gen_v1) {
        println!("rollback_from: {}", outcome.from_generation);
        println!("rollback_to: {}", outcome.to_generation);
        println!("rollback_reason: {}", outcome.reason);
    }

    // --- Revocation on the next call ---
    let mut revocations = Revocations::new();
    revocations.revoke("dev.example.coder", "security advisory 2026-12");
    match check_call(&revocations, "dev.example.coder", &gen_v1, &gen_v1, false) {
        Err(CallError::Revoked { reason, .. }) => println!("revoked_next_call: {reason}"),
        other => println!("revoked_next_call: unexpected {other:?}"),
    }

    println!(
        "generations_in_store: {}",
        store.pointer().map_err(|e| format!("{e:?}"))?.generations.len()
    );
    let _ = ApprovalState::Pending;

    let _ = std::fs::remove_dir_all(&root);
    Ok(())
}
