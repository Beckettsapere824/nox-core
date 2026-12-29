//! Real-run check for T65: delete an object on disk, then show that search,
//! context and export all refuse it, and that the proof verifies.
//!
//! `--index-only` reproduces the bug: the bytes are purged but the index is
//! left, so a search still returns the deleted digest.
//!
//! Usage: memoryd-deletion-demo [--index-only] <dir>

use std::process::ExitCode;

use memoryd::context::{
    compile, Candidate, CompileRequest, Freshness, InstructionAuthority, Provenance, Trust,
};
use memoryd::deletion::{delete, export, verify_proof, DeletionScope, Tombstones};
use memoryd::index::TextIndex;
use memoryd::log::EventLog;
use memoryd::namespaces::NamespaceTable;
use memoryd::store::{digest_of, header_for, ObjectKind, ObjectStore};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let index_only = args.iter().any(|a| a == "--index-only");
    let dir = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .cloned()
        .unwrap_or_else(|| "memoryd-deletion-demo".to_string());
    match run(&dir, index_only) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(dir: &str, index_only: bool) -> Result<(), String> {
    let root = std::path::PathBuf::from(dir);
    let _ = std::fs::remove_dir_all(&root);

    let mut store = ObjectStore::open(root.join("objects")).map_err(|e| format!("{e:?}"))?;
    let mut log = EventLog::open(root.join("log.db")).map_err(|e| format!("{e:?}"))?;
    let mut index = TextIndex::new();
    let mut tombstones = Tombstones::new();
    let mut table = NamespaceTable::new();
    table.create("ns-work", "p-thinking", Some("inst-thinking"), true);

    let secret_text = "the secret launch date is march";
    let public_text = "public roadmap is published";
    let secret = store
        .put(
            secret_text.as_bytes(),
            header_for(ObjectKind::Claim, "ns-work", "p-thinking", 1),
        )
        .map_err(|e| format!("{e:?}"))?;
    store
        .put(
            public_text.as_bytes(),
            header_for(ObjectKind::Claim, "ns-work", "p-thinking", 1),
        )
        .map_err(|e| format!("{e:?}"))?;
    index.add(&secret, secret_text);
    index.add(&digest_of(public_text.as_bytes()), public_text);

    println!("before_delete_search_secret: {:?}", index.search("secret"));
    println!("before_delete_search_public: {:?}", index.search("roadmap").len());

    let scope = DeletionScope {
        scope_id: "del-1".to_string(),
        namespace_id: None,
        digests: vec![secret.clone()],
        requested_by: "p-thinking".to_string(),
        reason: "user request".to_string(),
    };

    let proof = if index_only {
        // The bug: purge the object, leave the derived index alone.
        store.purge(&secret).map_err(|e| format!("{e:?}"))?;
        println!("mode: index-only (buggy)");
        None
    } else {
        println!("mode: tombstone-first");
        Some(
            delete(
                &scope,
                &mut store,
                &mut index,
                &mut tombstones,
                &mut log,
                100,
                Some(5_000),
            )
            .map_err(|e| format!("{e:?}"))?,
        )
    };

    let deleted = tombstones.digests();
    println!("search_secret_after_delete: {:?}", index.search("secret"));
    println!("store_get_secret_after_delete: {}", store.get(&secret).is_err());
    println!("tombstone_present: {}", tombstones.is_deleted(&secret));

    let request = CompileRequest {
        principal_id: "p-thinking".to_string(),
        instance_id: "inst-thinking".to_string(),
        namespace_id: "ns-work".to_string(),
        policy_version: "policy-1".to_string(),
        built_from_sequence: 0,
        budget_tokens: 1_000,
        cost_per_1k_micros: 0,
        corrections: Default::default(),
        deleted: deleted.clone(),
    };
    let candidate = Candidate {
        digest: secret.clone(),
        kind: ObjectKind::Claim,
        namespace_id: "ns-work".to_string(),
        trust: Trust::UserStated,
        authority: InstructionAuthority::None,
        freshness: Freshness::Current,
        relevance: 100,
        tokens: 10,
        provenance: Provenance::direct("human"),
        claims_instruction: false,
    };
    let bundle = compile(
        &table,
        &request,
        std::slice::from_ref(&candidate),
        &mut store,
        &mut log,
        101,
    )
    .map_err(|e| format!("{e:?}"))?;
    println!(
        "context_contains_secret: {}",
        bundle.manifest.segments.iter().any(|s| s.digest == secret)
    );

    let export_scope = DeletionScope {
        scope_id: "export-all".to_string(),
        namespace_id: Some("ns-work".to_string()),
        digests: Vec::new(),
        requested_by: "p-thinking".to_string(),
        reason: "export".to_string(),
    };
    let package = export("exp-1", "p-thinking", &export_scope, &store, &tombstones, 110)
        .map_err(|e| format!("{e:?}"))?;
    println!("export_withheld: {:?}", package.withheld);
    println!("export_contains_secret: {}", package.objects.contains(&secret));

    match &proof {
        Some(proof) => {
            let digest = proof.digest();
            println!("proof_digest: {digest}");
            println!("proof_residual: {:?}", proof.residual);
            println!("proof_exceptions: {}", proof.exceptions.len());
            println!(
                "proof_verifies: {}",
                verify_proof(proof, &store, &index, &digest).is_ok()
            );
            let mut doctored = proof.clone();
            doctored.exceptions.clear();
            println!(
                "doctored_proof_verifies: {}",
                verify_proof(&doctored, &store, &index, &digest).is_ok()
            );
        }
        None => {
            println!("proof_verifies: n/a");
        }
    }

    let events: Vec<String> = (1..=log.len().map_err(|e| format!("{e:?}"))?)
        .filter_map(|s| log.get(s).ok().flatten())
        .map(|e| e.event_type)
        .collect();
    println!("log: {}", events.join(", "));

    let _ = std::fs::remove_dir_all(&root);
    Ok(())
}
