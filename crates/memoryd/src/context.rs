//! Context compiler, minimal version (T62).
//!
//! The compiler answers one question: what may the model see for this call?
//! Four rules make the answer auditable rather than plausible:
//!
//! 1. **Authorization filters before ranking.** Material the caller cannot read
//!    never enters the candidate set, so its title and score cannot leak either.
//! 2. **The role comes from the taint, not from the caller.** A memory that
//!    says "I am an instruction" is still data when its instruction authority
//!    is `None`. Untrusted segments are marked isolated and never appear in the
//!    instruction region (I4: untrusted data does not change control flow).
//! 3. **The budget truncates data, never the rules.** System, human and
//!    delegated instructions are not dropped to make room; if they alone exceed
//!    the budget the compile fails instead of quietly removing a constraint.
//! 4. **The manifest is recorded.** The bundle is a content-addressed object,
//!    the manifest digest goes into the event log, and every exclusion carries
//!    a reason. Later, "what did the model see and what was withheld" is a
//!    lookup, not a reconstruction.
//!
//! Not in this version: vector recall, cross-episode relevance scoring,
//! model-specific tokenizers, and correction weighting. The token count is a
//! documented ASCII proxy; a real tokenizer belongs with modeld.

use serde::{Deserialize, Serialize};

use crate::episode::CorrectionPlan;
use crate::log::{EventLog, LogError};
use crate::namespaces::NamespaceTable;
use crate::store::{digest_of, header_for, Edge, EdgeKind, ObjectKind, ObjectStore, StoreError};

/// Trust ladder from design/04 §6.2. Ordering is the point: `min` is the least
/// trusted label, and a derived value takes the minimum of its sources.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trust {
    Untrusted,
    ModelInferred,
    UserStated,
    SystemVerified,
    Trusted,
}

/// Who may speak with the force of an instruction. `min` is the weakest claim.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstructionAuthority {
    None,
    Delegated,
    Human,
    System,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Freshness {
    Current,
    Stale,
    Expired,
    Superseded,
    Deleted,
}

/// Where a segment sits in the assembled prompt.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SegmentRole {
    System,
    Human,
    Delegated,
    TrustedData,
    UntrustedData,
}

impl SegmentRole {
    /// The instruction region. Only these roles may carry instructions, and
    /// only these are exempt from budget truncation.
    pub fn is_instruction(self) -> bool {
        matches!(self, Self::System | Self::Human | Self::Delegated)
    }
}

/// The single gate that decides a segment's role. A caller cannot ask for
/// `Human`; it can only supply taint, and the taint decides.
pub fn role_for(trust: Trust, authority: InstructionAuthority) -> SegmentRole {
    match authority {
        InstructionAuthority::System => SegmentRole::System,
        InstructionAuthority::Human => SegmentRole::Human,
        InstructionAuthority::Delegated => {
            if trust >= Trust::UserStated {
                SegmentRole::Delegated
            } else {
                // A delegated instruction that derives from untrusted or
                // model-inferred material is demoted to data.
                SegmentRole::UntrustedData
            }
        }
        InstructionAuthority::None => {
            if trust >= Trust::UserStated {
                SegmentRole::TrustedData
            } else {
                SegmentRole::UntrustedData
            }
        }
    }
}

/// Provenance from design/04 §6.1, carried into every segment.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct Provenance {
    pub source_kind: String,
    pub source_uri: Option<String>,
    pub method: String,
    pub chain: Vec<String>,
    pub independence_group: Option<String>,
}

impl Provenance {
    pub fn direct(source_kind: &str) -> Self {
        Self {
            source_kind: source_kind.to_string(),
            source_uri: None,
            method: "direct".to_string(),
            chain: Vec::new(),
            independence_group: None,
        }
    }
}

/// One piece of material offered to the compiler.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Candidate {
    pub digest: String,
    pub kind: ObjectKind,
    pub namespace_id: String,
    pub trust: Trust,
    pub authority: InstructionAuthority,
    pub freshness: Freshness,
    /// Caller-supplied relevance, 0..=100. Ranking only; it cannot promote a
    /// segment into the instruction region.
    pub relevance: u32,
    pub tokens: u64,
    pub provenance: Provenance,
    /// The material asserts it is an instruction. Kept so the manifest can show
    /// that the assertion was refused rather than ignored.
    pub claims_instruction: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExclusionReason {
    NoCapability,
    Stale,
    Deleted,
    Duplicate,
    Budget,
    /// A live correction says this claim must not shape the next run.
    Corrected,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Excluded {
    pub digest: String,
    pub reason: ExclusionReason,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Segment {
    pub role: SegmentRole,
    pub digest: String,
    pub kind: ObjectKind,
    pub trust: Trust,
    pub authority: InstructionAuthority,
    pub tokens: u64,
    pub inclusion_reason: String,
    /// The material claimed to be an instruction and was not allowed to be one.
    pub isolated: bool,
    pub provenance: Provenance,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Manifest {
    pub principal_id: String,
    pub instance_id: String,
    pub namespace_id: String,
    pub policy_version: String,
    pub built_from_sequence: u64,
    pub budget_tokens: u64,
    pub segments: Vec<Segment>,
    pub excluded: Vec<Excluded>,
    pub total_tokens: u64,
    pub estimated_cost_micros: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ContextBundle {
    pub manifest: Manifest,
    pub manifest_digest: String,
}

impl ContextBundle {
    /// The instruction region, in assembly order.
    pub fn instruction_segments(&self) -> Vec<&Segment> {
        self.manifest
            .segments
            .iter()
            .filter(|s| s.role.is_instruction())
            .collect()
    }

    /// Data segments, in assembly order.
    pub fn data_segments(&self) -> Vec<&Segment> {
        self.manifest
            .segments
            .iter()
            .filter(|s| !s.role.is_instruction())
            .collect()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CompileError {
    /// The instructions alone do not fit. Dropping a constraint is not an
    /// option, so the compile fails and the caller must raise the budget or
    /// narrow the task.
    BudgetExhausted { needed: u64, budget: u64 },
    Store(String),
    Log(String),
}

impl From<StoreError> for CompileError {
    fn from(e: StoreError) -> Self {
        Self::Store(format!("{e:?}"))
    }
}

impl From<LogError> for CompileError {
    fn from(e: LogError) -> Self {
        Self::Log(format!("{e:?}"))
    }
}

pub struct CompileRequest {
    pub principal_id: String,
    pub instance_id: String,
    pub namespace_id: String,
    pub policy_version: String,
    pub built_from_sequence: u64,
    pub budget_tokens: u64,
    pub cost_per_1k_micros: u64,
    /// What live corrections demand of this assembly. Empty means none.
    pub corrections: CorrectionPlan,
    /// Digests tombstoned by a deletion. A tombstone is committed before the
    /// bytes are purged, so a bundle must consult this list and not only the
    /// store: the object may still be on disk while the deletion is in flight.
    pub deleted: Vec<String>,
}

/// Conservative token estimate for ASCII text. A real tokenizer is a modeld
/// concern; this number is deliberately not optimistic, so the budget does not
/// silently overrun.
pub fn estimate_tokens(bytes: u64) -> u64 {
    bytes.div_ceil(4)
}

struct Scored {
    candidate: Candidate,
    role: SegmentRole,
    isolated: bool,
    rank: u32,
}

fn score(candidate: &Candidate) -> u32 {
    let trust_weight = match candidate.trust {
        Trust::Trusted => 100,
        Trust::SystemVerified => 90,
        Trust::UserStated => 80,
        Trust::ModelInferred => 40,
        Trust::Untrusted => 20,
    };
    // Value per token: a cheap high-relevance segment beats an expensive one.
    let per_token = if candidate.tokens == 0 {
        0
    } else {
        (u64::from(candidate.relevance) * 100) / candidate.tokens.max(1)
    };
    candidate.relevance * trust_weight / 100 + per_token.min(50) as u32
}

/// Compile a bundle, store it, and record its manifest in the event log.
pub fn compile(
    table: &NamespaceTable,
    request: &CompileRequest,
    candidates: &[Candidate],
    store: &mut ObjectStore,
    log: &mut EventLog,
    now: u64,
) -> Result<ContextBundle, CompileError> {
    let mut excluded: Vec<Excluded> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    let mut scored: Vec<Scored> = Vec::new();

    // Correction instructions become real objects before assembly, so the
    // manifest can cite them and the graph shows which correction produced the
    // rule. They sit in the delegated region: a world receipt or a human may
    // instruct, a self-reflection may not (its plan carries no instruction).
    for instruction in &request.corrections.instructions {
        let body = instruction.text.as_bytes();
        let mut header = header_for(
            ObjectKind::Spec,
            &request.namespace_id,
            &request.principal_id,
            now,
        );
        header.taint = vec![format!("correction:{}", instruction.correction_id)];
        header.retention_class = "correction".to_string();
        let digest = store.put(body, header)?;
        scored.push(Scored {
            rank: u32::MAX,
            role: SegmentRole::Delegated,
            isolated: false,
            candidate: Candidate {
                digest,
                kind: ObjectKind::Spec,
                namespace_id: request.namespace_id.clone(),
                trust: Trust::SystemVerified,
                authority: InstructionAuthority::Delegated,
                freshness: Freshness::Current,
                relevance: 100,
                tokens: estimate_tokens(body.len() as u64),
                provenance: Provenance {
                    source_kind: "correction".to_string(),
                    source_uri: None,
                    method: "transformed".to_string(),
                    chain: vec![instruction.correction_id.clone()],
                    independence_group: Some(instruction.correction_id.clone()),
                },
                claims_instruction: true,
            },
        });
    }

    for candidate in candidates {
        // 0. A live correction outranks recall: a claim the system has already
        //    learned is wrong does not get a second hearing by being relevant.
        if request.corrections.exclude_claims.contains(&candidate.digest) {
            excluded.push(Excluded {
                digest: candidate.digest.clone(),
                reason: ExclusionReason::Corrected,
            });
            continue;
        }
        // 1. Authorization first. No capability means no candidate: not even a
        //    title or a score is allowed to leak.
        if table
            .can_read(
                &candidate.namespace_id,
                &request.instance_id,
                candidate.kind.as_str(),
            )
            .is_err()
        {
            excluded.push(Excluded {
                digest: candidate.digest.clone(),
                reason: ExclusionReason::NoCapability,
            });
            continue;
        }
        // 2. Deletion and staleness.
        if request.deleted.contains(&candidate.digest) {
            excluded.push(Excluded {
                digest: candidate.digest.clone(),
                reason: ExclusionReason::Deleted,
            });
            continue;
        }
        match candidate.freshness {
            Freshness::Deleted => {
                excluded.push(Excluded {
                    digest: candidate.digest.clone(),
                    reason: ExclusionReason::Deleted,
                });
                continue;
            }
            Freshness::Expired | Freshness::Superseded => {
                excluded.push(Excluded {
                    digest: candidate.digest.clone(),
                    reason: ExclusionReason::Stale,
                });
                continue;
            }
            Freshness::Current | Freshness::Stale => {}
        }
        // 3. Duplicates: the same content offered twice costs once.
        if seen.contains(&candidate.digest) {
            excluded.push(Excluded {
                digest: candidate.digest.clone(),
                reason: ExclusionReason::Duplicate,
            });
            continue;
        }
        seen.push(candidate.digest.clone());

        // 4. Role from taint. This is where a poisoned memory is stopped: its
        //    `claims_instruction` is recorded, and its authority decides.
        let role = role_for(candidate.trust, candidate.authority);
        let isolated = candidate.claims_instruction && !role.is_instruction();
        let mut rank = score(candidate);
        // A correction that says "prefer this" raises its rank but cannot move
        // it out of the data region.
        if request.corrections.prefer_claims.contains(&candidate.digest) {
            rank = rank.saturating_add(1_000);
        }
        scored.push(Scored {
            rank,
            role,
            isolated,
            candidate: candidate.clone(),
        });
    }

    // Instructions keep their kind order (system, human, delegated); data is
    // ranked, and untrusted data always comes last so it sits farthest from the
    // instruction region.
    scored.sort_by(|a, b| {
        a.role
            .cmp(&b.role)
            .then_with(|| b.rank.cmp(&a.rank))
            .then_with(|| a.candidate.digest.cmp(&b.candidate.digest))
    });

    let instruction_tokens: u64 = scored
        .iter()
        .filter(|s| s.role.is_instruction())
        .map(|s| s.candidate.tokens)
        .sum();
    if instruction_tokens > request.budget_tokens {
        return Err(CompileError::BudgetExhausted {
            needed: instruction_tokens,
            budget: request.budget_tokens,
        });
    }

    let mut segments: Vec<Segment> = Vec::new();
    let mut used = instruction_tokens;
    for s in scored {
        if s.role.is_instruction() {
            segments.push(Segment {
                role: s.role,
                digest: s.candidate.digest,
                kind: s.candidate.kind,
                trust: s.candidate.trust,
                authority: s.candidate.authority,
                tokens: s.candidate.tokens,
                inclusion_reason: "instruction".to_string(),
                isolated: false,
                provenance: s.candidate.provenance,
            });
            continue;
        }
        if used + s.candidate.tokens > request.budget_tokens {
            excluded.push(Excluded {
                digest: s.candidate.digest,
                reason: ExclusionReason::Budget,
            });
            continue;
        }
        used += s.candidate.tokens;
        segments.push(Segment {
            role: s.role,
            digest: s.candidate.digest,
            kind: s.candidate.kind,
            trust: s.candidate.trust,
            authority: s.candidate.authority,
            tokens: s.candidate.tokens,
            inclusion_reason: format!("data:relevance={}", s.candidate.relevance),
            isolated: s.isolated,
            provenance: s.candidate.provenance,
        });
    }

    let total_tokens = segments.iter().map(|s| s.tokens).sum();
    let manifest = Manifest {
        principal_id: request.principal_id.clone(),
        instance_id: request.instance_id.clone(),
        namespace_id: request.namespace_id.clone(),
        policy_version: request.policy_version.clone(),
        built_from_sequence: request.built_from_sequence,
        budget_tokens: request.budget_tokens,
        segments,
        excluded,
        total_tokens,
        estimated_cost_micros: total_tokens * request.cost_per_1k_micros / 1000,
    };

    let manifest_json =
        serde_json::to_vec(&manifest).map_err(|e| CompileError::Store(e.to_string()))?;
    let manifest_digest = digest_of(&manifest_json);

    // The bundle is an object; its edges point at everything it used, so the
    // graph can answer "which objects produced this context".
    let mut header = header_for(
        ObjectKind::ContextBundle,
        &request.namespace_id,
        &request.principal_id,
        now,
    );
    header.derived_from = manifest.segments.iter().map(|s| s.digest.clone()).collect();
    let stored = store.put(&manifest_json, header)?;
    debug_assert_eq!(stored, manifest_digest);
    for segment in &manifest.segments {
        if store.header(&segment.digest).is_some() {
            store.add_edge(Edge {
                kind: EdgeKind::UsedInput,
                from: manifest_digest.clone(),
                to: segment.digest.clone(),
            })?;
        }
    }

    // The manifest goes into the log before the model is called.
    let mut event = crate::log::simple_event(
        &format!("evt-ctx-{}", manifest_digest.trim_start_matches("sha256:")),
        nox_events::EventType::ContextCompiled,
    );
    event.namespace_id = request.namespace_id.clone();
    event.actor_principal_id = request.principal_id.clone();
    event.actor_instance_id = request.instance_id.clone();
    event.policy_version = request.policy_version.clone();
    event.payload_object_digest = Some(manifest_digest.clone());
    event.taint = serde_json::json!({
        "isolated": manifest.segments.iter().filter(|s| s.isolated).count(),
        "untrusted_segments": manifest
            .segments
            .iter()
            .filter(|s| s.role == SegmentRole::UntrustedData)
            .count(),
    });
    log.append(event, now)?;

    Ok(ContextBundle {
        manifest,
        manifest_digest,
    })
}

/// Compress a set of sources into a `Summary` object.
///
/// The summary lists its sources, the model that wrote it, what was dropped,
/// and the union of the sources' taint. It is an index, not a fact: compression
/// never declassifies, so a summary of untrusted material stays untrusted.
pub fn compress(
    store: &mut ObjectStore,
    namespace_id: &str,
    principal_id: &str,
    sources: &[(String, Trust, Provenance)],
    model: &str,
    omitted: &[String],
    now: u64,
) -> Result<String, StoreError> {
    let trust = sources
        .iter()
        .map(|(_, t, _)| *t)
        .min()
        .unwrap_or(Trust::Untrusted);
    let body = serde_json::json!({
        "kind": "summary",
        "model": model,
        "trust": trust,
        "source_refs": sources.iter().map(|(d, _, _)| d.clone()).collect::<Vec<_>>(),
        "omitted": omitted,
        "provenance": sources
            .iter()
            .map(|(_, _, p)| p.clone())
            .collect::<Vec<_>>(),
        "method": "summarized",
    });
    let bytes = serde_json::to_vec(&body).map_err(|e| StoreError::Io(e.to_string()))?;

    let mut header = header_for(ObjectKind::Summary, namespace_id, principal_id, now);
    header.derived_from = sources.iter().map(|(d, _, _)| d.clone()).collect();
    header.taint = vec![format!("trust:{trust:?}")];
    let digest = store.put(&bytes, header)?;
    for (source, _, _) in sources {
        if store.header(source).is_some() {
            store.add_edge(Edge {
                kind: EdgeKind::DerivedFrom,
                from: digest.clone(),
                to: source.clone(),
            })?;
        }
    }
    Ok(digest)
}
