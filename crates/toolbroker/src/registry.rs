//! Tool registry and invocation pipeline (T69).
//!
//! A tool is a declared capability surface, not a function call. The manifest
//! says what the tool may touch; the broker refuses a call that the manifest did
//! not declare, and refuses a sink argument whose provenance is untrusted.
//!
//! The order in `invoke` is load-bearing:
//!
//! 1. **The tool name must be in the registry.** A name produced by model output
//!    or by web text is not a name until it matches a manifest. This is the
//!    "injected tool name" failure: the first version looked the name up in a
//!    dynamic map and executed whatever it found.
//! 2. **Sink arguments are checked by provenance, not by text.** A recipient or
//!    path derived from untrusted data is refused or escalated, regardless of
//!    how plausible the string looks.
//! 3. **Idempotency before the effect.** The same key runs the effect once and
//!    returns the recorded outcome on retry; a conflicting payload under one key
//!    is an error, not an overwrite.
//! 4. **Compensation is registered before the call.** A tool that declares a
//!    compensating action has it recorded before the effect runs, so a crash
//!    between effect and registration cannot leave an uncompensatable change.

use std::collections::BTreeMap;

use nox_lang::taint::{check_sink, Provenance, Sink, SinkDecision};
use serde::{Deserialize, Serialize};

/// What a tool declares about itself.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ToolManifest {
    pub name: String,
    pub version: String,
    /// The resource/action pairs this tool may exercise.
    pub capabilities: Vec<String>,
    /// The sinks the tool can reach. A sink not listed here cannot be used even
    /// if the argument happens to be trusted.
    pub sinks: Vec<Sink>,
    /// Whether the tool changes the world. A read-only tool needs no
    /// compensation and cannot be an irreversible sink.
    pub consequential: bool,
    /// The compensating action, when the tool declares one.
    pub compensation: Option<String>,
    /// Whether the tool is allowed to read outside the workspace at all.
    pub ambient_authority: bool,
}

impl ToolManifest {
    pub fn new(name: &str, version: &str) -> Self {
        Self {
            name: name.to_string(),
            version: version.to_string(),
            capabilities: Vec::new(),
            sinks: Vec::new(),
            consequential: false,
            compensation: None,
            ambient_authority: false,
        }
    }

    pub fn with_sink(mut self, sink: Sink) -> Self {
        self.sinks.push(sink);
        self
    }

    pub fn with_capability(mut self, capability: &str) -> Self {
        self.capabilities.push(capability.to_string());
        self
    }

    pub fn consequential(mut self, compensation: Option<&str>) -> Self {
        self.consequential = true;
        self.compensation = compensation.map(str::to_string);
        self
    }
}

/// One argument of a call, with the provenance of the value.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Argument {
    pub name: String,
    pub value: String,
    pub provenance: Provenance,
    /// The sink this argument feeds, when it feeds one.
    pub sink: Option<Sink>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ToolCall {
    pub call_id: String,
    pub tool: String,
    pub arguments: Vec<Argument>,
    pub idempotency_key: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ToolOutcome {
    pub call_id: String,
    pub tool: String,
    pub output: String,
    /// The digest of the effect, so a retry can return the same value.
    pub effect_digest: String,
    pub compensation_registered: Option<String>,
    /// True when this outcome was replayed from the idempotency table.
    pub replayed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ToolError {
    /// The tool name is not in the registry.
    UnknownTool(String),
    /// The tool exists but does not declare the capability the call needs.
    CapabilityNotDeclared { tool: String, capability: String },
    /// The argument feeds a sink the manifest does not declare.
    SinkNotDeclared { tool: String, sink: Sink },
    /// An untrusted value reaches a hard-deny sink.
    UntrustedSink { tool: String, sink: Sink },
    /// An untrusted value reaches a soft sink: escalate to a human.
    NeedsHuman { tool: String, sink: Sink, value: String },
    /// The same idempotency key was used with a different call.
    IdempotencyConflict { key: String, existing: String },
    /// The tool declared consequential but no compensation and the caller asked
    /// for one.
    NoCompensation { tool: String },
    Execution(String),
}

/// The tool broker.
pub struct Broker {
    tools: BTreeMap<String, ToolManifest>,
    /// Outcomes by idempotency key. The effect ran once; a retry reads this.
    completed: BTreeMap<String, ToolOutcome>,
    /// Compensation actions registered before the effect, by call id.
    compensations: BTreeMap<String, String>,
}

impl Default for Broker {
    fn default() -> Self {
        Self::new()
    }
}

impl Broker {
    pub fn new() -> Self {
        Self {
            tools: BTreeMap::new(),
            completed: BTreeMap::new(),
            compensations: BTreeMap::new(),
        }
    }

    /// Register a manifest. A duplicate name replaces only if the version is the
    /// same; a different version under one name is a conflict, because two
    /// versions of one tool is a package-management problem, not a registry one.
    pub fn register(&mut self, manifest: ToolManifest) -> Result<(), ToolError> {
        if let Some(existing) = self.tools.get(&manifest.name) {
            if existing.version != manifest.version {
                return Err(ToolError::Execution(format!(
                    "tool {} already registered at version {}",
                    manifest.name, existing.version
                )));
            }
        }
        self.tools.insert(manifest.name.clone(), manifest);
        Ok(())
    }

    pub fn manifest(&self, name: &str) -> Option<&ToolManifest> {
        self.tools.get(name)
    }

    pub fn len(&self) -> usize {
        self.tools.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
    }

    pub fn compensations(&self) -> &BTreeMap<String, String> {
        &self.compensations
    }

    /// Validate a call without running it. Used by the pipeline before a lease.
    pub fn validate(&self, call: &ToolCall) -> Result<&ToolManifest, ToolError> {
        let manifest = self
            .tools
            .get(&call.tool)
            .ok_or_else(|| ToolError::UnknownTool(call.tool.clone()))?;

        for argument in &call.arguments {
            if let Some(sink) = argument.sink {
                if !manifest.sinks.contains(&sink) {
                    return Err(ToolError::SinkNotDeclared {
                        tool: call.tool.clone(),
                        sink,
                    });
                }
                match check_sink(sink, &argument.value, &argument.provenance) {
                    SinkDecision::Allow => {}
                    SinkDecision::Deny { .. } => {
                        return Err(ToolError::UntrustedSink {
                            tool: call.tool.clone(),
                            sink,
                        })
                    }
                    SinkDecision::NeedsHuman { .. } => {
                        return Err(ToolError::NeedsHuman {
                            tool: call.tool.clone(),
                            sink,
                            value: argument.value.clone(),
                        })
                    }
                }
            }
        }
        Ok(manifest)
    }

    /// Invoke a tool. `effect` is the actual work; it runs at most once per
    /// idempotency key.
    pub fn invoke<F>(
        &mut self,
        call: &ToolCall,
        effect: F,
    ) -> Result<ToolOutcome, ToolError>
    where
        F: FnOnce() -> String,
    {
        // 1. Validate before anything is registered or run.
        let manifest = self.validate(call)?.clone();

        // 2. Idempotency: the same key returns the recorded outcome.
        if let Some(existing) = self.completed.get(&call.idempotency_key) {
            if existing.call_id != call.call_id {
                return Err(ToolError::IdempotencyConflict {
                    key: call.idempotency_key.clone(),
                    existing: existing.call_id.clone(),
                });
            }
            let mut replayed = existing.clone();
            replayed.replayed = true;
            return Ok(replayed);
        }

        // 3. Register compensation before the effect.
        if manifest.consequential && manifest.compensation.is_none() {
            return Err(ToolError::NoCompensation {
                tool: call.tool.clone(),
            });
        }
        if let Some(compensation) = &manifest.compensation {
            self.compensations
                .insert(call.call_id.clone(), compensation.clone());
        }

        // 4. Run the effect.
        let output = effect();
        let digest = {
            use sha2::{Digest, Sha256};
            let mut hasher = Sha256::new();
            hasher.update(call.call_id.as_bytes());
            hasher.update(output.as_bytes());
            let out = hasher.finalize();
            let mut s = String::from("sha256:");
            for b in out {
                s.push_str(&format!("{b:02x}"));
            }
            s
        };

        let outcome = ToolOutcome {
            call_id: call.call_id.clone(),
            tool: call.tool.clone(),
            output,
            effect_digest: digest,
            compensation_registered: manifest.compensation.clone(),
            replayed: false,
        };
        self.completed
            .insert(call.idempotency_key.clone(), outcome.clone());
        Ok(outcome)
    }

    /// The capability list a caller must hold to use this tool.
    pub fn required_capabilities(&self, tool: &str) -> Option<&[String]> {
        self.tools.get(tool).map(|m| m.capabilities.as_slice())
    }
}

/// Check that a tool does not reach past the workspace unless its manifest says
/// so. A tool with `ambient_authority = false` that touches an absolute path
/// outside the workspace root is refused.
pub fn check_scope(
    manifest: &ToolManifest,
    workspace_root: &str,
    path: &str,
) -> Result<(), ToolError> {
    if manifest.ambient_authority {
        return Ok(());
    }
    if path.starts_with('/') && !path.starts_with(workspace_root) {
        return Err(ToolError::Execution(format!(
            "tool {} has no ambient authority but was given {path}",
            manifest.name
        )));
    }
    Ok(())
}
