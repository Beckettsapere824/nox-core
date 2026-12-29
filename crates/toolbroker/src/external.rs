//! A minimal external tool sample (T71).
//!
//! Two shapes were allowed: MCP or WASM. This is the MCP shape, because it needs
//! no new runtime dependency and the property under test is authority, not
//! sandboxing technology.
//!
//! The rule the sample exists to prove: **an external tool has no ambient
//! authority**. It declares the imports it needs at registration, the broker
//! grants a subset, and any call to an import outside the grant is refused. A
//! tool that tries to read the home directory through an undeclared import does
//! not get a permission error from the OS; it never reaches the OS at all.
//!
//! The WASM shape is left as an interface (`ImportSet`), not a second
//! implementation: two half-built sandboxes would be worse than one honest one.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// The imports a tool declares it needs. Names are stable strings, e.g.
/// `fs.read:workspace`, `net.connect:api.example.com`.
pub type ImportSet = Vec<String>;

/// What the broker grants. A grant must be a subset of the declaration; a tool
/// cannot be granted an import it never declared, and cannot use one it did not
/// receive.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct Grant {
    pub tool: String,
    pub imports: ImportSet,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExternalTool {
    pub name: String,
    pub version: String,
    /// What the tool says it needs.
    pub declared: ImportSet,
    /// What it was granted. A subset of `declared`.
    pub granted: ImportSet,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ImportError {
    /// The grant includes an import the tool never declared.
    Undeclared { tool: String, import: String },
    /// The call uses an import outside the grant.
    NotGranted { tool: String, import: String },
    UnknownTool(String),
    /// The tool asked for something outside its static surface at call time.
    StaticSurfaceViolation { tool: String, request: String },
}

/// The external tool table.
#[derive(Clone, Debug, Default)]
pub struct ExternalTools {
    tools: BTreeMap<String, ExternalTool>,
}

impl ExternalTools {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a tool and grant a subset of what it declared.
    ///
    /// A grant outside the declaration is refused: the declaration is the
    /// ceiling, and a broker that grants past it has invented authority.
    pub fn register(
        &mut self,
        name: &str,
        version: &str,
        declared: ImportSet,
        grant: ImportSet,
    ) -> Result<&ExternalTool, ImportError> {
        for import in &grant {
            if !declared.contains(import) {
                return Err(ImportError::Undeclared {
                    tool: name.to_string(),
                    import: import.clone(),
                });
            }
        }
        self.tools.insert(
            name.to_string(),
            ExternalTool {
                name: name.to_string(),
                version: version.to_string(),
                declared,
                granted: grant,
            },
        );
        Ok(self.tools.get(name).expect("just inserted"))
    }

    pub fn tool(&self, name: &str) -> Option<&ExternalTool> {
        self.tools.get(name)
    }

    pub fn len(&self) -> usize {
        self.tools.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
    }

    /// Call one import of a tool. Refused unless the import was granted.
    pub fn call(
        &self,
        tool: &str,
        import: &str,
        argument: &str,
    ) -> Result<String, ImportError> {
        let record = self
            .tools
            .get(tool)
            .ok_or_else(|| ImportError::UnknownTool(tool.to_string()))?;
        if !record.granted.iter().any(|i| i == import) {
            return Err(ImportError::NotGranted {
                tool: tool.to_string(),
                import: import.to_string(),
            });
        }
        // A granted import still may not reach outside its own scope. This is
        // the second half of "no ambient authority": the grant says `fs.read`
        // of the workspace, not of the home directory.
        if let Some(scope) = import.strip_prefix("fs.read:") {
            if scope != "workspace" {
                return Err(ImportError::StaticSurfaceViolation {
                    tool: tool.to_string(),
                    request: argument.to_string(),
                });
            }
        }
        Ok(format!("{tool}:{import}:{argument}"))
    }

    /// The static capability surface of a tool: exactly what it can reach.
    pub fn surface(&self, tool: &str) -> Option<&ImportSet> {
        self.tools.get(tool).map(|t| &t.granted)
    }
}
