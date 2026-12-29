//! Enforcement profiles: the compiled, checkable form of what a worker may do.
//!
//! The profile is the input to `bwrap`/Landlock/seccomp/systemd. It is generated
//! from IR capability requirements, never hand-written, and it carries a digest
//! so an audit can say which profile a run used.

pub mod proc;

use std::collections::BTreeSet;

use nox_lang::ir::{Ir, IrCapability, IrExpr, IrStmt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Filesystem access a profile grants.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct PathGrant {
    pub path: String,
    pub read: bool,
    pub write: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NetworkGrant {
    pub hosts: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EnforcementProfile {
    pub program: String,
    pub paths: Vec<PathGrant>,
    pub network: NetworkGrant,
    pub tools: Vec<String>,
    /// Syscall tier: `strict` denies privilege and network syscalls.
    pub seccomp: SeccompTier,
    /// Whether a new mount/PID/IPC namespace is required.
    pub namespaces: bool,
    /// Memory ceiling in MiB, when the IR declared one.
    pub memory_mib: Option<u64>,
    /// Digest over the canonical profile form.
    pub digest: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeccompTier {
    /// Deny mount/ptrace/kill/network and obsolete syscalls.
    Strict,
    /// Deny privilege escalation only.
    Baseline,
}

impl EnforcementProfile {
    /// Canonical text used for the digest and for review.
    pub fn canonical(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("program={}\n", self.program));
        for p in &self.paths {
            out.push_str(&format!(
                "path={} read={} write={}\n",
                p.path, p.read, p.write
            ));
        }
        for h in &self.network.hosts {
            out.push_str(&format!("host={h}\n"));
        }
        for t in &self.tools {
            out.push_str(&format!("tool={t}\n"));
        }
        out.push_str(&format!("seccomp={:?}\n", self.seccomp));
        out.push_str(&format!("namespaces={}\n", self.namespaces));
        if let Some(m) = self.memory_mib {
            out.push_str(&format!("memory_mib={m}\n"));
        }
        out
    }

    pub fn compute_digest(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.canonical().as_bytes());
        format!("sha256:{}", hex(&hasher.finalize()))
    }

    /// bwrap arguments for this profile. `workspace` is the only writable root;
    /// the host home is never bound.
    pub fn bwrap_args(&self, workspace: &str) -> Vec<String> {
        let mut args: Vec<String> = vec![
            "--unshare-all".to_string(),
            "--die-with-parent".to_string(),
            "--new-session".to_string(),
            "--proc".to_string(),
            "/proc".to_string(),
            "--dev".to_string(),
            "/dev".to_string(),
            "--tmpfs".to_string(),
            "/tmp".to_string(),
            // A minimal read-only root, not the host filesystem.
            "--ro-bind".to_string(),
            "/usr".to_string(),
            "/usr".to_string(),
            "--ro-bind".to_string(),
            "/lib".to_string(),
            "/lib".to_string(),
            "--ro-bind".to_string(),
            "/lib64".to_string(),
            "/lib64".to_string(),
            "--ro-bind".to_string(),
            "/bin".to_string(),
            "/bin".to_string(),
        ];
        for p in &self.paths {
            let mode = match (p.read, p.write) {
                (true, true) => "--bind",
                (true, false) => "--ro-bind",
                (false, true) => "--bind",
                (false, false) => continue,
            };
            let host_path = if p.path.starts_with('/') {
                p.path.clone()
            } else {
                format!("{workspace}/{}", p.path.trim_end_matches("/**").trim_end_matches('/'))
            };
            args.push(mode.to_string());
            args.push(host_path.clone());
            args.push(host_path);
        }
        // The workspace itself is always writable inside the sandbox.
        args.push("--bind".to_string());
        args.push(workspace.to_string());
        args.push(workspace.to_string());
        if self.network.hosts.is_empty() {
            args.push("--unshare-net".to_string());
        }
        args.push("--chdir".to_string());
        args.push(workspace.to_string());
        args
    }

    /// systemd scope properties for this profile.
    pub fn systemd_properties(&self) -> Vec<String> {
        let mut props = vec![
            "NoNewPrivileges=yes".to_string(),
            "PrivateTmp=yes".to_string(),
            "ProtectSystem=strict".to_string(),
            "ProtectHome=yes".to_string(),
            "ProtectKernelTunables=yes".to_string(),
            "ProtectKernelModules=yes".to_string(),
            "ProtectControlGroups=yes".to_string(),
            "RestrictSUIDSGID=yes".to_string(),
            "LockPersonality=yes".to_string(),
            "MemoryDenyWriteExecute=yes".to_string(),
        ];
        if self.seccomp == SeccompTier::Strict {
            props.push("SystemCallFilter=~@mount @privileged @obsolete @debug".to_string());
            if self.network.hosts.is_empty() {
                props.push("RestrictAddressFamilies=AF_UNIX".to_string());
            }
        }
        if let Some(mib) = self.memory_mib {
            props.push(format!("MemoryMax={mib}M"));
        }
        props
    }

    /// Landlock handled-access bits implied by the path grants, as a readable
    /// summary. The actual ruleset is applied by the launcher; this is the
    /// profile's declaration of intent, checked against the launcher's result.
    pub fn landlock_access(&self) -> Vec<String> {
        let mut access = BTreeSet::new();
        for p in &self.paths {
            if p.read {
                access.insert("LANDLOCK_ACCESS_FS_READ_FILE".to_string());
                access.insert("LANDLOCK_ACCESS_FS_READ_DIR".to_string());
            }
            if p.write {
                access.insert("LANDLOCK_ACCESS_FS_WRITE_FILE".to_string());
                access.insert("LANDLOCK_ACCESS_FS_MAKE_REG".to_string());
                access.insert("LANDLOCK_ACCESS_FS_REMOVE_FILE".to_string());
            }
        }
        access.into_iter().collect()
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Compile a program's IR into an enforcement profile.
pub fn compile(ir: &Ir, program_index: usize) -> Result<EnforcementProfile, EnforceError> {
    let program = ir
        .programs
        .get(program_index)
        .ok_or(EnforceError::NoProgram(program_index))?;

    let mut caps: Vec<IrCapability> = program.capabilities.clone();
    collect_caps(&program.body, &mut caps);

    let mut paths: Vec<PathGrant> = Vec::new();
    let mut hosts: Vec<String> = Vec::new();
    let mut tools: Vec<String> = Vec::new();
    let mut wants_net = false;

    for cap in &caps {
        match cap.resource.as_str() {
            "fs.read" => {
                if let Some(p) = constraint_value(cap, "path") {
                    merge_path(&mut paths, &p, true, false);
                }
            }
            "fs.write" => {
                if let Some(p) = constraint_value(cap, "path") {
                    merge_path(&mut paths, &p, true, true);
                }
            }
            "net.connect" => {
                wants_net = true;
                if let Some(h) = constraint_value(cap, "host") {
                    if !hosts.contains(&h) {
                        hosts.push(h);
                    }
                }
            }
            "tool.run" => {
                if let Some(t) = constraint_value(cap, "tool").or_else(|| constraint_value(cap, "arg"))
                {
                    tools.push(t);
                }
            }
            "net.deny" => {
                // Explicit deny: no hosts, no net namespace.
            }
            _ => {}
        }
    }

    // A program that performs Net at all but declared no host cannot reach the
    // network; that is the safe reading of an empty grant.
    if !wants_net {
        hosts.clear();
    }

    let profile = EnforcementProfile {
        program: program.name.clone(),
        paths,
        network: NetworkGrant { hosts },
        tools,
        seccomp: SeccompTier::Strict,
        namespaces: true,
        memory_mib: None,
        digest: String::new(),
    };
    let digest = profile.compute_digest();
    Ok(EnforcementProfile { digest, ..profile })
}

fn merge_path(paths: &mut Vec<PathGrant>, path: &str, read: bool, write: bool) {
    if let Some(existing) = paths.iter_mut().find(|p| p.path == path) {
        existing.read |= read;
        existing.write |= write;
    } else {
        paths.push(PathGrant {
            path: path.to_string(),
            read,
            write,
        });
    }
}

fn constraint_value(cap: &IrCapability, dimension: &str) -> Option<String> {
    cap.constraints
        .iter()
        .find(|c| c.dimension == dimension)
        .map(|c| c.value.clone())
}

fn collect_caps(block: &nox_lang::ir::IrBlock, out: &mut Vec<IrCapability>) {
    for stmt in &block.statements {
        match stmt {
            IrStmt::Let { value, .. } | IrStmt::Expr { expr: value } => collect_expr_caps(value, out),
            IrStmt::If {
                cond,
                then_block,
                else_block,
            } => {
                collect_expr_caps(cond, out);
                collect_caps(then_block, out);
                if let Some(e) = else_block {
                    collect_caps(e, out);
                }
            }
            IrStmt::For { iter, body, .. } => {
                collect_expr_caps(iter, out);
                collect_caps(body, out);
            }
            IrStmt::While { cond, body, .. } => {
                collect_expr_caps(cond, out);
                collect_caps(body, out);
            }
            IrStmt::Return { value } => {
                if let Some(v) = value {
                    collect_expr_caps(v, out);
                }
            }
        }
    }
}

fn collect_expr_caps(expr: &IrExpr, out: &mut Vec<IrCapability>) {
    match expr {
        IrExpr::Spawn { capabilities, .. } | IrExpr::Install { capabilities, .. } => {
            out.extend(capabilities.iter().cloned())
        }
        IrExpr::Call { callee, args } => {
            collect_expr_caps(callee, out);
            for a in args {
                collect_expr_caps(a, out);
            }
        }
        IrExpr::Delegate { callee, args, .. } => {
            collect_expr_caps(callee, out);
            for a in args {
                collect_expr_caps(a, out);
            }
        }
        IrExpr::List { items } => {
            for i in items {
                collect_expr_caps(i, out);
            }
        }
        IrExpr::Record { fields } => {
            for (_, v) in fields {
                collect_expr_caps(v, out);
            }
        }
        _ => {}
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EnforceError {
    NoProgram(usize),
}

#[cfg(test)]
mod tests {
    use super::*;
    use nox_lang::{compile_ir, parse};

    fn profile_of(source: &str) -> EnforcementProfile {
        let module = parse(source).unwrap();
        let ir = compile_ir(&module);
        compile(&ir, 0).unwrap()
    }

    #[test]
    fn home_is_never_bound_and_workspace_is_writable() {
        let profile = profile_of(include_str!("../../nox-lang/tests/fixtures/fix_issue.nox"));
        let args = profile.bwrap_args("/work");
        assert!(
            !args.iter().any(|a| a == "/home" || a.starts_with("/home/")),
            "home must not be bound: {args:?}"
        );
        assert!(args.windows(3).any(|w| w[0] == "--bind" && w[1] == "/work"));
        assert!(args.contains(&"--unshare-all".to_string()));
    }

    #[test]
    fn no_net_grant_unshares_the_network() {
        let profile = profile_of(include_str!("../../nox-lang/tests/fixtures/fix_issue.nox"));
        let args = profile.bwrap_args("/work");
        assert!(
            args.contains(&"--unshare-net".to_string()),
            "no host grant must unshare net: {args:?}"
        );
        assert!(profile
            .systemd_properties()
            .contains(&"RestrictAddressFamilies=AF_UNIX".to_string()));
    }

    #[test]
    fn net_grant_is_recorded_and_keeps_network() {
        let profile = profile_of(include_str!("../../nox-lang/tests/fixtures/install_skill.nox"));
        assert_eq!(profile.network.hosts, vec!["api.example.com".to_string()]);
        let args = profile.bwrap_args("/work");
        assert!(!args.contains(&"--unshare-net".to_string()));
    }

    #[test]
    fn read_and_write_grants_are_distinct() {
        let profile = profile_of(include_str!("../../nox-lang/tests/fixtures/fix_issue.nox"));
        let read = profile
            .paths
            .iter()
            .find(|p| p.path == "repo/**")
            .expect("read grant");
        assert!(read.read && !read.write);
        let write = profile
            .paths
            .iter()
            .find(|p| p.path == "repo/src/**")
            .expect("write grant");
        assert!(write.read && write.write);
    }

    #[test]
    fn digest_is_stable_and_covers_the_grants() {
        let a = profile_of(include_str!("../../nox-lang/tests/fixtures/fix_issue.nox"));
        let b = profile_of(include_str!("../../nox-lang/tests/fixtures/fix_issue.nox"));
        assert_eq!(a.digest, b.digest);
        assert_eq!(a.digest, a.compute_digest());

        let mut widened = a.clone();
        merge_path(&mut widened.paths, "home/**", true, true);
        assert_ne!(
            widened.compute_digest(),
            a.digest,
            "a widened profile must have a different digest"
        );
    }

    #[test]
    fn strict_tier_denies_dangerous_syscalls() {
        let profile = profile_of(include_str!("../../nox-lang/tests/fixtures/fix_issue.nox"));
        let props = profile.systemd_properties();
        assert!(props.iter().any(|p| p.starts_with("SystemCallFilter=~@mount")));
        assert!(props.contains(&"ProtectHome=yes".to_string()));
        assert!(props.contains(&"NoNewPrivileges=yes".to_string()));
    }
}
