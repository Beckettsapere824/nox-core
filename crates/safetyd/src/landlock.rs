//! Landlock ruleset for a worker: filesystem access is limited to the declared
//! paths, and a worker cannot write outside them even without bwrap.
//!
//! This applies the kernel interface directly (no liblandlock). The ruleset is
//! installed after `PR_SET_NO_NEW_PRIVS`, which is required for an unprivileged
//! process, and the ABI is probed before use rather than assumed.

use std::ffi::CString;
use std::io;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;

use libc::{c_char, c_int, c_long, c_void};

const SYS_LANDLOCK_CREATE_RULESET: c_long = 444;
const SYS_LANDLOCK_ADD_RULE: c_long = 445;
const SYS_LANDLOCK_RESTRICT_SELF: c_long = 446;

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

/// Access bits from `linux/landlock.h`. Kept as constants so the code does not
/// depend on a libc version that may lag the kernel.
mod access {
    pub const EXECUTE: u64 = 1 << 0;
    pub const WRITE_FILE: u64 = 1 << 1;
    pub const READ_FILE: u64 = 1 << 2;
    pub const READ_DIR: u64 = 1 << 3;
    pub const REMOVE_DIR: u64 = 1 << 4;
    pub const REMOVE_FILE: u64 = 1 << 5;
    pub const MAKE_CHAR: u64 = 1 << 6;
    pub const MAKE_DIR: u64 = 1 << 7;
    pub const MAKE_REG: u64 = 1 << 8;
    pub const MAKE_SOCK: u64 = 1 << 9;
    pub const MAKE_FIFO: u64 = 1 << 10;
    pub const MAKE_BLOCK: u64 = 1 << 11;
    pub const MAKE_SYM: u64 = 1 << 12;
}

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
}

#[repr(C)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LandlockAbi(pub i64);

/// Probe the Landlock ABI version. `Err` carries the errno.
pub fn abi() -> Result<LandlockAbi, i32> {
    // SAFETY: null pointer with size 0 and the version flag is the documented
    // ABI probe.
    let rc = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error().raw_os_error().unwrap_or(-1))
    } else {
        Ok(LandlockAbi(rc))
    }
}

/// One grant: a path and whether it is writable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PathRule {
    pub path: String,
    pub write: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LandlockError {
    Unsupported(i32),
    Syscall {
        call: &'static str,
        errno: i32,
    },
    BadPath(String),
}

/// Build and install a ruleset: everything not listed is denied.
///
/// `read_paths` are granted read+execute; `write_paths` are granted the full
/// write set. The caller must already have called `PR_SET_NO_NEW_PRIVS`, or this
/// returns `EPERM` from the kernel.
pub fn restrict_self(read_paths: &[PathRule], write_paths: &[PathRule]) -> Result<(), LandlockError> {
    abi().map_err(LandlockError::Unsupported)?;

    let handled = access::READ_FILE
        | access::READ_DIR
        | access::EXECUTE
        | access::WRITE_FILE
        | access::REMOVE_DIR
        | access::REMOVE_FILE
        | access::MAKE_CHAR
        | access::MAKE_DIR
        | access::MAKE_REG
        | access::MAKE_SOCK
        | access::MAKE_FIFO
        | access::MAKE_BLOCK
        | access::MAKE_SYM;

    // ABI 1 has no REFER; the bits above exist from ABI 1 onward.
    let attr = RulesetAttr {
        handled_access_fs: handled,
    };
    // SAFETY: the attribute struct is plain data with the layout the kernel
    // expects for LANDLOCK_CREATE_RULESET_VERSION=0.
    let fd = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            &attr as *const RulesetAttr as *const c_void,
            std::mem::size_of::<RulesetAttr>(),
            0u32,
        )
    };
    if fd < 0 {
        return Err(LandlockError::Syscall {
            call: "landlock_create_ruleset",
            errno: io::Error::last_os_error().raw_os_error().unwrap_or(-1),
        });
    }
    // SAFETY: `fd` is a fresh owned descriptor from the kernel.
    let ruleset = unsafe { OwnedFd::from_raw_fd(fd as c_int) };

    let read_access = access::READ_FILE | access::READ_DIR | access::EXECUTE;
    let write_access = read_access
        | access::WRITE_FILE
        | access::REMOVE_DIR
        | access::REMOVE_FILE
        | access::MAKE_DIR
        | access::MAKE_REG
        | access::MAKE_SOCK
        | access::MAKE_FIFO
        | access::MAKE_SYM;

    for rule in read_paths {
        add_path_rule(ruleset.as_raw_fd(), &rule.path, read_access)?;
    }
    for rule in write_paths {
        let access = if rule.write { write_access } else { read_access };
        add_path_rule(ruleset.as_raw_fd(), &rule.path, access)?;
    }

    // SAFETY: `ruleset` is a valid ruleset descriptor and no_new_privs is the
    // caller's responsibility.
    let rc = unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset.as_raw_fd(), 0u32) };
    if rc < 0 {
        return Err(LandlockError::Syscall {
            call: "landlock_restrict_self",
            errno: io::Error::last_os_error().raw_os_error().unwrap_or(-1),
        });
    }
    Ok(())
}

fn add_path_rule(ruleset_fd: c_int, path: &str, access: u64) -> Result<(), LandlockError> {
    let c_path = CString::new(path).map_err(|_| LandlockError::BadPath(path.to_string()))?;
    // O_PATH is the descriptor type Landlock expects for a path rule.
    // SAFETY: the path is a valid C string.
    let path_fd = unsafe { libc::open(c_path.as_ptr() as *const c_char, libc::O_PATH | libc::O_CLOEXEC) };
    if path_fd < 0 {
        return Err(LandlockError::Syscall {
            call: "open(O_PATH)",
            errno: io::Error::last_os_error().raw_os_error().unwrap_or(-1),
        });
    }
    // SAFETY: `path_fd` is owned here and closed below.
    let path_owned = unsafe { OwnedFd::from_raw_fd(path_fd) };
    let attr = PathBeneathAttr {
        allowed_access: access,
        parent_fd: path_owned.as_raw_fd(),
    };
    // SAFETY: the attribute struct matches LANDLOCK_RULE_PATH_BENEATH.
    let rc = unsafe {
        libc::syscall(
            SYS_LANDLOCK_ADD_RULE,
            ruleset_fd,
            LANDLOCK_RULE_PATH_BENEATH,
            &attr as *const PathBeneathAttr as *const c_void,
            0u32,
        )
    };
    if rc < 0 {
        return Err(LandlockError::Syscall {
            call: "landlock_add_rule",
            errno: io::Error::last_os_error().raw_os_error().unwrap_or(-1),
        });
    }
    Ok(())
}

/// Set `PR_SET_NO_NEW_PRIVS`. Required before an unprivileged Landlock
/// restriction and also the base of the seccomp tier.
pub fn set_no_new_privs() -> io::Result<()> {
    // SAFETY: a plain prctl call with no pointers.
    let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1u64, 0u64, 0u64, 0u64) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Apply a ruleset to this process from a list of paths, granting write only to
/// paths marked writable. Returns the ABI in use.
pub fn confine(read_paths: &[&Path], write_paths: &[&Path]) -> Result<LandlockAbi, LandlockError> {
    let abi = abi().map_err(LandlockError::Unsupported)?;
    set_no_new_privs().map_err(|e| LandlockError::Syscall {
        call: "prctl(NO_NEW_PRIVS)",
        errno: e.raw_os_error().unwrap_or(-1),
    })?;
    let reads: Vec<PathRule> = read_paths
        .iter()
        .map(|p| PathRule {
            path: p.display().to_string(),
            write: false,
        })
        .collect();
    let writes: Vec<PathRule> = write_paths
        .iter()
        .map(|p| PathRule {
            path: p.display().to_string(),
            write: true,
        })
        .collect();
    restrict_self(&reads, &writes)?;
    Ok(abi)
}
