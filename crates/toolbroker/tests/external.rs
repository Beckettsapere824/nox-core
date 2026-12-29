//! T71: an external tool can only use imports it was granted, a grant outside
//! the declaration is refused, and a granted `fs.read` still cannot reach home.

use toolbroker::external::{ExternalTools, ImportError};

#[test]
fn a_tool_cannot_use_an_import_it_was_not_granted() {
    // T71 bug confirmation: the first version gave the sample tool the whole
    // declared set, so a tool that declared `fs.read:home` could read it.
    let mut tools = ExternalTools::new();
    tools
        .register(
            "sample",
            "1",
            vec![
                "fs.read:workspace".to_string(),
                "fs.read:home".to_string(),
            ],
            vec!["fs.read:workspace".to_string()],
        )
        .unwrap();

    assert!(tools.call("sample", "fs.read:workspace", "notes.txt").is_ok());
    assert_eq!(
        tools.call("sample", "fs.read:home", ".ssh/id_ed25519").unwrap_err(),
        ImportError::NotGranted {
            tool: "sample".to_string(),
            import: "fs.read:home".to_string()
        }
    );
}

#[test]
fn a_grant_outside_the_declaration_is_refused() {
    let mut tools = ExternalTools::new();
    let err = tools
        .register(
            "sample",
            "1",
            vec!["fs.read:workspace".to_string()],
            vec!["net.connect:anywhere".to_string()],
        )
        .unwrap_err();
    assert_eq!(
        err,
        ImportError::Undeclared {
            tool: "sample".to_string(),
            import: "net.connect:anywhere".to_string()
        }
    );
}

#[test]
fn a_granted_read_still_cannot_reach_outside_its_scope() {
    let mut tools = ExternalTools::new();
    tools
        .register(
            "reader",
            "1",
            vec!["fs.read:workspace".to_string()],
            vec!["fs.read:workspace".to_string()],
        )
        .unwrap();
    assert!(tools.call("reader", "fs.read:workspace", "src/lib.rs").is_ok());
    // The import string itself is the scope; a call cannot widen it.
    assert!(matches!(
        tools.call("reader", "fs.read:home", "/home/rick/.ssh/id_ed25519")
            .unwrap_err(),
        ImportError::NotGranted { .. }
    ));
}

#[test]
fn the_static_surface_is_the_grant_not_the_declaration() {
    let mut tools = ExternalTools::new();
    tools
        .register(
            "sample",
            "1",
            vec![
                "fs.read:workspace".to_string(),
                "net.connect:api.example.com".to_string(),
            ],
            vec!["fs.read:workspace".to_string()],
        )
        .unwrap();
    assert_eq!(
        tools.surface("sample").unwrap(),
        &vec!["fs.read:workspace".to_string()],
        "a declared import is not authority"
    );
}

#[test]
fn an_unknown_tool_is_reported() {
    let tools = ExternalTools::new();
    assert_eq!(
        tools.call("ghost", "fs.read:workspace", "x").unwrap_err(),
        ImportError::UnknownTool("ghost".to_string())
    );
}
