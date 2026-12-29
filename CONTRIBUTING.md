# Contributing

This is a pre-release research runtime. The most useful contribution right now
is a reproducible bug, not a feature.

## Ground rules

1. **One change per commit.** A commit that fixes a bug and renames a type is
   two commits.
2. **A test that fails before and passes after.** If you cannot make it fail
   first, the test does not prove the fix.
3. **No claim a command cannot reproduce.** If a document says a number, a
   command in the same repository must produce it.
4. **Say what is not done.** A gap in a document is cheaper than a gap in a
   user's trust.

## Getting set up

```bash
git clone https://github.com/Beckettsapere824/nox-core
cd nox-core
cargo test --workspace
```

Before opening a pull request, run all three:

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
nix flake check        # if you have Nix
```

CI runs the same commands. A warning is a failure; manifest warnings included.

## What to work on

Good first issues are labelled `good first issue`. They are scoped to one file
and one test. If you want to work on a gap from the README's table, open an issue
first: those need a design decision, not just code.

## Code conventions

- Comments explain **why**, especially why a check exists and what failure it
  prevents. A comment that restates the code is noise.
- Errors are typed and named after what was refused, not after the layer that
  refused it.
- A test that simulates a failure is weaker than one that causes it. Prefer a
  real `SIGKILL`, a real file, a real socket.
- No `unwrap()` in library code. In tests it is fine.

## Trademark

"Nox" and the project name are not licensed for use in a way that suggests
endorsement of a derivative product. Fork freely under Apache-2.0; do not present
a fork as the official project.

## Code of conduct

Be specific, be kind, argue about the code. Harassment is not tolerated. Report
concerns to the maintainer listed in `Cargo.toml`.

## Security

Do not open a public issue for a security problem. Email the maintainer. This is
a pre-release with no security guarantees, but a capability bypass is exactly the
kind of report that matters most.
