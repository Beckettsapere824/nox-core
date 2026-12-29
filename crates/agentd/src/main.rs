use std::process::ExitCode;

use agentd::AgentState;

fn main() -> ExitCode {
    // The supervisor daemon. T51 provides the state machine; the socket loop
    // and durable workflow land in T52–T57.
    let state = AgentState::new();
    println!(
        "agentd {} ready ({} instances, log {} events)",
        env!("CARGO_PKG_VERSION"),
        state.len(),
        state.log().len()
    );
    ExitCode::SUCCESS
}
