//! Real client process for IPC conformance tests.
//!
//! Usage: nox-ipc-peer <socket> <json-envelope> [--twice]
//! Prints one JSON reply per sent frame, one line each.

use std::os::unix::net::UnixStream;

use nox_ipc::{read_reply, write_frame, Envelope};

fn main() {
    let mut args = std::env::args().skip(1);
    let socket = args.next().expect("socket path");
    let json = args.next().expect("envelope json");
    let twice = args.next().as_deref() == Some("--twice");

    let envelope: Envelope = serde_json::from_str(&json).expect("valid envelope json");

    let mut stream = UnixStream::connect(&socket).expect("connect");
    let attempts = if twice { 2 } else { 1 };
    for _ in 0..attempts {
        write_frame(&mut stream, &envelope).expect("write frame");
        match read_reply(&mut stream) {
            Ok(reply) => println!(
                "{}",
                serde_json::to_string(&reply).expect("serialize reply")
            ),
            Err(err) => {
                println!("{}", serde_json::to_string(&err).expect("serialize error"));
                return;
            }
        }
    }
}
