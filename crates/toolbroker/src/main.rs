fn main() {
    println!("toolbroker {}", env!("CARGO_PKG_VERSION"));
    let _ = nox_core::CRATE_NAME;
}

#[cfg(test)]
mod tests {
    #[test]
    fn binary_name_matches_crate() {
        assert_eq!(env!("CARGO_PKG_NAME"), "toolbroker");
    }
}
