use rmbt_server::config::constants::GREETING;

/// With any other version, RTR's web client keeps to chunks of 4 KiB and measures too little on
/// fast lines.
#[test]
fn the_greeting_is_that_of_a_version_1() {
    assert!(GREETING.starts_with("RMBTv1."), "{GREETING}");
    assert!(GREETING.ends_with('\n'), "{GREETING:?}");
}
