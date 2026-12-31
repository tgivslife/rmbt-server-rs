mod constants;
mod parser;

use std::time::Duration;

use rmbt_server::config::{Config, SecretKey};

#[test]
fn a_secret_key_does_not_show_in_debug_output() {
    let key = SecretKey {
        key: "topsecret".into(),
        label: "control-a".into(),
    };
    for text in [format!("{key:?}"), format!("{key:#?}")] {
        assert!(!text.contains("topsecret"), "{text}");
        assert!(text.contains("control-a"), "{text}");
    }
}

#[test]
fn the_time_limits_without_options() {
    let config = Config::default();
    let limits = [
        config.login_limit,
        config.upload_limit,
        config.measurement_limit,
        config.socket_timeout,
    ];
    assert_eq!(limits, [30, 60, 300, 30].map(Duration::from_secs));
}
