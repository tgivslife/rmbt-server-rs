mod parser;

use rmbt_server::config::SecretKey;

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
