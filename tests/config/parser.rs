use std::net::SocketAddr;
use std::path::PathBuf;

use log::LevelFilter;
use rmbt_server::config::parser::{
    Cli, parse_addr, parse_cli, parse_syslog_target, read_secret_keys,
};

fn cli(args: &[&str]) -> Cli {
    try_cli(args)
        .unwrap()
        .expect("should not stop after printing")
}

fn try_cli(args: &[&str]) -> anyhow::Result<Option<Cli>> {
    let args: Vec<String> = args.iter().map(ToString::to_string).collect();
    parse_cli(&args)
}

fn addrs(list: &[&str]) -> Vec<SocketAddr> {
    list.iter().map(|a| a.parse().unwrap()).collect()
}

/// A key file that is removed again at the end of the test.
struct KeyFile(PathBuf);

impl KeyFile {
    fn new(name: &str, content: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("rmbt-server-{}-{name}.key", std::process::id()));
        std::fs::write(&path, content).unwrap();
        Self(path)
    }

    fn read(&self) -> anyhow::Result<Vec<(String, String)>> {
        let keys = read_secret_keys(self.0.to_str().unwrap())?;
        Ok(keys.into_iter().map(|k| (k.key, k.label)).collect())
    }
}

impl Drop for KeyFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

// ── Command line ──────────────────────────────────────────────────────────

#[test]
fn without_options_only_the_default_tls_addresses_are_set() {
    let c = cli(&[]);
    assert_eq!(c.tcp_addrs, addrs(&[]));
    assert_eq!(c.tls_addrs, addrs(&["[::]:443", "0.0.0.0:443"]));
    assert_eq!(c.config.num_workers, 200);
    assert_eq!(c.config.secret_key_path, "secret.key");
    assert_eq!(c.config.log_level, LevelFilter::Off);
    assert!(c.config.check_token);
    assert!(!c.config.v2_only && !c.config.tls13_only && !c.config.hsts && !c.config.log_full_ip);
    assert!(
        c.config.cert_path.is_none()
            && c.config.key_path.is_none()
            && c.config.syslog_target.is_none()
    );
}

#[test]
fn every_option_reaches_the_config() {
    let c = cli(&[
        "-s",
        "-l",
        "8080",
        "-L",
        "[::1]:8443",
        "-c",
        "cert.pem",
        "-k",
        "key.pem",
        "--tls13-only",
        "--hsts",
        "-S",
        "my.key",
        "-t",
        "16",
        "--no-token-check",
        "--v2-only",
        "-log",
        "debug",
        "--syslog",
        "192.0.2.1",
        "--log-full-ip",
    ]);
    assert_eq!(c.tcp_addrs, addrs(&["0.0.0.0:8080"]));
    assert_eq!(c.config.cert_path.as_deref(), Some("cert.pem"));
    assert_eq!(c.config.key_path.as_deref(), Some("key.pem"));
    assert_eq!(c.config.secret_key_path, "my.key");
    assert_eq!(c.config.num_workers, 16);
    assert_eq!(c.config.log_level, LevelFilter::Debug);
    assert_eq!(
        c.config.syslog_target,
        Some("192.0.2.1:514".parse().unwrap())
    );
    assert!(!c.config.check_token);
    assert!(c.config.v2_only && c.config.tls13_only && c.config.hsts && c.config.log_full_ip);
}

#[test]
fn listen_addresses_add_up_and_replace_the_tls_default() {
    let c = cli(&[
        "-l",
        "80",
        "-l",
        "[::1]:81",
        "-L",
        "8443",
        "-L",
        "127.0.0.1:9443",
    ]);
    assert_eq!(c.tcp_addrs, addrs(&["0.0.0.0:80", "[::1]:81"]));
    assert_eq!(c.tls_addrs, addrs(&["0.0.0.0:8443", "127.0.0.1:9443"]));
}

#[test]
fn help_and_version_stop_after_printing() {
    for flag in ["-h", "--help", "-v", "--version"] {
        assert!(try_cli(&[flag]).unwrap().is_none(), "{flag}");
    }
}

#[test]
fn invalid_values_are_errors() {
    for args in [
        ["-l", "nope"],
        ["-L", "1.2.3.4"],
        ["-t", "many"],
        ["-t", "-1"],
        ["-log", "loud"],
        ["--syslog", "host"],
    ] {
        assert!(try_cli(&args).is_err(), "{args:?}");
    }
}

/// As in the original: an option at the end without its value is ignored.
#[test]
fn a_missing_value_at_the_end_is_ignored() {
    for flag in ["-l", "-L", "-c", "-k", "-S", "-t", "-log", "--syslog"] {
        let c = cli(&[flag]);
        assert!(c.tcp_addrs.is_empty(), "{flag}");
        assert_eq!(c.tls_addrs.len(), 2, "{flag}");
        assert_eq!(c.config.num_workers, 200, "{flag}");
    }
}

// ── Addresses ─────────────────────────────────────────────────────────────

#[test]
fn listen_address_forms() {
    for (given, expected) in [
        ("443", "0.0.0.0:443"),
        (" 443 ", "0.0.0.0:443"),
        ("127.0.0.1:8080", "127.0.0.1:8080"),
        ("[::]:443", "[::]:443"),
        ("[2001:db8::1]:5000", "[2001:db8::1]:5000"),
    ] {
        assert_eq!(
            parse_addr(given).unwrap(),
            expected.parse().unwrap(),
            "{given}"
        );
    }
    for bad in [
        "",
        "65536",
        "1.2.3.4",
        "::1",
        "[::1]",
        "[::1]443",
        "localhost:443",
        "1.2.3.4:x",
    ] {
        assert!(parse_addr(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn syslog_port_defaults_to_514() {
    for (given, expected) in [
        ("192.0.2.1", "192.0.2.1:514"),
        ("192.0.2.1:1514", "192.0.2.1:1514"),
        ("2001:db8::1", "[2001:db8::1]:514"),
        ("[2001:db8::1]:1514", "[2001:db8::1]:1514"),
    ] {
        assert_eq!(
            parse_syslog_target(given).unwrap(),
            expected.parse().unwrap(),
            "{given}"
        );
    }
    for bad in ["", "514", "collector.example", "192.0.2.1:"] {
        assert!(parse_syslog_target(bad).is_err(), "{bad:?}");
    }
}

// ── Secret key file ───────────────────────────────────────────────────────

#[test]
fn keys_keep_their_order_and_label() {
    let f = KeyFile::new(
        "labels",
        "firstkey production\n  secondkey   old server  \r\nthirdkey\n",
    );
    let pair = |k: &str, l: &str| (k.to_string(), l.to_string());
    assert_eq!(
        f.read().unwrap(),
        [
            pair("firstkey", "production"),
            pair("secondkey", "old server"),
            pair("thirdkey", "")
        ]
    );
}

#[test]
fn comments_and_short_lines_are_skipped() {
    let f = KeyFile::new("skipped", "# a comment\n\nabcd\nabcde\n");
    assert_eq!(f.read().unwrap(), [("abcde".to_string(), String::new())]);
}

#[test]
fn a_file_without_keys_or_no_file_is_an_error() {
    let f = KeyFile::new("empty", "# only a comment\nabc\n");
    assert!(
        f.read()
            .unwrap_err()
            .to_string()
            .starts_with("no valid keys found in")
    );
    let missing = read_secret_keys("does/not/exist.key")
        .unwrap_err()
        .to_string();
    assert!(
        missing.starts_with("cannot open secret key file 'does/not/exist.key': "),
        "{missing}"
    );
}
