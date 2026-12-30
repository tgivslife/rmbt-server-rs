// Based on open-rmbt-server by RTR-NetTest (Apache-2.0), modified. See NOTICE.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::Context;
use log::LevelFilter;

use crate::config::constants::{DEFAULT_TLS_PORT, MIN_KEY_LENGTH};
use crate::config::{Config, SecretKey};

// ─── Secret key file ─────────────────────────────────────────────────────────

/// Load HMAC secret keys from a file.
///
/// File format (one key per line, optional label after a space or tab):
/// ```text
/// mysecretkey1 production
/// oldsecretkey staging
/// ```
/// Empty lines and those starting with `#` are skipped. A key with fewer than
/// `MIN_KEY_LENGTH` characters is an error: it would be easy to guess, and most
/// likely a passphrase with spaces, of which only the first word is the key.
/// Multiple keys allow key rotation: the server tries all keys and accepts
/// whichever matches.
pub fn read_secret_keys(path: &str) -> anyhow::Result<Vec<SecretKey>> {
    use std::fs;
    let content = fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("cannot open secret key file '{path}': {e}"))?;

    // Some Windows editors put a byte order mark in front of a text. It is no part of the first
    // key, and must not turn a comment into one that anybody could guess.
    let content = content.strip_prefix('\u{feff}').unwrap_or(&content);

    let mut keys = Vec::new();
    for (line, number) in content.lines().zip(1..) {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, label) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
        if key.len() < MIN_KEY_LENGTH {
            // Without the key, as this gets into the log.
            anyhow::bail!(
                "secret key file '{path}' has a key with fewer than {MIN_KEY_LENGTH} characters \
                 in line {number}; a key ends at the first space or tab, the rest is its label"
            );
        }
        keys.push(SecretKey {
            key: key.to_string(),
            label: label.trim().to_string(),
        });
    }
    if keys.is_empty() {
        return Err(anyhow::anyhow!("no valid keys found in '{path}'"));
    }
    Ok(keys)
}

// ─── CLI argument parser ──────────────────────────────────────────────────────

/// Fully-resolved configuration parsed from the command line: the runtime
/// [`Config`] plus the listen addresses (which are not part of `Config`).
pub struct Cli {
    pub config: Config,
    pub tcp_addrs: Vec<SocketAddr>,
    pub tls_addrs: Vec<SocketAddr>,
}

/// Parse the command-line arguments into the final configuration.
/// Returns `None` if the process should exit after printing (--help/--version).
pub fn parse_cli(args: &[String]) -> anyhow::Result<Option<Cli>> {
    // All settings start from the built-in defaults and are overridden by flags.
    let mut config = Config::default();
    let mut tcp_addrs: Vec<SocketAddr> = Vec::new();
    let mut tls_addrs: Vec<SocketAddr> = Vec::new();

    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let mut value = || {
            args.next()
                .with_context(|| format!("{arg} needs a value after it"))
        };
        match arg.as_str() {
            "-l" => tcp_addrs.push(parse_addr(value()?)?),
            "-L" => tls_addrs.push(parse_addr(value()?)?),
            "-c" => config.cert_path = Some(value()?.clone()),
            "-k" => config.key_path = Some(value()?.clone()),
            "--tls13-only" => config.tls13_only = true,
            "--hsts" => config.hsts = true,
            "-S" => config.secret_key_path.clone_from(value()?),
            "-t" => config.num_workers = parse_workers(value()?)?,
            "--logins-per-address" => config.logins_per_address = Some(parse_logins(value()?)?),
            "-log" => config.log_level = parse_log_level(value()?)?,
            "-s" => {} // legacy: "start as server" — no-op, always server mode
            "--no-token-check" => config.check_token = false,
            "--v2-only" => config.v2_only = true,
            "--syslog" => config.syslog_target = Some(parse_syslog_target(value()?)?),
            "--log-full-ip" => config.log_full_ip = true,
            "--help" | "-h" => {
                print_help();
                return Ok(None);
            }
            "-v" | "--version" => {
                println!("rmbt-server {}", env!("RMBT_SERVER_VERSION"));
                return Ok(None);
            }
            unknown => {
                eprintln!("unknown option '{unknown}'\n");
                print_help();
                std::process::exit(1);
            }
        }
    }

    match (&config.cert_path, &config.key_path) {
        (Some(_), None) => anyhow::bail!("-c also needs -k, the private key of the certificate"),
        (None, Some(_)) => anyhow::bail!("-k also needs -c, the certificate"),
        (None, None) if !tls_addrs.is_empty() => {
            anyhow::bail!("-L also needs -c and -k, the certificate and its private key")
        }
        _ => {}
    }

    // TCP has no default — plain TCP must be explicitly requested with -l.
    // TLS defaults to both IPv6 (::) and IPv4 (0.0.0.0) on the default TLS port.
    if tls_addrs.is_empty() {
        tls_addrs.push(SocketAddr::new(
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            DEFAULT_TLS_PORT,
        ));
        tls_addrs.push(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            DEFAULT_TLS_PORT,
        ));
    }

    Ok(Some(Cli {
        config,
        tcp_addrs,
        tls_addrs,
    }))
}

/// Parse a listen address: bare port, IPv4:port, [IPv6]:port.
pub fn parse_addr(s: &str) -> anyhow::Result<SocketAddr> {
    let s = s.trim();
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Ok(sa);
    }
    // [IPv6]:port
    if s.starts_with('[')
        && let Some(end) = s.rfind(']')
        && let Some(port_str) = s[end + 1..].strip_prefix(':')
        && let (Ok(ip), Ok(port)) = (s[1..end].parse::<Ipv6Addr>(), port_str.parse::<u16>())
    {
        return Ok(SocketAddr::new(IpAddr::V6(ip), port));
    }
    // IPv4:port
    if let Some((ip_s, port_s)) = s.split_once(':')
        && let (Ok(ip), Ok(port)) = (ip_s.parse::<Ipv4Addr>(), port_s.parse::<u16>())
    {
        return Ok(SocketAddr::new(IpAddr::V4(ip), port));
    }
    // bare port → 0.0.0.0:port
    if let Ok(port) = s.parse::<u16>() {
        return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port));
    }
    Err(anyhow::anyhow!("invalid address: '{s}'"))
}

/// Parse a syslog target of the form `IP` or `IP:port` (port defaults to 514).
/// IPv6 addresses must be bracketed when a port is given (`[::1]:514`).
pub fn parse_syslog_target(s: &str) -> anyhow::Result<SocketAddr> {
    let s = s.trim();
    if let Ok(addr) = s.parse::<SocketAddr>() {
        return Ok(addr);
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, 514));
    }
    Err(anyhow::anyhow!(
        "invalid syslog target: '{s}' (expected IP or IP:port)"
    ))
}

fn parse_workers(s: &str) -> anyhow::Result<usize> {
    s.parse()
        .ok()
        .filter(|n| *n > 0)
        .with_context(|| format!("invalid number of worker threads: '{s}' (expected 1 or more)"))
}

fn parse_logins(s: &str) -> anyhow::Result<usize> {
    s.parse()
        .ok()
        .with_context(|| format!("invalid number of logins: '{s}' (expected 0 or more)"))
}

fn parse_log_level(s: &str) -> anyhow::Result<LevelFilter> {
    s.parse().ok().with_context(|| {
        format!("invalid log level: '{s}' (expected off, error, warn, info, debug or trace)")
    })
}

fn print_help() {
    println!(
        "rmbt-server — RMBT network measurement server\n\
         \n\
         USAGE:\n\
         \trmbt-server [OPTIONS]\n\
         \n\
         OPTIONS:\n\
         \t-l ADDRESS   TCP listen address  (no default; TCP disabled unless specified)\n\
         \t-L ADDRESS   TLS listen address  (default: [::]:443 and 0.0.0.0:443)\n\
         \t-c PATH      TLS certificate file (PEM)\n\
         \t-k PATH      TLS private key file (PEM)\n\
         \t--tls13-only Restrict TLS to version 1.3 (reject TLS 1.2)\n\
         \t--hsts       Send an HSTS header (Strict-Transport-Security: max-age=31536000) on TLS responses\n\
         \t-S PATH      Secret key file (default: secret.key)\n\
         \t-t N         Worker thread count  (default: 200)\n\
         \t--logins-per-address N  Workers that one address may hold without a login (default: a quarter of -t, at least 20; 0: no limit)\n\
         \t--no-token-check  Accept all measurement tokens without HMAC verification (testing/debugging only; /ip still checks tokens)\n\
         \t--v2-only    Accept only v2 tokens (SHA256, IP+time bound); reject legacy v1 tokens (measurement only; /ip still needs the v1 part)\n\
         \t-log LEVEL   Log level: off | error | warn | info | debug | trace (default: off)\n\
         \t--syslog ADDRESS  Send structured per-connection events as UDP RFC 5424 to ADDRESS (IP or IP:port; port default 514)\n\
         \t--log-full-ip  Log the full client IP (default: anonymised, last octet dropped for IPv4, past /48 for IPv6)\n\
         \t-h, --help   Show this help\n\
         \t-v, --version Print version\n\
         \n\
         ADDRESS examples: \"443\", \"0.0.0.0:443\", \"[::]:443\"\n"
    );
}
