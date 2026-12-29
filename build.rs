// Based on open-rmbt-server v1.10.1 by RTR-NetTest (Apache-2.0), modified. See NOTICE.

// Resolve the version embedded in the binary at build time.
//
// The version reported by the server (logs, `--version`, `/version`, structured
// events) is not hardcoded in the source. It falls back to the package version
// "0.0.0-dev" (see Cargo.toml) and is overwritten here with the current git tag,
// so a release binary reports the tag it was built from. The greeting has another
// version, see `GREETING`.
//
// Resolution order:
//   1. `RMBT_SERVER_VERSION` env var — set by CI from the release tag (deterministic,
//      also works when building from a source tarball without a `.git`).
//   2. `git describe --tags` — the nearest tag for local/tagged builds.
//   3. `CARGO_PKG_VERSION` ("0.0.0-dev") — the hardcoded fallback.
//
// A single leading `v` is stripped (tags are `v1.7.0`) so `/version` reads
// `v1.7.0`, not `vv1.7.0`.
//
// The git branch (for `/version`) is resolved the same way: `RMBT_SERVER_BRANCH`
// env var, then `git rev-parse --abbrev-ref HEAD`, else empty (e.g. detached
// HEAD or no `.git`).

use std::process::Command;

fn main() {
    let version = env_override("RMBT_SERVER_VERSION")
        .or_else(git_describe)
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());

    let version = version.strip_prefix('v').unwrap_or(&version);

    let branch = env_override("RMBT_SERVER_BRANCH")
        .or_else(git_branch)
        .unwrap_or_default();

    println!("cargo:rustc-env=RMBT_SERVER_VERSION={version}");
    println!("cargo:rustc-env=RMBT_SERVER_BRANCH={branch}");

    // Rebuild when the tag, the branch or an override changes.
    println!("cargo:rerun-if-env-changed=RMBT_SERVER_VERSION");
    println!("cargo:rerun-if-env-changed=RMBT_SERVER_BRANCH");
    println!("cargo:rerun-if-changed=.git/HEAD");
    println!("cargo:rerun-if-changed=.git/refs/tags");
}

/// An explicit value for `name` set in the build environment, if non-empty.
fn env_override(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// The current git branch, if git is present and HEAD is not detached.
fn git_branch() -> Option<String> {
    let out = Command::new("git")
        .args(["rev-parse", "--abbrev-ref", "HEAD"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let b = String::from_utf8(out.stdout).ok()?.trim().to_string();
    (!b.is_empty() && b != "HEAD").then_some(b)
}

/// The nearest git tag via `git describe --tags`, if git and a tag are present.
fn git_describe() -> Option<String> {
    let out = Command::new("git")
        .args(["describe", "--tags", "--dirty"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let v = String::from_utf8(out.stdout).ok()?.trim().to_string();
    (!v.is_empty()).then_some(v)
}
