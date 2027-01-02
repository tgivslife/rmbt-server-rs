// Based on open-rmbt-server by RTR-NetTest (Apache-2.0), modified. See NOTICE.

use std::io;

use super::{Request, Response};
use crate::json::Json;
use crate::logger::cut_long_words;
use crate::stream::Transport;

/// The JSON body of `GET /version`, modelled on
/// `GET /RMBTControlServer/version` of the control server but with the
/// version only, e.g. `{"version":"v1.9.0-1-g0601658(dev)"}`.
pub fn body() -> String {
    Json::new().str("version", &version()).done()
}

/// `v<version>(<branch>)`; without a known branch just `v<version>`.
fn version() -> String {
    let branch = env!("RMBT_SERVER_BRANCH");
    if branch.is_empty() {
        format!("v{}", env!("RMBT_SERVER_VERSION"))
    } else {
        format!("v{}({branch})", env!("RMBT_SERVER_VERSION"))
    }
}

/// Answer one request to `/version`.  Returns a short summary for logging.
pub fn handle(client: &mut Transport, request: &Request, add_hsts: bool) -> io::Result<String> {
    let method = request.method();
    // Browsers may call it cross-origin; a plain GET needs no preflight.
    let answer = Response::cross_origin(request, "200 OK").body("application/json", body());
    let response = match method {
        "GET" => answer,
        "HEAD" => answer.without_body(),
        _ => Response::cross_origin(request, "405 Method Not Allowed").header("Allow", "GET, HEAD"),
    };
    response.send(client, add_hsts)?;
    let method = cut_long_words(method);
    Ok(format!("{method} /version -> {}", response.code()))
}
