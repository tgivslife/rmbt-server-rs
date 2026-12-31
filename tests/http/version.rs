// Based on open-rmbt-server by RTR-NetTest (Apache-2.0), modified. See NOTICE.

use rmbt_server::http::version::body;

use crate::support::net::serve;

#[test]
fn body_is_json_with_the_build_version() {
    let v: serde_json::Value = serde_json::from_str(&body()).unwrap();
    let s = v["version"].as_str().unwrap();
    assert!(
        s.starts_with(&format!("v{}", env!("RMBT_SERVER_VERSION"))),
        "{s}"
    );
    assert_eq!(
        s.ends_with(')'),
        !env!("RMBT_SERVER_BRANCH").is_empty(),
        "{s}"
    );
    assert_eq!(v.as_object().unwrap().len(), 1);
}

// ── Not covered by the original's tests ─────────────────────────────────────────

#[test]
fn get_is_answered_with_the_version() {
    let (response, served) = serve("GET /version HTTP/1.1\r\nHost: x\r\n\r\n", false, &[]);
    let body = body();
    assert_eq!(
        response,
        format!(
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    );
    assert_eq!(served.unwrap(), "GET /version -> 200");
}

/// Monitoring tools ask this way.
#[test]
fn head_gets_the_same_without_the_body() {
    let rest = "/version HTTP/1.1\r\nOrigin: https://example.com\r\n\r\n";
    let (get, _) = serve(&format!("GET {rest}"), true, &[]);
    let (head, served) = serve(&format!("HEAD {rest}"), true, &[]);
    assert_eq!(head + &body(), get);
    assert_eq!(served.unwrap(), "HEAD /version -> 200");
}

#[test]
fn other_methods_are_refused() {
    let (response, served) = serve("DELETE /version HTTP/1.1\r\n\r\n", false, &[]);
    assert_eq!(
        response,
        "HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\nAllow: GET, HEAD\r\nContent-Length: 0\r\n\r\n"
    );
    assert_eq!(served.unwrap(), "DELETE /version -> 405");
}

#[test]
fn browsers_may_call_it_from_another_site() {
    let (response, _) = serve(
        "GET /version?a=b HTTP/1.1\r\norigin: https://example.com\r\n\r\n",
        true,
        &[],
    );
    let head = "HTTP/1.1 200 OK\r\nConnection: close\r\n\
                Strict-Transport-Security: max-age=31536000\r\nAccess-Control-Allow-Origin: *\r\n";
    assert!(response.starts_with(head), "{response}");

    let request = "POST /version HTTP/1.1\r\nOrigin: https://example.com\r\n\r\n";
    let (response, _) = serve(request, false, &[]);
    let head = "HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\
                Access-Control-Allow-Origin: *\r\nAllow: GET, HEAD\r\n";
    assert!(response.starts_with(head), "{response}");
}
