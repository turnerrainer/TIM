//! PR #66 observability contract: every forced JWKS refresh emits a
//! structured INFO line with `tim.operation = "jwks.refresh"` + the
//! `jwks_uri`, and every rate-limit short-circuit emits a DEBUG line.
//!
//! Operators depend on these events to alert on provider key rotation
//! (INFO) and detect refresh-churn (DEBUG, e.g. an attacker spraying
//! tokens with random `kid` values). If a future refactor silently
//! drops either call, every other test still passes and the signal
//! only disappears in production — this file catches that drift.
//!
//! Uses a thread-local tracing subscriber with its own buffer rather
//! than the process-global `common::log_capture` so the two tests can
//! isolate their captured byte ranges and run in the same binary
//! without racing on a shared static.

use std::io;
use std::sync::{Arc, Mutex};

use tim::oauth2::jwks::JwksCache;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt;

#[derive(Clone, Default)]
struct Buf(Arc<Mutex<Vec<u8>>>);

impl Buf {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap_or_default()
    }
}

impl io::Write for Buf {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Buf {
    type Writer = Buf;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Install a thread-local subscriber that captures everything at
/// DEBUG and above. Lives for the lifetime of the returned guard.
fn install(buf: Buf) -> tracing::subscriber::DefaultGuard {
    let subscriber = tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::new("debug"))
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_target(true)
                .with_writer(buf),
        );
    tracing::subscriber::set_default(subscriber)
}

#[tokio::test]
async fn forced_refresh_emits_info_with_operation_and_jwks_uri() {
    let buf = Buf::default();
    let _guard = install(buf.clone());

    let mut server = mockito::Server::new_async().await;
    let body =
        r#"{"keys":[{"kty":"RSA","kid":"k1","use":"sig","alg":"RS256","n":"AQAB","e":"AQAB"}]}"#;
    let _m = server
        .mock("GET", "/jwks")
        .with_status(200)
        .with_body(body)
        .expect(1)
        .create_async()
        .await;
    let cache = JwksCache::new(3600);
    let url = format!("{}/jwks", server.url());

    cache.refresh(&url).await.unwrap().expect("first refetched");

    let logs = buf.text();
    // Message text — the human-facing part of the rotation alert.
    assert!(
        logs.contains("JWKS forced refresh"),
        "forced refresh must emit the rotation-signal line; captured:\n{logs}"
    );
    // Structured operation tag — the SIEM / Grafana key.
    assert!(
        logs.contains("tim.operation=\"jwks.refresh\""),
        "forced refresh must tag `tim.operation = \"jwks.refresh\"`; captured:\n{logs}"
    );
    // The actual URI must appear so operators know WHICH provider
    // rotated, not just that SOME provider did.
    assert!(
        logs.contains(&url),
        "forced refresh must name the jwks_uri; captured:\n{logs}"
    );
    // Emitted at INFO: alertable without flipping `RUST_LOG=debug`.
    assert!(
        logs.contains(" INFO "),
        "forced refresh must be INFO-level; captured:\n{logs}"
    );
}

#[tokio::test]
async fn rate_limited_second_attempt_emits_debug() {
    let buf = Buf::default();
    let _guard = install(buf.clone());

    let mut server = mockito::Server::new_async().await;
    let body = r#"{"keys":[]}"#;
    // Exactly one upstream hit — second refresh must be short-circuited.
    let _m = server
        .mock("GET", "/jwks")
        .with_status(200)
        .with_body(body)
        .expect(1)
        .create_async()
        .await;
    let cache = JwksCache::new(3600);
    let url = format!("{}/jwks", server.url());

    cache.refresh(&url).await.unwrap().expect("first refetched");
    let before = buf.text().len();
    assert!(
        cache.refresh(&url).await.unwrap().is_none(),
        "second refresh inside the window must return Ok(None)"
    );
    let delta = &buf.text()[before..];

    assert!(
        delta.contains("JWKS forced refresh rate-limited"),
        "rate-limit short-circuit must emit the DEBUG line; captured:\n{delta}"
    );
    assert!(
        delta.contains(" DEBUG "),
        "rate-limit line must be DEBUG-level (noise-reduction); captured:\n{delta}"
    );
    assert!(
        delta.contains(&url),
        "rate-limit line must name the jwks_uri; captured:\n{delta}"
    );
    // No duplicate INFO rotation-alert line for the short-circuit —
    // that'd spam SIEM with every refresh attempt, defeating the
    // signal.
    assert!(
        !delta.contains(" INFO "),
        "rate-limit short-circuit must NOT also emit the INFO line; captured:\n{delta}"
    );
}
