# Changelog

All notable changes to TIM will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.7.0-alpha] - 2026-12-03

Trivy-gate recovery release: v0.6.0-alpha's publish succeeded at
`Build and push (multi-arch)` but failed at `Trivy vulnerability
scan (linux/amd64 layer)` on `CVE-2026-84782`, so the images
were pushed but no GitHub release was cut and no cosign
signature was attached. v0.7.0-alpha rebuilds with a
security-patched libssl3 overlay so the full publish pipeline
(scan + release + sign) runs clean.

No wire-behaviour changes from v0.6.0-alpha. No **Upgrading**
section needed. Operators on `0.6.0-alpha`: pull `0.7.0-alpha`
to get the signed / release-noted image with the patched
libssl3.

### Security

- **CVE-2026-84782 (libssl3, HIGH) — closed via Dockerfile
  overlay.** Stock `gcr.io/distroless/cc-debian12:nonroot`
  ships `libssl3 3.0.20-1~deb12u2`; the fix is in
  `3.0.22-1~deb12u2+` (openssl: DTLS handshake retransmission
  information disclosure). Google has not yet rolled the
  distroless base to include it. TIM's TLS stack is
  `reqwest + native-tls + libssl3` over TCP; TIM never opens a
  UDP socket, never speaks DTLS, so the CVE is not reachable in
  practice (`grep -rn -i dtls src/ Cargo.toml Cargo.lock` is
  empty). Rather than carry a `.trivyignore` that would obscure
  the daily `security` scan's output, the Dockerfile now
  overlays the patched `libssl.so.3` + `libcrypto.so.3`
  (and the matching `/var/lib/dpkg/status.d/libssl3` metadata so
  scanners see the fixed version) from `debian:12-slim`'s
  security archive onto the distroless runtime stage. Multi-arch
  (`--platform=$TARGETPLATFORM` on both overlay + final stages);
  CI builds patched images for `linux/amd64` + `linux/arm64`.
  Trivy 0.70.0 locally confirms 0 findings on the built image.

## [0.6.0-alpha] - 2026-12-03

PR #66 (TARA/GovSSO signing-key rotation survival) + a hotfix for
the Docker build that broke `publish.yml` on the v0.5.0-alpha tag,
so v0.6.0-alpha is the first release to actually ship a container
image after the v0.5.0-alpha roll.

No operator-visible breaking changes — no `Upgrading from
0.5.0-alpha` section. If you deploy from a tagged container image,
upgrade to `0.6.0-alpha`; there is no `0.5.0-alpha` image on
ghcr.io or docker.io (the build failed, see "Fixed" below).

### Added

- Observability: `tracing::info!` event on each forced JWKS
  refresh (`tim.operation = "jwks.refresh"`, carries the
  `jwks_uri`), so SIEM / Grafana can key on "provider rotated its
  signing key today" without scraping access logs. `DEBUG` when
  the 60 s rate limit short-circuits a second attempt, so
  refresh-churn (e.g. attacker spraying tokens with random `kid`
  values) is diagnosable without flipping the signal stream. Log
  contract pinned by `tests/security_jwks_refresh_log.rs` — both
  the INFO level + `tim.operation` tag and the DEBUG rate-limit
  line are regression-tested against being silently dropped.

### Fixed

- **ID-token verification survives provider signing-key rotation.**
  TIM now refetches the provider JWKS when a token carries a `kid`
  missing from the cached set (rate-limited to one forced refetch
  per `jwks_uri` per 60 s; failed attempts count towards the
  window to prevent DoS via tokens with random `kid` values).
  Before the fix, a TARA/GovSSO key rotation rejected every login
  with `id_token kid "<new>" not in JWKS` until the
  `cache_ttl_seconds` cache expired (default 3600 s). TARA and
  GovSSO announced key rotations may happen in the first half of
  December 2026, sometimes without prior notice, making this
  urgent. Covered by new integration test
  `callback_survives_provider_signing_key_rotation` (seam between
  `idtoken::verify` and `JwksCache::refresh`) and unit tests
  `refresh_replaces_cached_set_and_is_rate_limited` +
  `refresh_failure_still_consumes_the_rate_limit_slot`. Closes #67.
- **Container build on release tags.** Dockerfile now
  `COPY preflight ./preflight` so the builder stage can resolve
  `src/preflight/banned_defaults.rs`'s `include_str!(
  "../../preflight/banned-defaults.json")`. The missing copy
  silently broke every `cargo build --release` inside the
  container after the pentest-readiness Tier-1 commits landed;
  `publish.yml` on the v0.5.0-alpha tag failed at build and no
  image was pushed. Local `cargo build` and `cargo test` always
  worked because the host source tree had the file.

## [0.5.0-alpha] - 2026-12-03

PR #59 (optional OTLP trace export) lands alongside the first batch
of pentest-readiness Tier-1 hardening (preflight banned-defaults
scan, JWT signing-key banned-fingerprint pin, session cookie
`SameSite=Strict`, `docker-compose` fail-closed on
`TIM_DATABASE_PASSWORD`, plus the daily `security` CI workflow
turned green again).

Two of the Tier-1 fixes are **operator-visible breaking changes** —
see "Upgrading from 0.4.1-alpha" below.

### Upgrading from 0.4.1-alpha

**Session + custom-JWT Set-Cookie: `SameSite=Lax` → `SameSite=Strict`.**
TIM has no legitimate cross-site POST flow, so Strict is safe for
TIM itself. Browsers will drop the session cookie on top-navigation
POSTs originating from another site; if you have an external
integration that relied on the Lax default (e.g. a third-party
redirect flow that does a form POST back to TIM carrying the
session cookie), re-examine it. The fix closes a top-nav CSRF
variant Lax permits on form submits (deep-dive H-2 / PATTERNS.md §1).

**`docker-compose.yml` no longer defaults `TIM_DATABASE_PASSWORD`
to `changeme`.** Both references now use
`${TIM_DATABASE_PASSWORD:?...}` fail-closed substitution.
`docker compose up` exits with a clear error if the variable is
unset. Export it (or add it to a `.env` file) before
`docker compose up` (deep-dive A-2):

```
export TIM_DATABASE_PASSWORD=<strong-secret>
docker compose up -d
```

**New `tim doctor` FAIL on test-fixture signing keys.** Doctor +
`tim serve` now SHA-256-fingerprint every loaded JWT signing
keypair and compare against `doctor::BANNED_KEY_FINGERPRINTS`. The
four fixture keys under `tests/fixtures/test-jwt-private*.pem`
are pinned; on a hit, `tim serve` logs an ERROR per kid and exits
78 (`EX_CONFIG`). Only affects deployments that accidentally point
at one of the committed test keys — generate a fresh RSA key
instead.

**New preflight banned-defaults scan.** `tim serve` walks the
resolved config JSON for placeholder / demo secrets under
secret-shaped field names, enforces the TIM env rows
(`TIM_DATABASE_PASSWORD` must be set + non-banned,
`TIM_ADMIN_TOKEN` ≥ 128 bits entropy). Policy respects `APP_ENV`:
`prod` / `staging` → Fatal (exit 78), `dev` / unset → Warn-only.
Prod/staging operators should audit their config before upgrade;
`tim doctor` surfaces the same findings without touching the
network.

**New container image tag.** Pull
`ghcr.io/turnerrainer/tim:0.5.0-alpha` (or
`docker.io/turnerrainer/tim:0.5.0-alpha`). The runtime is still
`gcr.io/distroless/cc-debian12:nonroot` from 0.4.1-alpha — no
`FROM`-base migration needed.

### Added

- **Optional OTLP trace export** (PR #59). Off unless
  `OTEL_EXPORTER_OTLP_ENDPOINT` is set; with it unset, behaviour,
  outbound requests and log output are unchanged. Works with any
  OpenTelemetry collector or OTLP-compatible backend.
  - Transport: OTLP/gRPC (default, plaintext) or OTLP/HTTP protobuf
    (`OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf`, supports `https://`
    through the existing HTTP client). `OTEL_EXPORTER_OTLP_HEADERS`,
    `OTEL_EXPORTER_OTLP_TIMEOUT`, `OTEL_SERVICE_NAME` (default `tim`)
    and `OTEL_RESOURCE_ATTRIBUTES` are honoured.
  - Request span (kind `SERVER`) named after the matched route pattern,
    parented on the inbound W3C `traceparent`. The response
    `traceparent` names that span (same trace id and sampling flags).
    5xx marks the span as an error; 4xx does not. `/health`, `/healthz`
    and `/auth/health` produce no spans. The access-log line also carries
    the span's `span_id`.
  - Outbound OIDC calls (discovery, JWKS, token exchange) are `CLIENT`
    spans and carry their `traceparent`; `url.full` has no query string.
  - Never exported: bodies, form fields, query strings, header values,
    tokens and claims, OAuth `code` / `state` / `nonce`, session ids and
    log events. Dependency spans (e.g. `tower_http`) are not exported.
  - With export on, SIGTERM / Ctrl-C stops TIM gracefully and flushes
    queued spans. An unreachable collector does not affect requests.
  - See `book/src/observability.md`.

### Changed

- **BREAKING** (operator-visible): session + custom-JWT Set-Cookie now
  declares `SameSite=Strict` (was `Lax`). Addresses deep-dive finding
  H-2 / PATTERNS.md §1. Updated existing `it_legacy_compat` assertion
  and added a `build_cookie` unit test. Pentest-readiness Tier-1.
- **BREAKING** (operator action): `docker-compose.yml` no longer
  defaults `TIM_DATABASE_PASSWORD` to `changeme`. Both occurrences
  now use `${TIM_DATABASE_PASSWORD:?...}` fail-closed substitution.
  Pentest-readiness Tier-1 (deep-dive A-2).

### Fixed

- Allow `clippy::double_must_use` in `Cargo.toml [lints.clippy]`.
  Rust 1.99.0's new lint flags `async fn` inside `#[async_trait]`
  blocks (the macro layers its own `#[must_use]` on top of an
  already-`#[must_use]` boxed future), breaking
  `cargo clippy --all-targets -- -D warnings` on every PR against
  `dev`. The offending attribute is in the `async-trait` crate's
  macro expansion, not TIM source. Unblocks the `tests` CI
  workflow.

### Security

- New `src/preflight/banned_defaults.rs` module wired into `tim serve`
  after config load + after the JWT fingerprint-pin check. Loads the
  fleet-wide `preflight/banned-defaults.json` registry at build time
  (`include_str!`), walks the resolved config JSON for placeholder /
  demo secrets under secret-shaped field names, and enforces the TIM
  env rows (`TIM_DATABASE_PASSWORD` must be set + non-banned,
  `TIM_ADMIN_TOKEN` ≥ 128 bits entropy). Policy respects `APP_ENV`:
  `prod` / `staging` → Fatal (exit 78), `dev` / unset → Warn-only.
  Skips env-var-shaped leaf values (TIM config carries env-var
  references under paths ending in `_env`). Pentest-readiness
  Tier-1 (startup-guard SPEC.md).
- Doctor + `tim serve` now compute SHA-256 fingerprints of every loaded
  JWT signing keypair (PKCS#1 private DER + SPKI public DER) and
  compare against `doctor::BANNED_KEY_FINGERPRINTS`. The four fixtures
  under `tests/fixtures/test-jwt-private*.pem` are pinned. On a hit,
  `tim serve` logs an ERROR per kid and exits with code 78
  (sysexits `EX_CONFIG`); `tim doctor` emits a FAIL check in the
  `jwt.private_key` section. Prevents a committed test key from being
  deployed as the signing key. Pentest-readiness Tier-1.
- `.gitignore` now excludes `docker-compose.override.yml`. The file
  is local-dev-only (ships a test admin token + null session key).
  New `docker-compose.override.yml.example` documents the expected
  shape with `<SET-ME>` placeholders and a prominent "LOCAL DEV ONLY"
  header. Pentest-readiness Tier-1 (deep-dive A-1 / D-1).
- Suppress `RUSTSEC-2024-0449` (unmaintained `unsafe-libyaml`) in
  `.cargo/audit.toml` and `deny.toml` with rationale + review date.
  Pulled in only as a transitive dep of `serde_yaml_ng`, which parses
  the operator-supplied YAML config file at startup — not reachable
  from the network. Unblocks the scheduled `security` CI workflow.
  Migration away from `serde_yaml_ng` is tracked as a follow-up.
- Update `tokio` 1.53.1 → 1.54.1 (`RUSTSEC-2026-0386`, `AsyncFd::new`
  I/O-safety unsoundness) and the dev-only `rustix` 1.1.4 → 1.1.6
  (`RUSTSEC-2026-0486`, xattr zero-length buffer unsoundness) via
  `Cargo.lock`. Also bumps `pin-project-lite` 0.2.17 → 0.2.19 off
  a yanked release. Lockfile-only; no `Cargo.toml` change.
- Suppress `RUSTSEC-2026-0459` (`libsqlite3-sys` bundled-SQLite
  uninitialised-memory disclosure) in `.cargo/audit.toml` and
  `deny.toml` with rationale + review date. The crate is present in
  `Cargo.lock` only as an unresolved optional dependency of
  `sqlx-macros-core`; TIM enables just the sqlx `postgres` driver, so
  no SQLite code is compiled or linked. No sqlx release can pick up
  the patched `libsqlite3-sys >= 0.39` (sqlx-sqlite 0.8.6 pins
  `^0.30.1`, 0.9.0 caps `< 0.38`). Together with the two lockfile
  bumps above, this turns the daily `security` workflow green again
  (red since 2026-11-05).

## [0.4.1-alpha] - 2026-09-18

Eight PRs (#28–#32, #52–#54) rolled into a coordinated release
closing the remaining h2ck.me v1 NEXT-TASKS backlog: T-4, T-7, T-8,
T-12, T-13, T-15, T-18, T-19. Every open finding from the h2ck.me v1
audit is now landed.

No breaking wire-behaviour changes. The only operator-visible shift
is the container runtime — see "Upgrading from 0.4.0-alpha" below.

### Upgrading from 0.4.0-alpha

**Container runtime switched to distroless** (T-12 / G1). If your
deployment pulls `docker.io/turnerrainer/tim:0.4.1-alpha` (or
`ghcr.io/...`) unchanged, no action needed — the smaller, zero-CVE
image runs as `nonroot:nonroot` (UID 65532) and starts on the same
port with the same env vars.

If your deployment customises the container in any of these ways,
adjust before upgrading:

- **Custom `Dockerfile FROM tim:0.4.0-alpha`** — the base is now
  `gcr.io/distroless/cc-debian12:nonroot`. No shell, no `apt`, no
  `curl`. Move any `RUN` steps into an earlier builder stage.
- **Custom HEALTHCHECK invoking `curl`** — swap to
  `["CMD", "/app/tim", "healthcheck"]`. The `tim healthcheck`
  subcommand probes `/health` via reqwest and exits 0/1; no shell
  needed.
- **`docker exec <container> sh`** — no shell exists. Use
  `kubectl debug --image=busybox` on K8s, or attach a debug
  sidecar in compose.
- **Bind-mounted paths under `/opt/tim/keys`** — the container user
  is UID 65532 (was 1000). Ensure the file mode allows reads by
  that UID.
- **`tini` as PID 1** — removed. TIM is a single-process axum server;
  child-reaping is a no-op. K8s or `docker run --init` cover PID-1
  signal forwarding externally if needed.

**No schema migration required.**

### Added

- **`jwt.previous_key` config block** (T-7 / F-PR-3) — signing-key
  rotation with a grace period. JWKS emits both keys and
  `/introspect` accepts tokens signed by either while
  `retires_at > now`; after `retires_at` the previous key is dropped
  from JWKS and refused on verification. Boot + `tim doctor` emit
  WARN when the retirement cliff is within
  `jwt.rotation_warn_days` days (default 7). See
  `book/src/security-hardening.md` §Grace-period rotation.
- **`tim healthcheck` subcommand** (T-12) — probes `/health` via
  `reqwest` and exits 0 on 200 / 1 otherwise. Wired as the
  docker-compose HEALTHCHECK on the distroless image (which has no
  `curl` / shell for `CMD-SHELL`). `--url` overrides the default
  `http://127.0.0.1:<server.port>/health`; `--timeout-seconds`
  bounds the probe (default 5s).

### Changed

- **Docker runtime image switched to distroless** (T-12 / G1). Was
  `debian:13.6-slim`; now `gcr.io/distroless/cc-debian12:nonroot`.
  Trivy `--severity HIGH,CRITICAL` count drops from **65** (3
  CRITICAL + 62 HIGH) to **0**. Image size shrinks from 119 MB to
  32 MB. No shell, no package manager, no `curl`, no `useradd`. See
  "Upgrading from 0.4.0-alpha" above.
- `.cargo/audit.toml` (T-13) — reviewed `RUSTSEC-2023-0071` (rsa
  Marvin timing) rationale. Confirmed session-at-rest encryption
  uses ChaCha20-Poly1305 (not RSA), no `RsaPrivateKey::decrypt`
  call path exists. Next review 2027-03-18.

### Fixed

- **JWKS thundering herd** (T-4 / concurrency mini-audit R-3).
  `src/oauth2/jwks.rs` replaces the `get()` + `insert()` cache-miss
  path with Moka's `try_get_with`, coalescing N concurrent misses on
  the same `jwks_uri` into a single upstream fetch. Regression pin:
  `oauth2::jwks::tests::concurrent_misses_coalesce_to_single_upstream_fetch`
  — 100 concurrent misses → 1 upstream hit.
- **Attacker-controlled fields clipped in error responses** (T-18 /
  AP-6). Provider IDs, OIDC callback `error` +
  `error_description`, id_token parse errors, JWK decode errors,
  and `?jwt=` echoes are all clipped to 256 characters via
  `error::clip_untrusted`. Bounds response payload from a malformed
  input and caps downstream log-echo blast radius. Regression pin:
  `tests/security_error_echo_clipped.rs`.

### Security

- **JWT algorithm-confusion regression pins** (T-8 / G4).
  `tests/security_jwt_alg_confusion_v1.rs` proves TIM refuses
  `alg=none` with a valid kid, HS256-signed-with-public-key, and
  every symmetric algorithm + `none` forging the signer's kid — all
  resolve to `{"active": false}`. Pins the positive control against
  a future regression that swaps in a permissive `Validation`.
- **Slow-body Slowloris probe** (T-15). Verified that
  `tower_http::timeout::TimeoutLayer` bounds body-read too, not
  just handler execution: a request that trickles bytes past
  `server.request_timeout_seconds` is aborted at the configured
  deadline. Not vulnerable, but pinned by
  `tests/security_slow_body_timeout.rs` — 8s trickle against a 2s
  timeout completes in ~2s.
- **Admin-surface audit** (T-19). Enumerated every route in
  `src/router/mod.rs::build_router`; confirmed no accidental public
  exposure — every mutating endpoint runs behind `AdminAuth`, every
  session-scoped read behind `SessionAuth`, the eight
  public-by-design endpoints are all protocol-required (health
  probes, JWKS, OAuth flow endpoints, RFC 7662 discovery).
  Regression pin: `tests/security_admin_surface_audit.rs` — 5 cases
  covering admin/bearer/session/cookie 401s AND that
  documented-public routes do NOT 401. Book updated with the full
  inventory (§Endpoint auth invariants). Explicit verdict: TIM does
  NOT adopt a Ruuter-style `/_/*` env-gated admin surface — the
  current gating is comprehensive and adding `/_/*` would offer
  attackers a distinct env-shape to probe without security benefit.

## [0.4.0-alpha] - 2026-09-12

Twelve PRs landed on `dev` between 2026-09-11 and 2026-09-12 as
one coordinated batch closing every open h2ck.me v1 finding (LOG
`FN-LOG-1..3`, RUNTIME `FN1..FN5`, PUBLIC-EXPOSURE `F-TIM-1..6`)
plus eight fleet-strongholds patterns (§1.1, §1.2, §1.6, §2.2,
§2.3, §6.1, §8.2, §9.1) and the CLAUDE.md breaking-change
playbook for LLM agents.

One breaking change — see the "Upgrading from 0.3.0-alpha"
section below.

### Upgrading from 0.3.0-alpha

**One breaking change (audit FN1).** `introspection.required_client_auth`
now defaults to `true`. `POST /introspect` refuses unauthenticated
requests, and startup refuses if the flag is on and no
`introspection.clients` are configured.

To keep the previous permissive behaviour, add to `tim.yaml`
**before** upgrading:

```yaml
introspection:
  required_client_auth: false
```

To take the recommended posture, register each caller:

```yaml
introspection:
  required_client_auth: true
  clients:
    - client_id: "ruuter"
      client_secret_env: "TIM_INTROSPECT_RUUTER_SECRET"
    # ... one entry per downstream caller
```

Then export `TIM_INTROSPECT_<name>_SECRET` for every referenced env
var before starting TIM. Callers present the secret as HTTP Basic
(scheme case-insensitive per RFC 7235 §2.1):

```
Authorization: Basic <base64(client_id:secret)>
```

**Two optional new gates** (audit F-TIM-2, F-TIM-6) reuse the same
client list and both default `false`:

- `introspection.gate_validation_endpoints: true` — extends the
  gate to `/jwt/custom/validate` + `/jwt/custom/validate/boolean`.
- `introspection.gate_jvm_compat_endpoints: true` — extends the
  gate to `/jwt/userinfo`, `/jwt/custom-jwt-verify`,
  `/jwt/custom-jwt-userinfo`. Enabling breaks browser-direct DSL
  flows unless the reverse proxy forwards a Basic header.

**Two operational notes** (non-breaking):

- Log stream ANSI escapes now off in non-TTY environments. If your
  log-shipper regex depends on ESC bytes for delimiter detection,
  update it — the fleet reference (Ruuter, Resql) has always been
  0 ESC bytes.
- Every response now carries `traceparent` + `x-trace-id` headers.
  Downstream tooling can correlate a response with TIM's access log
  by grepping the trace-id.

**No schema migration required.**

### Added

- **New subcommand `tim doctor` (`--strict` flag)** (fleet §8.2). Pre-boot
  validator: parses `tim.yaml`, resolves every referenced env var,
  verifies the JWT key file exists and parses as PKCS#8 PEM, prints
  a structured `[ OK ] / [ WARN ] / [ FAIL ]` table. Exits `0` on
  all-pass (WARN advisory), `1` on any FAIL or `--strict` + any
  WARN. No side effects: never binds a port, never opens a
  Postgres connection, never touches the network. Wire into deploy
  pipelines as a pre-flight gate.
- **`TIM_OFFLINE=1` env var** (fleet §9.1). When set (`1` / `true`
  / `yes`), every outbound HTTP call (OIDC discovery, JWKS, token
  exchange) short-circuits with 502. Intended for pentest /
  adversarial CI runs; boot WARN emitted so operators see the
  posture in the log. Snapshotted at first read.
- **W3C Trace Context on every response** (fleet §1.6):
  `traceparent: 00-<32-hex>-<16-hex>-<flags>` +
  `x-trace-id: <32-hex>`. Inherits trace-id and flags from a
  well-formed incoming `traceparent`; generates a fresh trace-id
  otherwise. Span-id is always fresh — TIM is a new span within
  the (possibly-inherited) trace. Emitted on 4xx and 5xx paths too.
- **Per-request access log** (audit LOG-v1 FN-LOG-2, fleet §1.2).
  One INFO line per completed request:
  `INFO http_request_completed method=POST route=/introspect
  status=200 duration_us=1234 trace_id=<32-hex>`. Deliberately
  omits headers, request/response body, and client IP — Ruuter's
  access log is authoritative for those.
- **Two opt-in Basic-auth gates on validation surfaces** (audit
  F-TIM-2, F-TIM-6). `introspection.gate_validation_endpoints`
  protects `/jwt/custom/validate*`;
  `introspection.gate_jvm_compat_endpoints` protects the three
  JVM 1.x cookie-borne validation compat endpoints. Both share the
  same `introspection.clients` list — one gate, one secret
  rotation policy. Both default `false` for BC with existing DSL
  callers.
- **Structured JSON on 413 responses** (audit RUNTIME-v1 FN3,
  fleet §2.3 / §6.1). Wrapped `DefaultBodyLimit` with a middleware
  that returns `{"error":"payload_too_large","max":N}` with
  `Content-Type: application/json` — instead of Axum's default
  bare-text. Added a `Content-Length` preflight so an oversize-
  declared body is rejected before any bytes are read.

### Changed

- **BREAKING** — `introspection.required_client_auth` now defaults
  to `true` (audit FN1). See "Upgrading from 0.3.0-alpha" above.
- Log stream ANSI escapes disabled under Docker / systemd / any
  pipe (audit LOG-v1 FN-LOG-1). `tracing_subscriber::fmt::Layer`
  gates ANSI on `std::io::stderr().is_terminal()`. Colours retained
  when a developer runs `cargo run` at a TTY.
- Every modern JSON body / form / query DTO now carries
  `#[serde(deny_unknown_fields)]` (fleet §2.2). A request with an
  unknown field returns 4xx naming the field, instead of silently
  dropping it. Applies to: `POST /jwt/custom/{generate, validate,
  extend, revoke, revoke/bulk, list/me}`, `POST /introspect` (JSON
  + form), `GET /auth/login/:id` (query), `POST /auth/logout`
  (body). Deliberately exempt (compat / IdP-driven surfaces): JVM
  1.x compat endpoints, `GET /auth/callback/:id`, IdP response
  DTOs.
- `bind_is_loopback` helper widened (audit PR #9 nit). Previously
  matched only `127.0.0.1` + `::1`; now accepts `127.0.0.0/8`,
  `localhost` (case-insensitive), `[::1]`, `::ffff:127.0.0.1`.
  Applied uniformly in both `AppConfig::validate()` and
  `diagnose()` — one helper, two callers.
- Basic auth scheme comparison now case-insensitive (audit PR #4
  nit, RFC 7235 §2.1). `Basic`, `basic`, `BASIC`, `BaSiC` all take
  the same path. Non-`basic` schemes (`bearer`, `digest`, …) still
  refused in any casing.

### Fixed

- Empty-string `oauth2.providers.<id>.jwks_uri` pin now rejected at
  config load (audit PR #10 nit). Previously silently permissive
  at runtime — indistinguishable from "no pin set" despite the
  operator's clear intent to pin. Omit the field entirely to
  disable pinning.

### Testing

- New regression pins:
  - `tests/security_log_ansi_off.rs` — 2 cases (FN-LOG-1).
  - `tests/security_log_access_present.rs` — 3 cases (FN-LOG-2).
  - `tests/security_introspect_no_token_leak.rs` — 3 cases
    (FN-LOG-3).
  - `tests/security_traceparent_response.rs` — 6 cases (fleet
    §1.6).
  - `tests/security_413_structured_body.rs` — 3 cases (FN3).
  - `tests/security_deny_unknown_fields.rs` — 8 cases (fleet
    §2.2).
  - `tests/security_offline_mode.rs` — 1 case (fleet §9.1).
  - `tests/security_validation_gate.rs` — 11 cases (F-TIM-2,
    F-TIM-6).
- Plus 20+ new unit tests across `src/config`, `src/doctor`,
  `src/access_log`, `src/http`, `src/security/introspect_auth`.

### Documentation

- **CLAUDE.md — "Shipping a breaking change" playbook.** Self-
  contained rules for LLM agents proposing new breaking changes:
  what counts, version-bump mechanics, CHANGELOG discipline,
  migration immutability, PR shape, explicit "must NOT" list.
- **CLAUDE.md — verification loop grows a "smoke-test necessary"
  paragraph.** Automated tests are necessary but not sufficient;
  the exact live-boot smoke recipe is documented, with the
  concrete reason (cross-branch bugs no unit test catches — one
  was found in this batch by exactly this smoke pass).
- **CLAUDE.md — new `tim` subcommands + environment variables
  sections.** Code-layout expanded with new modules
  (`src/access_log`, `src/doctor`, `src/http`).
- **Book — `configuration.md`.** Introspection section rewritten
  for the new default + three-axis gate model. `TIM_OFFLINE`
  documented.
- **Book — `security-hardening.md`.** Four new sections: `tim
  doctor`, offline mode, W3C Trace Context, validation-endpoint
  DoS gate.

### Merged PRs

- #13 security(log): disable ANSI + per-request access log middleware (audit FN-LOG-1, FN-LOG-2, FN-LOG-3)
- #14 router(413): structured JSON body on payload-too-large (audit FN3)
- #15 fix: h2ck.me v1 PR-review nits (empty jwks_uri pin, case-insensitive Basic, bind loopback)
- #16 docs(claude): playbook for shipping a breaking change
- #17 introspect(BREAKING): flip required_client_auth default to true (audit FN1)
- #18 access_log: propagate W3C traceparent + x-trace-id on response (fleet §1.6)
- #19 feat: `tim doctor` — pre-boot config + env validator (fleet §8.2)
- #20 feat: TIM_OFFLINE=1 refuses every outbound HTTP call (fleet §9.1)
- #21 chore: `#[serde(deny_unknown_fields)]` on modern request DTOs (fleet §2.2)
- #22 docs(book+claude): tim doctor, TIM_OFFLINE, FN1 default, traceparent, deny_unknown
- #23 security: gate /jwt/custom/validate + JVM compat validation endpoints (audit F-TIM-2, F-TIM-6)

## [0.3.0-alpha] - 2026-09-06

Post-audit release. Nine PRs (h2ck.me v1 audit findings + one Snyk
base-image bump) landed on `dev` between 2026-09-04 and 2026-09-06
as one coordinated batch. Every finding was independently reviewed
by h2ck.me and closed with verdict ✅ pass.

### Upgrading from 0.2.x

**One breaking change.** OIDC discovery is fail-closed on plain
HTTP by default (see `### Changed` below). To find and fix
affected configs before upgrading:

```bash
# Any plain-http discovery_url in your tim.yaml:
grep -nE 'discovery_url:\s*http://' tim.yaml
# Anywhere in a mounted config directory:
grep -rnE 'discovery_url:\s*http://' /path/to/config/
```

If a hit is intentional (dev against a non-TLS mock IdP), set
`oauth2.providers.<id>.allow_http_discovery: true` alongside the
plain-http URL. Otherwise, switch to `https://` before upgrading.
The check also enforces HTTPS on endpoints *inside* the returned
discovery document — a provider that publishes HTTP endpoints in
its `.well-known/openid-configuration` will fail login regardless
of the URL you configured, and needs the same opt-in.

**Two soft behaviour changes worth noting:**

- Legacy `?session_id=<id>` query-string transport now logs at
  **WARN** (was DEBUG). Log-volume alerting keyed on WARN counts
  may fire on deployments still using the query transport. Migrate
  callers to `Authorization: Bearer sess_<id>` or `X-TIM-Session`.
- JWT validate `reason` field values may differ for previously
  mis-classified errors (see `### Fixed` on `jwt/service.rs`).
  Dashboards keyed on the exact `reason` string may need updating.

No schema migration needed. The `pkce_verifier` column used by the
PKCE work was reserved in `migrations/0001_init.sql` since the
first alpha; existing databases already have it.

### Added

- Boot-time diagnostic in `AppConfig::diagnose` now warns loudly on
  two long-standing operator footguns:
  - **CORS wildcard exposes cross-origin reads.** When
    `security.cors_allowed_origins` contains `"*"`, TIM logs that
    every unauthenticated read endpoint (`/health`,
    `/auth/providers`, ...) is now reachable cross-origin.
  - **HSTS + non-loopback bind without `preload`.** When bind is
    not loopback and `strict_transport_security` lacks `preload`,
    TIM names both facts in one line and points at
    `https://hstspreload.org`. First-request MITM against
    non-preloaded HSTS deployments leaks bearer tokens in the clear.
- `src/oauth2/flow.rs` — OAuth2 authorization requests now send a
  per-request `code_challenge` (SHA-256 base64url-nopad) plus
  `code_challenge_method=S256` per RFC 7636 (PKCE). The 32-byte
  verifier is persisted alongside `state` in `auth.oauth_state`
  and replayed on the token endpoint. Unblocks IdP registrations
  that mandate PKCE (some TARA/Google/Microsoft clients) and
  protects the authorization code against on-path interception on
  registrations that permit non-PKCE.
- `oauth2.providers.<id>.jwks_uri: Option<String>` — pin the JWKS
  URI expected in the discovery document. When set, TIM refuses
  discovery whose `jwks_uri` differs, closing the empty-JWKS DoS
  path against a MITM'd discovery response. Default: unset (no
  pin), preserving existing behaviour.
- `POST /introspect` now supports optional Basic-auth client
  authentication per RFC 7662 §2.1. Configured via a new
  `introspection` section:
  - `introspection.required_client_auth: bool` (default false for
    backwards compatibility)
  - `introspection.clients: [{ client_id, client_secret_env }]`
  Secrets are compared constant-time (`subtle::ConstantTimeEq`).
  When required, missing/wrong credentials → 401; the endpoint no
  longer accepts every request against the denylist SELECT.
- New module `src/security/introspect_auth.rs` +
  `IntrospectionGate` boot resolver. Fails startup if any referenced
  `client_secret_env` is unset when the gate is required.

### Changed

- `src/oauth2/flow.rs`, `src/oauth2/state_sweeper.rs` — `auth.oauth_state`
  interval expressions rewritten as
  `now() - make_interval(secs => $N::int)` instead of the string-concat-
  then-cast form. Semantics identical (bind is still parameterised —
  no injection path either way); the new form reads what it does.
- OIDC discovery is now fail-closed on plain HTTP. `provider.
  discovery_url` and endpoints inside the discovery document
  (`authorization_endpoint`, `token_endpoint`, `jwks_uri`) must all
  use `https://` or startup / login refuses. Operators intentionally
  running against a non-TLS mock IdP for dev must set
  `oauth2.providers.<id>.allow_http_discovery: true`. Closes MITM
  substitution of the JWKS URI on the discovery fetch.
- `src/security/session_auth.rs` — the legacy `?session_id=` query
  transport now emits WARN (was DEBUG). Operators grepping their
  logs can identify remaining callers before removing the fallback.
  Payload/behaviour otherwise unchanged.

### Fixed

- `src/jwt/service.rs::validate` — reason-code classification now
  matches on `jsonwebtoken::errors::ErrorKind` variants instead of
  `format!("{e}").contains("expired")`. The prior pattern would have
  silently reclassified every non-expiry error as
  `signature_mismatch` on a `jsonwebtoken` text-format change,
  hiding real bugs and breaking monitoring keyed on the reason
  string. New `JwtSigner::verify_raw` exposes the typed error so
  classifier logic doesn't lose the kind through the `TimError`
  wrapper.
- `src/oauth2/session/postgres.rs` — `PostgresStore::get` now
  filters expired rows in the SELECT (`AND expires_at > now()`)
  instead of doing a check-then-DELETE in Rust. Removes the
  two-writer race where concurrent gets on an expiring session
  both saw the row as expired and raced the DELETE (one won, the
  other errored — visible as inconsistent 404/401 pairs). Expired
  rows are now removed only by `sweep_expired`, which is already
  scheduled by the state sweeper.

### Testing

- New `tests/it_oauth_state_race.rs` pins the atomic single-use
  contract on `DELETE ... RETURNING`: 32 concurrent callbacks with
  the same `state` value produce exactly one winner. Also asserts
  that an aged-past-cap row cannot be consumed even before the
  sweeper reaches it (closes the sweeper vs. consumer race).

## [0.2.1-alpha] - 2026-08-31

Two OAuth2/OIDC defects, both surfaced against TARA
(`tara-test.ria.ee`). Thanks to Ermo Mägi for the diagnosis
against the live endpoint.

### Fixed

- `src/oauth2/flow.rs` — token exchange now authenticates via HTTP
  Basic (`client_secret_basic`) instead of posting `client_id` /
  `client_secret` as form fields (`client_secret_post`). OIDC Core
  §9 makes Basic the default when the client registration is
  silent, and TARA's registration is silent — it rejects
  `client_secret_post` with `401 invalid_client`, which surfaced
  in TIM as a bare 502 and blocked every TARA login. Providers
  that accept both methods (Google, Auth0, Okta, Microsoft, Apple)
  keep working; providers that only accept `client_secret_post`
  are not currently supported (no user has one).
- `src/oauth2/idtoken.rs` — claim mappings now walk dot-separated
  paths into nested JSON objects via `resolve_claim_path`. TARA
  carries `given_name` and `family_name` only under
  `profile_attributes`, and the previous flat lookup returned
  `None` for any dotted mapping, silently producing sessions with
  empty names. A name without a dot is still a plain top-level
  lookup (behaviour unchanged); a dotted path that does not exist
  yields `None` and does not fall back to a top-level claim with
  the same trailing segment.
- `src/oauth2/flow.rs` — the `BadGateway` message from a failed
  token exchange now includes the upstream response body (bounded
  to 512 characters). OAuth2 error responses name the actual
  problem (`invalid_client`, `invalid_grant`, ...); dropping it
  left operators with a bare status code and no way to diagnose
  without reproducing the request by hand.

### Testing

- Regression tests cover: token endpoint receives Basic auth with
  no client credentials in the form body; upstream 401 surfaces as
  502 without panicking on `resp.text()`; dotted mapping
  `profile_attributes.given_name` resolves the nested value
  end-to-end; a dotted-path miss does not fall back to a top-level
  claim; and a `profile_from_claims` seam test pinning the
  `resolve_claim_path` dispatch. All would have caught the
  originals; verified by reverting each fix and re-running.

### Container images

Users pulling `docker.io/turnerrainer/tim:alpha` or
`ghcr.io/turnerrainer/tim:alpha` get this version automatically.
Pinned users should switch from `:0.2.0-alpha.2` to
`:0.2.1-alpha`.

## [0.2.0-alpha.2] - 2026-08-05

CI-only fix. Same runtime behaviour as `0.2.0-alpha.1`.

The `0.2.0-alpha.1` container images were published to Docker Hub
and GHCR but the publish workflow's smoke test failed (missing
`TIM_ADMIN_TOKEN` env var — the shipped `tim.yaml` sets
`security.require_admin_token: true`), which skipped the cosign
signing step. `0.2.0-alpha.2` re-publishes with the smoke test
fixed and with cosign signatures attached.

Users pulling `docker.io/turnerrainer/tim:alpha` or
`ghcr.io/turnerrainer/tim:alpha` get this version automatically.
Users who explicitly pinned to `:0.2.0-alpha.1` should switch to
`:0.2.0-alpha.2` for a cosign-signed image.

### Fixed

- `.github/workflows/publish.yml` — smoke test now sets
  `TIM_ADMIN_TOKEN=smoke-only-not-a-real-secret` when launching
  the container. Fix for the failed alpha.1 publish.

## [0.2.0-alpha.1] - 2026-08-05

Second alpha. Post-audit release: fixes silent-drop bugs from
0.1.0-alpha.1, restores JVM 1.x + JVM 2.0 contract parity where
downstream DSLs depend on it, adds TARA integration coverage, adds
an admin-token gate on state-changing endpoints, and lands a
Postgres session store as an alternative to the default in-memory
one.

**Still alpha.** Two significant features are spec'd but not
implemented:

- **`mint-jwt-from-session`** — no endpoint yet for deriving a
  TIM-signed service JWT from an OAuth2 session. Downstream
  services calling TIM-behind-Ruuter for authorised APIs still
  need to hit `/auth/session/validate` per request or generate
  a fresh JWT via the admin gate.
- **PKCE** — the authorization code flow does not send PKCE
  parameters. Providers that mandate PKCE (some TARA and Google
  client registrations do) will reject the login.

Live-fire testing against real TARA / Google sandboxes has NOT
been done — the TARA integration tests use a mock IdP.

### Test coverage at release

96 tests total, `--test-threads=1`:

| Binary | Count | Purpose |
|---|---|---|
| `cargo test --lib` | 42 | Config validation, crypto primitives, session-store semantics, admin gate, JWKS parsing, ID-token helpers |
| `it_jwt_lifecycle` | 7 | Custom JWT generate → validate → extend → revoke |
| `it_legacy_compat` | 15 | All eight JVM 1.x cookie-borne endpoints end-to-end |
| `it_oauth2` | 6 | Provider registry, session-auth surfaces, health |
| `it_oauth2_callback` | 3 | End-to-end OAuth2 callback with a mock IdP |
| `it_oauth2_tara` | 7 | TARA-specific claim shape + five rejection paths |
| `it_regression_findings` | 11 | Regression tests for behaviours fixed post-audit |

### Fixed — security-relevant

- **OIDC ID-token verification is now performed on every callback.**
  Signature (via the provider's cached JWKS), `iss` (must match
  `discovery.issuer`), `aud` (must contain `client_id`), `exp`,
  `nbf`, `iat` (with configurable clock skew), and mandatory `nonce`
  comparison — all constant-time where relevant. Refuses `alg=none`
  and symmetric algorithms outright. The 0.1.0-alpha.1 callback did
  not verify the ID token at all.
- **Mandatory `nonce` on ID tokens.** A missing `nonce` claim is
  now a hard rejection; the previous behaviour silently accepted
  tokens without a nonce claim.
- **`oauth2.session_store` config value is enforced.** Values other
  than `"memory"` or `"postgres"` fail at startup.
- **Session TTL is capped** at `min(configured_ttl_seconds,
  expires_in-from-IdP)`; oversized `expires_in` no longer
  produces an immortal session.
- **`POST /jwt/custom/list/me` checks the denylist.** Revoked
  bearer tokens can no longer enumerate the caller's other
  tokens until natural expiry.
- **Admin-token gate on state-changing custom-JWT endpoints.**
  `/jwt/custom/generate`, `/revoke`, `/revoke/bulk`, `/extend`
  now require `X-TIM-Admin-Token:` or `Authorization: Bearer <admin>`.
  Configured via `security.admin_token_env`. Startup refuses
  when `require_admin_token: true` (default) and the env var is
  missing.

### Fixed — OAuth2 / OIDC

- **Callback bubbles IdP `error=` responses** as structured 400
  instead of "missing field code" schema-validation errors.
- **`redirect_uri` per-provider allow-list** via
  `oauth2.providers.<id>.allowed_redirect_uris`. Caller-supplied
  URIs must match an entry exactly; falls back to the first
  entry when the caller omits.
- **Discovery documents are validated** for required fields plus
  `grant_types_supported: authorization_code` and
  `response_types_supported: code`.
- **Discovery fetch retries with exponential backoff** on 5xx and
  network errors (three attempts). 4xx fails fast.
- **`token_validation.clock_skew_seconds` / `cache_ttl_seconds`
  are consumed** by the ID-token verifier — previously they were
  parsed but ignored.
- **`auth.oauth_state` rows have an age cap** enforced in the
  `DELETE ... RETURNING` clause. Default 300 s (JVM 2.0 parity).
  A background sweeper reaps stale rows every
  `session_sweep_interval_seconds` (default 60 s).
- **Session ID transport moved to headers** — `Authorization:
  Bearer sess_<id>` or `X-TIM-Session: <id>` are the primary
  transports. Legacy `?session_id=<id>` query still accepted for
  backward compatibility.
- **`server.public_base_url` config field** replaces the hardcoded
  `http://localhost:8085` callback synthesis. Empty means "caller
  must pass `?redirect_uri=` explicitly."
- **`provider.claim_mappings` can now target registered JWT
  claims** (`sub`, `iss`, `aud`). TARA's personal-code mapping
  (`personal_code: "sub"`) works correctly.

### Fixed — Custom JWT lifecycle

- **`POST /jwt/custom/revoke` returns 409** on idempotent repeat;
  matches JVM 2.0's semantics.
- **`POST /jwt/custom/validate` returns 401** on invalid/expired/
  revoked tokens; the body's `valid`/`active`/`reason` fields
  still carry the details. Matches JVM 2.0.
- **`POST /jwt/custom/generate` returns `status: "created"`;
  `POST /jwt/custom/extend` returns `status: "extended"`.**
  Response-shape parity with JVM 2.0.
- **`setCookie: true` in request body actually emits `Set-Cookie`**
  on the response. Attributes: `Path=/; HttpOnly; Secure;
  SameSite=Lax` (adds `Secure` + `SameSite` beyond JVM defaults).
- **`token_type: "custom_jwt"` claim is signed into every custom
  JWT** at generate time; extended tokens preserve or backfill it.
- **`POST /jwt/custom/extend` default TTL is 60 minutes** when the
  caller omits `expirationInMinutes` (JVM 2.0 parity).
- **`POST /jwt/custom/list/me` pagination** accepts JVM `page`
  semantics (`offset` = page number, `limit` = page size, default
  20); response carries both `page`/`size`/`total_pages` and
  `offset`/`limit` (row shape). Opt-in `by_row: true` interprets
  `offset` as row offset.
- **`jwt_name` filter is honoured** on `POST /jwt/custom/list/me`
  (was silently ignored in JVM 2.0).
- **`POST /introspect` returns uniform `{"active": false}`** on
  every inactive path (unknown, revoked, expired, wrong issuer,
  bad signature).
- **`POST /introspect` accepts JSON or form** even without a
  Content-Type header (best-effort parse).

### Added — legacy compatibility endpoints

Restored the eight cookie-borne endpoints the original Buerokratt
TIM exposed and JVM 2.0 dropped. These coexist with the modern
header/body shapes — nothing was replaced.

- `GET /healthz` — alias for `GET /health`.
- `GET /jwt/verification-key` — signing public key as PKCS#1 PEM.
- `GET /jwt/userinfo` — read JWT from configured cookie name.
- `POST /jwt/custom-jwt-verify` — verify JWT from cookie named in body.
- `POST /jwt/custom-jwt-userinfo` — read JWT from cookie named in body.
- `POST /jwt/custom-jwt-extend` — admin-gated; extend + refresh cookie.
- `GET /jwt/extend-jwt-session` — admin-gated; extend default cookie.
- `POST /jwt/custom-jwt-blacklist` — admin-gated; body = cookie name.
- `POST /jwt/blacklist` — admin-gated; three modes (cookie /
  `?jwt=<uuid>` / `?sessionId=<id>`). Returns real status codes
  (200 / 409 / 404) instead of JVM 1.x's "always 200."

Config knob for the cookie name: `jwt.cookie_name` (default `"jwt"`;
set to `"JWTTOKEN"` for JVM 1.x DSL parity).

### Added — TARA (Estonian eID) integration

Config-only integration. Full "TARA" section added to the OAuth2
book chapter covering:

- Provider block for `tara-test.ria.ee` and `tara.ria.ee`.
- Claim mapping: `personal_code: "sub"`, `first_name: "given_name"`,
  `last_name: "family_name"`, `acr`, `amr`, `date_of_birth`.
- Scope semantics (`openid`, `openid phone`, `openid idcard`,
  `openid mid`).
- Test-vs-prod discovery URL swap.
- LoA policy hand-off (target extracts `acr`; downstream services
  enforce policy).

Integration coverage: 7 test cases exercising personal-code
+ Estonian UTF-8 round-trip, `acr`/`amr` array shape,
issuer/kid/`alg=none`/expiry rejection paths, and
`profile_attributes` not being silently promoted.

### Added — HTTP security posture

- **`security.admin_token_env`** — env var name holding the
  privileged-endpoint token. Constant-time comparison.
- **CORS layer** via `security.cors_allowed_origins`.
- **Response-header middleware** — `Content-Security-Policy`,
  `Strict-Transport-Security`, `X-Frame-Options`,
  `X-Content-Type-Options`, `Referrer-Policy` — all configurable,
  emitted by default with conservative values.
- **Boot-time diagnostic pass** — `AppConfig::diagnose()` logs
  every parsed config field at INFO with WARN on non-secure or
  operator-attention-required settings. Grep for
  `tim::config::diagnose` in logs.

### Added — Postgres session store

- **`oauth2.session_store: "postgres"`** persists sessions across
  process restart and spans replicas. Profile data (which may
  contain IdP-derived PII) is AEAD-encrypted at rest via
  chacha20poly1305 using a 32-byte key from
  `oauth2.session_encryption_key_env` (default
  `TIM_SESSION_ENCRYPTION_KEY`). Startup refuses if the key env
  var is unset or malformed.
- **Background sweeper** deletes expired sessions + stale
  oauth_state rows every `oauth2.session_sweep_interval_seconds`
  (default 60 s).
- **`SessionStore` trait** with `MemoryStore` and `PostgresStore`
  backends. Selected by config at startup.

### Added — Config / lifecycle knobs

- `server.public_base_url` — externally-reachable URL used to
  synthesise the default OAuth2 callback URL.
- `database.acquire_timeout_seconds` / `idle_timeout_seconds` /
  `max_lifetime_seconds` — pool tuning. `test_before_acquire(true)`
  transparently to PgBouncer bouncing.
- `oauth2.session_ttl_seconds` (24 h default), `state_max_age_seconds`
  (5 min default), `session_sweep_interval_seconds` (60 s default).
- `serde(deny_unknown_fields)` on `AppConfig` and every nested
  struct — a typo in `tim.yaml` now fails at startup rather than
  silently defaulting.

### Known API-shape changes vs. JVM 2.0

Additive or documented; no field removed. Callers unaffected in the
common case:

- **`GET /jwt/keys/public`** returns a bare RFC 7517 JWKS
  (`{"keys":[…]}`), not JVM 2.0's `{"jwk": "<stringified JWKS>"}`
  wrapper. Legacy callers use `GET /jwt/verification-key` for the
  PKCS#1 PEM shape instead.
- **List response** carries both pagination shapes
  (`page`/`size`/`total_pages` AND `offset`/`limit`).
- **`Set-Cookie` attributes** add `Secure` and `SameSite=Lax`
  where JVM 1.x omitted both.

## [0.1.0-alpha.1] - 2026-07-30

First alpha release. Rust rewrite of TIM (Java / Spring Boot 3.3.3),
covering the endpoints enumerated in the design document.

### Known limitations at time of release

- ID-token signature verification NOT implemented — deferred and
  treated as a critical bug by the post-release audit. Fixed in
  0.2.0-alpha.1 above.
- Session store hard-coded to in-memory `DashMap`; the
  `oauth2.session_store` config knob was accepted but ignored.
- No admin gate on `/jwt/custom/generate` or related privileged
  endpoints.

### Added — Custom JWT lifecycle

- `POST /jwt/custom/generate` — generate an RS256-signed JWT with
  a custom claims payload, configurable expiration, and optional
  audience. Persists to `custom_jwt.jwt_metadata` with
  `original_jwt_uuid` set to the new token's `jti` (chain root).
- `POST /jwt/custom/validate` — signature, expiration, denylist,
  optional audience + issuer.
- `POST /jwt/custom/validate/boolean` — same checks, plain-text
  `true` / `false` response.
- `POST /jwt/custom/extend` — issue a fresh token preserving the
  original claims + audience; immediately denylists the old one;
  links the new token via `supersedes` + `original_jwt_uuid`.
- `POST /jwt/custom/revoke` — insert the token's `jti` into
  `custom_jwt.denylist`.
- `POST /jwt/custom/revoke/bulk` — up to 100 tokens per request
  (configurable via `jwt.bulk_revoke_max`); returns 207-style body
  with per-token results.
- `POST /jwt/custom/list/me` — paginated list of the caller's
  tokens (bearer JWT in `Authorization`).
- `GET /jwt/keys/public` — JWK Set advertising the signing public
  key.

### Added — OAuth2 / OIDC (MVP)

- `GET /auth/providers`, `GET /auth/providers/{provider_id}`.
- `GET /auth/login/{provider_id}` — authorization code flow init.
- `GET /auth/callback/{provider_id}` — token exchange + session
  creation. **See "Known limitations" above — this path did not
  validate the ID token in this release.**
- `GET /auth/session/validate?session_id=...`,
  `GET /auth/profile?session_id=...`,
  `POST /auth/logout?session_id=...`,
  `GET /auth/health`.
- OIDC discovery + JWKS cached per-provider (`moka`, TTL from
  config).
- Config-driven provider list.

### Added — RFC 7662 introspection

- `POST /introspect` (form + JSON), `GET /introspect/types`.

### Added — Framework

- Config loading (CLI → env → `./tim.yaml` → defaults). Secrets via
  `<field>_env: NAME` pattern.
- `TimError` enum with per-variant HTTP status mapping.
- Postgres pool via `sqlx`. Migrations auto-applied when
  `database.auto_migrate: true`.
- RSA private key loaded once at startup (PKCS#8 PEM).
- Request body size cap, per-request timeout.
- Structured tracing via `tracing_subscriber::EnvFilter`.

### Added — Repository, CI, docs

- `.github/workflows/`: tests, security, publish, docs.
- `book/` mdBook.
- Hardened container: multi-stage build, non-root user, tini init.
- Hardened compose: `read_only`, `cap_drop: ALL`,
  `no-new-privileges`, tmpfs `/tmp`, resource limits, healthcheck.
- `deny.toml` + `.cargo/audit.toml`.

[Unreleased]: https://github.com/turnerrainer/TIM/compare/v0.7.0-alpha...HEAD
[0.7.0-alpha]: https://github.com/turnerrainer/TIM/compare/v0.6.0-alpha...v0.7.0-alpha
[0.6.0-alpha]: https://github.com/turnerrainer/TIM/compare/v0.5.0-alpha...v0.6.0-alpha
[0.5.0-alpha]: https://github.com/turnerrainer/TIM/compare/v0.4.1-alpha...v0.5.0-alpha
[0.4.1-alpha]: https://github.com/turnerrainer/TIM/compare/v0.4.0-alpha...v0.4.1-alpha
[0.4.0-alpha]: https://github.com/turnerrainer/TIM/compare/v0.3.0-alpha...v0.4.0-alpha
[0.3.0-alpha]: https://github.com/turnerrainer/TIM/compare/v0.2.1-alpha...v0.3.0-alpha
[0.2.1-alpha]: https://github.com/turnerrainer/TIM/compare/v0.2.0-alpha.2...v0.2.1-alpha
[0.2.0-alpha.2]: https://github.com/turnerrainer/TIM/compare/v0.2.0-alpha.1...v0.2.0-alpha.2
[0.2.0-alpha.1]: https://github.com/turnerrainer/TIM/compare/v0.1.0-alpha.1...v0.2.0-alpha.1
[0.1.0-alpha.1]: https://github.com/turnerrainer/TIM/releases/tag/v0.1.0-alpha.1
