//! Shared test helpers for integration tests.
//!
//! `serialize_binary` gates a test binary behind a session-scoped
//! Postgres advisory lock. All integration test binaries share one
//! Postgres in CI and each `setup()` starts with a `TRUNCATE` of the
//! shared tables — without a cross-process lock, binary B's TRUNCATE
//! wipes binary A's in-flight denylist rows, flipping expected-409
//! (idempotent second revoke) responses to 200. Holding the lock on
//! a dedicated connection stored in a `static OnceCell` keeps it
//! alive for the binary's lifetime; process exit closes the socket
//! and Postgres releases the lock so the next binary can proceed.
//!
//! `connect_and_reset` + `assemble_router` are the shared router-test
//! ritual: pool-and-migrate-and-truncate, then AppState assembly. Each
//! per-binary `setup()` keeps the parts that genuinely vary (config
//! tweaks, provider env vars, signer kid) and delegates the shared
//! plumbing here.
//!
//! `log_capture` installs a process-global tracing subscriber whose
//! output is a shared `Vec<u8>`. Tests inspect it to verify per-request
//! access log lines are emitted (§1.2) and that attacker-controlled
//! canaries never appear (§1.3, §1.4 of FLEET-STRONGHOLDS.md).

#[allow(dead_code)] // used only by log-hygiene test binaries
pub mod log_capture;

use std::sync::Arc;
use std::time::Duration;

use sqlx::{Connection, PgConnection, PgPool};
use tokio::sync::OnceCell;

// Arbitrary int64 lock ID shared by every test binary. ASCII for
// "TIMTESTS" — chosen to be unlikely to collide with any real
// application-level advisory lock the app might one day take.
#[allow(dead_code)] // not every test binary needs Postgres serialisation
const TEST_ADVISORY_LOCK_ID: i64 = 0x54_49_4D_54_45_53_54_53;

#[allow(dead_code)] // not every test binary needs Postgres serialisation
static LOCK_CONN: OnceCell<PgConnection> = OnceCell::const_new();

#[allow(dead_code)] // not every test binary needs Postgres serialisation
pub async fn serialize_binary(db_url: &str) {
    LOCK_CONN
        .get_or_init(|| async {
            let mut conn = PgConnection::connect(db_url)
                .await
                .expect("integration-test lock: connect");
            sqlx::query("SELECT pg_advisory_lock($1)")
                .bind(TEST_ADVISORY_LOCK_ID)
                .execute(&mut conn)
                .await
                .expect("integration-test lock: pg_advisory_lock");
            conn
        })
        .await;
}

/// Hold the cross-binary advisory lock, open a pool against `db_url`,
/// run migrations, and truncate the two state tables router tests
/// share. Returns `None` to let callers skip a run when no database
/// is configured.
#[allow(dead_code)] // not every test binary builds a router
pub async fn connect_and_reset(db_url: &str) -> Option<PgPool> {
    serialize_binary(db_url).await;
    let pool = tim::db::connect(db_url, &tim::config::DatabaseConfig::default())
        .await
        .ok()?;
    tim::db::run_migrations(&pool).await.ok()?;
    sqlx::query("TRUNCATE TABLE auth.oauth_state, auth.session")
        .execute(&pool)
        .await
        .ok()?;
    Some(pool)
}

/// Assemble the router from `cfg`, `pool` and `signer`. The `AppState`
/// field ritual (JwtService, ProviderRegistry, in-memory session
/// store, AdminGate, default introspection gate) lives here; per-test
/// `setup()` keeps the config tweaks and env wiring that actually
/// vary between binaries.
#[allow(dead_code)] // not every test binary builds a router
pub async fn assemble_router(
    pool: PgPool,
    cfg: &tim::config::AppConfig,
    signer: tim::crypto::JwtSigner,
) -> Option<axum::Router> {
    let jwt = Arc::new(tim::jwt::JwtService::new(
        pool.clone(),
        signer.clone(),
        tim::config::JwtConfig::default(),
    ));
    let providers = Arc::new(
        tim::oauth2::ProviderRegistry::from_config(&cfg.oauth2)
            .await
            .ok()?,
    );
    let sessions = Arc::new(tim::oauth2::session::MemoryStore::new(Duration::from_secs(
        3600,
    )));
    let admin = tim::security::admin::AdminGate::from_config(&cfg.security).ok()?;
    let state = tim::router::AppState {
        config: Arc::new(cfg.clone()),
        db: pool,
        signer: Arc::new(signer),
        jwt,
        providers,
        sessions,
        admin,
        introspect_gate: tim::security::IntrospectionGate::default(),
    };
    Some(tim::router::build_router(state, cfg))
}
