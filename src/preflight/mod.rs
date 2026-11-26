//! Preflight — startup-guard hooks run after config load but before
//! the HTTP listener binds.
//!
//! Scope (TIM):
//! - `banned_defaults::run` — walks the resolved config JSON for
//!   placeholder/demo secrets, checks required env vars, and reports
//!   findings. `main::serve` exits with code 78 on any `Fatal` finding
//!   when `APP_ENV` is `prod` or `staging`.
//!
//! The banned-key-fingerprint pin for JWT signing material lives in
//! `doctor::banned_fingerprint_hits` and is enforced earlier in the
//! boot sequence (before preflight) because it operates on parsed
//! `JwtSigner` state, not raw config JSON.

pub mod banned_defaults;
