//! Preflight check against the shared fleet-wide BANNED-DEFAULTS
//! registry (`preflight/banned-defaults.json`). Loaded via
//! `include_str!` so the binary is self-contained.
//!
//! Behaviour: walk the resolved config JSON; for every string leaf
//! under a secret-shaped field name, compare against the registry's
//! literal-value list, substring list, and entropy threshold. Then
//! enforce the TIM-specific env rows in `banned_env_combinations`.
//!
//! Policy by env mode (`APP_ENV`):
//! - `dev` → everything demotes to `Warn` EXCEPT entries the registry
//!   itself marks `FATAL` unconditionally (key fingerprints — handled
//!   in `doctor::banned_fingerprint_hits`, not here).
//! - `staging` / `prod` → literal/substring/entropy/env hits are
//!   `Fatal`. Defaults to `dev` when `APP_ENV` is unset.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::Value;

/// Parsed fleet-wide banned-defaults registry. Only the fields TIM
/// actually consults are deserialised. The remaining keys (fleet URL
/// defaults, JWK kids, key fingerprints, Ruuter/CronManager/XTR env
/// rows) are tolerated by `#[serde(default)]` siblings but not acted
/// on here — `doctor::banned_fingerprint_hits` owns the key-fingerprint
/// path.
#[derive(Debug, Deserialize)]
pub struct Registry {
    #[serde(default)]
    pub banned_literal_values: Vec<String>,
    #[serde(default)]
    pub banned_substrings: Vec<String>,
    #[serde(default)]
    pub banned_env_combinations: Vec<EnvCombo>,
    #[serde(default)]
    pub min_entropy_bits_by_field: BTreeMap<String, u32>,
}

#[derive(Debug, Deserialize)]
pub struct EnvCombo {
    pub component: String,
    pub env: String,
    #[serde(default)]
    pub missing_in_prod: Option<String>,
    #[serde(default)]
    pub banned_values_match: Option<String>,
    #[serde(default)]
    pub min_entropy_bits: Option<u32>,
    // Fields on other components we don't act on; tolerated by serde.
    #[serde(default)]
    pub set_when_release_build: Option<String>,
    #[serde(default)]
    pub listener_scope_check: Option<String>,
    #[serde(default)]
    pub missing_in_prod_when_public_listener: Option<String>,
    #[serde(default)]
    pub missing_when_keystore_path_set: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Fatal,
    Warn,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub path: String,
    pub kind: Kind,
    pub preview: String,
    pub message: String,
}

/// Env-mode selector. Falls back to `Dev` when `APP_ENV` is unset or
/// unrecognised, so the fail-closed behaviour only kicks in on
/// explicit prod/staging deployments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvMode {
    Dev,
    Staging,
    Prod,
}

impl EnvMode {
    pub fn from_env() -> Self {
        match std::env::var("APP_ENV")
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str()
        {
            "prod" | "production" => EnvMode::Prod,
            "staging" | "stage" => EnvMode::Staging,
            _ => EnvMode::Dev,
        }
    }

    pub fn is_dev(self) -> bool {
        matches!(self, EnvMode::Dev)
    }
}

const REGISTRY_JSON: &str = include_str!("../../preflight/banned-defaults.json");

/// Load the registry once. Panics only if the bundled JSON is
/// malformed — the file is part of the source tree, so a parse error
/// is a build-time bug, not a runtime one.
pub fn registry() -> Registry {
    serde_json::from_str(REGISTRY_JSON).expect("preflight/banned-defaults.json must parse at build")
}

/// Public entry point. Walks `cfg_json` + the environment and returns
/// every finding. Callers (main::serve) `exit(78)` on any `Fatal`.
pub fn run(cfg_json: &Value, env_mode: EnvMode) -> Vec<Finding> {
    let reg = registry();
    let mut out: Vec<Finding> = Vec::new();
    walk(cfg_json, "", &reg, env_mode, &mut out);
    check_env(&reg, env_mode, &mut out);
    out
}

fn walk(v: &Value, path: &str, reg: &Registry, env_mode: EnvMode, out: &mut Vec<Finding>) {
    match v {
        Value::Object(m) => {
            for (k, v2) in m {
                walk(v2, &format!("{path}/{k}"), reg, env_mode, out);
            }
        }
        Value::Array(a) => {
            for (i, v2) in a.iter().enumerate() {
                walk(v2, &format!("{path}/{i}"), reg, env_mode, out);
            }
        }
        Value::String(s) => check_leaf(path, s, reg, env_mode, out),
        _ => {}
    }
}

fn is_secret_field(suffix: &str) -> bool {
    matches!(
        suffix,
        "password"
            | "secret"
            | "token"
            | "key"
            | "bearer"
            | "api_key"
            | "client_secret"
            | "admin_token"
    )
}

/// Map a secret-field suffix to the registry's entropy-threshold key.
/// The registry uses glob-style keys like `any_field_named_*_token`.
fn entropy_key_for_suffix(suffix: &str) -> Option<&'static str> {
    match suffix {
        "token" | "admin_token" | "api_key" => Some("any_field_named_*_token"),
        "secret" | "client_secret" => Some("any_field_named_*_secret"),
        "password" => Some("any_field_named_*_password"),
        "key" => Some("any_field_named_*_key"),
        "bearer" => Some("any_field_named_bearer"),
        _ => None,
    }
}

fn check_leaf(path: &str, s: &str, reg: &Registry, env_mode: EnvMode, out: &mut Vec<Finding>) {
    let suffix = path.rsplit('/').next().unwrap_or("");
    if !is_secret_field(suffix) {
        return;
    }
    // Skip values that are clearly env-var *references* rather than
    // literals. TIM config carries fields like `admin_token_env:
    // TIM_ADMIN_TOKEN` which point at an env var — they are not the
    // secret itself. Heuristic: all-uppercase with underscores.
    if is_env_var_shape(s) {
        return;
    }
    if s.is_empty() {
        return; // empty + env-missing is handled by check_env
    }
    // Literal match — case-insensitive per the SPEC's example.
    if reg
        .banned_literal_values
        .iter()
        .any(|b| b.eq_ignore_ascii_case(s))
    {
        out.push(Finding {
            path: path.into(),
            kind: demote_in_dev(Kind::Fatal, env_mode),
            preview: redact(s),
            message: "value matches banned-defaults registry (literal)".into(),
        });
    }
    // Substring match — case-sensitive; markers like "FIXME" are
    // deliberately uppercase.
    for bad in &reg.banned_substrings {
        if s.contains(bad) {
            out.push(Finding {
                path: path.into(),
                kind: demote_in_dev(Kind::Fatal, env_mode),
                preview: redact(s),
                message: format!("value contains banned substring `{bad}`"),
            });
        }
    }
    // Entropy threshold.
    if let Some(key) = entropy_key_for_suffix(suffix) {
        if let Some(&min_bits) = reg.min_entropy_bits_by_field.get(key) {
            let bits = shannon_bits(s);
            if bits < min_bits as f64 {
                out.push(Finding {
                    path: path.into(),
                    kind: demote_in_dev(Kind::Fatal, env_mode),
                    preview: redact(s),
                    message: format!(
                        "entropy {:.0} bits < required {} bits for `{}`",
                        bits, min_bits, key
                    ),
                });
            }
        }
    }
}

fn check_env(reg: &Registry, env_mode: EnvMode, out: &mut Vec<Finding>) {
    for combo in &reg.banned_env_combinations {
        if combo.component != "TIM" {
            continue;
        }
        let val = std::env::var(&combo.env).ok();
        // missing_in_prod: Fatal unless we're in dev.
        if combo.missing_in_prod.as_deref() == Some("FATAL")
            && !env_mode.is_dev()
            && val.as_deref().unwrap_or("").is_empty()
        {
            out.push(Finding {
                path: format!("/env/{}", combo.env),
                kind: Kind::Fatal,
                preview: "[UNSET]".into(),
                message: format!(
                    "env `{}` required when APP_ENV={:?}; refusing to boot",
                    combo.env, env_mode
                ),
            });
            continue;
        }
        // banned_values_match: compare env literal against banned list.
        if combo.banned_values_match.as_deref() == Some("banned_literal_values") {
            if let Some(v) = &val {
                if !v.is_empty()
                    && reg
                        .banned_literal_values
                        .iter()
                        .any(|b| b.eq_ignore_ascii_case(v))
                {
                    out.push(Finding {
                        path: format!("/env/{}", combo.env),
                        kind: demote_in_dev(Kind::Fatal, env_mode),
                        preview: redact(v),
                        message: format!(
                            "env `{}` holds banned default; rotate before boot",
                            combo.env
                        ),
                    });
                }
            }
        }
        // min_entropy_bits (admin tokens).
        if let Some(min_bits) = combo.min_entropy_bits {
            if let Some(v) = &val {
                if !v.is_empty() {
                    let bits = shannon_bits(v);
                    if bits < min_bits as f64 {
                        out.push(Finding {
                            path: format!("/env/{}", combo.env),
                            kind: demote_in_dev(Kind::Fatal, env_mode),
                            preview: redact(v),
                            message: format!(
                                "env `{}` entropy {:.0} bits < required {} bits",
                                combo.env, bits, min_bits
                            ),
                        });
                    }
                }
            }
        }
    }
}

fn demote_in_dev(k: Kind, env_mode: EnvMode) -> Kind {
    if env_mode.is_dev() {
        Kind::Warn
    } else {
        k
    }
}

fn is_env_var_shape(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        && s.chars().any(|c| c.is_ascii_uppercase())
}

fn redact(s: &str) -> String {
    if s.len() <= 4 {
        "[REDACTED]".into()
    } else {
        format!("{}***{}", &s[..2], &s[s.len() - 2..])
    }
}

fn shannon_bits(s: &str) -> f64 {
    let n = s.len() as f64;
    if n == 0.0 {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in s.as_bytes() {
        counts[b as usize] += 1;
    }
    let mut h = 0.0_f64;
    for c in counts.iter().copied().filter(|&x| x > 0) {
        let p = (c as f64) / n;
        h -= p * p.log2();
    }
    h * n
}

/// Summary helper: does `findings` contain at least one Fatal?
pub fn has_fatal(findings: &[Finding]) -> bool {
    findings.iter().any(|f| matches!(f.kind, Kind::Fatal))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn registry_parses() {
        let r = registry();
        assert!(!r.banned_literal_values.is_empty());
        assert!(r
            .banned_literal_values
            .iter()
            .any(|v| v.eq_ignore_ascii_case("changeme")));
        assert!(!r.min_entropy_bits_by_field.is_empty());
    }

    #[test]
    fn literal_value_changeme_is_fatal_in_prod() {
        let cfg = json!({ "database": { "password": "changeme" } });
        let findings = run(&cfg, EnvMode::Prod);
        assert!(
            has_fatal(&findings),
            "expected Fatal finding for `password: changeme`; got {:?}",
            findings
        );
    }

    #[test]
    fn literal_value_changeme_is_warn_in_dev() {
        let cfg = json!({ "database": { "password": "changeme" } });
        let findings = run(&cfg, EnvMode::Dev);
        assert!(
            !findings.is_empty(),
            "expected at least one Warn in dev mode"
        );
        assert!(
            !has_fatal(&findings),
            "dev mode must demote banned literals to Warn; got {:?}",
            findings
        );
    }

    #[test]
    fn env_var_shaped_string_is_skipped() {
        // TIM config has fields like `admin_token_env: TIM_ADMIN_TOKEN`
        // under a path ending in `_env`, which we already won't match.
        // But if a field named `token` ever holds `TIM_ADMIN_TOKEN` it
        // is an env-var reference, not a secret — must not flag the
        // config leaf itself. (The env-level check still enforces that
        // the actual env var is present + strong — that's separate
        // and intentional.)
        let cfg = json!({ "security": { "token": "TIM_ADMIN_TOKEN" } });
        // Run in Dev to isolate the leaf-walker from the env-level
        // check (Dev demotes everything the leaf scan would flag to
        // Warn, and we're asserting zero findings for /security/token).
        let findings = run(&cfg, EnvMode::Dev);
        let for_config_leaf: Vec<_> = findings
            .iter()
            .filter(|f| f.path == "/security/token")
            .collect();
        assert!(
            for_config_leaf.is_empty(),
            "env-var-shaped value must not be flagged as a secret; got {:?}",
            for_config_leaf
        );
    }

    #[test]
    fn missing_tim_database_password_env_is_fatal_in_prod() {
        // Save+clear so other tests don't see our empty override.
        let prev = std::env::var("TIM_DATABASE_PASSWORD").ok();
        // SAFETY: tests in this file are run under --test-threads=1 per
        // repo convention, so no sibling test races the env state.
        unsafe { std::env::remove_var("TIM_DATABASE_PASSWORD") };
        let findings = run(&json!({}), EnvMode::Prod);
        if let Some(v) = prev {
            unsafe { std::env::set_var("TIM_DATABASE_PASSWORD", v) };
        }
        let fatal_for_pw = findings
            .iter()
            .any(|f| f.kind == Kind::Fatal && f.path == "/env/TIM_DATABASE_PASSWORD");
        assert!(
            fatal_for_pw,
            "expected Fatal for missing TIM_DATABASE_PASSWORD in prod; got {:?}",
            findings
        );
    }

    #[test]
    fn low_entropy_admin_token_env_is_fatal_in_prod() {
        let prev = std::env::var("TIM_ADMIN_TOKEN").ok();
        unsafe { std::env::set_var("TIM_ADMIN_TOKEN", "aaaaaaaaaa") };
        let findings = run(&json!({}), EnvMode::Prod);
        match prev {
            Some(v) => unsafe { std::env::set_var("TIM_ADMIN_TOKEN", v) },
            None => unsafe { std::env::remove_var("TIM_ADMIN_TOKEN") },
        }
        let fatal_entropy = findings
            .iter()
            .any(|f| f.kind == Kind::Fatal && f.path == "/env/TIM_ADMIN_TOKEN");
        assert!(
            fatal_entropy,
            "expected Fatal for low-entropy TIM_ADMIN_TOKEN; got {:?}",
            findings
        );
    }

    #[test]
    fn redact_short_values_returns_placeholder() {
        assert_eq!(redact("abc"), "[REDACTED]");
        assert_eq!(redact("abcdef"), "ab***ef");
    }
}
