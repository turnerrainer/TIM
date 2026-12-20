//! Regression guard for the red `security` workflow (2026-12-20).
//!
//! `cargo audit --deny warnings` failed because serde / serde_core /
//! serde_derive 1.0.229 were yanked from crates.io. This test keeps the
//! lockfile off that release and keeps the three crates in lockstep
//! (serde pins serde_core / serde_derive to its own version). It is an
//! offline check; the authoritative yank detection stays in `cargo audit`.

use std::collections::BTreeMap;

const YANKED: &[(&str, &str)] = &[
    ("serde", "1.0.229"),
    ("serde_core", "1.0.229"),
    ("serde_derive", "1.0.229"),
];

fn lock_versions() -> BTreeMap<String, Vec<String>> {
    let lock = include_str!("../Cargo.lock");
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut name: Option<String> = None;
    for line in lock.lines() {
        if let Some(n) = line.strip_prefix("name = \"") {
            name = Some(n.trim_end_matches('"').to_string());
        } else if let (Some(v), Some(n)) = (line.strip_prefix("version = \""), name.take()) {
            out.entry(n)
                .or_default()
                .push(v.trim_end_matches('"').to_string());
        }
    }
    out
}

#[test]
fn lockfile_has_no_known_yanked_serde_release() {
    let v = lock_versions();
    for (krate, bad) in YANKED {
        let found = v
            .get(*krate)
            .unwrap_or_else(|| panic!("{krate} missing from Cargo.lock"));
        assert!(
            !found.iter().any(|x| x == bad),
            "{krate} {bad} is yanked; run `cargo update -p {krate}`"
        );
    }
}

#[test]
fn serde_family_versions_stay_in_lockstep() {
    let v = lock_versions();
    let one = |k: &str| {
        let f = &v[k];
        assert_eq!(f.len(), 1, "{k} resolved to multiple versions: {f:?}");
        f[0].clone()
    };
    let s = one("serde");
    assert_eq!(one("serde_core"), s);
    assert_eq!(one("serde_derive"), s);
}
