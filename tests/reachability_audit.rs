//! Estate security lane EE12: gates for the committed reachability
//! record.
//!
//! The decision record for RUSTSEC-2026-0620 (the dalek-D2 precedent) must
//! stay a pure function of its inputs: the rendered bytes are pinned to
//! `docs/reachability-rustsec-2026-0620.json`, and the verdict must never
//! regress to reachable without the deny.toml hold being re-reviewed.
//!
//! Test code may unwrap: violations surface as test failures, not
//! production panics (matches the in-crate test convention).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

#[path = "../examples/reachability_audit.rs"]
mod audit;

use sec_reach::{UnreachableReason, Verdict};

/// The verdict is exactly the deny.toml hold: feature-disabled, not
/// reachable, and not decided on a weaker exculpation.
#[test]
fn verdict_is_feature_disabled() {
    let record = audit::audit_record().unwrap();
    assert_eq!(record.verdict(), audit::EXPECTED_VERDICT);
    assert_eq!(
        record.verdict(),
        Verdict::Unreachable {
            why: UnreachableReason::FeatureDisabled
        }
    );
    assert!(!record.is_reachable());
}

/// Same input, same JSON bytes: the record is a pure function of its
/// inputs (no clock, no environment), so two runs render identically.
#[test]
fn output_is_deterministic() {
    let first = audit::render_audit_json().unwrap();
    let second = audit::render_audit_json().unwrap();
    assert_eq!(first, second);
}

/// The committed decision document matches the evaluated output byte for
/// byte (minus the trailing newline the redirect adds).
#[test]
fn committed_record_matches_output() {
    let committed = include_str!("../docs/reachability-rustsec-2026-0620.json");
    let rendered = audit::render_audit_json().unwrap();
    assert_eq!(rendered, committed.trim_end_matches('\n'));
}

/// The rendered document is valid JSON with the estate.data envelope.
#[test]
fn output_carries_estate_data_envelope() {
    let rendered = audit::render_audit_json().unwrap();
    assert!(rendered.starts_with("{\n  \"fmt\": \"estate.data\",\n"));
    assert!(rendered.contains("\"kind\": \"sec-reach.reachability-record\""));
    assert!(rendered.contains("\"why\": \"feature_disabled\""));
    assert!(!rendered.contains("\"decision\": \"reachable\""));
}
