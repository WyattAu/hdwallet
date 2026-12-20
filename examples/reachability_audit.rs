//! Estate security lane EE12: the advisory-to-surface reachability record
//! for RUSTSEC-2026-0620.
//!
//! Converts the manual dalek-D2 judgment held open in `deny.toml` (commit
//! 830a4bc) into a committed machine-readable decision record using
//! sec-reach's `evaluate`. The advisory (curve25519-dalek AVX-512
//! scalar-mult bug) affects 4.x and the vulnerable backend is gated on the
//! `simd_backend` feature, which hdwallet's build never enables: the
//! AVX-512 code is not compiled into any estate target. `evaluate` decides
//! this at the feature step, before any graph walk, so the verdict is
//! `Unreachable { why: FeatureDisabled }`.
//!
//! Deterministic by construction: no clock, no environment reads, fixed
//! field order. The rendered bytes must match
//! `docs/reachability-rustsec-2026-0620.json`, which the integration test
//! pins.
//!
//! Run: `cargo run --example reachability_audit --quiet`, redirect stdout
//! to docs/reachability-rustsec-2026-0620.json.

use sec_graph::{EdgeKind, NodeKind, SecError, TrustGraph, TypedEdge};
use sec_inventory::{AuthKind, EntryPoint, Inventory, SourceKind};
use sec_reach::{
    Advisory, LockView, ReachabilityRecord, UnreachableReason, Verdict, Version, VersionRange,
    evaluate,
};

/// The advisory held open in `deny.toml`.
const ADVISORY_ID: &str = "RUSTSEC-2026-0620";
/// The locked curve25519-dalek version (Cargo.lock at commit 830a4bc).
const LOCKED_VERSION: &str = "4.1.3";
/// The feature that compiles the vulnerable AVX-512 backend.
const GATING_FEATURE: &str = "simd_backend";

/// hdwallet's public API entry points (the `pub mod` surface of src/lib.rs).
const ENTRY_POINTS: &[&str] = &[
    "mnemonic",
    "derivation",
    "extended_key",
    "signing",
    "signing_prehash",
    "btc",
    "eth",
    "sol",
    "tron",
];

/// The only verdict consistent with the deny.toml hold. Anything else
/// means the hold is stale and must go back to review before the record
/// is regenerated.
pub const EXPECTED_VERDICT: Verdict = Verdict::Unreachable {
    why: UnreachableReason::FeatureDisabled,
};

// Trust graph node indexes: ENTRY_POINTS occupy 0..9, then the internal
// layer. The advisory's target node is N_CURVE25519.
const N_BIP32_ENGINE: usize = 9;
const N_SIGNING_ENGINE: usize = 10;
const N_ED25519_DALEK: usize = 11;
const N_CURVE25519_DALEK: usize = 12;
const N_K256: usize = 13;
const N_KEY_MATERIAL: usize = 14;
const N_SEED_ENTROPY: usize = 15;

/// The inputs of one audit: advisory, lock view, surface inventory, and
/// the trust graph over the public API and its crypto dependencies.
struct AuditInputs {
    advisory: Advisory,
    lock_view: LockView,
    inventory: Inventory,
    graph: TrustGraph,
}

/// The advisory: RUSTSEC-2026-0620 against curve25519-dalek 4.x, gated on
/// the feature that compiles the vulnerable backend.
fn build_advisory() -> Advisory {
    Advisory::new(
        ADVISORY_ID,
        "curve25519-dalek",
        &[VersionRange::bounded(
            Version::new(4, 0, 0),
            Version::new(5, 0, 0),
        )],
        "curve25519-dalek AVX-512 scalar-mult bug",
    )
    .gated_on(&[GATING_FEATURE])
}

/// The lock view: the locked dalek version plus the feature state the
/// build declares. hdwallet enables no backend features beyond dalek's
/// defaults, and `simd_backend` (nightly AVX2/AVX-512) is not enabled, so
/// the vulnerable code is never compiled.
fn build_lock_view() -> Option<LockView> {
    let mut lock_view = LockView::new();
    lock_view.insert("curve25519-dalek", Version::parse(LOCKED_VERSION)?);
    lock_view.declare_disabled("curve25519-dalek", GATING_FEATURE);
    Some(lock_view)
}

/// The surface inventory: hdwallet's public API entry points, declared
/// statically with no HTTP auth (a library surface, `Method::Any` by
/// convention for an empty method list).
fn build_inventory() -> Inventory {
    let mut inventory = Inventory::new();
    for name in ENTRY_POINTS {
        let route = format!("/hdwallet/{name}");
        inventory.add(EntryPoint::new(
            name,
            &route,
            &[],
            AuthKind::Unknown,
            SourceKind::Static,
        ));
    }
    inventory
}

/// The trust graph over the public API and its crypto dependencies.
///
/// Entry points expose the bip32 and signing engines; the signing engine
/// depends on ed25519-dalek (which depends on curve25519-dalek) and k256;
/// both engines consume derived key material. The curve25519 node IS
/// reachable from the signing surface when the feature is live, which is
/// exactly why the decisive exculpation is the compile-time feature fact,
/// not path absence.
fn build_graph() -> Result<TrustGraph, SecError> {
    let mut nodes: Vec<NodeKind> = ENTRY_POINTS.iter().map(|_| NodeKind::EntryPoint).collect();
    nodes.extend([
        NodeKind::Service,
        NodeKind::Service,
        NodeKind::Service,
        NodeKind::Service,
        NodeKind::Service,
        NodeKind::Credential,
        NodeKind::Asset,
    ]);

    let mut edges: Vec<TypedEdge> = Vec::new();
    // mnemonic produces the seed entropy asset.
    edges.push(TypedEdge::new(0, N_SEED_ENTROPY, EdgeKind::Dependency, 1));
    // Entry points expose their engines.
    let exposure: [(usize, usize); 9] = [
        (1, N_BIP32_ENGINE),
        (2, N_BIP32_ENGINE),
        (3, N_SIGNING_ENGINE),
        (4, N_SIGNING_ENGINE),
        (5, N_BIP32_ENGINE),
        (6, N_BIP32_ENGINE),
        (6, N_SIGNING_ENGINE),
        (7, N_SIGNING_ENGINE),
        (8, N_SIGNING_ENGINE),
    ];
    for (from, to) in exposure {
        edges.push(TypedEdge::new(from, to, EdgeKind::Exposure, 1));
    }
    // Engines consume key material and reach their crypto dependencies.
    edges.push(TypedEdge::new(
        N_BIP32_ENGINE,
        N_KEY_MATERIAL,
        EdgeKind::Dependency,
        1,
    ));
    edges.push(TypedEdge::new(
        N_SIGNING_ENGINE,
        N_KEY_MATERIAL,
        EdgeKind::Dependency,
        1,
    ));
    edges.push(TypedEdge::new(
        N_SIGNING_ENGINE,
        N_ED25519_DALEK,
        EdgeKind::Dependency,
        1,
    ));
    edges.push(TypedEdge::new(
        N_SIGNING_ENGINE,
        N_K256,
        EdgeKind::Dependency,
        1,
    ));
    // ed25519-dalek 2.2.0 depends on curve25519-dalek 4.x.
    edges.push(TypedEdge::new(
        N_ED25519_DALEK,
        N_CURVE25519_DALEK,
        EdgeKind::Dependency,
        1,
    ));

    TrustGraph::new(&nodes, &edges)
}

/// Build all audit inputs, with deterministic errors on construction
/// failure (never panic).
fn build_inputs() -> Result<AuditInputs, String> {
    Ok(AuditInputs {
        advisory: build_advisory(),
        lock_view: build_lock_view().ok_or("constant lock version failed to parse")?,
        inventory: build_inventory(),
        graph: build_graph().map_err(|error| format!("trust graph: {error}"))?,
    })
}

/// Run the audit: one deterministic decision record.
pub fn audit_record() -> Result<ReachabilityRecord, String> {
    let inputs = build_inputs()?;
    Ok(evaluate(
        &inputs.advisory,
        &inputs.graph,
        &inputs.inventory,
        &inputs.lock_view,
    ))
}

/// Render the record plus its inputs as the committed decision document.
pub fn audit_json(record: &ReachabilityRecord) -> Result<String, String> {
    let inputs = build_inputs()?;
    let ranges: Vec<String> = inputs
        .advisory
        .versions_affected()
        .iter()
        .map(range_display)
        .collect();
    let locked: Vec<String> = inputs
        .lock_view
        .packages()
        .iter()
        .map(|(package, version)| {
            format!(
                "{}: {}",
                json::quoted(package),
                json::quoted(&version.to_string())
            )
        })
        .collect();
    let disabled: Vec<String> = inputs
        .lock_view
        .disabled_features()
        .iter()
        .map(|(package, feature)| format!("[{}, {}]", json::quoted(package), json::quoted(feature)))
        .collect();
    let entries: Vec<&str> = inputs
        .inventory
        .entries()
        .iter()
        .map(|entry| entry.name())
        .collect();

    let mut json = String::new();
    json.push_str("{\n");
    json.push_str("  \"fmt\": \"estate.data\",\n");
    json.push_str("  \"ver\": 1,\n");
    json.push_str("  \"kind\": \"sec-reach.reachability-record\",\n");
    json.push_str("  \"data\": {\n");
    json.push_str("    \"advisory\": {\n");
    json.push_str(&format!(
        "      \"id\": {},\n",
        json::quoted(record.advisory().id())
    ));
    json.push_str(&format!(
        "      \"package\": {},\n",
        json::quoted(record.advisory().package())
    ));
    json.push_str(&format!(
        "      \"title\": {},\n",
        json::quoted(record.advisory().title())
    ));
    json.push_str(&format!(
        "      \"versions_affected\": {},\n",
        json::string_array(&ranges)
    ));
    json.push_str(&format!(
        "      \"gated_on\": {}\n",
        json::string_array(
            &record
                .advisory()
                .gated_on_features()
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
        )
    ));
    json.push_str("    },\n");
    json.push_str("    \"lock_view\": {\n");
    json.push_str(&format!("      \"locked\": {{{}}},\n", locked.join(", ")));
    json.push_str(&format!(
        "      \"declared_disabled\": {},\n",
        json::array_of(&disabled)
    ));
    json.push_str("      \"source\": \"Cargo.lock at commit 830a4bc\"\n");
    json.push_str("    },\n");
    json.push_str("    \"surface\": {\n");
    json.push_str(&format!(
        "      \"entry_points\": {},\n",
        json::string_array(&entries)
    ));
    json.push_str(&format!(
        "      \"graph_nodes\": {}\n",
        record.graph_nodes()
    ));
    json.push_str("    },\n");
    json.push_str("    \"verdict\": {\n");
    json.push_str(&format!(
        "      \"decision\": \"{}\",\n",
        match record.verdict() {
            Verdict::Reachable => "reachable",
            Verdict::Unreachable { .. } => "unreachable",
        }
    ));
    json.push_str(&format!(
        "      \"why\": {},\n",
        match record.verdict().reason() {
            Some(reason) => json::quoted(reason_debug(reason)),
            None => "null".to_string(),
        }
    ));
    json.push_str(&format!(
        "      \"notes\": {}\n",
        json::quoted(record.notes())
    ));
    json.push_str("    },\n");
    json.push_str("    \"hold\": {\n");
    json.push_str("      \"deny_toml_commit\": \"830a4bc\",\n");
    json.push_str("      \"owner\": \"@WyattAu\",\n");
    json.push_str("      \"review_by\": \"2027-02-01\",\n");
    json.push_str("      \"exit_condition\": \"curve25519-dalek >= 5.1.0 in the graph\"\n");
    json.push_str("    },\n");
    json.push_str(&format!(
        "    \"precedent\": {}\n",
        json::quoted(
            "dalek-D2: the vulnerable AVX-512 backend is not compiled on \
             estate targets; RUSTSEC-2026-0620 is unreachable in practice"
        )
    ));
    json.push_str("  }\n");
    json.push('}');
    Ok(json)
}

/// Render the full document for one fresh audit run, refusing to emit
/// anything when the verdict disagrees with the deny.toml hold (the hold
/// is stale: re-review it, do not regenerate the record).
pub fn render_audit_json() -> Result<String, String> {
    let record = audit_record()?;
    if record.verdict() != EXPECTED_VERDICT {
        return Err(format!(
            "unexpected verdict {record:?}: the deny.toml hold (commit \
             830a4bc) disagrees with the evaluated graph, re-review it"
        ));
    }
    audit_json(&record)
}

/// Render an unreachable reason as the snake_case token the record uses.
fn reason_debug(reason: UnreachableReason) -> &'static str {
    match reason {
        UnreachableReason::VersionNotInLock => "version_not_in_lock",
        UnreachableReason::FeatureDisabled => "feature_disabled",
        UnreachableReason::DeadCode => "dead_code",
        UnreachableReason::PathAbsent => "path_absent",
    }
}

/// Human form of one affected range: `>= lower, < upper`.
fn range_display(range: &VersionRange) -> String {
    match range.upper() {
        Some(upper) => format!(">= {}, < {}", range.lower(), upper),
        None => format!(">= {}", range.lower()),
    }
}

/// JSON string helpers: escaping and array shaping, allocation only.
mod json {
    /// A quoted, escaped JSON string.
    pub fn quoted(value: &str) -> String {
        format!("\"{}\"", escaped(value))
    }

    /// `["a", "b"]` from string-like items.
    pub fn string_array<S: AsRef<str>>(items: &[S]) -> String {
        let quoted_items: Vec<String> = items.iter().map(|item| quoted(item.as_ref())).collect();
        format!("[{}]", quoted_items.join(", "))
    }

    /// Wrap pre-rendered JSON items in brackets.
    pub fn array_of(items: &[String]) -> String {
        format!("[{}]", items.join(", "))
    }

    /// Escape a string for JSON: quotes, backslash, and control chars.
    fn escaped(value: &str) -> String {
        let mut out = String::new();
        for character in value.chars() {
            match character {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                control if control < ' ' => {
                    out.push_str(&format!("\\u{:04x}", control as u32));
                }
                other => out.push(other),
            }
        }
        out
    }
}

/// Write the record to stdout, refusing to emit anything when the verdict
/// disagrees with the deny.toml hold (exit 1: the hold is stale, re-review
/// it, do not commit the record).
#[allow(dead_code)] // also compiled into tests/reachability_audit.rs via #[path]
fn main() {
    match render_audit_json() {
        Ok(json) => println!("{json}"),
        Err(error) => {
            eprintln!("reachability audit failed: {error}");
            std::process::exit(1);
        }
    }
}
