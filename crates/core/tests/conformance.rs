//! Cross-language conformance: the Rust engine must agree with the shared
//! specification vectors in `spec/conformance.json`. The Haskell spec (`spec/`)
//! is checked against the *same* file, so this test and the Haskell property
//! suite together verify one agreed semantics for:
//!   * the score-aggregation kernel ([`heuricore_core::aggregate`]), and
//!   * the signature condition DSL ([`heuricore_core::signature::condition`]).
//!
//! If you change either semantics, the vectors change once and both languages are
//! re-checked against them.

use std::collections::BTreeSet;
use std::path::PathBuf;

use heuricore_core::aggregate;
use heuricore_core::model::{Thresholds, Verdict};
use heuricore_core::signature::condition::Condition;
use serde::Deserialize;

#[derive(Deserialize)]
struct Vectors {
    aggregation: Vec<AggVec>,
    condition: Vec<CondVec>,
}

#[derive(Deserialize)]
struct AggVec {
    name: String,
    scores: Vec<(f64, f64)>,
    escalation: Verdict,
    thresholds: Thresholds,
    expected_score: f64,
    expected_verdict: Verdict,
}

#[derive(Deserialize)]
struct CondVec {
    name: String,
    condition: String,
    ids: Vec<String>,
    matched: Vec<String>,
    expected: bool,
}

fn load() -> Vectors {
    // <crate>/../../spec/conformance.json
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("spec")
        .join("conformance.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
    serde_json::from_str(&text).expect("parsing conformance.json")
}

#[test]
fn aggregation_matches_spec() {
    for v in load().aggregation {
        let (score, verdict) = aggregate(&v.scores, v.escalation, &v.thresholds);
        assert!(
            (score - v.expected_score).abs() < 1e-9,
            "[{}] score {score} != expected {}",
            v.name,
            v.expected_score
        );
        assert_eq!(verdict, v.expected_verdict, "[{}] verdict mismatch", v.name);
    }
}

#[test]
fn condition_dsl_matches_spec() {
    for v in load().condition {
        let cond = Condition::parse(&v.condition, &v.ids)
            .unwrap_or_else(|e| panic!("[{}] parse failed: {e}", v.name));
        let matched: BTreeSet<&str> = v.matched.iter().map(String::as_str).collect();
        let got = cond.evaluate(&matched, &v.ids);
        assert_eq!(got, v.expected, "[{}] evaluate mismatch", v.name);
    }
}
