//! The pure aggregation kernel: turn per-analyzer `(score, weight)` pairs plus an
//! escalation floor into a normalized total and a final verdict.
//!
//! This is deliberately a free function with no I/O and no analyzer machinery, so
//! it can be exhaustively property-tested and pinned by the cross-language
//! conformance vectors (see `crates/core/tests/conformance.rs` and the Haskell
//! `spec/`). The [`crate::engine::Engine`] calls exactly this — there is no second
//! copy of the math to drift.

use crate::model::{Thresholds, Verdict};

/// Aggregate analyzer outputs.
///
/// * `scores` — `(raw_score, weight)` for each analyzer that ran.
/// * `escalation` — the strongest verdict floor any analyzer asserted
///   ([`Verdict::Clean`] if none).
///
/// Returns `(total_score, verdict)` where `total_score` is the weight-normalized
/// sum clamped to `[0, 1]`, and `verdict` is the stronger of the score-derived
/// verdict and the escalation floor.
///
/// Invariants (verified by property tests and the spec):
///  * `0.0 <= total_score <= 1.0` whenever every `raw_score ∈ [0, 1]`;
///  * `verdict >= from_score(total_score, thresholds)` (escalation only raises);
///  * monotonic: raising any `raw_score` never lowers `total_score`.
pub fn aggregate(
    scores: &[(f64, f64)],
    escalation: Verdict,
    thresholds: &Thresholds,
) -> (f64, Verdict) {
    // Guard against divide-by-zero if every weight is 0.
    let weight_sum: f64 = scores.iter().map(|(_, w)| *w).sum::<f64>().max(f64::EPSILON);
    let weighted: f64 = scores.iter().map(|(s, w)| s * w).sum();
    let total = (weighted / weight_sum).clamp(0.0, 1.0);
    let verdict = Verdict::from_score(total, thresholds).max(escalation);
    (total, verdict)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escalation_raises_verdict_above_score() {
        // Weak score (0.24) but a malicious escalation floor -> malicious.
        let (total, verdict) = aggregate(
            &[(0.8, 0.30), (0.0, 0.70)],
            Verdict::Malicious,
            &Thresholds::default(),
        );
        assert!((total - 0.24).abs() < 1e-9);
        assert_eq!(verdict, Verdict::Malicious);
    }

    #[test]
    fn zero_weights_are_safe() {
        let (total, verdict) = aggregate(&[(0.9, 0.0)], Verdict::Clean, &Thresholds::default());
        assert_eq!(total, 0.0);
        assert_eq!(verdict, Verdict::Clean);
    }

    #[test]
    fn strictness_changes_verdict_at_same_score() {
        let scores = [(1.0, 0.2), (0.5, 0.3), (0.0, 0.5)]; // total = 0.35
        let (_, balanced) = aggregate(&scores, Verdict::Clean, &Thresholds::default());
        let (_, strict) = aggregate(&scores, Verdict::Clean, &Thresholds::strict());
        assert_eq!(balanced, Verdict::Clean); // 0.35 < 0.40
        assert_eq!(strict, Verdict::Suspicious); // 0.35 >= 0.25
    }

    #[test]
    fn monotonic_in_score() {
        let t = Thresholds::default();
        let (lo, _) = aggregate(&[(0.2, 0.5), (0.3, 0.5)], Verdict::Clean, &t);
        let (hi, _) = aggregate(&[(0.9, 0.5), (0.3, 0.5)], Verdict::Clean, &t);
        assert!(hi >= lo);
    }
}
