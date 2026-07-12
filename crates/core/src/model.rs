//! Core data types shared across the engine: verdicts, per-analyzer output, and
//! the aggregated [`ScanResult`] returned to callers.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Final classification of a scanned file.
///
/// Ordering is meaningful: `Clean < Suspicious < Malicious`, so verdicts can be
/// compared and the strongest verdict in a set can be taken with `max`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Clean,
    Suspicious,
    Malicious,
}

impl Verdict {
    /// Map an aggregate suspicion score in `[0.0, 1.0]` to a verdict using the
    /// supplied thresholds.
    pub fn from_score(score: f64, thresholds: &Thresholds) -> Self {
        if score >= thresholds.malicious {
            Verdict::Malicious
        } else if score >= thresholds.suspicious {
            Verdict::Suspicious
        } else {
            Verdict::Clean
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Verdict::Clean => "clean",
            Verdict::Suspicious => "suspicious",
            Verdict::Malicious => "malicious",
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Score cutoffs that turn a continuous suspicion score into a discrete verdict.
///
/// `malicious` must be `>= suspicious`; the [`Default`] is the "balanced" policy
/// from the design doc. See [`Thresholds::strict`] for the aggressive policy used
/// by the always-on daemon.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Thresholds {
    pub suspicious: f64,
    pub malicious: f64,
}

impl Default for Thresholds {
    fn default() -> Self {
        Thresholds {
            suspicious: 0.40,
            malicious: 0.70,
        }
    }
}

impl Thresholds {
    /// Aggressive thresholds for a "very strict" antivirus posture: files trip a
    /// verdict on weaker evidence. Favors detection (recall) over precision.
    pub fn strict() -> Self {
        Thresholds {
            suspicious: 0.25,
            malicious: 0.55,
        }
    }
}

/// Output of a single analyzer for one file.
///
/// `score` is the analyzer's raw suspicion in `[0.0, 1.0]`. `weight` is copied in
/// from engine configuration so a result is self-describing (you can see exactly
/// how the total was produced). `reasons` is the human-readable evidence trail —
/// never drop it, it is what makes the verdict explainable.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyzerScore {
    pub analyzer: String,
    pub score: f64,
    pub weight: f64,
    pub reasons: Vec<String>,
}

impl AnalyzerScore {
    /// Contribution of this analyzer to the aggregate: `score * weight`.
    pub fn weighted(&self) -> f64 {
        self.score * self.weight
    }
}

/// The complete, serializable result of scanning one file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub path: String,
    pub sha256: String,
    /// Import hash (PE only) — a repack-resistant clustering key; `None` for
    /// non-PE files or PEs with no imports.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub imphash: Option<String>,
    /// Content-defined fuzzy-hash signature for near-duplicate/variant clustering.
    pub fuzzy: String,
    pub size: u64,
    /// `[0.0, 1.0]` aggregate suspicion, the weighted sum of analyzer scores
    /// (with weights normalized so the maximum possible total is 1.0).
    pub total_score: f64,
    pub verdict: Verdict,
    /// True when a hash allowlist short-circuited analysis (known-good file).
    pub allowlisted: bool,
    pub scores: Vec<AnalyzerScore>,
}

impl ScanResult {
    /// Flattened, ordered evidence across every analyzer — handy for logs and the
    /// CLI's human-readable output.
    pub fn reasons(&self) -> Vec<&str> {
        self.scores
            .iter()
            .flat_map(|s| s.reasons.iter().map(String::as_str))
            .collect()
    }
}
