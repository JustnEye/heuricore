//! The [`Analyzer`] trait: the plug-in contract every static analyzer implements.
//!
//! Analyzers are independent and stateless with respect to a scan — the engine
//! owns a `Vec<Box<dyn Analyzer>>` and runs each against a shared [`FileContext`].
//! Adding a detection capability means adding one `impl Analyzer`; nothing else in
//! the pipeline changes.

use crate::context::FileContext;
use crate::model::Verdict;

/// What an analyzer produces for one file: a suspicion score plus its evidence.
pub struct Analysis {
    /// Raw suspicion in `[0.0, 1.0]`. The engine clamps defensively, but analyzers
    /// should already return values in range.
    pub score: f64,
    /// Human-readable justifications. Empty when the analyzer found nothing.
    pub reasons: Vec<String>,
    /// An optional verdict *floor* this analyzer is confident enough to assert
    /// directly, independent of the weighted aggregate. High-confidence detectors
    /// (a definitive signature hit) use this so a strong single signal isn't
    /// averaged down into "clean". The engine takes the max of the score-derived
    /// verdict and every analyzer's escalation.
    pub escalate: Option<Verdict>,
}

impl Analysis {
    /// A "nothing found" result: score 0, no reasons.
    pub fn clean() -> Self {
        Analysis {
            score: 0.0,
            reasons: Vec::new(),
            escalate: None,
        }
    }

    pub fn new(score: f64, reasons: Vec<String>) -> Self {
        Analysis {
            score: score.clamp(0.0, 1.0),
            reasons,
            escalate: None,
        }
    }

    /// Assert a verdict floor (see [`Analysis::escalate`]).
    pub fn escalate_to(mut self, verdict: Verdict) -> Self {
        self.escalate = Some(verdict);
        self
    }
}

/// A pluggable static analyzer.
///
/// Implementations must be `Send + Sync` so the engine can run scans across a
/// thread pool. They must not panic on malformed input — return [`Analysis::clean`]
/// (or a partial result) instead; a scanner that crashes on a hostile file is a
/// denial-of-service waiting to happen.
pub trait Analyzer: Send + Sync {
    /// Stable identifier, surfaced in results and used as a config key.
    fn name(&self) -> &str;

    /// Inspect the file and report suspicion. Called at most once per scan.
    fn analyze(&self, ctx: &FileContext) -> Analysis;
}
