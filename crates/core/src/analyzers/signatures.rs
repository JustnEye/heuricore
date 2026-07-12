//! Analyzer wrapper around the [`RuleSet`] signature engine.
//!
//! Scores a file by the highest-severity rule that fires and lists every match as
//! evidence. Shares one compiled `RuleSet` across all scans (rules are read-only).

use crate::analyzer::{Analysis, Analyzer};
use crate::context::FileContext;
use crate::model::Verdict;
use crate::signature::{RuleSet, Severity};
use std::sync::Arc;

pub struct SignatureAnalyzer {
    rules: Arc<RuleSet>,
}

impl SignatureAnalyzer {
    pub fn new(rules: Arc<RuleSet>) -> Self {
        SignatureAnalyzer { rules }
    }
}

impl Analyzer for SignatureAnalyzer {
    fn name(&self) -> &str {
        "signatures"
    }

    fn analyze(&self, ctx: &FileContext) -> Analysis {
        let matches = self.rules.matches(&ctx.bytes);
        if matches.is_empty() {
            return Analysis::clean();
        }
        let mut score: f64 = 0.0;
        let mut top_severity = Severity::Low;
        let mut reasons = Vec::with_capacity(matches.len());
        for m in matches {
            score = score.max(m.severity.score());
            if m.severity > top_severity {
                top_severity = m.severity;
            }
            match m.description {
                Some(desc) => reasons.push(format!("Signature `{}` ({desc})", m.name)),
                None => reasons.push(format!("Signature `{}`", m.name)),
            }
        }

        // A signature match is high-confidence evidence, not one vote among many.
        // Escalate directly so a definitive hit can't be averaged down to "clean":
        // a `high` rule means malicious; a `medium` rule at least suspicious.
        let analysis = Analysis::new(score, reasons);
        match top_severity {
            Severity::High => analysis.escalate_to(Verdict::Malicious),
            Severity::Medium => analysis.escalate_to(Verdict::Suspicious),
            Severity::Low => analysis,
        }
    }
}
