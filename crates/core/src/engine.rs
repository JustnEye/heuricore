//! The [`Engine`]: owns the analyzer pipeline and turns a file into a
//! [`ScanResult`]. This is the aggregation layer from the design — it runs every
//! analyzer, combines their scores with configured weights, and applies thresholds.

use crate::analyzer::Analyzer;
use crate::analyzers::{
    BehaviorAnalyzer, EntropyAnalyzer, EvasionAnalyzer, IocAnalyzer, OverlayAnalyzer, PeAnalyzer,
    SignatureAnalyzer,
};
use crate::config::EngineConfig;
use crate::context::FileContext;
use crate::hashing::imphash;
use crate::model::{AnalyzerScore, ScanResult, Verdict};
use crate::scoring::aggregate;
use crate::signature::RuleSet;
use goblin::Object;
use rayon::prelude::*;
use std::path::Path;
use std::sync::Arc;
use walkdir::WalkDir;

/// The scan engine: a fixed set of analyzers plus scoring configuration.
pub struct Engine {
    analyzers: Vec<Box<dyn Analyzer>>,
    config: EngineConfig,
}

impl Engine {
    /// Build an engine from an explicit analyzer list and config. Prefer
    /// [`Engine::with_defaults`] unless you are customizing the pipeline.
    pub fn new(analyzers: Vec<Box<dyn Analyzer>>, config: EngineConfig) -> Self {
        Engine { analyzers, config }
    }

    /// The standard pipeline: all built-in analyzers.
    pub fn with_defaults(rules: Arc<RuleSet>, config: EngineConfig) -> Self {
        let analyzers: Vec<Box<dyn Analyzer>> = vec![
            Box::new(EntropyAnalyzer::new()),
            Box::new(PeAnalyzer::new()),
            Box::new(SignatureAnalyzer::new(rules)),
            Box::new(BehaviorAnalyzer::new()),
            Box::new(EvasionAnalyzer::new()),
            Box::new(OverlayAnalyzer::new()),
            Box::new(IocAnalyzer::new()),
        ];
        Engine::new(analyzers, config)
    }

    pub fn config(&self) -> &EngineConfig {
        &self.config
    }

    /// Scan an already-loaded file context. Infallible: analyzers never propagate
    /// errors (they abstain on unparseable input), so scanning always yields a
    /// verdict.
    pub fn scan_context(&self, ctx: &FileContext) -> ScanResult {
        let imphash = match ctx.parse_object() {
            Some(Object::PE(pe)) => imphash(&pe),
            _ => None,
        };
        let fuzzy = ctx.fuzzy.to_signature();

        // Allowlist short-circuit: a known-good hash is clean, full stop.
        if self.config.allowlist.contains(&ctx.sha256) {
            return ScanResult {
                path: ctx.path.display().to_string(),
                sha256: ctx.sha256.clone(),
                imphash,
                fuzzy,
                size: ctx.size(),
                total_score: 0.0,
                verdict: Verdict::Clean,
                allowlisted: true,
                scores: Vec::new(),
            };
        }

        let mut scores = Vec::with_capacity(self.analyzers.len());
        let mut pairs = Vec::with_capacity(self.analyzers.len());
        let mut escalation = Verdict::Clean;
        for analyzer in &self.analyzers {
            let name = analyzer.name();
            let weight = self.config.weight_for(name);
            let analysis = analyzer.analyze(ctx);
            pairs.push((analysis.score, weight));
            if let Some(floor) = analysis.escalate {
                escalation = escalation.max(floor);
            }
            scores.push(AnalyzerScore {
                analyzer: name.to_string(),
                score: analysis.score,
                weight,
                reasons: analysis.reasons,
            });
        }

        // All aggregation lives in one place: the pure `aggregate` kernel, which is
        // property-tested and pinned by the cross-language conformance vectors.
        let (total_score, verdict) = aggregate(&pairs, escalation, &self.config.thresholds);

        ScanResult {
            path: ctx.path.display().to_string(),
            sha256: ctx.sha256.clone(),
            imphash,
            fuzzy,
            size: ctx.size(),
            total_score,
            verdict,
            allowlisted: false,
            scores,
        }
    }

    /// Load and scan a single file.
    pub fn scan_file(&self, path: impl AsRef<Path>) -> std::io::Result<ScanResult> {
        let ctx = FileContext::load(path)?;
        Ok(self.scan_context(&ctx))
    }

    /// Recursively scan a directory (or a single file), in parallel across a
    /// thread pool. Unreadable files are skipped rather than aborting the walk.
    pub fn scan_tree(&self, root: impl AsRef<Path>) -> Vec<ScanResult> {
        let paths: Vec<_> = WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file())
            .map(|e| e.into_path())
            .collect();

        paths
            .par_iter()
            .filter_map(|p| self.scan_file(p).ok())
            .collect()
    }
}
