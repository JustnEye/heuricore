//! Engine configuration: per-analyzer weights, verdict thresholds, and the
//! known-good hash allowlist. Serializable so an operator can ship a tuned policy
//! (e.g. weights fitted by the Python research tooling) as a file.

use crate::model::Thresholds;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// How much each analyzer contributes to the aggregate. Keys are analyzer names
/// (see each analyzer's `name()`). The engine normalizes by the sum of weights of
/// *registered* analyzers, so the aggregate always lands in `[0.0, 1.0]` regardless
/// of which analyzers are present.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineConfig {
    pub weights: BTreeMap<String, f64>,
    pub thresholds: Thresholds,
    /// Lowercase SHA-256 hex digests of known-good files. A hit short-circuits the
    /// pipeline to `clean` — the allowlist is how you suppress false positives on
    /// trusted software (installers, packers, DRM) that trip packer heuristics.
    #[serde(default)]
    pub allowlist: BTreeSet<String>,
}

impl Default for EngineConfig {
    fn default() -> Self {
        // Default weights. Signatures dominate (highest-confidence), with the
        // structural/heuristic analyzers filling in around them. Weights need not
        // sum to 1 — the engine normalizes by the sum over registered analyzers.
        let weights = BTreeMap::from([
            ("entropy".to_string(), 0.12),
            ("pe_structure".to_string(), 0.18),
            ("signatures".to_string(), 0.30),
            ("behavior".to_string(), 0.12),
            ("evasion".to_string(), 0.12),
            ("overlay".to_string(), 0.10),
            ("ioc".to_string(), 0.06),
        ]);
        EngineConfig {
            weights,
            thresholds: Thresholds::default(),
            allowlist: BTreeSet::new(),
        }
    }
}

impl EngineConfig {
    /// Default weights with the aggressive "very strict" thresholds.
    pub fn strict() -> Self {
        EngineConfig {
            thresholds: Thresholds::strict(),
            ..Default::default()
        }
    }

    pub fn weight_for(&self, analyzer: &str) -> f64 {
        self.weights.get(analyzer).copied().unwrap_or(0.0)
    }

    /// Load a config (weights, thresholds, allowlist) from a YAML file — this is
    /// how tuned weights from the Python research tooling and a curated allowlist
    /// get into the running engine.
    pub fn from_yaml_file(path: impl AsRef<std::path::Path>) -> anyhow::Result<Self> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("reading config {}: {e}", path.display()))?;
        let cfg: EngineConfig = serde_yaml::from_str(&text)
            .map_err(|e| anyhow::anyhow!("parsing config {}: {e}", path.display()))?;
        Ok(cfg)
    }
}
