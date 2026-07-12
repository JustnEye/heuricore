//! # heuricore-core
//!
//! A heuristic, static malware-analysis engine. It combines several independent
//! analyzers — each producing a suspicion score in `[0.0, 1.0]` with a
//! human-readable evidence trail — into a single weighted verdict.
//!
//! ```no_run
//! use std::sync::Arc;
//! use heuricore_core::{Engine, EngineConfig, RuleSet};
//!
//! let rules = Arc::new(RuleSet::from_dir("rules").unwrap());
//! let engine = Engine::with_defaults(rules, EngineConfig::strict());
//! let result = engine.scan_file("/bin/ls").unwrap();
//! println!("{} -> {} ({:.2})", result.path, result.verdict, result.total_score);
//! ```
//!
//! ## Pipeline
//!
//! ```text
//! File ─▶ FileContext (read + hash once)
//!          │
//!          ├─▶ EntropyAnalyzer     (packing / encryption)
//!          ├─▶ PeAnalyzer          (structural red flags)
//!          ├─▶ SignatureAnalyzer   (YARA-style rule matches)
//!          └─▶ BehaviorAnalyzer    (anti-analysis opcodes)
//!          │
//!          ▼
//!    weighted aggregate ─▶ Thresholds ─▶ Verdict
//! ```
//!
//! Every analyzer implements the [`Analyzer`] trait, so the pipeline is pluggable:
//! add a capability by adding one impl and a weight.

pub mod analyzer;
pub mod analyzers;
pub mod config;
pub mod context;
pub mod engine;
pub mod fuzzy;
pub mod hashing;
pub mod indicators;
pub mod model;
pub mod quarantine;
pub mod scoring;
pub mod signature;
pub mod util;

pub use analyzer::{Analysis, Analyzer};
pub use config::EngineConfig;
pub use context::FileContext;
pub use engine::Engine;
pub use fuzzy::FuzzyHash;
pub use indicators::{IocSet, Iocs};
pub use model::{AnalyzerScore, ScanResult, Thresholds, Verdict};
pub use quarantine::{Quarantine, QuarantineRecord};
pub use scoring::aggregate;
pub use signature::{RuleSet, Severity};
