//! Structural evasion / packing indicators that complement the raw-entropy view.
//!
//! The scoring logic is a **pure function** over a small [`PeSummary`] so it can be
//! unit-tested directly, without synthesizing valid PE bytes. The [`Analyzer`] impl
//! is a thin adapter that fills the summary from goblin.
//!
//! Signals:
//!  * virtual-only sections (`raw_size == 0`, large `virtual_size`) — space the
//!    packer inflates and fills at runtime,
//!  * no static imports in a sizable binary — imports resolved at runtime,
//!  * a high-entropy resource (`.rsrc`) section — a packed/encrypted payload stashed
//!    in resources,
//!  * an unusually large number of sections.

use crate::analyzer::{Analysis, Analyzer};
use crate::analyzers::entropy::shannon_entropy;
use crate::context::FileContext;
use crate::util::pe_section_name;
use goblin::Object;

pub struct EvasionAnalyzer;

impl EvasionAnalyzer {
    pub fn new() -> Self {
        EvasionAnalyzer
    }
}

impl Default for EvasionAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

/// Minimal, testable view of a PE section.
#[derive(Debug, Clone)]
pub struct SectionInfo {
    pub name: String,
    pub raw_size: u32,
    pub virtual_size: u32,
    pub entropy: f64,
}

/// Everything [`score_pe`] needs, decoupled from goblin.
#[derive(Debug, Clone)]
pub struct PeSummary {
    pub sections: Vec<SectionInfo>,
    pub import_count: usize,
    pub file_size: u64,
}

/// Pure scoring over a PE summary. Returns `(score, reasons)`.
pub fn score_pe(summary: &PeSummary) -> (f64, Vec<String>) {
    let mut score: f64 = 0.0;
    let mut reasons = Vec::new();

    // Virtual-only sections: reserved but empty on disk, materialized at runtime.
    let virtual_only: Vec<&SectionInfo> = summary
        .sections
        .iter()
        .filter(|s| s.raw_size == 0 && s.virtual_size >= 0x1000)
        .collect();
    if !virtual_only.is_empty() {
        let names: Vec<&str> = virtual_only.iter().map(|s| s.name.as_str()).collect();
        score += (0.3 * virtual_only.len() as f64).min(0.5);
        reasons.push(format!(
            "Virtual-only section(s) with no raw data (runtime-unpacked): {}",
            names.join(", ")
        ));
    }

    // No static imports in a non-trivial binary — a hallmark of packing.
    if summary.import_count == 0 && summary.file_size > 50_000 {
        score += 0.4;
        reasons.push(
            "No static imports in a large binary (runtime import resolution / packing)"
                .to_string(),
        );
    }

    // Packed/encrypted payload hidden in the resource section.
    for s in &summary.sections {
        if s.name == ".rsrc" && s.entropy > 7.0 {
            score += 0.3;
            reasons.push(format!(
                "High-entropy resource section (.rsrc {:.2}/8.0) — likely packed payload",
                s.entropy
            ));
        }
    }

    // Packers sometimes emit many tiny sections.
    if summary.sections.len() > 12 {
        score += 0.2;
        reasons.push(format!(
            "Unusually high section count ({})",
            summary.sections.len()
        ));
    }

    (score.min(1.0), reasons)
}

impl Analyzer for EvasionAnalyzer {
    fn name(&self) -> &str {
        "evasion"
    }

    fn analyze(&self, ctx: &FileContext) -> Analysis {
        let pe = match ctx.parse_object() {
            Some(Object::PE(pe)) => pe,
            _ => return Analysis::clean(),
        };

        let sections = pe
            .sections
            .iter()
            .map(|s| {
                let start = s.pointer_to_raw_data as usize;
                let size = s.size_of_raw_data as usize;
                let end = start.saturating_add(size);
                let entropy = if size > 0 && end <= ctx.bytes.len() {
                    shannon_entropy(&ctx.bytes[start..end])
                } else {
                    0.0
                };
                SectionInfo {
                    name: pe_section_name(&s.name),
                    raw_size: s.size_of_raw_data,
                    virtual_size: s.virtual_size,
                    entropy,
                }
            })
            .collect();

        let summary = PeSummary {
            sections,
            import_count: pe.imports.len(),
            file_size: ctx.size(),
        };
        let (score, reasons) = score_pe(&summary);
        Analysis::new(score, reasons)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sect(name: &str, raw: u32, virt: u32, entropy: f64) -> SectionInfo {
        SectionInfo {
            name: name.to_string(),
            raw_size: raw,
            virtual_size: virt,
            entropy,
        }
    }

    #[test]
    fn flags_virtual_only_and_no_imports() {
        let summary = PeSummary {
            sections: vec![sect("UPX0", 0, 0x8000, 0.0), sect("UPX1", 0x4000, 0x4000, 7.9)],
            import_count: 0,
            file_size: 120_000,
        };
        let (score, reasons) = score_pe(&summary);
        assert!(score > 0.6, "score was {score}");
        assert!(reasons.iter().any(|r| r.contains("Virtual-only")));
        assert!(reasons.iter().any(|r| r.contains("No static imports")));
    }

    #[test]
    fn clean_pe_scores_zero() {
        let summary = PeSummary {
            sections: vec![sect(".text", 0x2000, 0x2000, 6.1), sect(".data", 0x1000, 0x1000, 4.2)],
            import_count: 42,
            file_size: 30_000,
        };
        let (score, _) = score_pe(&summary);
        assert_eq!(score, 0.0);
    }

    #[test]
    fn flags_high_entropy_resource() {
        let summary = PeSummary {
            sections: vec![sect(".rsrc", 0x9000, 0x9000, 7.7)],
            import_count: 10,
            file_size: 80_000,
        };
        let (score, reasons) = score_pe(&summary);
        assert!(score >= 0.3);
        assert!(reasons.iter().any(|r| r.contains("resource")));
    }
}
