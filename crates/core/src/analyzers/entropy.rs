//! Shannon-entropy analysis.
//!
//! Packed, encrypted, or compressed payloads approach maximum entropy (8 bits per
//! byte) because their bytes look uniformly random. Ordinary code and data carry
//! structure and sit well below that. We score both the whole file and, for PE
//! files, each section — a single high-entropy `.text` is a much stronger packer
//! signal than uniformly high entropy (which merely means "this is a zip/jpeg").

use crate::analyzer::{Analysis, Analyzer};
use crate::context::FileContext;
use crate::util::pe_section_name;
use goblin::Object;

/// Shannon entropy of a byte slice, in bits per byte (`0.0..=8.0`).
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0;
    for &c in counts.iter() {
        if c == 0 {
            continue;
        }
        let p = c as f64 / len;
        entropy -= p * p.log2();
    }
    entropy
}

pub struct EntropyAnalyzer;

impl EntropyAnalyzer {
    pub fn new() -> Self {
        EntropyAnalyzer
    }

    /// Map an entropy value to a partial suspicion score. Thresholds follow the
    /// design doc: `>7.5` is near-random (strong), `>7.0` is elevated.
    fn score_for(entropy: f64) -> f64 {
        if entropy > 7.5 {
            1.0
        } else if entropy > 7.0 {
            0.6
        } else {
            0.0
        }
    }
}

impl Default for EntropyAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl Analyzer for EntropyAnalyzer {
    fn name(&self) -> &str {
        "entropy"
    }

    fn analyze(&self, ctx: &FileContext) -> Analysis {
        let mut reasons = Vec::new();
        let mut score: f64 = 0.0;

        let overall = shannon_entropy(&ctx.bytes);
        let overall_score = Self::score_for(overall);
        if overall_score > 0.0 {
            reasons.push(format!("High overall entropy: {overall:.2}/8.0"));
            score = score.max(overall_score);
        }

        // Per-section entropy for PE files. A single packed executable section is
        // more indicative than whole-file entropy, so we weight it fully.
        if let Some(Object::PE(pe)) = ctx.parse_object() {
            for section in &pe.sections {
                let start = section.pointer_to_raw_data as usize;
                let size = section.size_of_raw_data as usize;
                let end = start.saturating_add(size);
                if size == 0 || end > ctx.bytes.len() {
                    continue;
                }
                let name = pe_section_name(&section.name);
                let sect_entropy = shannon_entropy(&ctx.bytes[start..end]);
                let sect_score = Self::score_for(sect_entropy);
                if sect_score > 0.0 {
                    let executable = section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0;
                    // An executable section with near-random bytes is the classic
                    // packed-code fingerprint — treat it as maximally suspicious.
                    let effective = if executable { 1.0 } else { sect_score };
                    reasons.push(format!(
                        "High entropy in section {name}: {sect_entropy:.2}/8.0{}",
                        if executable { " (executable)" } else { "" }
                    ));
                    score = score.max(effective);
                }
            }
        }

        Analysis::new(score, reasons)
    }
}

/// PE section characteristic flag: section contains executable code.
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
