//! Static approximation of runtime behavior.
//!
//! Without executing the sample we can still spot instruction patterns that are
//! hallmarks of evasion. We scan only the *executable* sections of a PE (scanning
//! data would produce noise) for known anti-analysis opcode sequences:
//!
//! * `rdtsc` (`0F 31`) used in timing loops that detect single-stepping/VMs,
//! * `cpuid` (`0F A2`) paired with timing / hypervisor detection,
//! * direct PEB `BeingDebugged` reads (`fs:[30h]` / `gs:[60h]`),
//! * `int 2D` (`CD 2D`), a classic anti-debug trap.
//!
//! This is a heuristic, not a disassembler: it can be fooled by alignment, and a
//! stray `0F 31` in data-like code is possible. Hence it carries modest weight and
//! requires repetition before contributing strongly.

use crate::analyzer::{Analysis, Analyzer};
use crate::context::FileContext;
use crate::util::pe_section_name;
use goblin::Object;

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;

pub struct BehaviorAnalyzer;

impl BehaviorAnalyzer {
    pub fn new() -> Self {
        BehaviorAnalyzer
    }
}

impl Default for BehaviorAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl Analyzer for BehaviorAnalyzer {
    fn name(&self) -> &str {
        "behavior"
    }

    fn analyze(&self, ctx: &FileContext) -> Analysis {
        let pe = match ctx.parse_object() {
            Some(Object::PE(pe)) => pe,
            _ => return Analysis::clean(),
        };

        let mut score: f64 = 0.0;
        let mut reasons = Vec::new();

        let mut rdtsc = 0usize;
        let mut cpuid = 0usize;
        let mut int2d = 0usize;
        let mut peb_x86 = 0usize;
        let mut peb_x64 = 0usize;

        for section in &pe.sections {
            if section.characteristics & IMAGE_SCN_MEM_EXECUTE == 0 {
                continue;
            }
            let start = section.pointer_to_raw_data as usize;
            let size = section.size_of_raw_data as usize;
            let end = start.saturating_add(size);
            if size == 0 || end > ctx.bytes.len() {
                continue;
            }
            let code = &ctx.bytes[start..end];
            let _ = pe_section_name(&section.name); // (name available for future per-section reporting)
            rdtsc += count(code, &[0x0F, 0x31]);
            cpuid += count(code, &[0x0F, 0xA2]);
            int2d += count(code, &[0xCD, 0x2D]);
            // mov eax, fs:[30h]  → PEB pointer (x86)
            peb_x86 += count(code, &[0x64, 0xA1, 0x30, 0x00, 0x00, 0x00]);
            // mov rax, gs:[60h]  → PEB pointer (x64)
            peb_x64 += count(code, &[0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00]);
        }

        if peb_x86 + peb_x64 > 0 {
            score += 0.40;
            reasons.push(format!(
                "Direct PEB access (anti-debug): {} occurrence(s)",
                peb_x86 + peb_x64
            ));
        }
        if int2d > 0 {
            score += 0.30;
            reasons.push(format!("`int 2D` anti-debug trap: {int2d} occurrence(s)"));
        }
        if rdtsc > 3 {
            score += 0.30;
            reasons.push(format!(
                "Frequent `rdtsc` timing checks: {rdtsc} occurrence(s)"
            ));
        }
        if cpuid > 0 && rdtsc > 0 {
            score += 0.10;
            reasons.push("`cpuid` + `rdtsc` (VM/timing detection pattern)".to_string());
        }

        Analysis::new(score.min(1.0), reasons)
    }
}

/// Count (possibly overlapping) occurrences of `needle` in `haystack`.
fn count(haystack: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || needle.len() > haystack.len() {
        return 0;
    }
    let mut n = 0;
    let mut i = 0;
    while i + needle.len() <= haystack.len() {
        if &haystack[i..i + needle.len()] == needle {
            n += 1;
        }
        i += 1;
    }
    n
}
