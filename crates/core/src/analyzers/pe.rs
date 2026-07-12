//! PE (Windows executable) structural analysis.
//! Maybe it doesn't have to necessarily be 'windows executable' it can be ARM-useable right?
//!
//! Parses the PE headers and looks for layout that legitimate compilers rarely
//! produce but packers and injectors routinely do: too few imports, dangerous API
//! combinations, non-standard section names, writable+executable sections, and an
//! entry point that lands outside the code section.

use crate::analyzer::{Analysis, Analyzer};
use crate::context::FileContext;
use crate::util::pe_section_name;
use goblin::Object;
use std::collections::BTreeSet;

pub struct PeAnalyzer;

impl PeAnalyzer {
    pub fn new() -> Self {
        PeAnalyzer
    }
}

impl Default for PeAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

/// APIs that are individually normal but, in combination, strongly suggest code
/// injection / process hollowing / keylogging / persistence.
const SUSPICIOUS_APIS: &[&str] = &[
    "VirtualAlloc",
    "VirtualAllocEx",
    "VirtualProtect",
    "WriteProcessMemory",
    "ReadProcessMemory",
    "CreateRemoteThread",
    "NtCreateThreadEx",
    "SetWindowsHookExA",
    "SetWindowsHookExW",
    "GetAsyncKeyState",
    "RegSetValueExA",
    "RegSetValueExW",
    "LoadLibraryA",
    "GetProcAddress",
    "WinExec",
    "ShellExecuteA",
    "URLDownloadToFileA",
    "CryptEncrypt",
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
];

/// Section names emitted by mainstream toolchains. Anything else is worth noting;
/// packers famously stamp `UPX0`, `.aspack`, `.themida`, etc.
const STANDARD_SECTIONS: &[&str] = &[
    ".text", ".data", ".rdata", ".bss", ".idata", ".edata", ".rsrc", ".reloc", ".pdata",
    ".tls", ".debug", ".xdata", ".didat", ".gfids", "CODE", "DATA",
];

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

impl Analyzer for PeAnalyzer {
    fn name(&self) -> &str {
        "pe_structure"
    }

    fn analyze(&self, ctx: &FileContext) -> Analysis {
        let pe = match ctx.parse_object() {
            Some(Object::PE(pe)) => pe,
            _ => return Analysis::clean(), // not a PE; this analyzer abstains
        };

        let mut score: f64 = 0.0;
        let mut reasons = Vec::new();

        // --- Import table health -------------------------------------------------
        // Packed binaries resolve their real imports at runtime, so the static
        // import table is nearly empty. `libraries` is the set of imported DLLs.
        let dll_count = pe.libraries.len();
        if dll_count < 3 {
            score += 0.30;
            reasons.push(format!(
                "Unusually few imported DLLs ({dll_count}) — possible runtime import resolution"
            ));
        }

        // --- Dangerous API combinations -----------------------------------------
        let imported: BTreeSet<&str> = pe.imports.iter().map(|i| i.name.as_ref()).collect();
        let hits: Vec<&str> = SUSPICIOUS_APIS
            .iter()
            .copied()
            .filter(|api| imported.contains(api))
            .collect();
        if hits.len() >= 3 {
            score += 0.50;
            reasons.push(format!("Suspicious API combination: {}", hits.join(", ")));
        } else if hits.len() == 2 {
            score += 0.20;
            reasons.push(format!("Notable APIs present: {}", hits.join(", ")));
        }

        // --- Section anomalies ---------------------------------------------------
        let mut nonstandard = Vec::new();
        for section in &pe.sections {
            let name = pe_section_name(&section.name);
            if name.is_empty() {
                continue;
            }
            if !STANDARD_SECTIONS.contains(&name.as_str()) {
                nonstandard.push(name.clone());
            }
            // Writable + executable is a red flag: legitimate code sections are
            // read/execute, data is read/write, but not both at once.
            let c = section.characteristics;
            if c & IMAGE_SCN_MEM_EXECUTE != 0 && c & IMAGE_SCN_MEM_WRITE != 0 {
                score += 0.30;
                reasons.push(format!("Writable + executable section: {name}"));
            }
        }
        if !nonstandard.is_empty() {
            // Cap the contribution so a merely unusual layout can't dominate.
            score += (0.15 * nonstandard.len() as f64).min(0.45);
            reasons.push(format!("Non-standard section name(s): {}", nonstandard.join(", ")));
        }

        // --- Entry point location ------------------------------------------------
        // `pe.entry` is the entry-point RVA. Packers commonly place the original
        // entry point outside `.text` (in their unpacking stub / a new section).
        let ep = pe.entry as u64;
        if let Some(text) = pe
            .sections
            .iter()
            .find(|s| pe_section_name(&s.name) == ".text")
        {
            let start = text.virtual_address as u64;
            let end = start + text.virtual_size as u64;
            if ep != 0 && !(start..end).contains(&ep) {
                score += 0.40;
                reasons.push(format!(
                    "Entry point (RVA {ep:#x}) lies outside .text [{start:#x}, {end:#x})"
                ));
            }
        }

        Analysis::new(score.min(1.0), reasons)
    }
}
