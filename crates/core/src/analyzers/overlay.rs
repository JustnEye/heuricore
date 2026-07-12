//! Embedded-payload & overlay analysis — a common way malware *hides*.
//!
//! Droppers frequently carry a second executable or an archive concatenated onto
//! themselves, or append a large "overlay" of data past the last PE section. We:
//!  * scan the whole file for an embedded PE (a second `MZ`…`PE` beyond offset 0),
//!  * scan for embedded archive magic (ZIP/RAR/7z/GZIP),
//!  * for PE files, measure the overlay (bytes after the last section's raw data).
//!
//! The byte-level scans are format-agnostic and fully unit-tested; the overlay
//! measurement uses the PE section table.

use crate::analyzer::{Analysis, Analyzer};
use crate::context::FileContext;
use crate::model::Verdict;
use goblin::Object;

pub struct OverlayAnalyzer;

impl OverlayAnalyzer {
    pub fn new() -> Self {
        OverlayAnalyzer
    }
}

impl Default for OverlayAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

/// A payload found embedded inside a host file.
#[derive(Debug, PartialEq, Eq)]
pub struct Embedded {
    pub kind: &'static str,
    pub offset: usize,
}

/// Archive/container magics worth flagging when they appear *inside* another file.
const ARCHIVE_MAGICS: &[(&str, &[u8])] = &[
    ("ZIP", b"PK\x03\x04"),
    ("RAR", b"Rar!\x1a\x07"),
    ("7-Zip", b"7z\xbc\xaf\x27\x1c"),
    ("GZIP", &[0x1f, 0x8b, 0x08]),
    ("CAB", b"MSCF"),
];

/// Find an embedded PE: an `MZ` at a non-zero offset whose `e_lfanew` points at a
/// `PE\0\0` signature. This catches a second executable stitched into a dropper.
pub fn find_embedded_pe(data: &[u8]) -> Option<usize> {
    // Start from offset 1 so we don't match the host's own header.
    let mut i = 1;
    while i + 0x40 <= data.len() {
        if &data[i..i + 2] == b"MZ" {
            let e_lfanew =
                u32::from_le_bytes([data[i + 0x3c], data[i + 0x3d], data[i + 0x3e], data[i + 0x3f]])
                    as usize;
            let pe_off = i + e_lfanew;
            if pe_off + 4 <= data.len() && &data[pe_off..pe_off + 4] == b"PE\x00\x00" {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

/// Find embedded archive containers beyond the first 4 bytes (i.e. not the host's
/// own leading magic). Returns the first match per kind.
pub fn find_embedded_archives(data: &[u8]) -> Vec<Embedded> {
    let mut found = Vec::new();
    for (kind, magic) in ARCHIVE_MAGICS {
        // Skip offset 0 so a file that legitimately *is* a zip isn't flagged as
        // "containing" a zip.
        if let Some(pos) = data
            .windows(magic.len())
            .enumerate()
            .skip(1)
            .find(|(_, w)| w == magic)
            .map(|(i, _)| i)
        {
            found.push(Embedded { kind, offset: pos });
        }
    }
    found
}

/// End of the last section's raw data in a PE — everything past this is overlay.
fn pe_overlay_start(pe: &goblin::pe::PE) -> u64 {
    pe.sections
        .iter()
        .map(|s| s.pointer_to_raw_data as u64 + s.size_of_raw_data as u64)
        .max()
        .unwrap_or(0)
}

impl Analyzer for OverlayAnalyzer {
    fn name(&self) -> &str {
        "overlay"
    }

    fn analyze(&self, ctx: &FileContext) -> Analysis {
        let data = &ctx.bytes;
        let mut score: f64 = 0.0;
        let mut reasons = Vec::new();
        let mut escalate: Option<Verdict> = None;

        if let Some(off) = find_embedded_pe(data) {
            score += 0.5;
            reasons.push(format!(
                "Embedded PE executable at offset {off:#x} (dropper / bundled payload)"
            ));
            escalate = Some(Verdict::Suspicious);
        }

        for emb in find_embedded_archives(data) {
            score += 0.2;
            reasons.push(format!(
                "Embedded {} archive at offset {:#x}",
                emb.kind, emb.offset
            ));
        }

        // PE overlay: a large blob past the last section often holds a hidden,
        // encrypted second stage. Score it relative to file size.
        if let Some(Object::PE(pe)) = ctx.parse_object() {
            let overlay_start = pe_overlay_start(&pe);
            let total = data.len() as u64;
            if total > overlay_start {
                let overlay = total - overlay_start;
                let ratio = overlay as f64 / total as f64;
                if overlay >= 4096 && ratio >= 0.25 {
                    score += 0.3;
                    reasons.push(format!(
                        "Large PE overlay: {overlay} bytes ({:.0}% of file) after last section",
                        ratio * 100.0
                    ));
                }
            }
        }

        let mut analysis = Analysis::new(score.min(1.0), reasons);
        if let Some(v) = escalate {
            analysis = analysis.escalate_to(v);
        }
        analysis
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a tiny buffer that looks like `MZ`…`PE\0\0` at a given offset.
    fn fake_pe_blob(pad: usize) -> Vec<u8> {
        let mut v = vec![0u8; pad];
        let mut pe = vec![0u8; 0x40];
        pe[0] = b'M';
        pe[1] = b'Z';
        // e_lfanew = 0x40 -> PE header immediately after the DOS stub.
        pe[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        pe.extend_from_slice(b"PE\x00\x00");
        v.extend_from_slice(&pe);
        v
    }

    #[test]
    fn detects_embedded_pe() {
        let blob = fake_pe_blob(100);
        assert_eq!(find_embedded_pe(&blob), Some(100));
    }

    #[test]
    fn ignores_host_pe_at_offset_zero() {
        let blob = fake_pe_blob(0); // MZ at offset 0 is the host, not embedded
        assert_eq!(find_embedded_pe(&blob), None);
    }

    #[test]
    fn detects_embedded_zip() {
        let mut data = b"host header ...".to_vec();
        let at = data.len();
        data.extend_from_slice(b"PK\x03\x04rest of zip");
        let found = find_embedded_archives(&data);
        assert_eq!(found, vec![Embedded { kind: "ZIP", offset: at }]);
    }
}
