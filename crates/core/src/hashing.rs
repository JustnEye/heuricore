//! Import hashing (imphash) for PE clustering.
//!
//! An "imphash" is the MD5 of a PE's import table rendered canonically:
//! `dll_without_extension.function`, lowercased, comma-joined, in import-table
//! order. Malware built from the same toolkit/source tends to share an imphash even
//! when repacked, which makes it a cheap clustering / family-attribution key.
//!
//! (MD5 is used only because imphash is *defined* with MD5 for interoperability
//! with pefile/VirusTotal — it is not used here as a security hash.)

use goblin::pe::PE;
use md5::{Digest, Md5};

/// Canonical imphash input string from `(dll, function)` pairs.
///
/// Kept separate from PE parsing so it is unit-testable in isolation.
pub fn canonical_input(entries: &[(String, String)]) -> String {
    entries
        .iter()
        .map(|(dll, func)| {
            let dll = strip_module_ext(dll).to_ascii_lowercase();
            let func = func.to_ascii_lowercase();
            format!("{dll}.{func}")
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn strip_module_ext(dll: &str) -> &str {
    for ext in [".dll", ".ocx", ".sys", ".drv", ".exe"] {
        if dll.len() > ext.len() && dll[dll.len() - ext.len()..].eq_ignore_ascii_case(ext) {
            return &dll[..dll.len() - ext.len()];
        }
    }
    dll
}

fn md5_hex(input: &str) -> String {
    let digest = Md5::digest(input.as_bytes());
    let mut out = String::with_capacity(32);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Compute the imphash of a parsed PE, or `None` if it imports nothing.
pub fn imphash(pe: &PE) -> Option<String> {
    if pe.imports.is_empty() {
        return None;
    }
    let entries: Vec<(String, String)> = pe
        .imports
        .iter()
        .map(|imp| {
            let func = if imp.name.is_empty() {
                format!("ord{}", imp.ordinal)
            } else {
                imp.name.to_string()
            };
            (imp.dll.to_string(), func)
        })
        .collect();
    Some(md5_hex(&canonical_input(&entries)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_form_strips_ext_and_lowercases() {
        let entries = vec![
            ("KERNEL32.DLL".to_string(), "CreateFileW".to_string()),
            ("USER32.dll".to_string(), "MessageBoxA".to_string()),
        ];
        assert_eq!(
            canonical_input(&entries),
            "kernel32.createfilew,user32.messageboxa"
        );
    }

    #[test]
    fn md5_hex_shape_and_known_vector() {
        // RFC 1321 test vector: MD5("abc") = 900150983cd24fb0d6963f7d28e17f72.
        assert_eq!(md5_hex("abc"), "900150983cd24fb0d6963f7d28e17f72");
        let h = md5_hex("kernel32.createfilew,user32.messageboxa");
        assert_eq!(h.len(), 32);
        assert!(h.bytes().all(|b| b.is_ascii_hexdigit()));
    }
}
