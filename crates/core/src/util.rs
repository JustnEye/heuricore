//! Small shared helpers.

/// Decode an 8-byte PE section name, trimming NUL padding.
pub fn pe_section_name(raw: &[u8; 8]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}
