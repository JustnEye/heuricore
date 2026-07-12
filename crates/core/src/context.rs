//! [`FileContext`]: the read-once, parse-once view of a file that every analyzer
//! shares. Reading the bytes and parsing the executable header are expensive, so
//! we do each at most once per scan and lend the results to all analyzers.

use crate::fuzzy::FuzzyHash;
use goblin::Object;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// Block size for the per-file fuzzy hash. Fixed so all scans produce comparable
/// signatures.
pub const FUZZY_BLOCK: u32 = 64;

/// Everything the analyzers need to inspect a single file, computed up front.
///
/// The raw `bytes` are owned here for the lifetime of one scan. `parse_object`
/// re-parses on demand via [`goblin`]; parsing is cheap relative to I/O and keeps
/// this struct free of a self-referential borrow.
pub struct FileContext {
    pub path: PathBuf,
    pub bytes: Vec<u8>,
    pub sha256: String,
    pub fuzzy: FuzzyHash,
}

impl FileContext {
    /// Read a file fully into memory and precompute its SHA-256.
    ///
    /// Whole-file reads are fine for a scanner (samples are typically small and we
    /// need every byte for entropy/signatures anyway); a production engine would
    /// add a size cap and stream very large files.
    pub fn load(path: impl AsRef<Path>) -> std::io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let bytes = std::fs::read(&path)?;
        let sha256 = hex_digest(&bytes);
        let fuzzy = FuzzyHash::compute(&bytes, FUZZY_BLOCK);
        Ok(FileContext {
            path,
            bytes,
            sha256,
            fuzzy,
        })
    }

    pub fn size(&self) -> u64 {
        self.bytes.len() as u64
    }

    /// Best-effort parse of the file as a known executable object (PE/ELF/Mach-O).
    /// Returns `None` for data files or anything goblin cannot parse.
    pub fn parse_object(&self) -> Option<Object<'_>> {
        Object::parse(&self.bytes).ok()
    }
}

/// Lowercase hex SHA-256 of a byte slice.
pub fn hex_digest(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}
