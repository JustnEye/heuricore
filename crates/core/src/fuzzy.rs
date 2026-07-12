//! A small content-defined fuzzy hash for similarity clustering.
//!
//! Cryptographic hashes (SHA-256) change completely on a one-byte edit, so they
//! can't tell you "this sample is a variant of that known-bad one". A fuzzy hash
//! chunks the file at *content-defined* boundaries (a rolling hash decides where),
//! hashes each chunk, and compares the resulting chunk sets. Two files that share
//! most of their bytes share most of their chunks, so [`FuzzyHash::similarity`]
//! stays high across small mutations — exactly what malware variants exhibit.
//!
//! This is a compact, dependency-free cousin of ssdeep/CTPH; swap in a full ssdeep
//! for cross-tool interoperability.

use std::collections::BTreeSet;

const WINDOW: usize = 7;
const FNV_OFFSET: u64 = 0xcbf29ce484222325;
const FNV_PRIME: u64 = 0x100000001b3;

/// A fuzzy fingerprint: the block size used and the set of chunk hashes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuzzyHash {
    pub block: u32,
    pub chunks: BTreeSet<u64>,
}

impl FuzzyHash {
    /// Compute a fuzzy hash of `data`. `block` controls average chunk size (larger
    /// => fewer, coarser chunks); it is rounded to a power of two >= 8.
    pub fn compute(data: &[u8], block: u32) -> FuzzyHash {
        let block = block.max(8).next_power_of_two();
        let mask = (block - 1) as u64;
        let mut chunks = BTreeSet::new();

        let mut window_sum: u64 = 0;
        let mut fnv: u64 = FNV_OFFSET;
        let mut chunk_len = 0usize;

        for (i, &b) in data.iter().enumerate() {
            window_sum = window_sum.wrapping_add(b as u64);
            if i >= WINDOW {
                window_sum = window_sum.wrapping_sub(data[i - WINDOW] as u64);
            }
            // Mix byte into the current chunk hash (FNV-1a).
            fnv ^= b as u64;
            fnv = fnv.wrapping_mul(FNV_PRIME);
            chunk_len += 1;

            // Content-defined boundary.
            if i >= WINDOW && (window_sum & mask) == mask {
                chunks.insert(fnv);
                fnv = FNV_OFFSET;
                chunk_len = 0;
            }
        }
        if chunk_len > 0 {
            chunks.insert(fnv);
        }

        FuzzyHash { block, chunks }
    }

    /// Jaccard similarity of the chunk sets, in `[0.0, 1.0]`. Only meaningful
    /// between hashes computed with the same `block`.
    pub fn similarity(&self, other: &FuzzyHash) -> f64 {
        if self.block != other.block {
            return 0.0;
        }
        if self.chunks.is_empty() && other.chunks.is_empty() {
            return 1.0;
        }
        let inter = self.chunks.intersection(&other.chunks).count();
        let union = self.chunks.union(&other.chunks).count();
        if union == 0 {
            0.0
        } else {
            inter as f64 / union as f64
        }
    }

    /// Compact string form: `block:hex,hex,...` (chunk hashes truncated to 32 bits
    /// for readability). For display/storage; use the struct for comparison.
    pub fn to_signature(&self) -> String {
        let mut s = format!("{}:", self.block);
        let parts: Vec<String> = self
            .chunks
            .iter()
            .map(|h| format!("{:08x}", (*h as u32)))
            .collect();
        s.push_str(&parts.join(","));
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_data_is_fully_similar() {
        let data: Vec<u8> = (0..4096).map(|i| (i * 7 % 251) as u8).collect();
        let a = FuzzyHash::compute(&data, 64);
        let b = FuzzyHash::compute(&data, 64);
        assert_eq!(a.similarity(&b), 1.0);
    }

    #[test]
    fn small_edit_stays_similar() {
        let mut data: Vec<u8> = (0..8192).map(|i| (i * 13 % 250) as u8).collect();
        let a = FuzzyHash::compute(&data, 64);
        // Flip a handful of bytes.
        for p in [100, 2000, 5000] {
            data[p] ^= 0xff;
        }
        let b = FuzzyHash::compute(&data, 64);
        let sim = a.similarity(&b);
        assert!(sim > 0.6, "variant similarity too low: {sim}");
        assert!(sim < 1.0, "edited data should not be identical");
    }

    #[test]
    fn unrelated_data_is_dissimilar() {
        let a = FuzzyHash::compute(&(0..8192).map(|i| (i % 256) as u8).collect::<Vec<_>>(), 64);
        let b = FuzzyHash::compute(&(0..8192).map(|i| ((i * 91 + 7) % 256) as u8).collect::<Vec<_>>(), 64);
        assert!(a.similarity(&b) < 0.3);
    }
}
