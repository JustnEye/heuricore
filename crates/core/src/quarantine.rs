//! Quarantine store: safely isolate detected files and keep an auditable journal
//! so anything moved can be reviewed and **restored** (nothing is ever deleted).
//!
//! Files are stored under `<dir>/store/<sha256>.quarantine` (no original
//! extension, so a quarantined file can't be re-launched by a double-click), and
//! metadata is recorded in `<dir>/journal.json`.

use crate::model::{ScanResult, Verdict};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// One quarantined item.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineRecord {
    pub sha256: String,
    /// Absolute path the file was moved *from* (used to restore).
    pub original_path: String,
    /// File name inside the quarantine store.
    pub stored_as: String,
    pub verdict: Verdict,
    pub score: f64,
    pub reasons: Vec<String>,
    /// Unix seconds when quarantined.
    pub quarantined_at: u64,
}

/// A quarantine directory plus its in-memory journal.
pub struct Quarantine {
    root: PathBuf,
    store: PathBuf,
    journal_path: PathBuf,
    records: Vec<QuarantineRecord>,
}

impl Quarantine {
    /// Open (creating if needed) a quarantine directory and load its journal.
    pub fn open(root: impl AsRef<Path>) -> std::io::Result<Self> {
        let root = root.as_ref().to_path_buf();
        let store = root.join("store");
        std::fs::create_dir_all(&store)?;
        let journal_path = root.join("journal.json");
        let records = if journal_path.exists() {
            let text = std::fs::read_to_string(&journal_path)?;
            serde_json::from_str(&text).unwrap_or_default()
        } else {
            Vec::new()
        };
        Ok(Quarantine {
            root,
            store,
            journal_path,
            records,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn records(&self) -> &[QuarantineRecord] {
        &self.records
    }

    /// Move a scanned file into quarantine and journal it. Returns the record.
    pub fn quarantine(&mut self, path: impl AsRef<Path>, result: &ScanResult) -> std::io::Result<QuarantineRecord> {
        let path = path.as_ref();
        let stored_as = format!("{}.quarantine", result.sha256);
        let dest = self.store.join(&stored_as);
        move_file(path, &dest)?;

        let record = QuarantineRecord {
            sha256: result.sha256.clone(),
            original_path: absolute(path),
            stored_as,
            verdict: result.verdict,
            score: result.total_score,
            reasons: result.reasons().iter().map(|s| s.to_string()).collect(),
            quarantined_at: now_unix(),
        };
        self.records.push(record.clone());
        self.persist()?;
        Ok(record)
    }

    /// Restore a quarantined file (by sha256) to its original location, or to
    /// `dest_override` if given. Removes the journal entry on success.
    pub fn restore(&mut self, sha256: &str, dest_override: Option<&Path>) -> std::io::Result<PathBuf> {
        let idx = self
            .records
            .iter()
            .position(|r| r.sha256 == sha256)
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, "no such quarantined file")
            })?;
        let record = self.records[idx].clone();
        let src = self.store.join(&record.stored_as);
        let dest = dest_override
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from(&record.original_path));
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        move_file(&src, &dest)?;
        self.records.remove(idx);
        self.persist()?;
        Ok(dest)
    }

    fn persist(&self) -> std::io::Result<()> {
        let text = serde_json::to_string_pretty(&self.records).map_err(std::io::Error::other)?;
        std::fs::write(&self.journal_path, text)
    }
}

/// Move a file, falling back to copy+remove across filesystem boundaries.
pub fn move_file(from: &Path, to: &Path) -> std::io::Result<()> {
    match std::fs::rename(from, to) {
        Ok(()) => Ok(()),
        Err(_) => {
            std::fs::copy(from, to)?;
            std::fs::remove_file(from)
        }
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn absolute(path: &Path) -> String {
    std::fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .display()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::AnalyzerScore;

    fn temp_dir(tag: &str) -> PathBuf {
        let mut d = std::env::temp_dir();
        d.push(format!("heuricore-qtest-{}-{}", tag, now_unix()));
        d
    }

    fn fake_result(sha: &str, path: &str) -> ScanResult {
        ScanResult {
            path: path.to_string(),
            sha256: sha.to_string(),
            imphash: None,
            fuzzy: "64:".to_string(),
            size: 3,
            total_score: 0.9,
            verdict: Verdict::Malicious,
            allowlisted: false,
            scores: vec![AnalyzerScore {
                analyzer: "signatures".into(),
                score: 0.8,
                weight: 0.3,
                reasons: vec!["Signature `X`".into()],
            }],
        }
    }

    #[test]
    fn quarantine_and_restore_roundtrip() {
        let base = temp_dir("roundtrip");
        let work = base.join("work");
        std::fs::create_dir_all(&work).unwrap();
        let victim = work.join("evil.bin");
        std::fs::write(&victim, b"bad").unwrap();

        let mut q = Quarantine::open(base.join("q")).unwrap();
        let result = fake_result("deadbeef", victim.to_str().unwrap());
        q.quarantine(&victim, &result).unwrap();

        // Original gone, journal has one entry.
        assert!(!victim.exists());
        assert_eq!(q.records().len(), 1);

        // Reopen to prove the journal persisted.
        let mut q2 = Quarantine::open(base.join("q")).unwrap();
        assert_eq!(q2.records().len(), 1);

        let restored = q2.restore("deadbeef", None).unwrap();
        assert!(restored.exists());
        assert_eq!(std::fs::read(&restored).unwrap(), b"bad");
        assert_eq!(q2.records().len(), 0);

        std::fs::remove_dir_all(&base).ok();
    }
}
