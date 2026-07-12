//! Indicator-of-compromise (IOC) extraction over raw bytes.
//!
//! Pulls network/host/payment indicators and OS-spreading artifacts out of a file
//! for both scoring and reporting. All regexes are ASCII (`unicode(false)`) so they
//! match predictably against binary data.

use regex::bytes::{Regex, RegexBuilder};
use std::collections::BTreeSet;

/// Structured indicators extracted from one file.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Iocs {
    pub urls: BTreeSet<String>,
    pub onion: BTreeSet<String>,
    pub ipv4: BTreeSet<String>,
    pub emails: BTreeSet<String>,
    pub wallets: BTreeSet<String>,
}

impl Iocs {
    pub fn is_empty(&self) -> bool {
        self.urls.is_empty()
            && self.onion.is_empty()
            && self.ipv4.is_empty()
            && self.emails.is_empty()
            && self.wallets.is_empty()
    }
}

/// Compiled IOC regexes, built once and reused across scans.
pub struct IocSet {
    url: Regex,
    onion: Regex,
    ipv4: Regex,
    email: Regex,
    wallet: Regex,
}

fn ascii_regex(pattern: &str) -> Regex {
    // All IOC patterns are ASCII; disabling Unicode makes `\b`/`\d`/`\w` operate on
    // bytes and never fail on invalid UTF-8. Patterns here are known-good literals.
    RegexBuilder::new(pattern)
        .unicode(false)
        .build()
        .expect("static IOC regex must compile")
}

impl IocSet {
    pub fn new() -> Self {
        IocSet {
            url: ascii_regex(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,256}"),
            // Tor v2 (16) and v3 (56) onion addresses.
            onion: ascii_regex(r"[a-z2-7]{16}\.onion|[a-z2-7]{56}\.onion"),
            ipv4: ascii_regex(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
            email: ascii_regex(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,24}"),
            // Bitcoin (legacy + bech32) — a common ransom-note artifact.
            wallet: ascii_regex(r"\b(?:bc1[a-z0-9]{25,39}|[13][A-HJ-NP-Za-km-z1-9]{25,39})\b"),
        }
    }

    /// Extract all indicators from `data`.
    pub fn extract(&self, data: &[u8]) -> Iocs {
        let collect = |re: &Regex| -> BTreeSet<String> {
            re.find_iter(data)
                .map(|m| String::from_utf8_lossy(m.as_bytes()).into_owned())
                .collect()
        };
        // Onion hosts also match the URL/host regexes; keep them only in `onion`.
        let onion = collect(&self.onion);
        let mut urls = collect(&self.url);
        urls.retain(|u| !onion.iter().any(|o| u.contains(o.as_str())));
        Iocs {
            urls,
            onion,
            ipv4: collect(&self.ipv4),
            emails: collect(&self.email),
            wallets: collect(&self.wallet),
        }
    }
}

impl Default for IocSet {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_common_iocs() {
        let set = IocSet::new();
        let data = b"connect to http://example.com/gate.php and 203.0.113.7 \
                     pay to 1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2 \
                     c2 at abcdefghij234567.onion mail evil@bad.tld";
        let iocs = set.extract(data);
        assert!(iocs.urls.iter().any(|u| u.contains("example.com")));
        assert!(iocs.ipv4.contains("203.0.113.7"));
        assert!(iocs.onion.contains("abcdefghij234567.onion"));
        assert!(iocs.emails.contains("evil@bad.tld"));
        assert_eq!(iocs.wallets.len(), 1);
    }

    #[test]
    fn clean_text_has_no_iocs() {
        let set = IocSet::new();
        assert!(set.extract(b"a perfectly ordinary sentence.").is_empty());
    }
}
