//! IOC / propagation analyzer.
//!
//! Two jobs:
//!  1. Extract network/payment indicators (URLs, onion C2, IPs, wallets) — mostly
//!     for reporting, but a Tor `.onion` C2 is a strong standalone signal.
//!  2. Detect **air-gap-jump / removable-media propagation artifacts** — the way
//!     malware actually crosses air gaps: USB `autorun.inf` autoruns and weaponized
//!     `.lnk` shortcuts (the Stuxnet playbook). A file scanner can't detect
//!     acoustic/EM covert channels — those aren't file properties — but it can flag
//!     the spreader itself.

use crate::analyzer::{Analysis, Analyzer};
use crate::context::FileContext;
use crate::indicators::IocSet;
use crate::model::Verdict;

pub struct IocAnalyzer {
    iocs: IocSet,
}

impl IocAnalyzer {
    pub fn new() -> Self {
        IocAnalyzer {
            iocs: IocSet::new(),
        }
    }
}

impl Default for IocAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

/// LNK shortcut magic: header size 0x4C followed by the LNK CLSID.
const LNK_MAGIC: &[u8] = &[
    0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x46,
];

fn contains_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

impl Analyzer for IocAnalyzer {
    fn name(&self) -> &str {
        "ioc"
    }

    fn analyze(&self, ctx: &FileContext) -> Analysis {
        let data = &ctx.bytes;
        let mut score: f64 = 0.0;
        let mut reasons = Vec::new();
        let mut escalate: Option<Verdict> = None;

        // --- Removable-media autorun spreader (air-gap jump vector) -------------
        // Classic USB-worm layout: an [autorun] section that launches a payload.
        if contains_ci(data, b"[autorun]")
            && (contains_ci(data, b"open=")
                || contains_ci(data, b"shellexecute=")
                || contains_ci(data, b"shell\\open\\command="))
        {
            score += 0.55;
            reasons.push(
                "USB autorun spreader (`autorun.inf` launch directive) — removable-media \
                 propagation / air-gap jump vector"
                    .to_string(),
            );
            escalate = Some(Verdict::Suspicious);
        }

        // --- Weaponized .lnk shortcut ------------------------------------------
        // A shortcut that carries an interpreter command line is a common
        // air-gap/USB delivery trick (Stuxnet-style .lnk abuse).
        if data.starts_with(LNK_MAGIC) {
            let launchers: &[&[u8]] = &[
                b"powershell", b"cmd.exe", b"cmd /c", b"mshta", b"wscript", b"rundll32",
                b"regsvr32", b"%windir%", b"\\..\\",
            ];
            if launchers.iter().any(|l| contains_ci(data, l)) {
                score += 0.5;
                reasons.push(
                    "Weaponized `.lnk` shortcut invoking a script interpreter \
                     (removable-media delivery)"
                        .to_string(),
                );
                escalate = Some(match escalate {
                    Some(v) => v.max(Verdict::Suspicious),
                    None => Verdict::Suspicious,
                });
            }
        }

        // --- Network indicators -------------------------------------------------
        let iocs = self.iocs.extract(data);
        if !iocs.onion.is_empty() {
            score += 0.4;
            reasons.push(format!(
                "Tor .onion C2 address(es): {}",
                sample(&iocs.onion)
            ));
        }
        if !iocs.wallets.is_empty() {
            score += 0.2;
            reasons.push(format!(
                "Cryptocurrency wallet address(es): {}",
                sample(&iocs.wallets)
            ));
        }
        // URLs/IPs/emails are informational context, not scored on their own.
        if !iocs.urls.is_empty() {
            reasons.push(format!("Embedded URL(s): {}", sample(&iocs.urls)));
        }
        if !iocs.ipv4.is_empty() {
            reasons.push(format!("Embedded IPv4 address(es): {}", sample(&iocs.ipv4)));
        }

        let mut analysis = Analysis::new(score.min(1.0), reasons);
        if let Some(v) = escalate {
            analysis = analysis.escalate_to(v);
        }
        analysis
    }
}

/// Render up to three items from a set for a reason string.
fn sample(set: &std::collections::BTreeSet<String>) -> String {
    let shown: Vec<&str> = set.iter().take(3).map(String::as_str).collect();
    let more = set.len().saturating_sub(shown.len());
    if more > 0 {
        format!("{} (+{more} more)", shown.join(", "))
    } else {
        shown.join(", ")
    }
}
