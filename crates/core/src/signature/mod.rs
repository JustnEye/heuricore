//! Signature engine: YAML-authored rules of named byte/text/regex patterns plus a
//! boolean [`Condition`] over which patterns matched. Self-contained (no libyara
//! dependency) but modeled on YARA so rules read familiarly.

pub mod condition;

use anyhow::{bail, Context, Result};
use condition::Condition;
use serde::Deserialize;
use std::collections::BTreeSet;
use std::path::Path;

/// Rule severity, mapped to a suspicion score when a rule fires.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn score(self) -> f64 {
        match self {
            Severity::Low => 0.2,
            Severity::Medium => 0.5,
            Severity::High => 0.8,
        }
    }
}

/// One compiled pattern within a rule.
struct CompiledPattern {
    id: String,
    matcher: Matcher,
}

enum Matcher {
    /// Literal byte string, optionally ASCII-case-insensitive.
    Literal { needle: Vec<u8>, nocase: bool },
    /// Regular expression matched over raw bytes.
    Regex(regex::bytes::Regex),
    /// Hex pattern with `??` wildcards (`None` = any byte).
    Hex(Vec<Option<u8>>),
}

impl Matcher {
    fn is_match(&self, haystack: &[u8]) -> bool {
        match self {
            Matcher::Literal { needle, nocase } => find_bytes(haystack, needle, *nocase),
            Matcher::Regex(re) => re.is_match(haystack),
            Matcher::Hex(pat) => find_hex(haystack, pat),
        }
    }
}

/// A compiled rule ready to evaluate against a file.
pub struct CompiledRule {
    pub name: String,
    pub severity: Severity,
    pub description: Option<String>,
    patterns: Vec<CompiledPattern>,
    condition: Condition,
}

impl CompiledRule {
    /// Return the rule name if it fires against `data`, else `None`.
    fn evaluate(&self, data: &[u8]) -> bool {
        let matched: BTreeSet<&str> = self
            .patterns
            .iter()
            .filter(|p| p.matcher.is_match(data))
            .map(|p| p.id.as_str())
            .collect();
        let ids: Vec<String> = self.patterns.iter().map(|p| p.id.clone()).collect();
        self.condition.evaluate(&matched, &ids)
    }
}

/// A collection of compiled rules.
#[derive(Default)]
pub struct RuleSet {
    pub rules: Vec<CompiledRule>,
}

/// A rule that fired, with its severity for scoring.
pub struct RuleMatch {
    pub name: String,
    pub severity: Severity,
    pub description: Option<String>,
}

impl RuleSet {
    /// Every rule whose condition is satisfied by `data`.
    pub fn matches(&self, data: &[u8]) -> Vec<RuleMatch> {
        self.rules
            .iter()
            .filter(|r| r.evaluate(data))
            .map(|r| RuleMatch {
                name: r.name.clone(),
                severity: r.severity,
                description: r.description.clone(),
            })
            .collect()
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Compile rules from a YAML string.
    pub fn from_yaml_str(yaml: &str) -> Result<RuleSet> {
        let raw: RawRuleSet = serde_yaml::from_str(yaml).context("parsing rule YAML")?;
        let mut rules = Vec::with_capacity(raw.rules.len());
        for r in raw.rules {
            rules.push(r.compile()?);
        }
        Ok(RuleSet { rules })
    }

    /// Compile rules from a single `.yml`/`.yaml` file.
    pub fn from_file(path: impl AsRef<Path>) -> Result<RuleSet> {
        let path = path.as_ref();
        let yaml = std::fs::read_to_string(path)
            .with_context(|| format!("reading rule file {}", path.display()))?;
        Self::from_yaml_str(&yaml).with_context(|| format!("in {}", path.display()))
    }

    /// Compile and merge every `.yml`/`.yaml` file in a directory (non-recursive).
    pub fn from_dir(dir: impl AsRef<Path>) -> Result<RuleSet> {
        let dir = dir.as_ref();
        let mut rules = Vec::new();
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .with_context(|| format!("reading rules dir {}", dir.display()))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                matches!(
                    p.extension().and_then(|s| s.to_str()),
                    Some("yml") | Some("yaml")
                )
            })
            .collect();
        entries.sort();
        for path in entries {
            let set = RuleSet::from_file(&path)?;
            rules.extend(set.rules);
        }
        Ok(RuleSet { rules })
    }
}

// --- Raw (deserialized) forms ------------------------------------------------

#[derive(Deserialize)]
struct RawRuleSet {
    rules: Vec<RawRule>,
}

#[derive(Deserialize)]
struct RawRule {
    name: String,
    severity: Severity,
    #[serde(default)]
    description: Option<String>,
    strings: Vec<RawPattern>,
    condition: String,
}

#[derive(Deserialize)]
struct RawPattern {
    id: String,
    #[serde(default)]
    literal: Option<String>,
    #[serde(default)]
    regex: Option<String>,
    #[serde(default)]
    hex: Option<String>,
    #[serde(default)]
    nocase: bool,
}

impl RawRule {
    fn compile(self) -> Result<CompiledRule> {
        if self.strings.is_empty() {
            bail!("rule {:?} has no strings", self.name);
        }
        let mut patterns = Vec::with_capacity(self.strings.len());
        let mut seen = BTreeSet::new();
        for p in self.strings {
            if !seen.insert(p.id.clone()) {
                bail!("rule {:?} has duplicate pattern id {:?}", self.name, p.id);
            }
            patterns.push(p.compile(&self.name)?);
        }
        let ids: Vec<String> = patterns.iter().map(|p| p.id.clone()).collect();
        let condition = Condition::parse(&self.condition, &ids)
            .with_context(|| format!("compiling condition of rule {:?}", self.name))?;
        Ok(CompiledRule {
            name: self.name,
            severity: self.severity,
            description: self.description,
            patterns,
            condition,
        })
    }
}

impl RawPattern {
    fn compile(self, rule: &str) -> Result<CompiledPattern> {
        let matcher = match (self.literal, self.regex, self.hex) {
            (Some(lit), None, None) => Matcher::Literal {
                needle: lit.into_bytes(),
                nocase: self.nocase,
            },
            (None, Some(re), None) => {
                let compiled = regex::bytes::Regex::new(&re)
                    .with_context(|| format!("rule {rule:?} pattern {:?}: bad regex", self.id))?;
                Matcher::Regex(compiled)
            }
            (None, None, Some(hx)) => Matcher::Hex(parse_hex(&hx).with_context(|| {
                format!("rule {rule:?} pattern {:?}: bad hex pattern", self.id)
            })?),
            _ => bail!(
                "rule {rule:?} pattern {:?} must specify exactly one of literal/regex/hex",
                self.id
            ),
        };
        Ok(CompiledPattern {
            id: self.id,
            matcher,
        })
    }
}

// --- Byte matching helpers ---------------------------------------------------

/// Naive substring search with optional ASCII case folding. Adequate for scan
/// sizes here; a production engine would use Aho-Corasick across all literals.
fn find_bytes(haystack: &[u8], needle: &[u8], nocase: bool) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    let eq = |a: u8, b: u8| {
        if nocase {
            a.eq_ignore_ascii_case(&b)
        } else {
            a == b
        }
    };
    'outer: for start in 0..=haystack.len() - needle.len() {
        for (i, &n) in needle.iter().enumerate() {
            if !eq(haystack[start + i], n) {
                continue 'outer;
            }
        }
        return true;
    }
    false
}

/// Sliding match of a hex pattern where `None` entries are wildcards.
fn find_hex(haystack: &[u8], pat: &[Option<u8>]) -> bool {
    if pat.is_empty() {
        return true;
    }
    if pat.len() > haystack.len() {
        return false;
    }
    'outer: for start in 0..=haystack.len() - pat.len() {
        for (i, slot) in pat.iter().enumerate() {
            if let Some(b) = slot {
                if haystack[start + i] != *b {
                    continue 'outer;
                }
            }
        }
        return true;
    }
    false
}

/// Parse a hex pattern like `"0F 31"` or `"E8 ?? ?? ?? ??"` into byte slots.
fn parse_hex(input: &str) -> Result<Vec<Option<u8>>> {
    let mut out = Vec::new();
    for tok in input.split_whitespace() {
        if tok == "??" {
            out.push(None);
        } else if tok.len() == 2 {
            let b = u8::from_str_radix(tok, 16)
                .with_context(|| format!("invalid hex byte {tok:?}"))?;
            out.push(Some(b));
        } else {
            bail!("hex tokens must be a byte pair or '??', got {tok:?}");
        }
    }
    if out.is_empty() {
        bail!("empty hex pattern");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_and_condition() {
        let yaml = r#"
rules:
  - name: Test
    severity: high
    strings:
      - id: a
        literal: "hello"
      - id: b
        literal: "WORLD"
        nocase: true
    condition: "all of them"
"#;
        let set = RuleSet::from_yaml_str(yaml).unwrap();
        // "all of them" needs both patterns; only one present here.
        assert!(set.matches(b"hello there").is_empty());
        assert_eq!(set.matches(b"say hello to the world").len(), 1);
    }

    #[test]
    fn hex_wildcards() {
        let yaml = r#"
rules:
  - name: Call
    severity: medium
    strings:
      - id: op
        hex: "E8 ?? ?? ?? ??"
    condition: "1 of them"
"#;
        let set = RuleSet::from_yaml_str(yaml).unwrap();
        assert_eq!(set.matches(&[0x90, 0xE8, 0x01, 0x02, 0x03, 0x04]).len(), 1);
        assert_eq!(set.matches(&[0x90, 0x90]).len(), 0);
    }
}
