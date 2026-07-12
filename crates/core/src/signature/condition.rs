//! A small YARA-flavored condition language.
//!
//! Rules pair a set of named string patterns with a boolean condition over which
//! of them matched. We support the quantifier forms the design doc uses, composed
//! with `and` / `or` and parentheses:
//!
//! ```text
//! 2 of them
//! all of them
//! any of ($s*)
//! all of ($api*) and 1 of ($s*)
//! (2 of ($s*)) or (all of ($api*) and 1 of ($s1, $s2))
//! ```
//!
//! Grammar (recursive descent, `or` binds loosest):
//! ```text
//! expr    := and_expr ( "or" and_expr )*
//! and_expr:= primary ( "and" primary )*
//! primary := "(" expr ")" | quantifier
//! quant   := ( number | "all" | "any" ) "of" setspec
//! setspec := "them" | "(" var ( "," var )* ")"
//! var     := "$" ident [ "*" ]
//! ```

use anyhow::{anyhow, bail, Result};
use std::collections::BTreeSet;

/// A parsed condition expression, evaluated against the set of matched pattern ids.
#[derive(Debug, Clone)]
pub enum Condition {
    And(Box<Condition>, Box<Condition>),
    Or(Box<Condition>, Box<Condition>),
    Quantifier { quant: Quant, set: PatternSet },
}

#[derive(Debug, Clone, Copy)]
pub enum Quant {
    All,
    Any,
    N(usize),
}

#[derive(Debug, Clone)]
pub enum PatternSet {
    /// Every pattern defined in the rule.
    Them,
    /// An explicit list of id selectors.
    Ids(Vec<IdSelector>),
}

/// Selects rule patterns by exact id (`$s1`) or by prefix (`$s*`).
#[derive(Debug, Clone)]
pub enum IdSelector {
    Exact(String),
    Prefix(String),
}

impl IdSelector {
    fn matches(&self, id: &str) -> bool {
        match self {
            IdSelector::Exact(name) => id == name,
            IdSelector::Prefix(pfx) => id.starts_with(pfx),
        }
    }
}

impl Condition {
    /// Parse a condition string, validating that every referenced pattern id
    /// exists in `known_ids` (so typos fail at load time, not silently at scan).
    pub fn parse(input: &str, known_ids: &[String]) -> Result<Condition> {
        let tokens = tokenize(input)?;
        let mut parser = Parser { tokens, pos: 0 };
        let cond = parser.parse_expr()?;
        if parser.pos != parser.tokens.len() {
            bail!("unexpected trailing tokens in condition: {input:?}");
        }
        cond.validate_ids(known_ids)?;
        Ok(cond)
    }

    fn validate_ids(&self, known: &[String]) -> Result<()> {
        match self {
            Condition::And(a, b) | Condition::Or(a, b) => {
                a.validate_ids(known)?;
                b.validate_ids(known)
            }
            Condition::Quantifier { set, .. } => {
                if let PatternSet::Ids(sels) = set {
                    for sel in sels {
                        let ok = known.iter().any(|id| sel.matches(id));
                        if !ok {
                            bail!("condition references unknown pattern id: {sel:?}");
                        }
                    }
                }
                Ok(())
            }
        }
    }

    /// Evaluate against the set of pattern ids that matched, given the rule's full
    /// list of pattern ids (needed to expand `them` and prefix selectors).
    pub fn evaluate(&self, matched: &BTreeSet<&str>, all_ids: &[String]) -> bool {
        match self {
            Condition::And(a, b) => {
                a.evaluate(matched, all_ids) && b.evaluate(matched, all_ids)
            }
            Condition::Or(a, b) => a.evaluate(matched, all_ids) || b.evaluate(matched, all_ids),
            Condition::Quantifier { quant, set } => {
                let selected: Vec<&String> = match set {
                    PatternSet::Them => all_ids.iter().collect(),
                    PatternSet::Ids(sels) => all_ids
                        .iter()
                        .filter(|id| sels.iter().any(|s| s.matches(id)))
                        .collect(),
                };
                let total = selected.len();
                let hit = selected
                    .iter()
                    .filter(|id| matched.contains(id.as_str()))
                    .count();
                match quant {
                    Quant::All => total > 0 && hit == total,
                    Quant::Any => hit >= 1,
                    Quant::N(n) => hit >= *n,
                }
            }
        }
    }
}

// --- Tokenizer --------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    LParen,
    RParen,
    Comma,
    Of,
    And,
    Or,
    All,
    Any,
    Them,
    Number(usize),
    /// `$name` or `$prefix*` (the bool flags whether a trailing `*` was present).
    Var(String, bool),
}

fn tokenize(input: &str) -> Result<Vec<Tok>> {
    let mut tokens = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match c {
            c if c.is_whitespace() => i += 1,
            '(' => {
                tokens.push(Tok::LParen);
                i += 1;
            }
            ')' => {
                tokens.push(Tok::RParen);
                i += 1;
            }
            ',' => {
                tokens.push(Tok::Comma);
                i += 1;
            }
            '$' => {
                i += 1;
                let start = i;
                while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '_') {
                    i += 1;
                }
                if i == start {
                    bail!("expected identifier after '$'");
                }
                let name: String = chars[start..i].iter().collect();
                let prefix = i < chars.len() && chars[i] == '*';
                if prefix {
                    i += 1;
                }
                tokens.push(Tok::Var(name, prefix));
            }
            c if c.is_ascii_digit() => {
                let start = i;
                while i < chars.len() && chars[i].is_ascii_digit() {
                    i += 1;
                }
                let n: usize = chars[start..i]
                    .iter()
                    .collect::<String>()
                    .parse()
                    .map_err(|_| anyhow!("invalid number in condition"))?;
                tokens.push(Tok::Number(n));
            }
            c if c.is_alphabetic() => {
                let start = i;
                while i < chars.len() && chars[i].is_alphabetic() {
                    i += 1;
                }
                let word: String = chars[start..i].iter().collect::<String>().to_lowercase();
                let tok = match word.as_str() {
                    "of" => Tok::Of,
                    "and" => Tok::And,
                    "or" => Tok::Or,
                    "all" => Tok::All,
                    "any" => Tok::Any,
                    "them" => Tok::Them,
                    other => bail!("unknown keyword in condition: {other:?}"),
                };
                tokens.push(tok);
            }
            other => bail!("unexpected character in condition: {other:?}"),
        }
    }
    Ok(tokens)
}

// --- Parser -----------------------------------------------------------------

struct Parser {
    tokens: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<Tok> {
        let t = self.tokens.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }

    fn expect(&mut self, want: &Tok) -> Result<()> {
        match self.next() {
            Some(ref t) if t == want => Ok(()),
            other => bail!("expected {want:?}, found {other:?}"),
        }
    }

    fn parse_expr(&mut self) -> Result<Condition> {
        let mut left = self.parse_and()?;
        while matches!(self.peek(), Some(Tok::Or)) {
            self.next();
            let right = self.parse_and()?;
            left = Condition::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Condition> {
        let mut left = self.parse_primary()?;
        while matches!(self.peek(), Some(Tok::And)) {
            self.next();
            let right = self.parse_primary()?;
            left = Condition::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_primary(&mut self) -> Result<Condition> {
        if matches!(self.peek(), Some(Tok::LParen)) {
            self.next();
            let inner = self.parse_expr()?;
            self.expect(&Tok::RParen)?;
            return Ok(inner);
        }
        // Bare `$var` (YARA shorthand): true iff that single pattern matched,
        // i.e. `1 of ($var)`.
        if let Some(Tok::Var(name, prefix)) = self.peek().cloned() {
            self.next();
            let sel = if prefix {
                IdSelector::Prefix(name)
            } else {
                IdSelector::Exact(name)
            };
            return Ok(Condition::Quantifier {
                quant: Quant::N(1),
                set: PatternSet::Ids(vec![sel]),
            });
        }
        self.parse_quantifier()
    }

    fn parse_quantifier(&mut self) -> Result<Condition> {
        let quant = match self.next() {
            Some(Tok::All) => Quant::All,
            Some(Tok::Any) => Quant::Any,
            Some(Tok::Number(n)) => Quant::N(n),
            other => bail!("expected quantifier (number/all/any), found {other:?}"),
        };
        self.expect(&Tok::Of)?;
        let set = match self.peek() {
            Some(Tok::Them) => {
                self.next();
                PatternSet::Them
            }
            Some(Tok::LParen) => {
                self.next();
                let mut sels = Vec::new();
                loop {
                    match self.next() {
                        Some(Tok::Var(name, prefix)) => {
                            sels.push(if prefix {
                                IdSelector::Prefix(name)
                            } else {
                                IdSelector::Exact(name)
                            });
                        }
                        other => bail!("expected $var in set, found {other:?}"),
                    }
                    match self.next() {
                        Some(Tok::Comma) => continue,
                        Some(Tok::RParen) => break,
                        other => bail!("expected ',' or ')' in set, found {other:?}"),
                    }
                }
                PatternSet::Ids(sels)
            }
            other => bail!("expected 'them' or '(' after 'of', found {other:?}"),
        };
        Ok(Condition::Quantifier { quant, set })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn ids(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn matched<'a>(v: &[&'a str]) -> BTreeSet<&'a str> {
        v.iter().copied().collect()
    }

    #[test]
    fn n_of_them() {
        let all = ids(&["s1", "s2", "s3"]);
        let c = Condition::parse("2 of them", &all).unwrap();
        assert!(c.evaluate(&matched(&["s1", "s2"]), &all));
        assert!(!c.evaluate(&matched(&["s1"]), &all));
    }

    #[test]
    fn all_of_prefix() {
        let all = ids(&["api1", "api2", "s1"]);
        let c = Condition::parse("all of ($api*)", &all).unwrap();
        assert!(c.evaluate(&matched(&["api1", "api2"]), &all));
        assert!(!c.evaluate(&matched(&["api1"]), &all));
    }

    #[test]
    fn composite_and_or() {
        let all = ids(&["s1", "s2", "api1", "api2"]);
        let c = Condition::parse("(2 of ($s*)) or (all of ($api*) and 1 of ($s*))", &all).unwrap();
        assert!(c.evaluate(&matched(&["s1", "s2"]), &all));
        assert!(c.evaluate(&matched(&["api1", "api2", "s1"]), &all));
        assert!(!c.evaluate(&matched(&["api1", "s1"]), &all));
    }

    #[test]
    fn unknown_id_rejected() {
        let all = ids(&["s1"]);
        assert!(Condition::parse("1 of ($nope)", &all).is_err());
    }
}
