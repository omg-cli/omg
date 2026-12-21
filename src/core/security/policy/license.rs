//! SPDX license expression parsing, allowlist matching, and advisory classification.

/// Lowercase SPDX-ish tokens from a license expression.
pub(crate) fn spdx_license_tokens(license: &str) -> Vec<String> {
    license
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+')))
        .filter(|token| !token.is_empty())
        .filter(|token| {
            !["AND", "OR", "WITH", "TO"]
                .iter()
                .any(|operator| token.eq_ignore_ascii_case(operator))
        })
        .map(str::to_ascii_lowercase)
        .collect()
}

/// Limited advisory categories, not SPDX validation or legal conclusions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum LicenseClassification {
    Unknown,
    Proprietary,
    Permissive,
    Copyleft,
    StrongCopyleft,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LicenseAssessment {
    pub category: LicenseClassification,
    pub unresolved_review: bool,
}

/// AND and OR preserve the strongest recognized family and any unresolved
/// operand. WITH keeps its base family but always requires exception review:
/// this bounded classifier does not resolve exception terms or custom references.
pub(crate) fn assess_license_expression(license: &str) -> LicenseAssessment {
    fn assess(expr: &SpdxExpr) -> LicenseAssessment {
        match expr {
            SpdxExpr::Id(id) => {
                let category = classify_license_id(id);
                LicenseAssessment {
                    category,
                    unresolved_review: category == LicenseClassification::Unknown,
                }
            }
            SpdxExpr::With { id, .. } => LicenseAssessment {
                category: classify_license_id(id),
                unresolved_review: true,
            },
            SpdxExpr::And(left, right) | SpdxExpr::Or(left, right) => {
                let left = assess(left);
                let right = assess(right);
                LicenseAssessment {
                    category: left.category.max(right.category),
                    unresolved_review: left.unresolved_review || right.unresolved_review,
                }
            }
        }
    }
    SpdxParser::parse_expression(license).as_ref().map_or(
        LicenseAssessment {
            category: LicenseClassification::Unknown,
            unresolved_review: true,
        },
        assess,
    )
}

#[cfg(test)]
pub(crate) fn classify_license_expression(license: &str) -> LicenseClassification {
    assess_license_expression(license).category
}

fn classify_license_id(id: &str) -> LicenseClassification {
    use LicenseClassification::{Copyleft, Permissive, Proprietary, StrongCopyleft, Unknown};
    // Exactly one trailing plus is a recognized native-family alias. Custom
    // references and arbitrary suffixes never inherit a family from spelling.
    match id.strip_suffix('+').unwrap_or(id) {
        "agpl" | "agpl1" | "agpl3" | "agpl-1.0" | "agpl-1.0-only" | "agpl-1.0-or-later"
        | "agpl-3.0" | "agpl-3.0-only" | "agpl-3.0-or-later" => StrongCopyleft,
        "gpl"
        | "gpl1"
        | "gpl2"
        | "gpl3"
        | "lgpl"
        | "lgpl2"
        | "lgpl3"
        | "lgpl2.1"
        | "gpl-1.0"
        | "gpl-1.0-only"
        | "gpl-1.0-or-later"
        | "gpl-2.0"
        | "gpl-2.0-only"
        | "gpl-2.0-or-later"
        | "gpl-3.0"
        | "gpl-3.0-only"
        | "gpl-3.0-or-later"
        | "lgpl-2.0"
        | "lgpl-2.0-only"
        | "lgpl-2.0-or-later"
        | "lgpl-2.1"
        | "lgpl-2.1-only"
        | "lgpl-2.1-or-later"
        | "lgpl-3.0"
        | "lgpl-3.0-only"
        | "lgpl-3.0-or-later"
        | "mpl"
        | "mpl-1.0"
        | "mpl-1.1"
        | "mpl-2.0"
        | "mpl-2.0-no-copyleft-exception" => Copyleft,
        "mit" | "mit-0" | "isc" | "unlicense" | "cc0" | "cc0-1.0" | "0bsd" | "bsd"
        | "bsd-2-clause" | "bsd-3-clause" | "bsd-4-clause" | "apache" | "apache-1.0"
        | "apache-1.1" | "apache-2.0" => Permissive,
        "proprietary" | "commercial" => Proprietary,
        _ => Unknown,
    }
}

/// True when `license` satisfies the allowlist under SPDX expression
/// semantics: `AND` requires every operand to be allowed, `OR` requires any
/// one operand to be allowed, and parentheses group sub-expressions. A
/// conjunction must not be satisfied by a single allowed token (e.g.
/// `GPL-3.0 AND MIT` is not covered by an allowlist containing only `MIT`).
/// Malformed expressions fail closed.
pub(crate) fn license_matches_allowlist(license: &str, allowed: &[String]) -> bool {
    let Some(expr) = SpdxParser::parse_expression(license) else {
        return false;
    };
    spdx_expr_allowed(&expr, allowed)
}

/// A parsed SPDX license expression: an identifier, an identifier with a
/// `WITH` exception (SPDX v2.3 Annex IV / SPDX v3.0 SimpleLicensing), a
/// conjunction, or a disjunction.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum SpdxExpr {
    Id(String),
    With { id: String, exception: String },
    And(Box<SpdxExpr>, Box<SpdxExpr>),
    Or(Box<SpdxExpr>, Box<SpdxExpr>),
}

fn spdx_expr_allowed(expr: &SpdxExpr, allowed: &[String]) -> bool {
    match expr {
        SpdxExpr::Id(id) => spdx_id_allowed(id, allowed),
        SpdxExpr::With { id, exception } => spdx_with_allowed(id, exception, allowed),
        SpdxExpr::And(left, right) => {
            spdx_expr_allowed(left, allowed) && spdx_expr_allowed(right, allowed)
        }
        SpdxExpr::Or(left, right) => {
            spdx_expr_allowed(left, allowed) || spdx_expr_allowed(right, allowed)
        }
    }
}

/// Match a single license identifier against one allowlist entry.
///
/// Exact case-insensitive matches are permitted. An allowlist entry with `+`
/// (e.g. `MIT+`) also permits the base identifier (`MIT`), but an allowlist
/// entry without `+` (`MIT`) does NOT satisfy `MIT+` (which grants unreviewed
/// future versions; SPDX v2.3 Annex IV, CWE-863). Custom references
/// (`LicenseRef-`, `DocumentRef-`, `AdditionRef-`) require exact matches.
fn spdx_id_matches_entry(id: &str, allowed: &str) -> bool {
    if id.starts_with("licenseref-")
        || id.starts_with("documentref-")
        || id.starts_with("additionref-")
    {
        return id.eq_ignore_ascii_case(allowed);
    }
    id.eq_ignore_ascii_case(allowed)
        || allowed
            .strip_suffix('+')
            .is_some_and(|base| id.eq_ignore_ascii_case(base))
}

fn spdx_id_allowed(id: &str, allowed: &[String]) -> bool {
    allowed.iter().any(|entry| spdx_id_matches_entry(id, entry))
}

/// Match `id WITH exception` only when the allowlist explicitly permits that
/// exact `(id, exception)` pair (case-insensitive; SPDX v2.3 Annex IV, CWE-863).
fn spdx_with_allowed(id: &str, exception: &str, allowed: &[String]) -> bool {
    allowed.iter().any(|entry| {
        let mut parts = entry.split_whitespace();
        let (Some(allow_id), Some(op), Some(allow_exc), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        op.eq_ignore_ascii_case("WITH")
            && spdx_id_matches_entry(id, allow_id)
            && exception.eq_ignore_ascii_case(allow_exc)
    })
}

#[derive(Debug, Clone, PartialEq)]
pub(super) enum SpdxToken {
    Id(String),
    And,
    Or,
    With,
    Open,
    Close,
}

// Admission precedes AST construction. The token cap also bounds flat-tree
// evaluation and recursive destruction, including cleanup of malformed input.
pub(super) const MAX_LICENSE_BYTES: usize = 4096;
pub(super) const MAX_LICENSE_TOKENS: usize = 256;
pub(super) const MAX_LICENSE_NESTING: usize = 32;

fn spdx_identifier_valid(id: &str) -> bool {
    fn reference_part(part: &str) -> bool {
        !part.is_empty()
            && part
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-'))
    }
    if let Some((document, license)) = id.split_once(':') {
        return document
            .strip_prefix("documentref-")
            .is_some_and(reference_part)
            && license
                .strip_prefix("licenseref-")
                .is_some_and(reference_part);
    }
    if let Some(reference) = id
        .strip_prefix("licenseref-")
        .or_else(|| id.strip_prefix("additionref-"))
    {
        return reference_part(reference);
    }
    !id.starts_with("documentref-") && reference_part(id.strip_suffix('+').unwrap_or(id))
}

/// Validate the RHS of `WITH` per SPDX v2.3 Annex IV and SPDX v3.0
/// SimpleLicensing: must be a standard exception ID or `AdditionRef-` (never
/// `LicenseRef-`, `DocumentRef-`, or a `+` suffix).
fn spdx_exception_valid(id: &str) -> bool {
    !id.starts_with("licenseref-")
        && !id.starts_with("documentref-")
        && !id.ends_with('+')
        && !id.contains(':')
        && spdx_identifier_valid(id)
}

pub(super) fn spdx_tokenize(license: &str) -> Option<Vec<SpdxToken>> {
    if license.len() > MAX_LICENSE_BYTES {
        return None;
    }

    fn push_word(tokens: &mut Vec<SpdxToken>, word: &mut String) -> Option<()> {
        if word.is_empty() {
            return Some(());
        }
        if tokens.len() >= MAX_LICENSE_TOKENS {
            return None;
        }
        if word.eq_ignore_ascii_case("AND") {
            tokens.push(SpdxToken::And);
        } else if word.eq_ignore_ascii_case("OR") {
            tokens.push(SpdxToken::Or);
        } else if word.eq_ignore_ascii_case("WITH") {
            tokens.push(SpdxToken::With);
        } else {
            let id = word.to_ascii_lowercase();
            if !spdx_identifier_valid(&id) {
                return None;
            }
            tokens.push(SpdxToken::Id(id));
        }
        word.clear();
        Some(())
    }

    let mut tokens = Vec::new();
    let mut word = String::new();
    let mut nesting = 0usize;
    for character in license.chars() {
        match character {
            '(' => {
                nesting += 1;
                if nesting > MAX_LICENSE_NESTING {
                    return None;
                }
                push_word(&mut tokens, &mut word)?;
                if tokens.len() >= MAX_LICENSE_TOKENS {
                    return None;
                }
                tokens.push(SpdxToken::Open);
            }
            ')' => {
                nesting = nesting.checked_sub(1)?;
                push_word(&mut tokens, &mut word)?;
                if tokens.len() >= MAX_LICENSE_TOKENS {
                    return None;
                }
                tokens.push(SpdxToken::Close);
            }
            c if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+' | ':') => word.push(c),
            c if c.is_ascii_whitespace() => push_word(&mut tokens, &mut word)?,
            _ => return None,
        }
    }
    if nesting != 0 {
        return None;
    }
    push_word(&mut tokens, &mut word)?;
    Some(tokens)
}

/// Recursive-descent parser for SPDX expressions with `AND` binding tighter
/// than `OR`. Juxtaposed identifiers without an operator fail closed as `AND`
/// because space-separated package metadata entries represent cumulative
/// obligations (CWE-863).
pub(super) struct SpdxParser {
    pub(super) tokens: Vec<SpdxToken>,
    pub(super) pos: usize,
}

impl SpdxParser {
    pub(super) fn parse_expression(license: &str) -> Option<SpdxExpr> {
        let mut parser = Self {
            tokens: spdx_tokenize(license)?,
            pos: 0,
        };
        let expr = parser.parse_or()?;
        if parser.pos == parser.tokens.len() {
            Some(expr)
        } else {
            None
        }
    }

    fn peek(&self) -> Option<&SpdxToken> {
        self.tokens.get(self.pos)
    }

    fn eat(&mut self, expected: &SpdxToken) -> bool {
        if self.peek() == Some(expected) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn parse_or(&mut self) -> Option<SpdxExpr> {
        let mut expr = self.parse_and()?;
        while self.eat(&SpdxToken::Or) {
            let right = self.parse_and()?;
            expr = SpdxExpr::Or(Box::new(expr), Box::new(right));
        }
        Some(expr)
    }

    fn parse_and(&mut self) -> Option<SpdxExpr> {
        let start = self.pos;
        let mut expr = self.parse_atom()?;
        self.require_progress(start)?;
        loop {
            let start = self.pos;
            if self.eat(&SpdxToken::And) {
                let right = self.parse_atom()?;
                expr = SpdxExpr::And(Box::new(expr), Box::new(right));
            } else if matches!(self.peek(), Some(SpdxToken::Id(_) | SpdxToken::Open)) {
                // Juxtaposition: space-separated obligations fail closed as AND (CWE-863).
                let right = self.parse_atom()?;
                expr = SpdxExpr::And(Box::new(expr), Box::new(right));
            } else {
                break;
            }
            self.require_progress(start)?;
        }
        Some(expr)
    }

    pub(super) fn require_progress(&self, start: usize) -> Option<()> {
        (self.pos > start).then_some(())
    }

    fn parse_atom(&mut self) -> Option<SpdxExpr> {
        match self.peek()? {
            SpdxToken::Open => {
                self.pos += 1;
                let expr = self.parse_or()?;
                self.eat(&SpdxToken::Close).then_some(expr)
            }
            SpdxToken::Id(id) => {
                let id = id.clone();
                self.pos += 1;
                if self.eat(&SpdxToken::With) {
                    match self.peek() {
                        Some(SpdxToken::Id(exception)) if spdx_exception_valid(exception) => {
                            let exception = exception.clone();
                            self.pos += 1;
                            Some(SpdxExpr::With { id, exception })
                        }
                        _ => None,
                    }
                } else {
                    Some(SpdxExpr::Id(id))
                }
            }
            _ => None,
        }
    }
}

/// Separate package metadata entries describe cumulative obligations. Preserve
/// alternatives inside each entry without allowing them to escape the AND.
pub fn combined_license_expression<'a>(
    licenses: impl IntoIterator<Item = &'a str>,
) -> Option<String> {
    let mut expression = String::new();
    for license in licenses {
        let separator = if expression.is_empty() { "" } else { " AND " };
        let length = expression
            .len()
            .checked_add(separator.len())?
            .checked_add(license.len())?
            .checked_add(2)?;
        if length > MAX_LICENSE_BYTES {
            return None;
        }
        // Each entry must stay inside its own group, even if parentheses
        // would balance across the complete list.
        let mut depth = 0usize;
        for byte in license.bytes() {
            match byte {
                b'(' => depth += 1,
                b')' => depth = depth.checked_sub(1)?,
                _ => {}
            }
        }
        if depth != 0 {
            return None;
        }
        expression.push_str(separator);
        expression.push('(');
        expression.push_str(license);
        expression.push(')');
    }
    (!expression.is_empty()).then_some(expression)
}

#[cfg(test)]
mod license_edge_tests {
    use super::*;

    #[test]
    fn spdx_tokenizer_and_parser_reject_token_limit_parens_and_trailing_tokens() {
        let open_at_limit = format!("{} (", vec!["MIT"; MAX_LICENSE_TOKENS].join(" "));
        assert!(spdx_tokenize(&open_at_limit).is_none());

        let close_at_limit = format!("({} )", vec!["MIT"; MAX_LICENSE_TOKENS - 1].join(" "));
        assert!(spdx_tokenize(&close_at_limit).is_none());

        assert!(SpdxParser::parse_expression("(MIT) WITH Classpath-exception-2.0").is_none());
    }
}
