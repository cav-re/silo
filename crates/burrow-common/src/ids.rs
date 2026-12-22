//! The forms generated ids take, and the short forms that name them.
//!
//! A generated id is `<prefix>_<32 lowercase hex>`. A reference may give the
//! prefix and at least [`MIN_SHORT_HEX`] of the hex digits instead; it names
//! the one id that starts with it, and is refused when several do.

/// Hex digits in a generated id.
pub const ID_HEX: usize = 32;
/// Hex digits a short id gives at the least.
pub const MIN_SHORT_HEX: usize = 8;
/// Candidates an ambiguous reference's error lists.
pub const LISTED_CANDIDATES: usize = 10;

pub const SANDBOX: &str = "sbx";
pub const SNAPSHOT: &str = "snap";
pub const NODE: &str = "node";
pub const SESSION: &str = "ses";
pub const RECORDING: &str = "rec";
pub const BUILD: &str = "bld";

fn is_hex(text: &str) -> bool {
    text.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn hex_of<'a>(prefix: &str, text: &'a str) -> Option<&'a str> {
    let hex = text.strip_prefix(prefix)?.strip_prefix('_')?;
    is_hex(hex).then_some(hex)
}

/// Whether `text` is a whole id with `prefix`.
pub fn is_full(prefix: &str, text: &str) -> bool {
    hex_of(prefix, text).is_some_and(|hex| hex.len() == ID_HEX)
}

/// Whether `text` is a short id with `prefix`: the prefix, `_`, and at least
/// [`MIN_SHORT_HEX`] but fewer than [`ID_HEX`] hex digits.
pub fn is_short(prefix: &str, text: &str) -> bool {
    hex_of(prefix, text).is_some_and(|hex| (MIN_SHORT_HEX..ID_HEX).contains(&hex.len()))
}

/// The error for a reference several objects match, naming some of them.
pub fn ambiguous(noun: &str, reference: &str, candidates: &[String]) -> String {
    let mut listed = candidates
        .iter()
        .take(LISTED_CANDIDATES)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if candidates.len() > LISTED_CANDIDATES {
        listed.push_str(&format!(
            " and {} more",
            candidates.len() - LISTED_CANDIDATES
        ));
    }
    format!("{reference} names more than one {noun}: {listed}; give more of it")
}

/// The range of ids a prefix covers, `[from, to)`, for an index scan.
pub fn prefix_range(prefix: &str) -> (String, String) {
    let mut to = prefix.to_string();
    // Every id and digest is ASCII, so the character after the last of the
    // prefix bounds everything that starts with it.
    let last = to.pop().map_or('\u{1}', |c| char::from(c as u8 + 1));
    to.push(last);
    (prefix.to_string(), to)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_and_short_ids_are_told_apart() {
        let full = format!("sbx_{}", "a1".repeat(16));
        assert!(is_full(SANDBOX, &full));
        assert!(!is_short(SANDBOX, &full));
        assert!(is_short(SANDBOX, "sbx_2f0c1a9b"));
        assert!(!is_short(SANDBOX, "sbx_2f0c"), "four digits are too few");
        assert!(!is_short(SANDBOX, "sbx_2F0C1A9B"), "ids are lowercase");
        assert!(!is_short(SNAPSHOT, "sbx_2f0c1a9b"));
        assert!(!is_short(SANDBOX, "web-1"));
        assert!(!is_full(SNAPSHOT, &full));
    }

    #[test]
    fn a_prefix_range_holds_exactly_what_starts_with_it() {
        let (from, to) = prefix_range("sbx_2f0c1a9b");
        assert_eq!(to, "sbx_2f0c1a9c");
        for id in ["sbx_2f0c1a9b", "sbx_2f0c1a9b00", "sbx_2f0c1a9bff"] {
            assert!(from.as_str() <= id && id < to.as_str(), "{id}");
        }
        assert!("sbx_2f0c1a9c" >= to.as_str());
        assert!("sbx_2f0c1a9a" < from.as_str());
    }

    #[test]
    fn an_ambiguous_reference_lists_its_candidates() {
        let candidates: Vec<String> = (0..12).map(|n| format!("sbx_2f0c1a9b{n:02}")).collect();
        let message = ambiguous("sandbox", "sbx_2f0c1a9b", &candidates);
        assert!(message.contains("sbx_2f0c1a9b00"));
        assert!(message.contains("and 2 more"));
        assert!(!message.contains("sbx_2f0c1a9b11"));
    }
}
