/// Thousandths of a CPU as CPUs: 2000 is "2", 500 is "0.5".
pub fn cpus_text(millis: u64) -> String {
    let text = format!("{:.3}", millis as f64 / 1000.0);
    text.trim_end_matches('0').trim_end_matches('.').to_string()
}

pub fn unix_ms_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

/// A rate in bytes a second, at a readable scale.
pub fn rate(per_sec: f64) -> String {
    format!("{}/s", bytes(per_sec.max(0.0).round() as u64))
}

pub fn or_dash(value: &str) -> &str {
    if value.is_empty() { "-" } else { value }
}

/// `sha256:` and the first 12 hex digits of a build digest.
pub fn short_digest(digest: &str) -> String {
    match digest.strip_prefix("sha256:") {
        Some(hex) if hex.len() > 12 => format!("sha256:{}", &hex[..12]),
        _ => digest.to_string(),
    }
}

/// A template reference with any whole digest in it at its short form,
/// which resolves wherever the whole one does while it is unique.
pub fn short_reference(reference: &str) -> String {
    match reference.split_once('@') {
        Some((name, digest)) => format!("{name}@{}", short_digest(digest)),
        None => short_digest(reference),
    }
}

/// Tags as `k=v,k=v`, ordered so two listings of the same sandbox agree.
pub fn format_tags(tags: &std::collections::HashMap<String, String>) -> String {
    let mut pairs: Vec<_> = tags.iter().collect();
    pairs.sort();
    pairs
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// A byte count at a scale someone can read at a glance.
pub fn bytes(count: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut value = count as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{count} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Keeps table columns aligned when a value is longer than its column.
///
/// Counted in `char`s, not bytes: the names, paths and commands shown here are
/// written by tenants and by whoever is inside the sandbox, and a byte slice
/// that lands inside a multi-byte character panics. Still not display width, a
/// CJK character counts as one and takes two columns, but a column that is a
/// little wide beats a CLI that aborts on a filename.
pub fn truncate(value: &str, width: usize) -> String {
    if value.chars().count() <= width {
        return value.to_string();
    }
    let mut out: String = value.chars().take(width.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Makes a guest-controlled string safe to print to a terminal.
///
/// Command lines, file names, audit hosts and deny reasons are all chosen by
/// whoever is inside the sandbox. Printed raw, an escape sequence in one of
/// them repaints the screen, hides the lines around it, or on terminals that
/// answer a status query gets the terminal to type text back on this process's
/// stdin. Only the human-readable path needs it; `serde_json` escapes control
/// characters on the `--json` path already.
///
/// Tab survives because it is what a column of output is made of. Every other
/// control character becomes `?`; ordinary non-ASCII text is left alone.
pub fn sanitize(value: &str) -> String {
    value
        .chars()
        // `char::is_control` is exactly C0, DEL and C1.
        .map(|c| if c == '\t' || !c.is_control() { c } else { '?' })
        .collect()
}

/// How long ago a Unix-milliseconds instant was, coarsely: `40s`, `12m`,
/// `3h`, `2d`.
pub fn age(unix_ms: i64) -> String {
    let secs = (unix_ms_now() as i64 - unix_ms).max(0) / 1000;
    match secs {
        0..60 => format!("{secs}s"),
        60..3600 => format!("{}m", secs / 60),
        3600..86_400 => format!("{}h", secs / 3600),
        _ => format!("{}d", secs / 86_400),
    }
}

/// `k=v` strings, ordered so two renderings of the same map agree.
pub fn pairs_json(pairs: &std::collections::HashMap<String, String>) -> serde_json::Value {
    let mut pairs: Vec<_> = pairs.iter().collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect()
}

pub fn duration_ms(ms: u64) -> String {
    let secs = ms / 1000;
    match secs {
        0..60 => format!("{:.1}s", ms as f64 / 1000.0),
        60..3600 => format!("{}m {}s", secs / 60, secs % 60),
        _ => format!("{}h {}m", secs / 3600, (secs % 3600) / 60),
    }
}

/// Unix milliseconds as RFC 3339 to the second, without pulling in a date
/// crate for one column.
pub fn rfc3339_from_unix_ms(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::parse_pairs;

    /// The names, paths and command lines shown here are written by tenants
    /// and by whoever is inside the sandbox; a byte slice through a multi-byte
    /// character aborts the whole command over a filename.
    #[test]
    fn truncation_counts_characters_not_bytes() {
        let truncate = super::truncate;
        assert_eq!(truncate("short", 10), "short");
        let digest = format!("sha256:{}", "ab".repeat(32));
        assert_eq!(super::short_reference(&digest), "sha256:abababababab");
        assert_eq!(
            super::short_reference(&format!("py@{digest}")),
            "py@sha256:abababababab"
        );
        assert_eq!(super::short_reference("py:3.12"), "py:3.12");
        assert_eq!(truncate("exactly-10", 10), "exactly-10");
        assert_eq!(truncate("abcdefghijk", 10), "abcdefghi…");
        assert_eq!(truncate("ααααααααααα", 10), "ααααααααα…");
        assert_eq!(truncate("日本語のファイル名です", 5), "日本語の…");
    }

    /// A guest that writes an escape sequence into a filename or a deny reason
    /// must not get to drive the operator's terminal with it.
    #[test]
    fn control_characters_are_stripped_from_guest_strings() {
        let sanitize = super::sanitize;
        // A cursor-up plus erase-line would overwrite the line above it.
        assert_eq!(sanitize("safe\u{1b}[1A\u{1b}[2Kfake"), "safe?[1A?[2Kfake");
        assert_eq!(sanitize("del\u{7f}"), "del?");
        // C1 in its 8-bit form, which some terminals still honour.
        assert_eq!(sanitize("csi\u{9b}31m"), "csi?31m");
        // Tab is what a column of output is made of, and ordinary text is
        // left alone.
        assert_eq!(sanitize("a\tb"), "a\tb");
        assert_eq!(sanitize("naïve 日本語 ✓"), "naïve 日本語 ✓");
    }

    #[test]
    fn tags_are_rendered_in_a_stable_order() {
        let tags = parse_pairs("--tag", &["z=1".into(), "a=2".into(), "m=3".into()]).unwrap();
        assert_eq!(format_tags(&tags), "a=2,m=3,z=1");
        assert_eq!(format_tags(&Default::default()), "");
    }
}
