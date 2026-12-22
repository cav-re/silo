use burrow_proto::common::v1 as common;

/// A rate or burst: bytes, or a number with k, m or g for thousands, millions
/// or billions of bytes, or with kbit, mbit or gbit for bits.
pub fn parse_bytes(text: &str) -> Result<u64, String> {
    let lower = text.trim().to_ascii_lowercase();
    let (digits, scale, divisor) = [
        ("kbit", 1_000, 8),
        ("mbit", 1_000_000, 8),
        ("gbit", 1_000_000_000, 8),
        ("k", 1_000, 1),
        ("m", 1_000_000, 1),
        ("g", 1_000_000_000, 1),
    ]
    .into_iter()
    .find_map(|(suffix, scale, divisor)| {
        lower
            .strip_suffix(suffix)
            .map(|digits| (digits, scale, divisor))
    })
    .unwrap_or((lower.as_str(), 1u64, 1u64));
    let value: u64 = digits
        .trim()
        .parse()
        .map_err(|_| format!("{text:?} is not a number of bytes like 12500000, 50m or 100mbit"))?;
    value
        .checked_mul(scale)
        .map(|bytes| bytes / divisor)
        .ok_or_else(|| format!("{text:?} is too large"))
}

/// A size as Docker writes one: bytes, or a number with k, m or g.
pub fn parse_size(text: &str) -> Result<u64, String> {
    let text = text.trim().to_ascii_lowercase();
    let (digits, scale) = match text.strip_suffix(['k', 'm', 'g']) {
        Some(digits) => (
            digits,
            match text.chars().last() {
                Some('k') => 1u64 << 10,
                Some('m') => 1 << 20,
                _ => 1 << 30,
            },
        ),
        None => (text.as_str(), 1),
    };
    let value: u64 = digits
        .parse()
        .map_err(|_| format!("{text:?} is not a size like 20m"))?;
    match value.checked_mul(scale) {
        Some(0) | None => Err(format!("{text:?} is not a size above zero")),
        Some(bytes) => Ok(bytes),
    }
}

/// A display resolution, `1920x1080`.
pub fn parse_resolution(text: &str) -> Result<common::Display, String> {
    text.split_once(['x', 'X'])
        .and_then(|(w, h)| Some((w.parse().ok()?, h.parse().ok()?)))
        .map(|(width, height)| common::Display { width, height })
        .ok_or_else(|| format!("{text:?} is not a resolution like 1920x1080"))
}

/// A size in MiB for `config resources`, as [`parse_mib`] reads one.
pub fn parse_size_mib(size: &str) -> Result<u32, String> {
    parse_mib(size)
        .and_then(|mib| u32::try_from(mib).ok())
        .ok_or_else(|| format!("{size:?} is not a size like 20g, 512m or 4096"))
}

/// `512m`, `2g` or a bare number of MiB.
pub fn parse_mib(size: &str) -> Option<u64> {
    let (digits, scale) = match size.as_bytes().last()? {
        b'm' | b'M' => (&size[..size.len() - 1], 1),
        b'g' | b'G' => (&size[..size.len() - 1], 1024),
        _ => (size, 1),
    };
    let n: u64 = digits.parse().ok().filter(|n| *n > 0)?;
    n.checked_mul(scale)
}

/// Parses repeated `key=value` flags.
///
/// Split on the first `=`, so a value may contain more. A flag with no `=`, or
/// an empty key, is refused rather than guessed at: a mistyped tag is a sandbox
/// the caller will not find again.
pub fn parse_pairs(
    flag: &str,
    specs: &[String],
) -> anyhow::Result<std::collections::HashMap<String, String>> {
    let mut pairs = std::collections::HashMap::new();
    for spec in specs {
        let (key, value) = spec
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("{flag} {spec:?} is not key=value"))?;
        if key.is_empty() {
            anyhow::bail!("{flag} {spec:?} needs a key before the '='");
        }
        pairs.insert(key.to_string(), value.to_string());
    }
    Ok(pairs)
}

pub fn parse_lease_duration(text: &str) -> Result<u64, String> {
    parse_duration_secs(text).ok_or_else(|| format!("{text:?} is not a duration like 24h or 7d"))
}

pub fn parse_wait(text: &str) -> Result<u32, String> {
    parse_duration_secs(text)
        .and_then(|secs| u32::try_from(secs).ok())
        .ok_or_else(|| format!("{text:?} is not a duration like 90s or 15m"))
}

/// Seconds in `120`, `90s`, `15m`, `1h` or `2d`.
pub fn parse_duration_secs(text: &str) -> Option<u64> {
    let (number, unit) = match text.find(|c: char| !c.is_ascii_digit()) {
        Some(at) => text.split_at(at),
        None => (text, "s"),
    };
    let scale = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return None,
    };
    number.parse::<u64>().ok()?.checked_mul(scale)
}

/// `2026-10-01` or `2026-10-01T12:00:00Z` as unix milliseconds.
pub fn unix_ms_from_utc(text: &str) -> Option<i64> {
    let (date, time) = match text.split_once('T') {
        Some((date, time)) => (date, Some(time.strip_suffix('Z')?)),
        None => (text, None),
    };
    let mut date = date.split('-').map(|part| part.parse::<i64>().ok());
    let (y, m, d) = (date.next()??, date.next()??, date.next()??);
    if date.next().is_some() || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let (h, min, s) = match time {
        None => (0, 0, 0),
        Some(time) => {
            let mut time = time.split(':').map(|part| part.parse::<i64>().ok());
            let parts = (time.next()??, time.next()??, time.next()??);
            if time.next().is_some() || parts.0 > 23 || parts.1 > 59 || parts.2 > 60 {
                return None;
            }
            parts
        }
    };
    // Days from the civil date, the inverse of `rfc3339_from_unix_ms`.
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(((days * 86_400) + h * 3600 + min * 60 + s) * 1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_resolution_is_width_by_height() {
        let display = super::parse_resolution("1920x1080").unwrap();
        assert_eq!((display.width, display.height), (1920, 1080));
        assert_eq!(super::parse_resolution("1280X800").unwrap().height, 800);
        for bad in ["1920", "x1080", "1920x", "wide x tall", "-1x5"] {
            assert!(super::parse_resolution(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn usage_bounds_parse_as_utc() {
        assert_eq!(super::unix_ms_from_utc("1970-01-01"), Some(0));
        assert_eq!(
            super::unix_ms_from_utc("2026-10-01"),
            Some(1_790_812_800_000)
        );
        let at = super::unix_ms_from_utc("2026-10-27T03:35:27Z").unwrap();
        assert_eq!(
            crate::format::rfc3339_from_unix_ms(at),
            "2026-10-27T03:35:27Z"
        );
        assert_eq!(super::unix_ms_from_utc("2026-13-01"), None);
        assert_eq!(super::unix_ms_from_utc("2026-10-01T12:00:00"), None);
        assert_eq!(super::unix_ms_from_utc("yesterday"), None);
    }

    #[test]
    fn a_pair_splits_on_the_first_equals() {
        let tags = parse_pairs("--tag", &["env=staging".into(), "note=a=b".into()]).unwrap();
        assert_eq!(tags["env"], "staging");
        assert_eq!(tags["note"], "a=b");
        // Presence with no value is a real tag.
        assert_eq!(parse_pairs("--tag", &["gpu=".into()]).unwrap()["gpu"], "");
        assert!(parse_pairs("--tag", &[]).unwrap().is_empty());

        for bad in ["env", "=staging", ""] {
            assert!(parse_pairs("--env", &[bad.to_string()]).is_err(), "{bad:?}");
        }
    }
}
