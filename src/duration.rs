//! Human durations for `darkey request --ttl`: `30m`, `1h`, `2h30m`, `1d`, `2w`, `90s` or plain
//! seconds.

use anyhow::{Result, bail};

pub const MIN_TTL_SECS: u64 = 60;
/// 90 days, the longest access the owner can grant.
pub const MAX_TTL_SECS: u64 = 90 * 86_400;

/// Parses `1w2d3h30m15s` (any subset, in that order, each unit at most once) or a bare number of
/// seconds.
pub fn parse_duration(s: &str) -> Result<u64> {
    let s = s.trim();
    if s.is_empty() {
        bail!("empty duration");
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        return s
            .parse()
            .map_err(|_| anyhow::anyhow!("duration {s:?} is too large"));
    }
    let units = [
        ('w', 604_800u64),
        ('d', 86_400),
        ('h', 3_600),
        ('m', 60),
        ('s', 1),
    ];
    let mut total: u64 = 0;
    let mut next_unit = 0;
    let mut digits = String::new();
    for c in s.chars() {
        if c.is_ascii_digit() {
            digits.push(c);
            continue;
        }
        let Some(pos) = units[next_unit..]
            .iter()
            .position(|(u, _)| *u == c.to_ascii_lowercase())
        else {
            bail!("invalid duration {s:?}: use e.g. 30m, 1h, 2h30m, 1d, 2w or seconds");
        };
        if digits.is_empty() {
            bail!("invalid duration {s:?}: a number must come before {c:?}");
        }
        let n: u64 = digits
            .parse()
            .map_err(|_| anyhow::anyhow!("duration {s:?} is too large"))?;
        let unit = units[next_unit + pos].1;
        total = n
            .checked_mul(unit)
            .and_then(|v| total.checked_add(v))
            .ok_or_else(|| anyhow::anyhow!("duration {s:?} is too large"))?;
        next_unit += pos + 1;
        digits.clear();
    }
    if !digits.is_empty() {
        bail!("invalid duration {s:?}: missing unit after {digits} (w, d, h, m or s)");
    }
    Ok(total)
}

/// Clap value parser for `--ttl`: a duration between 1 minute and 90 days, in seconds.
pub fn parse_ttl(s: &str) -> Result<u64, String> {
    let secs = parse_duration(s).map_err(|e| e.to_string())?;
    if !(MIN_TTL_SECS..=MAX_TTL_SECS).contains(&secs) {
        return Err(format!(
            "{s} is out of range: the access duration must be between 1m and 90d"
        ));
    }
    Ok(secs)
}

/// `5400` → `1h30m`, `86400` → `1d`, `45` → `45s`. Days are not folded into weeks: `90d`.
pub fn format_duration(secs: u64) -> String {
    if secs == 0 {
        return "0s".into();
    }
    let mut out = String::new();
    let mut rest = secs;
    for (unit, size) in [('d', 86_400u64), ('h', 3_600), ('m', 60), ('s', 1)] {
        if rest >= size {
            out.push_str(&format!("{}{unit}", rest / size));
            rest %= size;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_humane_durations() {
        for (input, secs) in [
            ("30m", 1800),
            ("1h", 3600),
            ("2h30m", 9000),
            ("1d", 86_400),
            ("90", 90),
            ("90s", 90),
            ("1h0m5s", 3605),
            ("1H", 3600),
            (" 15m ", 900),
            ("1d2h3m4s", 93_784),
            ("2w", 1_209_600),
            ("1w1d", 691_200),
            ("90d", 7_776_000),
        ] {
            assert_eq!(parse_duration(input).unwrap(), secs, "{input}");
        }
    }

    #[test]
    fn rejects_malformed_durations() {
        for bad in [
            "", "h", "1x", "1h1h", "30m1h", "1.5h", "-1h", "1 h", "2h30", "m30", "1d1w",
        ] {
            assert!(parse_duration(bad).is_err(), "{bad:?}");
        }
        assert!(parse_duration("99999999999999999999d").is_err());
    }

    #[test]
    fn ttl_range_is_one_minute_to_ninety_days() {
        assert_eq!(parse_ttl("1m"), Ok(60));
        assert_eq!(parse_ttl("24h"), Ok(86_400));
        assert_eq!(parse_ttl("2d"), Ok(172_800));
        assert_eq!(parse_ttl("2w"), Ok(1_209_600));
        assert_eq!(parse_ttl("90d"), Ok(7_776_000));
        assert_eq!(parse_ttl("7776000"), Ok(7_776_000));
        assert!(parse_ttl("59s").is_err());
        assert!(parse_ttl("59").is_err());
        assert!(parse_ttl("90d1s").is_err());
        assert!(parse_ttl("13w").is_err());
    }

    #[test]
    fn formats_durations() {
        assert_eq!(format_duration(3600), "1h");
        assert_eq!(format_duration(5400), "1h30m");
        assert_eq!(format_duration(86_400), "1d");
        assert_eq!(format_duration(45), "45s");
        assert_eq!(format_duration(0), "0s");
        assert_eq!(format_duration(7_776_000), "90d");
    }
}
