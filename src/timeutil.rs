use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub fn now_unix_nanos() -> i128 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_nanos() as i128,
        Err(e) => -(e.duration().as_nanos() as i128),
    }
}

// Howard Hinnant's civil_from_days algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn split_nanos(ns: i128) -> (i64, u32, u32, u32, u32, u32, u32) {
    let secs = ns.div_euclid(1_000_000_000) as i64;
    let nanos = ns.rem_euclid(1_000_000_000) as u32;
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (y, mo, d) = civil_from_days(days);
    (
        y,
        mo,
        d,
        (sod / 3600) as u32,
        ((sod % 3600) / 60) as u32,
        (sod % 60) as u32,
        nanos,
    )
}

/// Format like Go time.RFC3339; UTC so Z suffix.
pub fn format_rfc3339(ns: i128) -> String {
    let (y, mo, d, h, mi, s, _) = split_nanos(ns);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

/// Format like Go time.RFC3339Nano (fraction omitted when zero, else trimmed).
pub fn format_rfc3339_nano(ns: i128) -> String {
    let (y, mo, d, h, mi, s, nanos) = split_nanos(ns);
    let mut base = format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}");
    if nanos != 0 {
        let mut frac = format!(".{nanos:09}");
        while frac.ends_with('0') {
            frac.pop();
        }
        base.push_str(&frac);
    }
    base.push('Z');
    base
}

/// Format signed nanoseconds the way Go's time.Duration.String() does.
pub fn format_go_duration_ns(mut ns: i128) -> String {
    if ns == 0 {
        return "0s".to_string();
    }
    let neg = ns < 0;
    if neg {
        ns = -ns;
    }
    let mut out = String::new();
    if neg {
        out.push('-');
    }
    const SECOND: i128 = 1_000_000_000;
    if ns < SECOND {
        if ns >= 1_000_000 {
            let int = ns / 1_000_000;
            let frac = ns % 1_000_000;
            if frac == 0 {
                out.push_str(&format!("{int}ms"));
            } else {
                let mut f = format!(".{frac:06}");
                while f.ends_with('0') {
                    f.pop();
                }
                out.push_str(&format!("{int}{f}ms"));
            }
        } else if ns >= 1_000 {
            let int = ns / 1_000;
            let frac = ns % 1_000;
            if frac == 0 {
                out.push_str(&format!("{int}µs"));
            } else {
                let mut f = format!(".{frac:03}");
                while f.ends_with('0') {
                    f.pop();
                }
                out.push_str(&format!("{int}{f}µs"));
            }
        } else {
            out.push_str(&format!("{ns}ns"));
        }
        return out;
    }
    let mut rem = ns;
    let h = rem / (3600 * SECOND);
    if h > 0 {
        out.push_str(&format!("{h}h"));
        rem -= h * 3600 * SECOND;
        let m = rem / (60 * SECOND);
        out.push_str(&format!("{m}m"));
        rem -= m * 60 * SECOND;
    } else {
        let m = rem / (60 * SECOND);
        if m > 0 {
            out.push_str(&format!("{m}m"));
            rem -= m * 60 * SECOND;
        }
    }
    let s = rem / SECOND;
    let frac = rem % SECOND;
    if frac == 0 {
        out.push_str(&format!("{s}s"));
    } else {
        let mut f = format!(".{frac:09}");
        while f.ends_with('0') {
            f.pop();
        }
        out.push_str(&format!("{s}{f}s"));
    }
    out
}

fn unit_nanos(unit: &str) -> Option<i128> {
    Some(match unit {
        "ns" => 1,
        "us" | "µs" | "μs" => 1_000,
        "ms" => 1_000_000,
        "s" => 1_000_000_000,
        "m" => 60 * 1_000_000_000,
        "h" => 3600 * 1_000_000_000i128,
        _ => return None,
    })
}

/// Parse a duration like Go's time.ParseDuration; returns signed nanoseconds.
pub fn parse_go_duration_signed(orig: &str) -> Result<i128, String> {
    let mut s = orig;
    let mut neg = false;
    if let Some(rest) = s.strip_prefix('-') {
        neg = true;
        s = rest;
    } else if let Some(rest) = s.strip_prefix('+') {
        s = rest;
    }
    if s.is_empty() {
        return Err(format!("time: invalid duration {orig:?}"));
    }
    if s == "0" {
        return Ok(0);
    }
    let bytes = s.as_bytes();
    let mut total: i128 = 0;
    let mut i = 0usize;
    while i < bytes.len() {
        let int_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        let int_part = &s[int_start..i];
        let mut frac_part = "";
        if i < bytes.len() && bytes[i] == b'.' {
            i += 1;
            let fs = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            frac_part = &s[fs..i];
        }
        if int_part.is_empty() && frac_part.is_empty() {
            return Err(format!("time: invalid duration {orig:?}"));
        }
        let unit_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_digit() && bytes[i] != b'.' {
            let ch_len = s[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
            i += ch_len;
        }
        let unit = &s[unit_start..i];
        if unit.is_empty() {
            return Err(format!("time: missing unit in duration {orig:?}"));
        }
        let Some(unit_ns) = unit_nanos(unit) else {
            return Err(format!("time: unknown unit {unit:?} in duration {orig:?}"));
        };
        let int_val: i128 = if int_part.is_empty() {
            0
        } else {
            int_part
                .parse::<i128>()
                .map_err(|_| format!("time: invalid duration {orig:?}"))?
        };
        let overflow = || format!("time: invalid duration {orig:?}");
        let whole = int_val.checked_mul(unit_ns).ok_or_else(overflow)?;
        total = total.checked_add(whole).ok_or_else(overflow)?;
        if !frac_part.is_empty() {
            let digits = frac_part.len().min(18);
            let frac_num: i128 = frac_part[..digits].parse().unwrap_or(0);
            let scale = 10i128.pow(digits as u32);
            let frac = frac_num.checked_mul(unit_ns).ok_or_else(overflow)? / scale;
            total = total.checked_add(frac).ok_or_else(overflow)?;
        }
    }
    if total > i64::MAX as i128 {
        return Err(format!("time: invalid duration {orig:?}"));
    }
    Ok(if neg { -total } else { total })
}

pub fn signed_ns_to_duration(ns: i128) -> Duration {
    if ns <= 0 {
        Duration::ZERO
    } else {
        Duration::from_nanos(ns.min(u64::MAX as i128) as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_go_duration_signed("30s").unwrap(), 30_000_000_000);
        assert_eq!(parse_go_duration_signed("5m").unwrap(), 300_000_000_000);
        assert_eq!(
            parse_go_duration_signed("1h30m").unwrap(),
            5_400_000_000_000
        );
        assert_eq!(parse_go_duration_signed("500ms").unwrap(), 500_000_000);
        assert_eq!(parse_go_duration_signed("1.5s").unwrap(), 1_500_000_000);
        assert_eq!(parse_go_duration_signed("0").unwrap(), 0);
        assert_eq!(parse_go_duration_signed("-5s").unwrap(), -5_000_000_000);
        assert!(parse_go_duration_signed("").is_err());
        assert!(parse_go_duration_signed("10").is_err());
        assert!(parse_go_duration_signed("1x").is_err());
        // Overflowing components are errors, not wrapped values.
        assert!(parse_go_duration_signed("170141183460469231731687303715884105727h").is_err());
        assert_eq!(format_go_duration_ns(90_000_000_000), "1m30s");
        assert_eq!(format_go_duration_ns(3_600_000_000_000), "1h0m0s");
        assert_eq!(format_go_duration_ns(500_000_000), "500ms");
        assert_eq!(format_go_duration_ns(1_500_000), "1.5ms");
        assert_eq!(format_go_duration_ns(2_000_000_000), "2s");
        assert_eq!(format_go_duration_ns(0), "0s");
        assert_eq!(format_go_duration_ns(-1_500_000_000), "-1.5s");
    }

    #[test]
    fn rfc3339_format() {
        assert_eq!(format_rfc3339(0), "1970-01-01T00:00:00Z");
        // 2026-01-01T13:00:00Z = 1767225600 + 13*3600.
        let ns = 1_767_272_400i128 * 1_000_000_000;
        assert_eq!(format_rfc3339(ns), "2026-01-01T13:00:00Z");
        assert_eq!(
            format_rfc3339_nano(ns + 123_400_000),
            "2026-01-01T13:00:00.1234Z"
        );
    }
}
