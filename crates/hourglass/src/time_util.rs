use std::time::Duration;

use chrono::{DateTime, NaiveDate, Utc};

/// The zero instant Go's `time.Time{}` represents (0001-01-01T00:00:00Z).
#[must_use]
pub const fn zero_datetime() -> DateTime<Utc> {
    match NaiveDate::from_ymd_opt(1, 1, 1) {
        Some(date) => match date.and_hms_opt(0, 0, 0) {
            Some(naive) => DateTime::from_naive_utc_and_offset(naive, Utc),
            None => DateTime::UNIX_EPOCH,
        },
        None => DateTime::UNIX_EPOCH,
    }
}

/// Go's `time.Time.IsZero` equivalent.
#[must_use]
pub fn is_zero(value: &DateTime<Utc>) -> bool {
    *value == zero_datetime()
}

/// Formats an instant like Go's `time.RFC3339Nano`: UTC, trailing fractional
/// zeros trimmed, and no fraction when the instant falls on a whole second.
#[must_use]
pub fn rfc3339_nano(value: DateTime<Utc>) -> String {
    let value = value.with_timezone(&Utc);
    let base = value.format("%Y-%m-%dT%H:%M:%S").to_string();
    let nanos = value.timestamp_subsec_nanos();
    if nanos == 0 {
        return format!("{base}Z");
    }
    let fraction = format!("{nanos:09}");
    let trimmed = fraction.trim_end_matches('0');
    format!("{base}.{trimmed}Z")
}

/// Parses an RFC3339 timestamp into UTC.
#[must_use]
pub fn parse_rfc3339(raw: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw)
        .ok()
        .map(|parsed| parsed.with_timezone(&Utc))
}

/// Parses an RFC3339-like timestamp falling back to the common layouts used
/// by the Hourglass API.
#[must_use]
pub fn parse_api_datetime(raw: &str) -> Option<DateTime<Utc>> {
    if let Some(parsed) = parse_rfc3339(raw) {
        return Some(parsed);
    }
    for format in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M:%S%.f"] {
        if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(raw, format) {
            return Some(DateTime::from_naive_utc_and_offset(naive, Utc));
        }
    }
    None
}

/// Serde helper for `DateTime<Utc>` values written by the Go service, where
/// the zero instant is spelled out instead of omitted.
pub mod go_time {
    use chrono::{DateTime, Datelike as _, Utc};
    use serde::{Deserialize as _, Deserializer, Serializer};

    use super::{is_zero, parse_api_datetime, rfc3339_nano, zero_datetime};

    pub fn serialize<S>(value: &DateTime<Utc>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&rfc3339_nano(*value))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<DateTime<Utc>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = Option::<String>::deserialize(deserializer)?;
        let Some(raw) = raw else {
            return Ok(zero_datetime());
        };
        let parsed = parse_api_datetime(&raw)
            .ok_or_else(|| serde::de::Error::custom("invalid timestamp"))?;
        if parsed.year() <= 1 {
            return Ok(zero_datetime());
        }
        if is_zero(&parsed) {
            return Ok(zero_datetime());
        }
        Ok(parsed)
    }
}

/// Serde helper for optional Go timestamps (null/absent becomes `None`).
pub mod go_time_option {
    use chrono::{DateTime, Datelike as _, Utc};
    use serde::{Deserialize as _, Deserializer, Serializer};

    use super::{parse_api_datetime, rfc3339_nano, zero_datetime};

    pub fn serialize<S>(value: &Option<DateTime<Utc>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(value) => serializer.serialize_str(&rfc3339_nano(*value)),
            None => serializer.serialize_str(&rfc3339_nano(zero_datetime())),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<DateTime<Utc>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = Option::<String>::deserialize(deserializer)?;
        let Some(raw) = raw else {
            return Ok(None);
        };
        let parsed = parse_api_datetime(&raw)
            .ok_or_else(|| serde::de::Error::custom("invalid timestamp"))?;
        if parsed.year() <= 1 {
            return Ok(None);
        }
        Ok(Some(parsed))
    }
}

/// Parses a Go `time.Duration` string (for example `60s`, `1m30s`, `6h`).
pub fn parse_go_duration(raw: &str) -> Result<Duration, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("empty duration".into());
    }
    let mut rest = raw.strip_prefix('+').unwrap_or(raw);
    if rest.is_empty() {
        return Err(format!("invalid duration {raw:?}"));
    }
    let mut total = 0f64;
    while !rest.is_empty() {
        let number_end = rest
            .char_indices()
            .find(|(_, ch)| !(ch.is_ascii_digit() || *ch == '.'))
            .map_or(rest.len(), |(index, _)| index);
        if number_end == 0 {
            return Err(format!("invalid duration {raw:?}"));
        }
        let number: f64 = rest[..number_end]
            .parse()
            .map_err(|_err| format!("invalid duration {raw:?}"))?;
        rest = &rest[number_end..];
        let (unit, remaining) = if let Some(remaining) = rest.strip_prefix("ns") {
            (1e-9, remaining)
        } else if let Some(remaining) = rest.strip_prefix("us") {
            (1e-6, remaining)
        } else if let Some(remaining) = rest.strip_prefix('\u{00b5}') {
            let remaining = remaining.strip_prefix('s').unwrap_or(remaining);
            (1e-6, remaining)
        } else if let Some(remaining) = rest.strip_prefix('\u{03bc}') {
            let remaining = remaining.strip_prefix('s').unwrap_or(remaining);
            (1e-6, remaining)
        } else if let Some(remaining) = rest.strip_prefix("ms") {
            (1e-3, remaining)
        } else if let Some(remaining) = rest.strip_prefix('s') {
            (1.0, remaining)
        } else if let Some(remaining) = rest.strip_prefix('m') {
            (60.0, remaining)
        } else if let Some(remaining) = rest.strip_prefix('h') {
            (3600.0, remaining)
        } else {
            return Err(format!("invalid duration {raw:?}"));
        };
        total = number.mul_add(unit, total);
        rest = remaining;
    }
    if !total.is_finite() || total < 0.0 {
        return Err(format!("invalid duration {raw:?}"));
    }
    Ok(Duration::from_secs_f64(total))
}
