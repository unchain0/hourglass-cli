//! Timestamp formatting and parsing compatible with the Go Hourglass service.

use std::time::Duration;

use chrono::{DateTime, NaiveDate, Utc};

/// Compile-time value of Go's zero time instant.
const ZERO_DATETIME: DateTime<Utc> = match NaiveDate::from_ymd_opt(1, 1, 1) {
    Some(date) => match date.and_hms_opt(0, 0, 0) {
        Some(naive) => DateTime::from_naive_utc_and_offset(naive, Utc),
        None => DateTime::UNIX_EPOCH,
    },
    None => DateTime::UNIX_EPOCH,
};

/// The zero instant Go's `time.Time{}` represents (0001-01-01T00:00:00Z).
#[must_use]
pub const fn zero_datetime() -> DateTime<Utc> {
    ZERO_DATETIME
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

    use super::{parse_api_datetime, rfc3339_nano, zero_datetime};

    /// Serializes an instant with Go's `RFC3339Nano` formatting.
    pub fn serialize<S>(value: &DateTime<Utc>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&rfc3339_nano(*value))
    }

    /// Deserializes a timestamp, mapping missing or zero values to the Go zero instant.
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
        Ok(parsed)
    }
}

/// Serde helper for optional Go timestamps (null/absent becomes `None`).
pub mod go_time_option {
    use chrono::{DateTime, Datelike as _, Utc};
    use serde::{Deserialize as _, Deserializer, Serializer};

    use super::{parse_api_datetime, rfc3339_nano, zero_datetime};

    /// Serializes an optional instant, writing the Go zero value for `None`.
    pub fn serialize<S>(value: &Option<DateTime<Utc>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(value) => serializer.serialize_str(&rfc3339_nano(*value)),
            None => serializer.serialize_str(&rfc3339_nano(zero_datetime())),
        }
    }

    /// Deserializes an optional timestamp, mapping missing or zero values to `None`.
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
        let (number, remaining) = take_number(rest, raw)?;
        let (unit, remaining) =
            take_unit(remaining).ok_or_else(|| format!("invalid duration {raw:?}"))?;
        total = number.mul_add(unit, total);
        rest = remaining;
    }
    finish_duration(total, raw)
}

/// Splits a leading decimal number from `rest`, rejecting an empty number.
fn take_number<'text>(rest: &'text str, raw: &str) -> Result<(f64, &'text str), String> {
    let number_end = rest
        .char_indices()
        .find(|(_, ch)| !(ch.is_ascii_digit() || *ch == '.'))
        .map_or(rest.len(), |(index, _)| index);
    if number_end == 0 {
        return Err(format!("invalid duration {raw:?}"));
    }
    let number = rest[..number_end]
        .parse()
        .map_err(|_err| format!("invalid duration {raw:?}"))?;
    Ok((number, &rest[number_end..]))
}

/// Parses a microsecond suffix after a Unicode micro sign, accepting an optional `s`.
fn strip_micro(remaining: &str) -> (f64, &str) {
    let remaining = remaining.strip_prefix('s').unwrap_or(remaining);
    (1e-6, remaining)
}

/// Splits a leading Go duration unit from `rest` and returns its seconds scale.
fn take_unit(rest: &str) -> Option<(f64, &str)> {
    rest.strip_prefix("ns")
        .map(|remaining| (1e-9, remaining))
        .or_else(|| rest.strip_prefix("us").map(|remaining| (1e-6, remaining)))
        .or_else(|| rest.strip_prefix('\u{00b5}').map(strip_micro))
        .or_else(|| rest.strip_prefix('\u{03bc}').map(strip_micro))
        .or_else(|| rest.strip_prefix("ms").map(|remaining| (1e-3, remaining)))
        .or_else(|| rest.strip_prefix('s').map(|remaining| (1.0, remaining)))
        .or_else(|| rest.strip_prefix('m').map(|remaining| (60.0, remaining)))
        .or_else(|| rest.strip_prefix('h').map(|remaining| (3600.0, remaining)))
}

/// Validates accumulated seconds and converts them to a `Duration`.
fn finish_duration(total: f64, raw: &str) -> Result<Duration, String> {
    if !total.is_finite() {
        return Err(format!("invalid duration {raw:?}"));
    }
    Ok(Duration::from_secs_f64(total))
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone as _;
    use serde::{Deserialize, Serialize};

    use super::*;

    /// Wrapper exercising the non-optional `go_time` serde helper.
    #[derive(Debug, Deserialize, Serialize, PartialEq)]
    struct GoTimeAt {
        #[serde(with = "go_time")]
        at: DateTime<Utc>,
    }

    /// Wrapper exercising the optional `go_time_option` serde helper.
    #[derive(Debug, Deserialize, Serialize, PartialEq)]
    struct OptionalAt {
        #[serde(with = "go_time_option")]
        at: Option<DateTime<Utc>>,
    }

    #[test]
    fn zero_datetime_matches_go_zero_instant() {
        let zero = zero_datetime();
        assert_eq!(rfc3339_nano(zero), "0001-01-01T00:00:00Z");
        assert!(is_zero(&zero));
        assert!(!is_zero(
            &Utc.with_ymd_and_hms(2024, 1, 2, 3, 4, 5).unwrap()
        ));
    }

    #[test]
    fn rfc3339_nano_trims_fraction_and_converts_to_utc() {
        let whole = Utc.with_ymd_and_hms(2024, 1, 2, 3, 4, 5).unwrap();
        assert_eq!(rfc3339_nano(whole), "2024-01-02T03:04:05Z");

        let fraction = parse_rfc3339("2024-01-02T03:04:05.120000000Z").expect("fraction");
        assert_eq!(rfc3339_nano(fraction), "2024-01-02T03:04:05.12Z");

        let offset = parse_rfc3339("2024-01-02T05:04:05+02:00").expect("offset");
        assert_eq!(rfc3339_nano(offset), "2024-01-02T03:04:05Z");
    }

    #[test]
    fn parse_datetime_falls_back_to_api_layouts() {
        assert!(parse_rfc3339("not-a-timestamp").is_none());
        assert!(parse_rfc3339("2024-01-02T03:04:05+02:00").is_some());

        let with_t = parse_api_datetime("2024-01-02T03:04:05").expect("t layout");
        assert_eq!(rfc3339_nano(with_t), "2024-01-02T03:04:05Z");

        let with_space = parse_api_datetime("2024-01-02 03:04:05").expect("space layout");
        assert_eq!(rfc3339_nano(with_space), "2024-01-02T03:04:05Z");

        let fractional = parse_api_datetime("2024-01-02T03:04:05.25").expect("fraction");
        assert_eq!(rfc3339_nano(fractional), "2024-01-02T03:04:05.25Z");

        assert!(parse_api_datetime("invalid").is_none());
    }

    #[test]
    fn go_time_serializes_and_parses_zero_timestamps() {
        let zero = GoTimeAt {
            at: zero_datetime(),
        };
        let encoded = serde_json::to_string(&zero).expect("serialize");
        assert_eq!(encoded, r#"{"at":"0001-01-01T00:00:00Z"}"#);

        let null: GoTimeAt = serde_json::from_str(r#"{"at":null}"#).expect("null");
        assert_eq!(null.at, zero_datetime());

        let year_one: GoTimeAt =
            serde_json::from_str(r#"{"at":"0001-01-01T00:00:00Z"}"#).expect("year one");
        assert_eq!(year_one.at, zero_datetime());

        let value: GoTimeAt =
            serde_json::from_str(r#"{"at":"2024-01-02 03:04:05"}"#).expect("value");
        let expected = Utc.with_ymd_and_hms(2024, 1, 2, 3, 4, 5).unwrap();
        assert_eq!(value.at, expected);

        serde_json::from_str::<GoTimeAt>(r#"{"at":"bad"}"#).expect_err("bad timestamp rejected");
        serde_json::from_str::<GoTimeAt>(r#"{"at":42}"#).expect_err("wrong type rejected");
    }

    #[test]
    fn optional_go_time_handles_none_and_zero_values() {
        let some = OptionalAt {
            at: Some(Utc.with_ymd_and_hms(2024, 1, 2, 3, 4, 5).unwrap()),
        };
        assert_eq!(
            serde_json::to_string(&some).expect("serialize some"),
            r#"{"at":"2024-01-02T03:04:05Z"}"#
        );
        let none = OptionalAt { at: None };
        assert_eq!(
            serde_json::to_string(&none).expect("serialize none"),
            r#"{"at":"0001-01-01T00:00:00Z"}"#
        );

        let null: OptionalAt = serde_json::from_str(r#"{"at":null}"#).expect("null");
        assert_eq!(null.at, None);

        let year_one: OptionalAt =
            serde_json::from_str(r#"{"at":"0001-01-01T00:00:00Z"}"#).expect("year one");
        assert_eq!(year_one.at, None);

        let parsed: OptionalAt =
            serde_json::from_str(r#"{"at":"2024-01-02 03:04:05"}"#).expect("value");
        assert_eq!(
            parsed.at,
            Some(Utc.with_ymd_and_hms(2024, 1, 2, 3, 4, 5).unwrap())
        );

        serde_json::from_str::<OptionalAt>(r#"{"at":"bad"}"#).expect_err("bad timestamp rejected");
        serde_json::from_str::<OptionalAt>(r#"{"at":42}"#).expect_err("wrong type rejected");
    }

    #[test]
    fn parse_go_duration_accepts_every_unit() {
        assert_eq!(
            parse_go_duration("1ns").expect("ns"),
            Duration::from_secs_f64(1e-9)
        );
        assert_eq!(
            parse_go_duration("1us").expect("us"),
            Duration::from_secs_f64(1e-6)
        );
        assert_eq!(
            parse_go_duration("1µs").expect("micro s"),
            Duration::from_secs_f64(1e-6)
        );
        assert_eq!(
            parse_go_duration("1µ").expect("micro"),
            Duration::from_secs_f64(1e-6)
        );
        assert_eq!(
            parse_go_duration("1μs").expect("mu s"),
            Duration::from_secs_f64(1e-6)
        );
        assert_eq!(
            parse_go_duration("1μ").expect("mu"),
            Duration::from_secs_f64(1e-6)
        );
        assert_eq!(
            parse_go_duration("1ms").expect("ms"),
            Duration::from_secs_f64(1e-3)
        );
        assert_eq!(parse_go_duration("1s").expect("s"), Duration::from_secs(1));
        assert_eq!(parse_go_duration("1m").expect("m"), Duration::from_secs(60));
        assert_eq!(
            parse_go_duration("1h").expect("h"),
            Duration::from_secs(3600)
        );
        assert_eq!(
            parse_go_duration(" +1h2m3.5s ").expect("compound"),
            Duration::from_millis(3_723_500)
        );
    }

    #[test]
    fn parse_go_duration_rejects_malformed_values() {
        assert_eq!(parse_go_duration("").unwrap_err(), "empty duration");
        assert_eq!(parse_go_duration("   ").unwrap_err(), "empty duration");
        for raw in ["+", "abc", ".", "12x", "1s2", "-1s"] {
            let error = parse_go_duration(raw).expect_err("malformed duration accepted");
            assert_eq!(error, format!("invalid duration {raw:?}"));
        }
        let huge = "9".repeat(308);
        let overflow = format!("{huge}s{huge}s");
        let error = parse_go_duration(&overflow).expect_err("overflow rejected");
        assert!(error.starts_with("invalid duration"), "error was {error}");
    }
}
