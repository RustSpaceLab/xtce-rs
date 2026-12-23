//! CCSDS / XTCE epoch parsing and Gregorian calendar UTC ISO-8601 formatting.
//!
//! Pure-Rust, zero-dependency calendar arithmetic using Howard Hinnant's
//! `days_from_civil` and `civil_from_days` algorithms. All negative pre-1970
//! timestamps are handled with Euclidean division (`div_euclid` / `rem_euclid`)
//! so sub-second remainders and time-of-day components are always non-negative.

/// Unix timestamp (seconds) for the CCSDS TAI epoch (`1958-01-01T00:00:00Z`).
pub const EPOCH_TAI_UNIX_SECONDS: i64 = -378_691_200;

/// Unix timestamp (seconds) for the POSIX/Unix epoch (`1970-01-01T00:00:00Z`).
pub const EPOCH_UNIX_SECONDS: i64 = 0;

/// Unix timestamp (seconds) for the GPS epoch (`1980-01-06T00:00:00Z`).
pub const EPOCH_GPS_UNIX_SECONDS: i64 = 315_964_800;

/// Unix timestamp (seconds) for the civil J2000 epoch (`2000-01-01T12:00:00Z`).
///
/// Note that astronomical J2000.0 is defined on the Terrestrial Time (TT) scale as
/// `2000-01-01T12:00:00 TT`, which corresponds to `2000-01-01T11:58:55.816Z`
/// (`946_727_935.816` Unix seconds, 64.184 s earlier due to `TAI - UTC = 32 s` plus
/// `TT - TAI = 32.184 s`). Because [`parse_epoch_unix_seconds`] returns whole Unix
/// seconds, the named `"J2000"` epoch resolves to `2000-01-01T12:00:00Z` (`946_728_000`).
/// Missions requiring the TT-adjusted UTC instant may pass `"2000-01-01T11:58:55.816Z"`
/// explicitly or apply the `-64.184` s offset in XTCE calibration.
pub const EPOCH_J2000_UNIX_SECONDS: i64 = 946_728_000;

/// Seconds per Gregorian civil day (excluding leap seconds).
const SECONDS_PER_DAY: i64 = 86_400;

/// Milliseconds per second.
const MILLIS_PER_SECOND: i64 = 1_000;

/// Earliest representable instant: `0000-01-01T00:00:00.000Z` in Unix milliseconds.
const MIN_UNIX_MILLIS: i64 = -62_167_219_200_000;

/// Latest representable instant: `9999-12-31T23:59:59.999Z` in Unix milliseconds.
const MAX_UNIX_MILLIS: i64 = 253_402_300_799_999;

/// Parses an XTCE `<Epoch>` identifier or ISO-8601 date/time string into whole Unix seconds.
///
/// Supported inputs (leading/trailing ASCII whitespace is trimmed):
///
/// * Named epochs (ASCII case-insensitive):
///   * `"UNIX"` -> `0` (`1970-01-01T00:00:00Z`)
///   * `"TAI"` -> `-378_691_200` (`1958-01-01T00:00:00Z`)
///   * `"GPS"` -> `315_964_800` (`1980-01-06T00:00:00Z`)
///   * `"J2000"` -> `946_728_000` (`2000-01-01T12:00:00Z`; see [`EPOCH_J2000_UNIX_SECONDS`])
/// * ISO-8601 civil timestamps (UTC):
///   * `"YYYY-MM-DD"` (midnight UTC)
///   * `"YYYY-MM-DDTHH:MM:SS"` and `"YYYY-MM-DDTHH:MM:SSZ"`
///   * `"YYYY-MM-DD HH:MM:SS"` and `"YYYY-MM-DD HH:MM:SSZ"`
///   * Optional fractional seconds (e.g. `"2000-01-01T11:58:55.816Z"`), truncated to whole
///     seconds after validating that all fractional digits are ASCII digits.
///
/// Returns `None` for unrecognized names, malformed syntax, or invalid calendar dates
/// (such as February 29 on a non-leap year).
#[must_use]
pub fn parse_epoch_unix_seconds(epoch: &str) -> Option<i64> {
    let trimmed = epoch.trim();
    if trimmed.eq_ignore_ascii_case("UNIX") {
        return Some(EPOCH_UNIX_SECONDS);
    }
    if trimmed.eq_ignore_ascii_case("TAI") {
        return Some(EPOCH_TAI_UNIX_SECONDS);
    }
    if trimmed.eq_ignore_ascii_case("GPS") {
        return Some(EPOCH_GPS_UNIX_SECONDS);
    }
    if trimmed.eq_ignore_ascii_case("J2000") {
        return Some(EPOCH_J2000_UNIX_SECONDS);
    }
    parse_iso8601_unix_seconds(trimmed)
}

/// Formats a finite Unix timestamp (seconds since `1970-01-01T00:00:00Z`) as
/// `"YYYY-MM-DDTHH:MM:SS.mmmZ"`.
///
/// Rounds to the nearest millisecond before splitting into whole seconds and milliseconds so
/// boundary values such as `0.9999` carry cleanly into the next second without producing
/// `".1000Z"`. Negative timestamps before 1970 are supported across years `0000..=9999`.
///
/// Returns `None` if `unix_seconds` is non-finite (`NaN`, `±INFINITY`) or outside the
/// four-digit ISO-8601 range `0000-01-01T00:00:00.000Z..=9999-12-31T23:59:59.999Z`.
#[must_use]
pub fn format_utc_iso8601(unix_seconds: f64) -> Option<String> {
    let total_millis = unix_seconds_to_millis(unix_seconds)?;
    let mut out = String::with_capacity(24);
    write_utc_from_millis(&mut out, total_millis)?;
    Some(out)
}

/// Converts an XTCE `AbsoluteTime` reading (`epoch` + `calibrated_seconds`) into an
/// ISO-8601 UTC string (`"YYYY-MM-DDTHH:MM:SS.mmmZ"`).
///
/// Returns `None` if `epoch` cannot be parsed, `calibrated_seconds` is non-finite, or the
/// resulting timestamp falls outside `0000-01-01T00:00:00.000Z..=9999-12-31T23:59:59.999Z`.
#[must_use]
pub fn absolute_time_to_utc(epoch: &str, calibrated_seconds: f64) -> Option<String> {
    let total_millis = absolute_time_to_millis(epoch, calibrated_seconds)?;
    let mut out = String::with_capacity(24);
    write_utc_from_millis(&mut out, total_millis)?;
    Some(out)
}

/// Writes an XTCE `AbsoluteTime` reading (`epoch` + `calibrated_seconds`) as ISO-8601 UTC
/// directly into `out` without intermediate heap allocation.
///
/// Validates both `epoch` and `calibrated_seconds` before writing anything to `out`.
/// Returns `true` when formatted successfully, or `false` (leaving `out` unchanged) if the
/// epoch is unrecognized, `calibrated_seconds` is non-finite, or the instant is out of range.
pub fn write_absolute_time_utc<W: core::fmt::Write>(
    out: &mut W,
    epoch: &str,
    calibrated_seconds: f64,
) -> bool {
    let Some(total_millis) = absolute_time_to_millis(epoch, calibrated_seconds) else {
        return false;
    };
    write_utc_from_millis(out, total_millis).is_some()
}

/// Converts a finite Unix timestamp in seconds into integer Unix milliseconds within the
/// representable ISO-8601 range.
fn unix_seconds_to_millis(unix_seconds: f64) -> Option<i64> {
    if !unix_seconds.is_finite() {
        return None;
    }
    let scaled = (unix_seconds * 1_000.0).round();
    if !scaled.is_finite() || scaled < MIN_UNIX_MILLIS as f64 || scaled > MAX_UNIX_MILLIS as f64 {
        return None;
    }
    let total_millis = scaled as i64;
    if !(MIN_UNIX_MILLIS..=MAX_UNIX_MILLIS).contains(&total_millis) {
        return None;
    }
    Some(total_millis)
}

/// Computes Unix milliseconds for `epoch` plus `calibrated_seconds` without adding large
/// epoch values in floating-point arithmetic.
fn absolute_time_to_millis(epoch: &str, calibrated_seconds: f64) -> Option<i64> {
    // Guard against f64-to-i64 saturation; +/- 1e15 ms (~31,700 years) easily covers any
    // delta that can land inside [MIN_UNIX_MILLIS, MAX_UNIX_MILLIS].
    const MAX_DELTA_MILLIS_F: f64 = 1_000_000_000_000_000.0;

    if !calibrated_seconds.is_finite() {
        return None;
    }
    let epoch_unix = parse_epoch_unix_seconds(epoch)?;
    let epoch_millis = epoch_unix.checked_mul(MILLIS_PER_SECOND)?;

    let delta_f = (calibrated_seconds * 1_000.0).round();
    if !delta_f.is_finite() || !(-MAX_DELTA_MILLIS_F..=MAX_DELTA_MILLIS_F).contains(&delta_f) {
        return None;
    }
    let delta_millis = delta_f as i64;
    let total_millis = epoch_millis.checked_add(delta_millis)?;
    if !(MIN_UNIX_MILLIS..=MAX_UNIX_MILLIS).contains(&total_millis) {
        return None;
    }
    Some(total_millis)
}

/// Formats a validated Unix millisecond count into `"YYYY-MM-DDTHH:MM:SS.mmmZ"`.
fn write_utc_from_millis<W: core::fmt::Write>(out: &mut W, total_millis: i64) -> Option<()> {
    let total_seconds = total_millis.div_euclid(MILLIS_PER_SECOND);
    let millis = total_millis.rem_euclid(MILLIS_PER_SECOND);
    let days = total_seconds.div_euclid(SECONDS_PER_DAY);
    let secs_of_day = total_seconds.rem_euclid(SECONDS_PER_DAY);

    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);

    write!(
        out,
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z"
    )
    .ok()
}

/// Parses an ISO-8601 date (`YYYY-MM-DD`) or UTC timestamp (`YYYY-MM-DD[T| ]HH:MM:SS[.frac][Z]`).
fn parse_iso8601_unix_seconds(input: &str) -> Option<i64> {
    let bytes = input.as_bytes();
    if bytes.len() < 10 {
        return None;
    }
    if *bytes.get(4)? != b'-' || *bytes.get(7)? != b'-' {
        return None;
    }

    let year = parse_digits_u32(bytes.get(0..4)?)?;
    let month = parse_digits_u32(bytes.get(5..7)?)?;
    let day = parse_digits_u32(bytes.get(8..10)?)?;

    if !(1..=12).contains(&month) {
        return None;
    }
    let max_day = days_in_month(i64::from(year), month);
    if day == 0 || day > max_day {
        return None;
    }

    let (hour, minute, second) = if bytes.len() == 10 {
        (0u32, 0u32, 0u32)
    } else {
        let sep = *bytes.get(10)?;
        if sep != b'T' && sep != b't' && sep != b' ' {
            return None;
        }
        let time_bytes = bytes.get(11..)?;
        if time_bytes.len() < 8 || *time_bytes.get(2)? != b':' || *time_bytes.get(5)? != b':' {
            return None;
        }
        let hour = parse_digits_u32(time_bytes.get(0..2)?)?;
        let minute = parse_digits_u32(time_bytes.get(3..5)?)?;
        let second = parse_digits_u32(time_bytes.get(6..8)?)?;
        if hour > 23 || minute > 59 || second > 59 {
            return None;
        }

        let mut rest = time_bytes.get(8..)?;
        if let Some(after_dot) = rest.strip_prefix(b".") {
            let frac_len = after_dot.iter().take_while(|b| b.is_ascii_digit()).count();
            if frac_len == 0 {
                return None;
            }
            rest = after_dot.get(frac_len..)?;
        }
        if !rest.is_empty() && rest != b"Z" && rest != b"z" {
            return None;
        }

        (hour, minute, second)
    };

    let days = days_from_civil(i64::from(year), month, day);
    let secs_of_day = i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second);
    days.checked_mul(SECONDS_PER_DAY)?.checked_add(secs_of_day)
}

fn parse_digits_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let mut acc = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(acc)
}

const fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

const fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's `days_from_civil`: returns signed days since `1970-01-01`.
const fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400; // [0, 399]
    let m = month as i64;
    let d = day as i64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + doe - 719_468
}

/// Howard Hinnant's `civil_from_days`: converts signed days since `1970-01-01` to `(year, month, day)`.
const fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::{
        EPOCH_GPS_UNIX_SECONDS, EPOCH_J2000_UNIX_SECONDS, EPOCH_TAI_UNIX_SECONDS,
        EPOCH_UNIX_SECONDS, absolute_time_to_utc, format_utc_iso8601, parse_epoch_unix_seconds,
        write_absolute_time_utc,
    };

    #[test]
    fn parses_named_space_epochs() {
        assert_eq!(parse_epoch_unix_seconds("UNIX"), Some(EPOCH_UNIX_SECONDS));
        assert_eq!(parse_epoch_unix_seconds("unix"), Some(0));
        assert_eq!(
            parse_epoch_unix_seconds("TAI"),
            Some(EPOCH_TAI_UNIX_SECONDS)
        );
        assert_eq!(parse_epoch_unix_seconds("TAI"), Some(-378_691_200));
        assert_eq!(
            parse_epoch_unix_seconds("GPS"),
            Some(EPOCH_GPS_UNIX_SECONDS)
        );
        assert_eq!(parse_epoch_unix_seconds("GPS"), Some(315_964_800));
        assert_eq!(
            parse_epoch_unix_seconds("J2000"),
            Some(EPOCH_J2000_UNIX_SECONDS)
        );
        assert_eq!(parse_epoch_unix_seconds("  j2000 \n"), Some(946_728_000));
    }

    #[test]
    fn parses_iso8601_epochs_and_leap_days() {
        assert_eq!(parse_epoch_unix_seconds("1970-01-01"), Some(0));
        assert_eq!(parse_epoch_unix_seconds("1958-01-01"), Some(-378_691_200));
        assert_eq!(
            parse_epoch_unix_seconds("1980-01-06T00:00:00Z"),
            Some(315_964_800)
        );
        assert_eq!(
            parse_epoch_unix_seconds("2000-01-01T12:00:00"),
            Some(946_728_000)
        );
        assert_eq!(
            parse_epoch_unix_seconds("2000-01-01 12:00:00"),
            Some(946_728_000)
        );
        assert_eq!(
            parse_epoch_unix_seconds("2000-01-01T11:58:55.816Z"),
            Some(946_727_935)
        );
        // Leap year 2024-02-29T12:34:56Z
        let leap = parse_epoch_unix_seconds("2024-02-29T12:34:56Z").unwrap();
        assert_eq!(
            format_utc_iso8601(leap as f64 + 0.5).as_deref(),
            Some("2024-02-29T12:34:56.500Z")
        );
        // Leap century 2000-02-29 is valid; non-leap century 1900-02-29 and 2023-02-29 are not.
        assert!(parse_epoch_unix_seconds("2000-02-29").is_some());
        assert_eq!(parse_epoch_unix_seconds("1900-02-29"), None);
        assert_eq!(parse_epoch_unix_seconds("2023-02-29"), None);
    }

    #[test]
    fn rejects_malformed_epochs() {
        for bad in [
            "",
            "UNKNOWN",
            "2024-00-01",
            "2024-13-01",
            "2024-04-31",
            "2024-01-01T24:00:00Z",
            "2024-01-01T00:60:00Z",
            "2024-01-01T00:00:60Z",
            "2024-01-01X00:00:00Z",
            "2024-01-01T00:00:00.Z",
            "2024-01-01T00:00:00+02:00",
        ] {
            assert_eq!(
                parse_epoch_unix_seconds(bad),
                None,
                "expected None for {bad:?}"
            );
        }
    }

    #[test]
    fn formats_positive_negative_and_carry_timestamps() {
        assert_eq!(
            format_utc_iso8601(0.0).as_deref(),
            Some("1970-01-01T00:00:00.000Z")
        );
        assert_eq!(
            format_utc_iso8601(-378_691_200.0).as_deref(),
            Some("1958-01-01T00:00:00.000Z")
        );
        // Sub-second negative timestamp right before Unix epoch.
        assert_eq!(
            format_utc_iso8601(-0.25).as_deref(),
            Some("1969-12-31T23:59:59.750Z")
        );
        // Rounding carry from .9999 must roll into the next second rather than ".1000Z".
        assert_eq!(
            format_utc_iso8601(0.9999).as_deref(),
            Some("1970-01-01T00:00:01.000Z")
        );
        // Leap day 2024-02-29T12:34:56.500Z = 1_709_210_096.5 Unix seconds.
        assert_eq!(
            format_utc_iso8601(1_709_210_096.5).as_deref(),
            Some("2024-02-29T12:34:56.500Z")
        );
    }

    #[test]
    fn rejects_non_finite_and_out_of_range_timestamps() {
        assert_eq!(format_utc_iso8601(f64::NAN), None);
        assert_eq!(format_utc_iso8601(f64::INFINITY), None);
        assert_eq!(format_utc_iso8601(f64::NEG_INFINITY), None);
        assert_eq!(format_utc_iso8601(1e20), None);
        assert_eq!(format_utc_iso8601(-1e20), None);

        assert_eq!(absolute_time_to_utc("UNIX", f64::NAN), None);
        assert_eq!(absolute_time_to_utc("TAI", f64::INFINITY), None);
        assert_eq!(absolute_time_to_utc("NO_SUCH_EPOCH", 10.0), None);
    }

    #[test]
    fn converts_absolute_time_from_space_epochs() {
        assert_eq!(
            absolute_time_to_utc("TAI", 378_691_200.0).as_deref(),
            Some("1970-01-01T00:00:00.000Z")
        );
        assert_eq!(
            absolute_time_to_utc("GPS", 0.125).as_deref(),
            Some("1980-01-06T00:00:00.125Z")
        );
        assert_eq!(
            absolute_time_to_utc("J2000", 3_600.0).as_deref(),
            Some("2000-01-01T13:00:00.000Z")
        );
        assert_eq!(
            absolute_time_to_utc("2024-02-29", 12.0 * 3600.0 + 34.0 * 60.0 + 56.5).as_deref(),
            Some("2024-02-29T12:34:56.500Z")
        );

        let mut buf = String::new();
        assert!(write_absolute_time_utc(&mut buf, "UNIX", 1_709_210_096.5));
        assert_eq!(buf, "2024-02-29T12:34:56.500Z");

        // Invalid input leaves the output buffer untouched.
        let before_len = buf.len();
        assert!(!write_absolute_time_utc(&mut buf, "INVALID", 42.0));
        assert!(!write_absolute_time_utc(&mut buf, "UNIX", f64::NAN));
        assert_eq!(buf.len(), before_len);
    }
}
