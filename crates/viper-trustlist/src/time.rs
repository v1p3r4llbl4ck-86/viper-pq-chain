// SPDX-License-Identifier: Apache-2.0
//! Times: `xs:dateTime` as the trusted lists write it, ASN.1
//! `GeneralizedTime`, and back to text. Unix seconds, UTC.

/// Days from 1970-01-01 to the given civil date (proleptic Gregorian).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn number(text: &str) -> Option<i64> {
    (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

/// Years 0000 to 9999: what both `xs:dateTime` as the lists write it and
/// `GeneralizedTime` hold. The bound also keeps the arithmetic below far from
/// `i64` overflow, whatever digits a list carries.
fn seconds(year: i64, month: i64, day: i64, hour: i64, minute: i64, second: i64) -> Option<i64> {
    let in_range = (0..=9999).contains(&year)
        && (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && (0..=24).contains(&hour)
        && (0..=59).contains(&minute)
        && (0..=60).contains(&second);
    in_range
        .then(|| days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// `2016-06-30T22:00:00Z`, with optional fraction and `Z` or `±hh:mm`. A time
/// without a zone is read as UTC (the lists always write `Z`).
pub fn parse_xs_datetime(text: &str) -> Option<i64> {
    let text = text.trim();
    let (date, rest) = text.split_once('T')?;
    let mut date_parts = date.split('-');
    let year = number(date_parts.next()?)?;
    let month = number(date_parts.next()?)?;
    let day = number(date_parts.next()?)?;
    if date_parts.next().is_some() {
        return None;
    }
    let (clock, offset) = if let Some(clock) = rest.strip_suffix('Z') {
        (clock, 0)
    } else if let Some(at) = rest.rfind(['+', '-']) {
        let (clock, zone) = rest.split_at(at);
        let (hours, minutes) = zone.get(1..)?.split_once(':')?;
        let (hours, minutes) = (number(hours)?, number(minutes)?);
        // A zone is at most 14 hours from UTC (XML Schema, `xs:dateTime`).
        if hours > 14 || minutes > 59 {
            return None;
        }
        let magnitude = hours * 3_600 + minutes * 60;
        (
            clock,
            if zone.starts_with('-') {
                -magnitude
            } else {
                magnitude
            },
        )
    } else {
        (rest, 0)
    };
    let clock = clock.split_once('.').map_or(clock, |(whole, _)| whole);
    let mut clock_parts = clock.split(':');
    let hour = number(clock_parts.next()?)?;
    let minute = number(clock_parts.next()?)?;
    let second = number(clock_parts.next()?)?;
    if clock_parts.next().is_some() {
        return None;
    }
    Some(seconds(year, month, day, hour, minute, second)? - offset)
}

/// ASN.1 `GeneralizedTime` content: `YYYYMMDDHHMMSS[.f]Z`.
pub fn parse_generalized_time(content: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(content).ok()?.strip_suffix('Z')?;
    let text = text.split_once('.').map_or(text, |(whole, _)| whole);
    if text.len() != 14 {
        return None;
    }
    seconds(
        number(text.get(0..4)?)?,
        number(text.get(4..6)?)?,
        number(text.get(6..8)?)?,
        number(text.get(8..10)?)?,
        number(text.get(10..12)?)?,
        number(text.get(12..14)?)?,
    )
}

/// `YYYY-MM-DDThh:mm:ssZ`.
pub fn format_unix(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let rem = unix.rem_euclid(86_400);
    // Civil date from days (the inverse of `days_from_civil`).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn known_instants() {
        assert_eq!(parse_xs_datetime("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_xs_datetime("2016-06-30T22:00:00Z"),
            Some(1_467_324_000)
        );
        assert_eq!(
            parse_xs_datetime("2016-07-01T00:00:00+02:00"),
            Some(1_467_324_000)
        );
        assert_eq!(
            parse_xs_datetime("2016-06-30T17:00:00.123-05:00"),
            Some(1_467_324_000)
        );
        assert_eq!(
            parse_xs_datetime(" 2026-12-01T15:50:51Z\n"),
            Some(1_796_140_251)
        );
        assert_eq!(parse_xs_datetime("2000-02-29T12:00:00"), Some(951_825_600));
        assert_eq!(
            parse_generalized_time(b"20160630220000Z"),
            Some(1_467_324_000)
        );
        assert_eq!(
            parse_generalized_time(b"20160630220000.5Z"),
            Some(1_467_324_000)
        );
    }

    #[test]
    fn what_is_not_a_time() {
        for bad in [
            "",
            "2016-06-30",
            "2016-13-01T00:00:00Z",
            "x-06-30T22:00:00Z",
            "2016-06-30T22:00Z",
        ] {
            assert_eq!(parse_xs_datetime(bad), None, "{bad}");
        }
        assert_eq!(parse_generalized_time(b"20160630220000"), None);
        assert_eq!(parse_generalized_time(b"201606302200Z"), None);
    }

    /// Found with the fuzz target `fuzz_trustlist_verify`: a year or a zone
    /// of many digits overflowed `i64` and, with the overflow checks of the
    /// release profile, panicked the reader of a list.
    #[test]
    fn many_digits_are_not_a_time_and_do_not_overflow() {
        for bad in [
            "9999999999999999-11-20T08:00:00Z",
            "9223372036854775807-01-01T00:00:00Z",
            "10000-01-01T00:00:00Z",
            "2026-11-20T08:00:00+9999999999999999:00",
            "2026-11-20T08:00:00-00:9999999999999999",
            "2026-11-20T08:00:00+15:00",
            "2026-11-20T08:00:00+01:60",
        ] {
            assert_eq!(parse_xs_datetime(bad), None, "{bad}");
        }
        assert_eq!(
            parse_xs_datetime("9999-12-31T23:59:59-14:00"),
            Some(253_402_351_199)
        );
        assert_eq!(
            parse_xs_datetime("0000-01-01T00:00:00+14:00"),
            Some(-62_167_269_600)
        );
    }

    #[test]
    fn formatting_is_the_inverse_of_parsing() {
        for unix in [
            0,
            951_825_600,
            1_467_324_000,
            1_796_140_251,
            4_102_444_799,
            -86_400,
        ] {
            let text = format_unix(unix);
            assert_eq!(parse_xs_datetime(&text), Some(unix), "{text}");
        }
        assert_eq!(format_unix(1_467_324_000), "2016-06-30T22:00:00Z");
    }
}
