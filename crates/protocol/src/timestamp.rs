//! Instants and calendar days as hinoko sends and stores them: always in UTC.

use std::{
    error::Error,
    fmt,
    ops::{Add, AddAssign, Sub, SubAssign},
    str::FromStr,
};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use time::{
    Duration, OffsetDateTime, UtcDateTime,
    format_description::{BorrowedFormatItem, well_known::Rfc3339},
};
use ts_rs::{Config, TS};

/// An instant, always in UTC.
///
/// It travels as RFC 3339 text in UTC with a `Z`, its fraction of a second in
/// 0, 3, 6 or 9 digits (`2026-12-14T09:30:00Z`, `2026-12-14T09:30:00.250Z`),
/// and is stored in a `TIMESTAMPTZ` column (with the `sqlx` feature). Text in
/// another offset is read and moved to UTC.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(UtcDateTime);

impl Timestamp {
    /// 1970-01-01T00:00:00Z.
    pub const UNIX_EPOCH: Self = Self(UtcDateTime::UNIX_EPOCH);

    pub fn now() -> Self {
        Self(UtcDateTime::now())
    }

    /// The instant `seconds` after the Unix epoch, if within years ±9999.
    pub fn from_unix_seconds(seconds: i64) -> Option<Self> {
        UtcDateTime::from_unix_timestamp(seconds).ok().map(Self)
    }

    /// The instant `seconds` and `nanos` (below a second) after the Unix
    /// epoch, if within years ±9999.
    pub fn from_unix(seconds: i64, nanos: u32) -> Option<Self> {
        let at = UtcDateTime::from_unix_timestamp(seconds).ok()?;
        at.replace_nanosecond(nanos).ok().map(Self)
    }

    /// Whole seconds since the Unix epoch, rounded down.
    pub const fn unix_seconds(self) -> i64 {
        self.0.unix_timestamp()
    }

    /// The nanoseconds past `unix_seconds`.
    pub const fn subsec_nanos(self) -> u32 {
        self.0.nanosecond()
    }

    /// The instant `duration` later (earlier if negative), if within years
    /// ±9999.
    pub fn checked_add(self, duration: Duration) -> Option<Self> {
        self.0.checked_add(duration).map(Self)
    }

    /// The calendar day, in UTC.
    pub const fn date(self) -> time::Date {
        self.0.date()
    }

    /// This instant rounded down to a whole number of `unit` since the Unix
    /// epoch: `Duration::SECOND` drops the fraction of a second,
    /// `Duration::MINUTE` the seconds. A `unit` that is not positive, or that
    /// rounds out of range, leaves it as it is.
    pub fn truncate(self, unit: Duration) -> Self {
        let unit = unit.whole_nanoseconds();
        if unit <= 0 {
            return self;
        }
        let nanos = self.0.unix_timestamp_nanos();
        UtcDateTime::from_unix_timestamp_nanos(nanos - nanos.rem_euclid(unit)).map_or(self, Self)
    }

    /// The instant written with a format description of
    /// `time::macros::format_description!`, in UTC.
    pub fn format(self, format: &[BorrowedFormatItem<'_>]) -> String {
        // A UTC date and time within years ±9999 has every component a
        // description can ask for: writing into a `String` cannot fail.
        self.0.format(format).unwrap_or_else(|_| self.to_string())
    }
}

impl Default for Timestamp {
    /// The Unix epoch.
    fn default() -> Self {
        Self::UNIX_EPOCH
    }
}

impl From<UtcDateTime> for Timestamp {
    fn from(at: UtcDateTime) -> Self {
        Self(at)
    }
}

impl From<Timestamp> for UtcDateTime {
    fn from(at: Timestamp) -> Self {
        at.0
    }
}

impl TryFrom<OffsetDateTime> for Timestamp {
    type Error = TimestampOutOfRange;

    /// The same instant in UTC, if it stays within years ±9999 there.
    fn try_from(at: OffsetDateTime) -> Result<Self, TimestampOutOfRange> {
        at.checked_to_utc().map(Self).ok_or(TimestampOutOfRange)
    }
}

impl From<Timestamp> for OffsetDateTime {
    fn from(at: Timestamp) -> Self {
        at.0.to_offset(time::UtcOffset::UTC)
    }
}

/// `+` and `-` with a duration of `time` (signed) or of `std` (unsigned). Like
/// `time`'s, they panic out of years ±9999.
macro_rules! shift_by {
    ($($duration:ty),*) => {$(
        impl Add<$duration> for Timestamp {
            type Output = Self;

            fn add(self, duration: $duration) -> Self {
                Self(self.0 + duration)
            }
        }

        impl AddAssign<$duration> for Timestamp {
            fn add_assign(&mut self, duration: $duration) {
                self.0 += duration;
            }
        }

        impl Sub<$duration> for Timestamp {
            type Output = Self;

            fn sub(self, duration: $duration) -> Self {
                Self(self.0 - duration)
            }
        }

        impl SubAssign<$duration> for Timestamp {
            fn sub_assign(&mut self, duration: $duration) {
                self.0 -= duration;
            }
        }
    )*};
}

shift_by!(Duration, std::time::Duration);

impl Sub for Timestamp {
    type Output = Duration;

    fn sub(self, earlier: Self) -> Duration {
        self.0 - earlier.0
    }
}

impl fmt::Display for Timestamp {
    /// RFC 3339 in UTC, the way the instant travels.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (year, month, day) = self.0.to_calendar_date();
        let (hour, minute, second, nanos) = self.0.as_hms_nano();
        // RFC 3339 has no room for other years: ISO 8601 then wants a sign.
        if (0..=9999).contains(&year) {
            write!(f, "{year:04}")?;
        } else {
            write!(f, "{year:+05}")?;
        }
        let month = u8::from(month);
        write!(f, "-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}")?;
        if nanos == 0 {
        } else if nanos % 1_000_000 == 0 {
            write!(f, ".{:03}", nanos / 1_000_000)?;
        } else if nanos % 1_000 == 0 {
            write!(f, ".{:06}", nanos / 1_000)?;
        } else {
            write!(f, ".{nanos:09}")?;
        }
        f.write_str("Z")
    }
}

impl fmt::Debug for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// An instant that falls outside years ±9999 once moved to UTC, such as
/// `9999-12-31T23:30:00-01:00`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimestampOutOfRange;

impl fmt::Display for TimestampOutOfRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the instant is out of range in UTC")
    }
}

impl Error for TimestampOutOfRange {}

/// Why text is not a [`Timestamp`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseTimestampError {
    /// The text is not an RFC 3339 date and time.
    Format(time::error::Parse),
    /// It is, but out of range once moved to UTC.
    OutOfRange(TimestampOutOfRange),
}

impl fmt::Display for ParseTimestampError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Format(err) => fmt::Display::fmt(err, f),
            Self::OutOfRange(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl Error for ParseTimestampError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Format(err) => Some(err),
            Self::OutOfRange(err) => Some(err),
        }
    }
}

impl FromStr for Timestamp {
    type Err = ParseTimestampError;

    /// RFC 3339 text in any offset, moved to UTC.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        // Not `UtcDateTime::parse`: it panics when the text's own year is in
        // range but the instant in UTC is not.
        let at = OffsetDateTime::parse(text, &Rfc3339).map_err(ParseTimestampError::Format)?;
        Self::try_from(at).map_err(ParseTimestampError::OutOfRange)
    }
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Rfc3339Visitor;

        impl de::Visitor<'_> for Rfc3339Visitor {
            type Value = Timestamp;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an RFC 3339 date and time")
            }

            fn visit_str<E: de::Error>(self, text: &str) -> Result<Timestamp, E> {
                text.parse().map_err(E::custom)
            }
        }

        deserializer.deserialize_str(Rfc3339Visitor)
    }
}

impl TS for Timestamp {
    type WithoutGenerics = Self;
    type OptionInnerType = Self;

    fn name(_: &Config) -> String {
        "string".to_owned()
    }

    fn inline(cfg: &Config) -> String {
        Self::name(cfg)
    }
}

#[cfg(feature = "sqlx")]
mod postgres {
    use sqlx::{
        Decode, Encode, Postgres, Type,
        encode::IsNull,
        error::BoxDynError,
        postgres::{PgArgumentBuffer, PgHasArrayType, PgTypeInfo, PgValueRef},
    };
    use time::OffsetDateTime;

    use super::Timestamp;

    impl Type<Postgres> for Timestamp {
        fn type_info() -> PgTypeInfo {
            <OffsetDateTime as Type<Postgres>>::type_info()
        }
    }

    impl PgHasArrayType for Timestamp {
        fn array_type_info() -> PgTypeInfo {
            <OffsetDateTime as PgHasArrayType>::array_type_info()
        }
    }

    impl Encode<'_, Postgres> for Timestamp {
        fn encode_by_ref(&self, buf: &mut PgArgumentBuffer) -> Result<IsNull, BoxDynError> {
            Encode::<Postgres>::encode(OffsetDateTime::from(*self), buf)
        }

        fn size_hint(&self) -> usize {
            Encode::<Postgres>::size_hint(&OffsetDateTime::from(*self))
        }
    }

    impl<'r> Decode<'r, Postgres> for Timestamp {
        fn decode(value: PgValueRef<'r>) -> Result<Self, BoxDynError> {
            Ok(Self::try_from(
                <OffsetDateTime as Decode<Postgres>>::decode(value)?,
            )?)
        }
    }
}

// `iso_date`: a calendar day as `YYYY-MM-DD` text, for serde's `with` (and
// `iso_date::option`), since `time::Date` has no such format of its own.
time::serde::format_description!(pub iso_date, Date, "[year]-[month]-[day]");

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> Timestamp {
        text.parse().unwrap()
    }

    #[test]
    fn travels_as_rfc3339_in_utc() {
        // chrono's format, byte for byte: the hub and agents of earlier
        // versions read and write the same text.
        for (nanos, text) in [
            (0, "2026-12-14T09:30:00Z"),
            (250_000_000, "2026-12-14T09:30:00.250Z"),
            (123_456_000, "2026-12-14T09:30:00.123456Z"),
            (123_456_789, "2026-12-14T09:30:00.123456789Z"),
        ] {
            let instant = Timestamp::from_unix(1_797_240_600, nanos).unwrap();
            assert_eq!(instant.to_string(), text);
            let json = serde_json::to_string(&instant).unwrap();
            assert_eq!(json, format!("\"{text}\""));
            assert_eq!(serde_json::from_str::<Timestamp>(&json).unwrap(), instant);
        }
        assert_eq!(Timestamp::UNIX_EPOCH.to_string(), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn reads_other_offsets_into_utc() {
        assert_eq!(at("2026-12-14T10:30:00+01:00"), at("2026-12-14T09:30:00Z"));
        assert_eq!(
            at("2026-12-14T09:30:00.5-00:30").to_string(),
            "2026-12-14T10:00:00.500Z"
        );
        assert!(matches!(
            "2026-12-14 09:30:00".parse::<Timestamp>(),
            Err(ParseTimestampError::Format(_))
        ));
        assert!(serde_json::from_str::<Timestamp>("1797240600").is_err());
        // Within year 9999 in its own offset, past it in UTC: refused, not a
        // panic (`git log` writes such dates from a commit's own offset).
        assert_eq!(
            "9999-12-31T23:30:00-01:00".parse::<Timestamp>(),
            Err(ParseTimestampError::OutOfRange(TimestampOutOfRange))
        );
        assert!(serde_json::from_str::<Timestamp>(r#""9999-12-31T23:30:00-01:00""#).is_err());
        assert_eq!(
            at("9999-12-31T22:30:00-01:00").to_string(),
            "9999-12-31T23:30:00Z"
        );
    }

    #[test]
    fn counts_and_rounds() {
        let start = at("2026-12-14T09:30:15.75Z");
        assert_eq!(
            start,
            Timestamp::from_unix(1_797_240_615, 750_000_000).unwrap()
        );
        assert_eq!(start.unix_seconds(), 1_797_240_615);
        assert_eq!(start.subsec_nanos(), 750_000_000);
        assert_eq!(Timestamp::from_unix(0, 1_000_000_000), None);
        assert_eq!(
            start.checked_add(Duration::minutes(30)),
            Some(at("2026-12-14T10:00:15.75Z"))
        );
        let last = at("9999-12-31T23:59:59.999999999Z");
        assert_eq!(last.checked_add(Duration::NANOSECOND), None);
        assert_eq!(
            last.checked_add(-Duration::NANOSECOND),
            Some(at("9999-12-31T23:59:59.999999998Z"))
        );
        assert_eq!(start + Duration::minutes(30), at("2026-12-14T10:00:15.75Z"));
        assert_eq!(
            start - std::time::Duration::from_millis(750),
            at("2026-12-14T09:30:15Z")
        );
        assert_eq!(
            at("2026-12-14T10:00:00Z") - start,
            Duration::new(1_784, 250_000_000)
        );
        assert_eq!(start.truncate(Duration::SECOND), at("2026-12-14T09:30:15Z"));
        assert_eq!(start.truncate(Duration::MINUTE), at("2026-12-14T09:30:00Z"));
        assert_eq!(start.truncate(Duration::ZERO), start);
        assert_eq!(
            start.format(time::macros::format_description!(
                "[year][month][day]-[hour][minute]"
            )),
            "20261214-0930"
        );
        assert_eq!(start.date().to_string(), "2026-12-14");
    }

    #[test]
    fn is_a_string_in_typescript() {
        assert_eq!(Timestamp::inline(&Config::default()), "string");
        assert_eq!(
            Option::<Timestamp>::inline(&Config::default()),
            "string | null"
        );
    }

    #[test]
    fn writes_days_in_iso_8601() {
        #[derive(Debug, PartialEq, Serialize, Deserialize)]
        struct Day {
            #[serde(with = "iso_date")]
            on: time::Date,
            #[serde(default, with = "iso_date::option")]
            until: Option<time::Date>,
        }
        let day = Day {
            on: time::macros::date!(2026 - 12 - 14),
            until: None,
        };
        let json = serde_json::to_string(&day).unwrap();
        assert_eq!(json, r#"{"on":"2026-12-14","until":null}"#);
        assert_eq!(serde_json::from_str::<Day>(&json).unwrap(), day);
        assert_eq!(
            serde_json::from_str::<Day>(r#"{"on":"2026-12-14"}"#).unwrap(),
            day
        );
    }
}
