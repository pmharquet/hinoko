//! When a server's disk is full, at the trend of its last days of samples:
//! the least-squares line through its disk use over time ([`trend`]), carried
//! on from what the disk holds now ([`disk`]).

use chrono::{DateTime, TimeDelta, Utc};
use hinoko_protocol::DiskForecast;

/// How far back the trend looks.
pub const LOOK_BACK: TimeDelta = TimeDelta::days(7);
/// Least time between the first and last samples to draw a trend from.
const LEAST_SPAN: TimeDelta = TimeDelta::hours(24);
/// Furthest a forecast looks ahead: a disk full later than that is steady.
const HORIZON: TimeDelta = TimeDelta::days(10 * 365);

/// Which way a disk's use goes.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Trend {
    /// The samples span less than `LEAST_SPAN`.
    TooEarly,
    /// Bytes a second, growing when positive.
    Rate(f64),
}

/// The trend of `points`, a disk's use in bytes over time, oldest first.
#[allow(clippy::cast_precision_loss)]
pub fn trend(points: &[(DateTime<Utc>, f64)]) -> Trend {
    let (Some(first), Some(last)) = (points.first(), points.last()) else {
        return Trend::TooEarly;
    };
    if last.0 - first.0 < LEAST_SPAN {
        return Trend::TooEarly;
    }
    let xs: Vec<f64> = points
        .iter()
        .map(|(at, _)| (*at - first.0).num_milliseconds() as f64 / 1_000.0)
        .collect();
    let n = points.len() as f64;
    let mean_x = xs.iter().sum::<f64>() / n;
    let mean_y = points.iter().map(|(_, y)| y).sum::<f64>() / n;
    let (mut sxx, mut sxy) = (0.0, 0.0);
    for (x, (_, y)) in xs.iter().zip(points) {
        sxx += (x - mean_x) * (x - mean_x);
        sxy += (x - mean_x) * (y - mean_y);
    }
    // The span is at least a day, so the times differ.
    Trend::Rate(sxy / sxx)
}

/// When a disk of `total` bytes holding `used` now is full, at `trend`.
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
pub fn disk(trend: Trend, used: u64, total: u64, now: DateTime<Utc>) -> DiskForecast {
    let per_second = match trend {
        Trend::TooEarly => return DiskForecast::TooEarly,
        Trend::Rate(rate) if rate > 0.0 => rate,
        Trend::Rate(_) => return DiskForecast::Steady,
    };
    let seconds = total.saturating_sub(used) as f64 / per_second;
    if seconds > HORIZON.num_seconds() as f64 {
        return DiskForecast::Steady;
    }
    DiskForecast::Filling {
        full_at: now + TimeDelta::seconds(seconds.ceil() as i64),
        per_day: (per_second * 86_400.0).round() as u64,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GB: f64 = 1e9;

    fn at(hours: i64) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-07T00:00:00Z")
            .unwrap()
            .to_utc()
            + TimeDelta::hours(hours)
    }

    /// Hourly points over `hours`, from `start` bytes, growing by `per_hour`.
    fn hourly(hours: i64, start: f64, per_hour: f64) -> Vec<(DateTime<Utc>, f64)> {
        (0..=hours)
            .map(|h| (at(h), start + per_hour * h as f64))
            .collect()
    }

    #[test]
    fn a_disk_filling_steadily_is_full_when_the_line_says() {
        // 1 GB a day, 5 GB left: full in 5 days.
        let points = hourly(72, 40.0 * GB, GB / 24.0);
        let Trend::Rate(rate) = trend(&points) else {
            panic!("three days are enough");
        };
        assert!((rate * 86_400.0 - GB).abs() < 1_000.0, "{rate}");
        let now = at(72);
        let forecast = disk(trend(&points), 45_000_000_000, 50_000_000_000, now);
        let DiskForecast::Filling { full_at, per_day } = forecast else {
            panic!("filling: {forecast:?}");
        };
        assert_eq!(per_day, 1_000_000_000);
        assert!((full_at - (now + TimeDelta::days(5))).num_seconds().abs() <= 1);
    }

    #[test]
    fn the_trend_looks_through_the_noise() {
        // Logs written then rotated every 6 hours, on top of 2 GB a day.
        let points: Vec<_> = hourly(7 * 24, 10.0 * GB, 2.0 * GB / 24.0)
            .into_iter()
            .enumerate()
            .map(|(i, (t, y))| (t, y + (i % 6) as f64 * 0.3 * GB))
            .collect();
        let Trend::Rate(rate) = trend(&points) else {
            panic!("a week is enough");
        };
        let per_day = rate * 86_400.0;
        assert!((per_day - 2.0 * GB).abs() < 0.05 * GB, "{per_day}");
    }

    #[test]
    fn less_than_a_day_of_samples_is_too_early() {
        assert_eq!(trend(&[]), Trend::TooEarly);
        assert_eq!(trend(&hourly(0, GB, GB)), Trend::TooEarly);
        assert_eq!(trend(&hourly(23, GB, GB)), Trend::TooEarly);
        assert_eq!(disk(Trend::TooEarly, 1, 2, at(0)), DiskForecast::TooEarly);
        assert!(matches!(trend(&hourly(24, GB, GB)), Trend::Rate(_)));
    }

    #[test]
    fn a_disk_flat_or_emptying_is_steady() {
        let flat = trend(&hourly(48, 10.0 * GB, 0.0));
        assert_eq!(disk(flat, 10, 100, at(48)), DiskForecast::Steady);
        let emptying = trend(&hourly(48, 10.0 * GB, -GB));
        assert_eq!(disk(emptying, 10, 100, at(48)), DiskForecast::Steady);
        // A few bytes a day: full in centuries.
        let crawling = trend(&hourly(48, 10.0 * GB, 1.0));
        assert_eq!(
            disk(crawling, 10_000_000_000, 500_000_000_000, at(48)),
            DiskForecast::Steady
        );
    }

    #[test]
    fn a_full_disk_is_full_now() {
        let now = at(48);
        let forecast = disk(Trend::Rate(1_000.0), 100, 100, now);
        assert_eq!(
            forecast,
            DiskForecast::Filling {
                full_at: now,
                per_day: 86_400_000
            }
        );
    }
}
