//! When the bans of the hub end, for the firewall (`firewall`) and the
//! reverse proxy (`proxy`).
//!
//! The hub's clock and the server's may be far apart, and the server's may
//! jump while a ban runs. So the end of a ban is kept on a clock of the
//! agent's own, [`now`], which only counts the time that passes: [`received`]
//! moves the ends there from the time the hub says each ban has left. A list
//! sent again gives the same ends. Nothing may compare those ends with
//! `Timestamp::now()`.

use std::{sync::LazyLock, time::Instant};

use hinoko_protocol::{BannedAddress, MAX_BAN_MINUTES, Timestamp};

/// The server's time when this was first read, and what counts from there.
static STARTED: LazyLock<(Timestamp, Instant)> =
    LazyLock::new(|| (Timestamp::now(), Instant::now()));
/// Longest a ban lasts, whatever the hub or the clocks say.
const LONGEST: time::Duration = time::Duration::minutes(MAX_BAN_MINUTES as i64);

/// Now, on the clock that ends bans: no change of the server's moves it.
pub fn now() -> Timestamp {
    let (at, since) = *STARTED;
    at + since.elapsed()
}

/// `bans` just came from the hub: each one's `until` becomes its end on the
/// clock of [`now`].
pub fn received(bans: &mut [BannedAddress]) {
    end_on(bans, now(), Timestamp::now());
}

/// `received` at `now`, while the server's clock says `server`. An older hub
/// doesn't say how long a ban still lasts: its end is then read on the
/// server's clock, once.
fn end_on(bans: &mut [BannedAddress], now: Timestamp, server: Timestamp) {
    for ban in bans {
        let left = match ban.left_ms.take() {
            Some(ms) => time::Duration::milliseconds(i64::try_from(ms).unwrap_or(i64::MAX)),
            None => ban.until - server,
        };
        ban.until = now + left.clamp(time::Duration::ZERO, LONGEST);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::ruleset;

    const HOUR: time::Duration = time::Duration::HOUR;

    fn at(text: &str) -> Timestamp {
        text.parse().unwrap()
    }

    /// An hour's ban, 45 minutes before its end on the hub's clock, which
    /// says `hub`.
    fn ban(hub: Timestamp) -> BannedAddress {
        BannedAddress {
            address: "203.0.113.7".into(),
            until: hub + time::Duration::minutes(45),
            left_ms: Some(45 * 60 * 1_000),
        }
    }

    #[test]
    fn a_ban_lasts_as_long_whatever_the_clock_of_the_server() {
        let hub = at("2026-12-14T10:00:00Z");
        // On time, behind and ahead of the hub's clock, by more than the ban too.
        for ahead in [0, -15, 15, -600, 600].map(time::Duration::minutes) {
            let server = hub + ahead;
            // The agent started a day ago; its clock was set since.
            for now in [server, server - 24 * HOUR, server + 24 * HOUR] {
                let mut bans = [ban(hub)];
                end_on(&mut bans, now, server);
                assert_eq!(bans[0].until, now + time::Duration::minutes(45), "{ahead}");
                assert!(
                    ruleset(&bans, now).contains("203.0.113.7 timeout 2700s"),
                    "{ahead}"
                );
                // Ended once that time has passed, and no sooner.
                let end = now + time::Duration::minutes(45);
                assert!(ruleset(&bans, end - time::Duration::SECOND).contains("timeout 1s"));
                assert!(!ruleset(&bans, end).contains("203.0.113.7"));
            }
        }
    }

    #[test]
    fn a_list_sent_again_moves_no_end() {
        let (hub, now) = (at("2026-12-14T10:00:00Z"), at("2020-01-01T00:00:00Z"));
        let mut first = [ban(hub)];
        end_on(&mut first, now, hub);
        // Ten minutes later, the server's clock having jumped back an hour.
        let later = time::Duration::minutes(10);
        let mut again = [BannedAddress {
            left_ms: Some(35 * 60 * 1_000),
            ..ban(hub)
        }];
        end_on(&mut again, now + later, hub + later - HOUR);
        assert_eq!(first, again);
    }

    #[test]
    fn the_end_of_an_older_hub_is_read_on_the_servers_clock_once() {
        let hub = at("2026-12-14T10:00:00Z");
        let now = at("2020-01-01T00:00:00Z");
        let older = |server: Timestamp| {
            let mut bans = [BannedAddress {
                left_ms: None,
                ..ban(hub)
            }];
            end_on(&mut bans, now, server);
            bans[0].until - now
        };
        assert_eq!(older(hub), time::Duration::minutes(45));
        assert_eq!(older(hub - HOUR), time::Duration::minutes(105));
        assert_eq!(older(hub + HOUR), time::Duration::ZERO, "ended");
        // A server that lost its clock doesn't ban for 56 years.
        assert_eq!(older(Timestamp::UNIX_EPOCH), time::Duration::days(30));
    }

    #[test]
    fn no_ban_lasts_longer_than_the_longest() {
        let now = at("2026-12-14T10:00:00Z");
        let mut bans = [BannedAddress {
            left_ms: Some(u64::MAX),
            ..ban(now)
        }];
        end_on(&mut bans, now, now);
        assert_eq!(bans[0].until, now + time::Duration::days(30));
    }

    #[test]
    fn the_clock_of_the_bans_goes_forward() {
        let before = now();
        let mut bans = [ban(Timestamp::now() - 24 * HOUR)];
        received(&mut bans);
        assert!(now() >= before);
        let left = bans[0].until - now();
        assert!(left > time::Duration::minutes(44) && left <= time::Duration::minutes(45));
    }
}
