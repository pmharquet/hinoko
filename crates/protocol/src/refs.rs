//! Rules on git refs shared by the hub, the agent and (mirrored) the web UI:
//! tag patterns, stable versions and version order.

use std::cmp::Ordering;

/// Whether `name` matches `pattern`, where `*` stands for any run of
/// characters (even none) and `?` for exactly one.
pub fn matches(pattern: &str, name: &str) -> bool {
    let (p, n): (Vec<char>, Vec<char>) = (pattern.chars().collect(), name.chars().collect());
    let (mut pi, mut ni) = (0, 0);
    // Where the last `*` was, and the name position it currently swallows up to.
    let mut star: Option<(usize, usize)> = None;
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ni));
            pi += 1;
        } else if let Some((sp, sn)) = star {
            pi = sp + 1;
            ni = sn + 1;
            star = Some((sp, sn + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

/// A release, not a pre-release: no `-suffix` after the version
/// (`v1.2.0` is stable, `v1.2.0-rc.1` is not).
pub fn is_stable(tag: &str) -> bool {
    match tag.find(|c: char| c.is_ascii_digit()) {
        Some(start) => !tag[start..].contains('-'),
        None => !tag.contains('-'),
    }
}

/// Orders tags as versions: numbers compare as numbers (`v1.10` > `v1.9`),
/// and a pre-release comes before its release (`v2.0.0-rc.1` < `v2.0.0`).
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let (a_core, a_pre) = split_pre(a);
    let (b_core, b_pre) = split_pre(b);
    natural(a_core, b_core).then_with(|| match (a_pre, b_pre) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(x), Some(y)) => natural(x, y),
    })
}

/// The newest of `tags` matching `pattern`, stable ones only if asked.
pub fn latest<'a>(
    tags: impl IntoIterator<Item = &'a str>,
    pattern: &str,
    stable_only: bool,
) -> Option<&'a str> {
    tags.into_iter()
        .filter(|t| matches(pattern, t) && (!stable_only || is_stable(t)))
        .max_by(|a, b| compare_versions(a, b))
}

/// `v1.2.0-rc.1` → (`v1.2.0`, `rc.1`).
fn split_pre(tag: &str) -> (&str, Option<&str>) {
    let start = tag.find(|c: char| c.is_ascii_digit()).unwrap_or(0);
    match tag[start..].find('-') {
        Some(i) => (&tag[..start + i], Some(&tag[start + i + 1..])),
        None => (tag, None),
    }
}

/// Compares strings chunk by chunk, digits as numbers.
fn natural(a: &str, b: &str) -> Ordering {
    let (mut a, mut b) = (a, b);
    loop {
        match (a.is_empty(), b.is_empty()) {
            (true, true) => return Ordering::Equal,
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            _ => {}
        }
        let (ca, ra) = chunk(a);
        let (cb, rb) = chunk(b);
        let order = match (ca.parse::<u64>(), cb.parse::<u64>()) {
            (Ok(x), Ok(y)) => x.cmp(&y).then_with(|| cb.len().cmp(&ca.len())),
            _ => ca.cmp(cb),
        };
        if order != Ordering::Equal {
            return order;
        }
        (a, b) = (ra, rb);
    }
}

/// The leading run of digits, or of non-digits, and the rest.
fn chunk(s: &str) -> (&str, &str) {
    let digits = s.starts_with(|c: char| c.is_ascii_digit());
    let end = s
        .find(|c: char| c.is_ascii_digit() != digits)
        .unwrap_or(s.len());
    s.split_at(end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_patterns() {
        assert!(matches("v*", "v1.2.0"));
        assert!(matches("*", ""));
        assert!(matches("v1.*", "v1.10.3"));
        assert!(!matches("v1.*", "v2.0.0"));
        assert!(matches("release-?", "release-3"));
        assert!(!matches("release-?", "release-10"));
        assert!(matches("*-stable", "2024-stable"));
        assert!(matches("a*b*c", "axxbyyc"));
        assert!(!matches("a*b*c", "axxbyy"));
        assert!(!matches("v*", "1.0"));
    }

    #[test]
    fn tells_stable_versions() {
        assert!(is_stable("v1.2.0"));
        assert!(is_stable("release-2024.1"));
        assert!(!is_stable("v1.2.0-rc.1"));
        assert!(!is_stable("2.0-beta"));
    }

    #[test]
    fn orders_versions() {
        assert_eq!(compare_versions("v1.10.0", "v1.9.0"), Ordering::Greater);
        assert_eq!(compare_versions("v2.0.0-rc.1", "v2.0.0"), Ordering::Less);
        assert_eq!(
            compare_versions("v2.0.0-rc.2", "v2.0.0-rc.10"),
            Ordering::Less
        );
        assert_eq!(compare_versions("v1.0", "v1.0.1"), Ordering::Less);
        assert_eq!(compare_versions("v1.0.0", "v1.0.0"), Ordering::Equal);
    }

    #[test]
    fn picks_the_latest_tag() {
        let tags = ["v0.9.0", "v0.10.0", "v0.11.0-rc.1", "other"];
        assert_eq!(latest(tags, "v*", true), Some("v0.10.0"));
        assert_eq!(latest(tags, "v*", false), Some("v0.11.0-rc.1"));
        assert_eq!(latest(tags, "x*", false), None);
    }
}
