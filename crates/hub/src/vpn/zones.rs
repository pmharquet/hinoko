//! The tunnel's zones: the domains the operator declares as theirs
//! (`example.com`). The tunnel's root vouches only for names under them (see
//! `ca`), and inside the tunnel the hub relays and resolves only those names
//! (see `relay`, `dns`): a domain anyone adds to a project outside them gets
//! no certificate and no answer, whoever trusts the root.

use sqlx::PgExecutor;

use crate::domains::check::normalize_hostname;

/// The most zones a root carries.
pub const MAX_ZONES: usize = 20;

/// Zones as stored: lowercase names, sorted, each once.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Zones(Vec<String>);

/// Why zones a user gave cannot be stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZonesError {
    /// This one is not a domain an operator can own.
    Invalid(String),
    TooMany,
}

impl Zones {
    fn from_stored(mut zones: Vec<String>) -> Self {
        zones.sort();
        zones.dedup();
        Self(zones)
    }

    /// The zones a user gave, as stored: blanks left out, each once.
    pub fn parse(input: &[String]) -> Result<Self, ZonesError> {
        let mut zones = Vec::new();
        for given in input.iter().filter(|z| !z.trim().is_empty()) {
            zones.push(zone(given).ok_or_else(|| ZonesError::Invalid(given.trim().to_owned()))?);
        }
        let zones = Self::from_stored(zones);
        if zones.0.len() > MAX_ZONES {
            return Err(ZonesError::TooMany);
        }
        Ok(zones)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn as_slice(&self) -> &[String] {
        &self.0
    }

    /// Whether `hostname`, a name or a wildcard (`*.apps.example.com`), is a
    /// zone or under one.
    pub fn covers(&self, hostname: &str) -> bool {
        let name = hostname.trim_end_matches('.').to_ascii_lowercase();
        let name = name.strip_prefix("*.").unwrap_or(&name);
        self.0.iter().any(|zone| {
            name == zone
                || name
                    .strip_suffix(zone.as_str())
                    .is_some_and(|label| label.len() > 1 && label.ends_with('.'))
        })
    }
}

/// A zone as stored, or none: a public domain name, as a domain of a project
/// is, that is not a public suffix (`com`, `co.uk`, `github.io`), so one an
/// operator can own.
fn zone(input: &str) -> Option<String> {
    let name = normalize_hostname(input.trim().trim_end_matches('.'))?;
    psl::domain(name.as_bytes())?;
    Some(name)
}

/// The zones the operator declared.
pub async fn load(db: impl PgExecutor<'_>) -> sqlx::Result<Zones> {
    let zones: Vec<String> = sqlx::query_scalar("SELECT tunnel_zones FROM settings")
        .fetch_one(db)
        .await?;
    Ok(Zones::from_stored(zones))
}

pub async fn save(db: impl PgExecutor<'_>, zones: &Zones) -> sqlx::Result<()> {
    sqlx::query("UPDATE settings SET tunnel_zones = $1")
        .bind(zones.as_slice())
        .execute(db)
        .await?;
    Ok(())
}

/// Zones read from a root, as stored.
pub(super) fn of_root(zones: Vec<String>) -> Zones {
    Zones::from_stored(zones)
}

#[cfg(test)]
pub fn for_tests(zones: &[&str]) -> Zones {
    Zones::from_stored(zones.iter().map(|z| (*z).to_owned()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(zones: &[&str]) -> Result<Zones, ZonesError> {
        Zones::parse(&zones.iter().map(|z| (*z).to_owned()).collect::<Vec<_>>())
    }

    #[test]
    fn keeps_domains_an_operator_can_own() {
        let zones = parse(&[" Example.COM. ", "", "apps.example.org", "example.com"]).unwrap();
        assert_eq!(zones.as_slice(), ["apps.example.org", "example.com"]);
        assert!(parse(&[]).unwrap().is_empty());

        for refused in [
            "com",
            "co.uk",
            "github.io",
            "*.example.com",
            "internal",
            "app.internal",
            "10.0.0.1",
            "https://example.com",
            "exa mple.com",
        ] {
            assert_eq!(
                parse(&["example.com", refused]),
                Err(ZonesError::Invalid(refused.to_owned())),
                "{refused}"
            );
        }
        let many: Vec<String> = (0..=MAX_ZONES)
            .map(|i| format!("z{i}.example.com"))
            .collect();
        assert_eq!(Zones::parse(&many), Err(ZonesError::TooMany));
    }

    #[test]
    fn covers_names_under_a_zone() {
        let zones = for_tests(&["example.com", "apps.example.org"]);
        for covered in [
            "example.com",
            "app.example.com",
            "a.b.example.com",
            "*.example.com",
            "*.dev.example.com",
            "APP.Example.com.",
            "x.apps.example.org",
        ] {
            assert!(zones.covers(covered), "{covered}");
        }
        for outside in [
            "github.com",
            "badexample.com",
            "example.com.evil.net",
            "com",
            "*.com",
            "example.org",
            "*.example.org",
            "other.example.org",
            ".example.com",
        ] {
            assert!(!zones.covers(outside), "{outside}");
        }
        assert!(!Zones::default().covers("example.com"), "no zone, no name");
    }
}
