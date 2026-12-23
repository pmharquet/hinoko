//! Where an address is, told offline: the country, an approximate city and
//! the network operator (autonomous system) of the attacks page, from the
//! DB-IP Lite databases (CC BY 4.0, <https://db-ip.com>), read in the hub's
//! memory. No address leaves the hub.
//!
//! The databases are files of the hub's volume (`HINOKO_GEOIP_DIR`,
//! `/var/lib/hinoko/geoip` by default): `CITY_FILE` and `ASN_FILE`. Unless
//! `HINOKO_GEOIP=false`, the hub downloads the month's release of each when
//! it has none or an older one (`maintain`), from `HINOKO_GEOIP_URL`
//! (DB-IP's by default, a mirror otherwise). A release lands under a
//! temporary name, is checked, then replaces the file in place of the old
//! one: a file the hub reads is never written to.
//!
//! The files are mapped into memory rather than read: the city database
//! weighs over 100 MB, and only the pages lookups touch are loaded.

use std::{
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::Duration,
};

use hinoko_protocol::{GeoIpStatus, Timestamp};
use maxminddb::{Mmap, Reader};
use serde::Deserialize;
use time::Date;
use url::Url;

use crate::http::outbound::{self, Downloaded};

/// The city database: country, city and position.
pub const CITY_FILE: &str = "dbip-city-lite.mmdb";
/// The networks database: autonomous system number and name.
pub const ASN_FILE: &str = "dbip-asn-lite.mmdb";
/// Where the hub keeps them unless `HINOKO_GEOIP_DIR` says otherwise.
const DEFAULT_DIR: &str = "/var/lib/hinoko/geoip";
/// Where the releases are downloaded from unless `HINOKO_GEOIP_URL` says otherwise.
const DEFAULT_URL: &str = "https://download.db-ip.com/free";
/// Time between two looks for a new release.
const CHECK_EVERY: Duration = Duration::from_secs(6 * 3600);
/// Longest download of a release.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// Largest release taken, compressed and not.
const MOST_COMPRESSED: u64 = 512 << 20;
const MOST_SIZE: u64 = 1 << 30;

/// A database of the hub, and the name DB-IP gives its releases.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Database {
    Cities,
    Networks,
}

impl Database {
    const ALL: [Self; 2] = [Self::Cities, Self::Networks];

    fn file(self) -> &'static str {
        match self {
            Self::Cities => CITY_FILE,
            Self::Networks => ASN_FILE,
        }
    }

    /// The release of `month`: `dbip-city-lite-2026-12.mmdb.gz`.
    fn release(self, month: Date) -> String {
        let name = self.file().trim_end_matches(".mmdb");
        format!(
            "{name}-{:04}-{:02}.mmdb.gz",
            month.year(),
            u8::from(month.month())
        )
    }
}

/// Where an address is.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Place {
    /// ISO 3166-1 alpha-2.
    pub country: Option<String>,
    pub city: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub asn: Option<u32>,
    /// The autonomous system's name.
    pub network: Option<String>,
}

/// A record of the city database, as far as it is read.
#[derive(Deserialize)]
struct CityRecord<'a> {
    #[serde(borrow, default)]
    country: Option<Country<'a>>,
    #[serde(borrow, default)]
    city: Option<Named<'a>>,
    #[serde(default)]
    location: Option<Location>,
}

#[derive(Deserialize)]
struct Country<'a> {
    iso_code: Option<&'a str>,
}

#[derive(Deserialize)]
struct Named<'a> {
    #[serde(borrow, default)]
    names: Option<Names<'a>>,
}

#[derive(Deserialize)]
struct Names<'a> {
    en: Option<&'a str>,
}

#[derive(Deserialize)]
struct Location {
    latitude: Option<f64>,
    longitude: Option<f64>,
}

/// A record of the networks database.
#[derive(Deserialize)]
struct AsnRecord<'a> {
    autonomous_system_number: Option<u32>,
    autonomous_system_organization: Option<&'a str>,
}

/// The databases, as loaded.
pub struct GeoIp {
    dir: Option<PathBuf>,
    /// Where releases come from; none when the hub does not download them.
    updates: Option<Url>,
    cities: RwLock<Option<Arc<Reader<Mmap>>>>,
    networks: RwLock<Option<Arc<Reader<Mmap>>>>,
}

impl GeoIp {
    /// From `HINOKO_GEOIP`, `HINOKO_GEOIP_DIR` and `HINOKO_GEOIP_URL`, with
    /// the databases already there loaded.
    pub fn from_env() -> anyhow::Result<Self> {
        let var = |name| std::env::var(name).unwrap_or_default();
        let updates = !matches!(
            var("HINOKO_GEOIP").trim().to_ascii_lowercase().as_str(),
            "0" | "false"
        );
        let dir = Some(var("HINOKO_GEOIP_DIR"))
            .filter(|d| !d.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_DIR.to_owned());
        let url = Some(var("HINOKO_GEOIP_URL"))
            .filter(|u| !u.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_URL.to_owned());
        let url = Url::parse(url.trim().trim_end_matches('/'))
            .map_err(|err| anyhow::anyhow!("HINOKO_GEOIP_URL is not a valid URL: {err}"))?;
        if !matches!(url.scheme(), "http" | "https") {
            anyhow::bail!("HINOKO_GEOIP_URL must be http or https");
        }
        let geoip = Self::new(Some(PathBuf::from(dir)), updates.then_some(url));
        geoip.load();
        Ok(geoip)
    }

    pub fn new(dir: Option<PathBuf>, updates: Option<Url>) -> Self {
        Self {
            dir,
            updates,
            cities: RwLock::default(),
            networks: RwLock::default(),
        }
    }

    /// No database: nothing is placed.
    pub fn none() -> Self {
        Self::new(None, None)
    }

    fn slot(&self, database: Database) -> &RwLock<Option<Arc<Reader<Mmap>>>> {
        match database {
            Database::Cities => &self.cities,
            Database::Networks => &self.networks,
        }
    }

    fn reader(&self, database: Database) -> Option<Arc<Reader<Mmap>>> {
        self.slot(database)
            .read()
            .expect("geoip lock poisoned")
            .clone()
    }

    /// Loads the databases of the folder, those that are there.
    pub fn load(&self) {
        let Some(dir) = &self.dir else { return };
        for database in Database::ALL {
            let path = dir.join(database.file());
            if !path.exists() {
                continue;
            }
            match open(&path) {
                Ok(reader) => {
                    *self.slot(database).write().expect("geoip lock poisoned") =
                        Some(Arc::new(reader));
                }
                Err(err) => {
                    tracing::warn!(%err, path = %path.display(), "cannot read a GeoIP database")
                }
            }
        }
    }

    /// Where `address` is, as far as the databases loaded tell; none without them.
    pub fn locate(&self, address: IpAddr) -> Option<Place> {
        let cities = self.reader(Database::Cities);
        let networks = self.reader(Database::Networks);
        if cities.is_none() && networks.is_none() {
            return None;
        }
        let mut place = Place::default();
        if let Some(reader) = &cities
            && let Ok(found) = reader.lookup(address)
            && let Ok(Some(record)) = found.decode::<CityRecord>()
        {
            place.country = record
                .country
                .and_then(|c| c.iso_code)
                .map(str::to_ascii_uppercase);
            place.city = record
                .city
                .and_then(|c| c.names)
                .and_then(|n| n.en)
                .map(str::to_owned);
            if let Some(location) = record.location {
                place.latitude = location.latitude;
                place.longitude = location.longitude;
            }
        }
        if let Some(reader) = &networks
            && let Ok(found) = reader.lookup(address)
            && let Ok(Some(record)) = found.decode::<AsnRecord>()
        {
            place.asn = record.autonomous_system_number;
            place.network = record.autonomous_system_organization.map(str::to_owned);
        }
        Some(place)
    }

    pub fn status(&self) -> GeoIpStatus {
        let built = |database| {
            self.reader(database).and_then(|r| {
                Timestamp::from_unix_seconds(r.metadata().build_epoch.try_into().ok()?)
            })
        };
        let (cities, networks) = (built(Database::Cities), built(Database::Networks));
        GeoIpStatus {
            cities: cities.is_some(),
            networks: networks.is_some(),
            built_at: cities.into_iter().chain(networks).min(),
            updates: self.updates.is_some(),
        }
    }

    /// Downloads the release of each database the hub lacks or has an older
    /// one of: `now`'s month, or the month before while `now`'s is not out.
    /// Loads each one downloaded.
    async fn update(&self, now: Timestamp) {
        let (Some(dir), Some(base)) = (&self.dir, &self.updates) else {
            return;
        };
        let month = month_of(now.date());
        for database in Database::ALL {
            let built = self
                .reader(database)
                .and_then(|r| {
                    Timestamp::from_unix_seconds(r.metadata().build_epoch.try_into().ok()?)
                })
                .map(|b| month_of(b.date()));
            if built.is_some_and(|b| b >= month) {
                continue;
            }
            let before = month.previous_day().map_or(month, month_of);
            let mut months = vec![month];
            // The previous month's release only replaces an older one.
            if built.is_none_or(|b| b < before) {
                months.push(before);
            }
            for month in months {
                match self.fetch(dir, base, database, month).await {
                    Ok(true) => break,
                    Ok(false) => {}
                    Err(err) => {
                        tracing::warn!(%err, database = database.file(), "cannot download a GeoIP database");
                        break;
                    }
                }
            }
        }
    }

    /// Downloads, checks and loads the release of `month`; false when it is
    /// not out.
    async fn fetch(
        &self,
        dir: &Path,
        base: &Url,
        database: Database,
        month: Date,
    ) -> anyhow::Result<bool> {
        let url = Url::parse(&format!("{base}/{}", database.release(month)))?;
        if !dir.exists() {
            std::fs::create_dir_all(dir)?;
            shared_dir(dir);
        }
        let compressed = dir.join(format!("{}.gz.part", database.file()));
        let unpacked = dir.join(format!("{}.part", database.file()));
        // Parts the other hub image left: its files, which this one can't
        // write to, only remove.
        let _ = std::fs::remove_file(&compressed);
        let _ = std::fs::remove_file(&unpacked);
        let downloaded = tokio::time::timeout(
            DOWNLOAD_TIMEOUT,
            outbound::download(&url, &compressed, MOST_COMPRESSED),
        )
        .await
        .map_err(|_| anyhow::anyhow!("the download took too long"))?;
        match downloaded {
            Ok(Downloaded::Saved) => {}
            Ok(Downloaded::Missing) => return Ok(false),
            Err(err) => {
                let _ = std::fs::remove_file(&compressed);
                return Err(err);
            }
        }
        let (from, to) = (compressed.clone(), unpacked.clone());
        let unpacked_ok = tokio::task::spawn_blocking(move || gunzip(&from, &to)).await?;
        let _ = std::fs::remove_file(&compressed);
        if let Err(err) = unpacked_ok.and_then(|()| open(&unpacked).map(drop)) {
            let _ = std::fs::remove_file(&unpacked);
            return Err(err);
        }
        let path = dir.join(database.file());
        readable(&unpacked);
        // A new file replaces the old one, which stays as it is for the
        // reader still mapping it.
        std::fs::rename(&unpacked, &path)?;
        let reader = open(&path)?;
        tracing::info!(
            database = database.file(),
            release = %database.release(month),
            "GeoIP database updated"
        );
        *self.slot(database).write().expect("geoip lock poisoned") = Some(Arc::new(reader));
        Ok(true)
    }
}

/// The first day of `day`'s month: the month a release is named after.
fn month_of(day: Date) -> Date {
    day.replace_day(1).unwrap_or(day)
}

/// Opens a database by mapping its file into memory.
fn open(path: &Path) -> anyhow::Result<Reader<Mmap>> {
    // SAFETY: the hub never writes to a database file: a release is written
    // under another name, then renamed over it (`GeoIp::fetch`), which leaves
    // the mapped file as it was. Only someone writing into the hub's volume
    // by hand could change it under the mapping.
    let reader = unsafe { Reader::open_mmap(path) }?;
    Ok(reader)
}

/// Unpacks a gzip file, refusing more than `MOST_SIZE` bytes.
fn gunzip(from: &Path, to: &Path) -> anyhow::Result<()> {
    use std::io::Read;
    let input = std::io::BufReader::new(std::fs::File::open(from)?);
    let mut decoder = flate2::read::GzDecoder::new(input).take(MOST_SIZE + 1);
    let mut output = std::fs::File::create(to)?;
    let written = std::io::copy(&mut decoder, &mut output)?;
    if written > MOST_SIZE {
        anyhow::bail!("the database is larger than {MOST_SIZE} bytes");
    }
    output.sync_all()?;
    Ok(())
}

/// Lets both hub images read what the other wrote (see AGENTS.md).
#[cfg(unix)]
fn readable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644));
}

/// Lets both hub images put releases in the folder the hub made, whichever
/// made it: the other one can't change its owner or mode. Only the hub's
/// container mounts its volume.
#[cfg(unix)]
fn shared_dir(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o777));
}

#[cfg(not(unix))]
fn readable(_path: &Path) {}

#[cfg(not(unix))]
fn shared_dir(_path: &Path) {}

/// Looks for new releases every `CHECK_EVERY`, when the hub downloads them.
pub async fn maintain(geoip: Arc<GeoIp>) {
    if geoip.updates.is_none() {
        tracing::info!("GeoIP databases are not downloaded (HINOKO_GEOIP=false)");
        return;
    }
    let mut tick = tokio::time::interval(CHECK_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        geoip.update(Timestamp::now()).await;
    }
}

/// Whether an autonomous system is a hosting provider's, from its number or
/// its name: where bots run, rather than people.
pub fn is_hosting(asn: u32, name: Option<&str>) -> bool {
    /// Cloud and hosting providers, and scanning companies.
    const HOSTING: &[u32] = &[
        8075, 8100, 8560, 9009, 9123, 12876, 14061, 14618, 15169, 16276, 16509, 19994, 20473,
        24940, 28753, 31898, 35916, 36351, 36352, 37963, 40065, 44477, 45090, 45102, 46844, 47583,
        49505, 51167, 53667, 54290, 55990, 60068, 60781, 63949, 132203, 135377, 136907, 211298,
        396982, 398324,
    ];
    /// Words in the names of the others.
    const WORDS: &[&str] = &[
        "hosting",
        "host ",
        "server",
        "cloud",
        "data center",
        "datacenter",
        "data-center",
        "vps",
        "colocation",
        "dedicated",
    ];
    if HOSTING.contains(&asn) {
        return true;
    }
    let Some(name) = name else { return false };
    let name = format!("{} ", name.to_ascii_lowercase());
    WORDS.iter().any(|w| name.contains(w))
}

#[cfg(test)]
pub(crate) mod fixture {
    //! Small databases in the MaxMind DB format (version 2.0), written for
    //! the tests: an IPv6 tree with 24-bit records, IPv4 under `::/96`.

    use std::net::IpAddr;

    /// A value of a record.
    pub enum Value {
        Map(Vec<(&'static str, Value)>),
        Text(String),
        Double(f64),
        U16(u16),
        U32(u32),
        U64(u64),
    }

    pub fn text(value: &str) -> Value {
        Value::Text(value.to_owned())
    }

    fn control(kind: u8, size: usize, out: &mut Vec<u8>) {
        let (low, extra): (u8, Vec<u8>) = if size < 29 {
            (size as u8, Vec::new())
        } else if size < 285 {
            (29, vec![(size - 29) as u8])
        } else {
            (30, ((size - 285) as u16).to_be_bytes().to_vec())
        };
        if kind <= 7 {
            out.push((kind << 5) | low);
        } else {
            out.push(low);
            out.push(kind - 7);
        }
        out.extend(extra);
    }

    fn unsigned(kind: u8, value: u64, out: &mut Vec<u8>) {
        let bytes = value.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        control(kind, 8 - skip, out);
        out.extend(&bytes[skip..]);
    }

    fn encode(value: &Value, out: &mut Vec<u8>) {
        match value {
            Value::Map(pairs) => {
                control(7, pairs.len(), out);
                for (key, value) in pairs {
                    encode(&text(key), out);
                    encode(value, out);
                }
            }
            Value::Text(text) => {
                control(2, text.len(), out);
                out.extend(text.as_bytes());
            }
            Value::Double(value) => {
                control(3, 8, out);
                out.extend(value.to_be_bytes());
            }
            Value::U16(value) => unsigned(5, u64::from(*value), out),
            Value::U32(value) => unsigned(6, u64::from(*value), out),
            Value::U64(value) => unsigned(9, *value, out),
        }
    }

    #[derive(Clone, Copy)]
    enum Record {
        Node(usize),
        Empty,
        Data(usize),
    }

    /// A database of `kind` (its `database_type`) built at `built` (seconds
    /// since the epoch), holding each network (`address/prefix`) with its record.
    pub fn database(kind: &str, built: u64, networks: Vec<(&str, Value)>) -> Vec<u8> {
        let mut nodes: Vec<[Record; 2]> = vec![[Record::Empty; 2]];
        let mut data = Vec::new();
        for (network, record) in networks {
            let (address, prefix) = network.split_once('/').expect("address/prefix");
            let address: IpAddr = address.parse().expect("an address");
            let prefix: u32 = prefix.parse().expect("a prefix");
            let (bits, prefix) = match address {
                IpAddr::V4(v4) => (u128::from(u32::from(v4)), prefix + 96),
                IpAddr::V6(v6) => (u128::from(v6), prefix),
            };
            let offset = data.len();
            encode(&record, &mut data);
            let mut node = 0;
            for depth in 0..prefix {
                let bit = ((bits >> (127 - depth)) & 1) as usize;
                if depth + 1 == prefix {
                    nodes[node][bit] = Record::Data(offset);
                    break;
                }
                node = match nodes[node][bit] {
                    Record::Node(next) => next,
                    _ => {
                        nodes.push([Record::Empty; 2]);
                        let next = nodes.len() - 1;
                        nodes[node][bit] = Record::Node(next);
                        next
                    }
                };
            }
        }
        let count = nodes.len();
        let mut out = Vec::new();
        for node in &nodes {
            for record in node {
                let value = match *record {
                    Record::Node(next) => next,
                    Record::Empty => count,
                    Record::Data(offset) => count + 16 + offset,
                } as u32;
                out.extend(&value.to_be_bytes()[1..]);
            }
        }
        out.extend([0u8; 16]);
        out.extend(data);
        out.extend(b"\xAB\xCD\xEFMaxMind.com");
        let metadata = Value::Map(vec![
            ("binary_format_major_version", Value::U16(2)),
            ("binary_format_minor_version", Value::U16(0)),
            ("build_epoch", Value::U64(built)),
            ("database_type", text(kind)),
            ("description", Value::Map(vec![("en", text("hinoko test"))])),
            ("ip_version", Value::U16(6)),
            ("node_count", Value::U32(count as u32)),
            ("record_size", Value::U16(24)),
        ]);
        encode(&metadata, &mut out);
        out
    }

    /// A city record, as DB-IP Lite writes them.
    pub fn city(country: &str, city: &str, latitude: f64, longitude: f64) -> Value {
        Value::Map(vec![
            (
                "city",
                Value::Map(vec![("names", Value::Map(vec![("en", text(city))]))]),
            ),
            (
                "country",
                Value::Map(vec![
                    ("iso_code", text(country)),
                    ("names", Value::Map(vec![("en", text(country))])),
                ]),
            ),
            (
                "location",
                Value::Map(vec![
                    ("latitude", Value::Double(latitude)),
                    ("longitude", Value::Double(longitude)),
                ]),
            ),
        ])
    }

    /// A networks record.
    pub fn asn(number: u32, name: &str) -> Value {
        Value::Map(vec![
            ("autonomous_system_number", Value::U32(number)),
            ("autonomous_system_organization", text(name)),
        ])
    }

    /// The databases of the tests, written in `dir`, built at `built`.
    pub fn write(dir: &std::path::Path, built: u64) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(super::CITY_FILE), cities(built)).unwrap();
        std::fs::write(dir.join(super::ASN_FILE), networks(built)).unwrap();
    }

    pub fn cities(built: u64) -> Vec<u8> {
        database(
            "DBIP-City-Lite",
            built,
            vec![
                ("203.0.113.0/24", city("FR", "Paris", 48.85, 2.35)),
                ("198.51.100.0/24", city("NL", "Amsterdam", 52.37, 4.9)),
                ("2001:db8::/32", city("JP", "Tokyo", 35.68, 139.76)),
            ],
        )
    }

    pub fn networks(built: u64) -> Vec<u8> {
        database(
            "DBIP-ASN-Lite",
            built,
            vec![
                ("203.0.113.0/24", asn(3215, "Orange S.A.")),
                ("198.51.100.0/24", asn(14061, "DigitalOcean, LLC")),
                ("2001:db8::/32", asn(64512, "Example Hosting K.K.")),
            ],
        )
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("hinoko-geoip-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    /// 2026-12-03, and when its month's releases were built.
    const DECEMBER: i64 = 1_796_256_000;
    const NOVEMBER: u64 = 1_793_577_600;

    #[test]
    fn places_addresses_from_the_databases() {
        let dir = temp_dir("places");
        fixture::write(&dir, NOVEMBER);
        let geoip = GeoIp::new(Some(dir.clone()), None);
        assert_eq!(
            geoip.locate("203.0.113.7".parse().unwrap()),
            None,
            "not loaded yet"
        );
        geoip.load();
        let paris = geoip.locate("203.0.113.7".parse().unwrap()).unwrap();
        assert_eq!(
            paris,
            Place {
                country: Some("FR".into()),
                city: Some("Paris".into()),
                latitude: Some(48.85),
                longitude: Some(2.35),
                asn: Some(3215),
                network: Some("Orange S.A.".into()),
            }
        );
        let tokyo = geoip.locate("2001:db8::42".parse().unwrap()).unwrap();
        assert_eq!(tokyo.country.as_deref(), Some("JP"));
        assert_eq!(tokyo.asn, Some(64512));
        // Known to neither: a place without anything.
        assert_eq!(
            geoip.locate("192.0.2.1".parse().unwrap()),
            Some(Place::default())
        );
        let status = geoip.status();
        assert!(status.cities && status.networks && !status.updates);
        assert_eq!(
            status.built_at,
            Timestamp::from_unix_seconds(NOVEMBER as i64)
        );
        drop(geoip);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tells_hosting_networks() {
        assert!(is_hosting(14061, Some("DigitalOcean, LLC")));
        assert!(is_hosting(64512, Some("Example Hosting K.K.")));
        assert!(is_hosting(64513, Some("ACME Cloud Services")));
        assert!(is_hosting(64514, Some("Some Dedicated Server Ltd")));
        assert!(!is_hosting(3215, Some("Orange S.A.")));
        assert!(!is_hosting(64515, Some("Ghostly Telecom")));
        assert!(!is_hosting(64516, None));
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    /// A mirror serving `files` (name, body), 404 for anything else; the paths asked.
    async fn mirror(files: Vec<(String, Vec<u8>)>) -> (Url, Arc<std::sync::Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}/free", listener.local_addr().unwrap())).unwrap();
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = asked.clone();
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut head = Vec::new();
                let mut chunk = [0u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = socket.read(&mut chunk).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    head.extend_from_slice(&chunk[..n]);
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let path = head.split(' ').nth(1).unwrap_or_default().to_owned();
                seen.lock().unwrap().push(path.clone());
                let file = files
                    .iter()
                    .find(|(name, _)| path == format!("/free/{name}"));
                let answer = match file {
                    Some((_, body)) => {
                        let mut answer = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        )
                        .into_bytes();
                        answer.extend(body);
                        answer
                    }
                    None => {
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_vec()
                    }
                };
                socket.write_all(&answer).await.unwrap();
            }
        });
        (url, asked)
    }

    #[tokio::test]
    async fn downloads_the_months_release_or_the_one_before() {
        let dir = temp_dir("download");
        let december = Timestamp::from_unix_seconds(DECEMBER).unwrap();
        // December's networks are not out yet: November's are taken.
        let (url, asked) = mirror(vec![
            (
                "dbip-city-lite-2026-12.mmdb.gz".into(),
                gzip(&fixture::cities(DECEMBER as u64)),
            ),
            (
                "dbip-asn-lite-2026-11.mmdb.gz".into(),
                gzip(&fixture::networks(NOVEMBER)),
            ),
        ])
        .await;
        let geoip = GeoIp::new(Some(dir.clone()), Some(url));
        geoip.update(december).await;
        assert_eq!(
            *asked.lock().unwrap(),
            [
                "/free/dbip-city-lite-2026-12.mmdb.gz",
                "/free/dbip-asn-lite-2026-12.mmdb.gz",
                "/free/dbip-asn-lite-2026-11.mmdb.gz",
            ]
        );
        let place = geoip.locate("198.51.100.4".parse().unwrap()).unwrap();
        assert_eq!(place.city.as_deref(), Some("Amsterdam"));
        assert_eq!(place.asn, Some(14061));
        let left: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(left.len(), 2, "no part left: {left:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o777, "both hub images write there");
        }

        // Up to date: December's cities are not asked again, the networks are.
        asked.lock().unwrap().clear();
        geoip.update(december).await;
        assert_eq!(
            *asked.lock().unwrap(),
            ["/free/dbip-asn-lite-2026-12.mmdb.gz"]
        );

        // Loaded again from the folder, as after a restart.
        let restarted = GeoIp::new(Some(dir.clone()), None);
        restarted.load();
        assert_eq!(
            restarted.status().built_at,
            Timestamp::from_unix_seconds(NOVEMBER as i64)
        );
        drop((geoip, restarted));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn keeps_its_database_when_a_release_is_broken() {
        let dir = temp_dir("broken");
        fixture::write(&dir, NOVEMBER);
        let (url, _) = mirror(vec![
            (
                "dbip-city-lite-2026-12.mmdb.gz".into(),
                gzip(b"not a database"),
            ),
            ("dbip-asn-lite-2026-12.mmdb.gz".into(), b"not gzip".to_vec()),
        ])
        .await;
        let geoip = GeoIp::new(Some(dir.clone()), Some(url));
        geoip.load();
        geoip
            .update(Timestamp::from_unix_seconds(DECEMBER).unwrap())
            .await;
        let place = geoip.locate("203.0.113.7".parse().unwrap()).unwrap();
        assert_eq!(place.city.as_deref(), Some("Paris"));
        assert_eq!(place.asn, Some(3215));
        let left = std::fs::read_dir(&dir).unwrap().count();
        assert_eq!(left, 2, "the broken releases are gone");
        drop(geoip);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
