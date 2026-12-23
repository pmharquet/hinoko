use super::*;

fn host() -> ScannedLocation {
    parse(
        include_str!("../../fixtures/trivy-host.json").as_bytes(),
        VulnLocation::Host,
        Exploited::default(),
    )
    .unwrap()
    .0
}

#[test]
fn reads_the_system_packages_of_a_server() {
    let (host, version) = parse(
        include_str!("../../fixtures/trivy-host.json").as_bytes(),
        VulnLocation::Host,
        Exploited::default(),
    )
    .unwrap();
    assert_eq!(version.as_deref(), Some("0.77.0"));
    assert_eq!(host.os.as_deref(), Some("debian 11.11"));
    assert!(host.os_end_of_life);
    assert_eq!(host.packages, 6);
    assert!(host.files.is_empty());
    assert_eq!(host.error, None);
    assert_eq!(
            host.findings,
            vec![
                VulnFinding {
                    id: "CVE-2024-3094".into(),
                    package: "liblzma5".into(),
                    installed: "5.2.5-2.1~deb11u1".into(),
                    fixed: Some("5.2.5-2.1~deb11u2".into()),
                    severity: VulnSeverity::Critical,
                    title: Some("xz: malicious code in distributed source".into()),
                    file: None,
                },
                VulnFinding {
                    id: "CVE-2024-0727".into(),
                    package: "openssl".into(),
                    installed: "1.1.1w-0+deb11u1".into(),
                    fixed: None,
                    severity: VulnSeverity::Medium,
                    title: None,
                    file: None,
                },
                VulnFinding {
                    id: "CVE-2011-3374".into(),
                    package: "apt".into(),
                    installed: "2.2.4".into(),
                    fixed: None,
                    severity: VulnSeverity::Low,
                    title: Some("It was found that apt-key in apt, all versions, do not correctly validate gpg keys with the master keyring, leading to a potential man-in-the-middle attack.".into()),
                    file: None,
                },
            ]
        );
}

#[test]
fn finds_the_software_whose_end_of_life_counts() {
    assert_eq!(
        host().software,
        vec![
            InstalledSoftware {
                product: "debian".into(),
                version: "11.11".into()
            },
            InstalledSoftware {
                product: "nginx".into(),
                version: "1.18.0".into()
            },
            InstalledSoftware {
                product: "php".into(),
                version: "7.4.33".into()
            },
        ]
    );
}

#[test]
fn reads_the_libraries_of_an_image() {
    let image = VulnLocation::Image {
        image: "node:16-alpine".into(),
    };
    let (scanned, _) = parse(
        include_str!("../../fixtures/trivy-image.json").as_bytes(),
        image.clone(),
        Exploited::default(),
    )
    .unwrap();
    assert_eq!(scanned.location, image);
    assert_eq!(scanned.os.as_deref(), Some("alpine 3.18.4"));
    assert!(!scanned.os_end_of_life);
    assert_eq!(scanned.packages, 3);
    let ip = scanned.findings.iter().find(|f| f.package == "ip").unwrap();
    assert_eq!(ip.severity, VulnSeverity::High);
    assert_eq!(
        ip.file.as_deref(),
        Some("usr/local/lib/node_modules/npm/node_modules/ip/package.json")
    );
    let ssl = scanned
        .findings
        .iter()
        .find(|f| f.package == "libssl3")
        .unwrap();
    assert_eq!(ssl.file, None);
    assert_eq!(
        scanned.software,
        vec![InstalledSoftware {
            product: "alpine-linux".into(),
            version: "3.18.4".into()
        }]
    );
}

#[test]
fn reads_the_lockfiles_of_a_project() {
    let project = VulnLocation::Project {
        project_id: uuid::Uuid::nil(),
    };
    let (scanned, _) = parse(
        include_str!("../../fixtures/trivy-project.json").as_bytes(),
        project,
        Exploited::default(),
    )
    .unwrap();
    assert_eq!(scanned.os, None);
    assert_eq!(
        scanned.files,
        vec![
            "composer.lock".to_owned(),
            "web/package-lock.json".to_owned()
        ]
    );
    assert_eq!(scanned.packages, 3);
    assert!(scanned.software.is_empty());
    let lodash = scanned
        .findings
        .iter()
        .find(|f| f.id == "CVE-2021-23337")
        .unwrap();
    assert_eq!(lodash.package, "lodash");
    assert_eq!(lodash.file.as_deref(), Some("web/package-lock.json"));
    assert_eq!(lodash.fixed.as_deref(), Some("4.17.21"));
    assert_eq!(scanned.findings[0].severity, VulnSeverity::Critical);
}

#[test]
fn reads_a_report_without_results() {
    let (scanned, version) = parse(
            &br#"{"SchemaVersion":2,"Trivy":{"Version":"0.77.0"},"ArtifactName":"/host/srv/empty","Results":null}"#[..],
            VulnLocation::Host,
            Exploited::default(),
        )
        .unwrap();
    assert_eq!(version.as_deref(), Some("0.77.0"));
    assert_eq!(scanned.packages, 0);
    assert!(scanned.findings.is_empty());
    assert!(parse(&b"not json"[..], VulnLocation::Host, Exploited::default()).is_err());
}

#[test]
fn keeps_what_trivy_says_went_wrong() {
    let stderr = "2026-12-14T14:50:09Z\tFATAL\tFatal error\trun error: init error: DB error: \
                      failed to download vulnerability DB\n\t* Get \"https://mirror.gcr.io/v2/\": \
                      network is unreachable\n\n";
    assert_eq!(
        clean_error(stderr),
        "Fatal error run error: init error: DB error: failed to download vulnerability DB * \
             Get \"https://mirror.gcr.io/v2/\": network is unreachable"
    );
    assert_eq!(clean_error(&"x".repeat(2_000)).len(), MAX_ERROR);
}

#[test]
fn names_the_software_of_images() {
    let found = |image: &str| image_software(image).map(|s| (s.product, s.version));
    assert_eq!(found("php:8.1-fpm"), Some(("php".into(), "8.1".into())));
    assert_eq!(
        found("node:16-alpine"),
        Some(("nodejs".into(), "16".into()))
    );
    assert_eq!(
        found("docker.io/library/postgres:12.4@sha256:abc"),
        Some(("postgresql".into(), "12.4".into()))
    );
    assert_eq!(found("python:latest"), None);
    assert_eq!(found("nginx"), None);
    assert_eq!(found("ghcr.io/acme/shop:1.0"), None);
}

#[test]
fn names_the_software_of_packages() {
    let found =
        |name: &str, version: &str| package_software(name, version).map(|s| (s.product, s.version));
    assert_eq!(
        found("php8.2-fpm", "8.2.7-1~deb12u1"),
        Some(("php".into(), "8.2.7".into()))
    );
    assert_eq!(
        found("php82", "8.2.13-r0"),
        Some(("php".into(), "8.2.13".into()))
    );
    assert_eq!(
        found("postgresql-16", "16.2-1.pgdg120+2"),
        Some(("postgresql".into(), "16.2".into()))
    );
    assert_eq!(
        found("redis-server", "5:7.0.15-1~deb12u1"),
        Some(("redis".into(), "7.0.15".into()))
    );
    assert_eq!(
        found("mariadb-server", "1:10.11.6-0+deb12u1"),
        Some(("mariadb".into(), "10.11.6".into()))
    );
    assert_eq!(
        found("python3.11-minimal", "3.11.2-6+deb12u2"),
        Some(("python".into(), "3.11.2".into()))
    );
    assert_eq!(
        found("python3", "3.9.18"),
        Some(("python".into(), "3.9.18".into()))
    );
    assert_eq!(found("python3-pip", "23.0.1+dfsg-1"), None);
    assert_eq!(found("python-is-python3", "3.11.2-1"), None);
    assert_eq!(found("php-pear", "1:1.10.13"), None);
    assert_eq!(found("phpmyadmin", "4:5.2.1"), None);
    assert_eq!(found("postgresql-common", "248"), None);
    assert_eq!(found("libnginx-mod-http-geoip", "1.18.0"), None);
}

#[test]
fn keeps_the_upstream_part_of_a_version() {
    assert_eq!(upstream_version("2:8.2+93").as_deref(), Some("8.2"));
    assert_eq!(upstream_version("3.18.4").as_deref(), Some("3.18.4"));
    assert_eq!(upstream_version("12.").as_deref(), Some("12"));
    assert_eq!(upstream_version("bookworm"), None);
    assert_eq!(upstream_version(""), None);
}

#[test]
fn leaves_the_least_severe_findings_out_of_a_scan_too_large() {
    let finding = |id: &str, severity| VulnFinding {
        id: id.into(),
        package: "pkg".into(),
        installed: "1.0".into(),
        fixed: None,
        severity,
        title: None,
        file: None,
    };
    let scan = |locations: Vec<(Vec<VulnFinding>, u32)>| VulnerabilityScan {
        scanned_at: "2026-12-14T03:00:00Z".parse().unwrap(),
        scanner_version: None,
        images_error: None,
        locations: locations
            .into_iter()
            .map(|(findings, left_out)| ScannedLocation {
                error: None,
                findings,
                left_out,
                ..failed(VulnLocation::Host, "")
            })
            .collect(),
    };
    let none = HashSet::new();
    let mut whole = scan(vec![
        (
            vec![
                finding("CVE-1", VulnSeverity::Critical),
                finding("CVE-2", VulnSeverity::Low),
                finding("CVE-3", VulnSeverity::Low),
            ],
            // Left out already, past what the location keeps.
            8,
        ),
        (
            vec![
                finding("CVE-4", VulnSeverity::High),
                finding("CVE-5", VulnSeverity::Medium),
                finding("CVE-6", VulnSeverity::Unknown),
            ],
            0,
        ),
        (vec![finding("CVE-7", VulnSeverity::Low)], 0),
    ]);
    let size = json_len(&whole);
    assert_eq!(fit(&mut whole, size, &none), 0);
    // The unknown and low ones go first, then the medium one.
    let fitted = scan(vec![
        (vec![finding("CVE-1", VulnSeverity::Critical)], 10),
        (vec![finding("CVE-4", VulnSeverity::High)], 2),
        (vec![], 1),
    ]);
    assert_eq!(fit(&mut whole, json_len(&fitted), &none), 5);
    assert_eq!(whole, fitted);

    // An exploited one goes after every other, whatever its severity.
    let exploited = HashSet::from(["CVE-2".to_owned(), "CVE-3".to_owned()]);
    let mut whole = scan(vec![
        (
            vec![
                finding("CVE-2", VulnSeverity::Medium),
                finding("CVE-3", VulnSeverity::Low),
                finding("CVE-1", VulnSeverity::Critical),
            ],
            0,
        ),
        (vec![finding("CVE-4", VulnSeverity::High)], 0),
    ]);
    let fitted = scan(vec![
        (
            vec![
                finding("CVE-2", VulnSeverity::Medium),
                finding("CVE-3", VulnSeverity::Low),
            ],
            1,
        ),
        (vec![], 1),
    ]);
    assert_eq!(fit(&mut whole, json_len(&fitted), &exploited), 2);
    assert_eq!(whole, fitted);
    let fitted = scan(vec![
        (vec![finding("CVE-2", VulnSeverity::Medium)], 2),
        (vec![], 1),
    ]);
    assert_eq!(fit(&mut whole, json_len(&fitted), &exploited), 1);
    assert_eq!(whole, fitted);
}

#[test]
fn runs_the_temporary_scanner_like_the_compose_service() {
    let compose = include_str!("../../../../docker-compose.yml");
    assert!(
        compose.contains(&format!("image: {SCANNER_IMAGE}\n")),
        "the scanner's image differs from the `scanner` service of docker-compose.yml"
    );
    assert!(compose.contains("cpus: ${HINOKO_SCANNER_CPUS:-1}\n"));
    assert!(compose.contains("mem_limit: ${HINOKO_SCANNER_MEMORY:-1g}\n"));
    let spec = one_off_spec();
    assert_eq!(spec["Image"], SCANNER_IMAGE);
    assert_eq!(spec["HostConfig"]["NanoCpus"], 1_000_000_000);
    assert_eq!(spec["HostConfig"]["Memory"], 1 << 30);
    assert_eq!(
        spec["HostConfig"]["Binds"],
        serde_json::json!(["/:/host:ro", "/var/run/docker.sock:/var/run/docker.sock:ro"])
    );
    assert_eq!(spec["Labels"][ROLE_LABEL], ONE_OFF_ROLE);
}

#[test]
fn leaves_the_temporary_scanner_out_of_the_images() {
    let images = vec![
        (SCANNER_IMAGE.to_owned(), vec![ONE_OFF_CONTAINER.to_owned()]),
        (
            "nginx:1.25".to_owned(),
            vec![ONE_OFF_CONTAINER.to_owned(), "web-1".to_owned()],
        ),
    ];
    assert_eq!(
        without_one_off(images),
        [("nginx:1.25".to_owned(), vec!["web-1".to_owned()])]
    );
}

#[test]
fn a_scanner_that_cannot_start_fails_every_location() {
    let project = ScanProject {
        id: uuid::Uuid::nil(),
        path: "/srv/app".into(),
    };
    let scan = not_scanned(
        "2026-12-14T03:00:00Z".parse().unwrap(),
        std::slice::from_ref(&project),
        "pull failed",
    );
    assert_eq!(scan.images_error.as_deref(), Some("pull failed"));
    let locations: Vec<_> = scan.locations.iter().map(|l| &l.location).collect();
    assert_eq!(
        locations,
        [
            &VulnLocation::Host,
            &VulnLocation::Project {
                project_id: project.id
            }
        ]
    );
    assert!(
        scan.locations
            .iter()
            .all(|l| l.error.as_deref() == Some("pull failed"))
    );
}

/// A Docker that records its calls and plays a temporary scanner.
#[cfg(unix)]
mod fake {
    use std::{
        convert::Infallible,
        sync::{Arc, Mutex},
    };

    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::{Request, Response, body::Incoming, server::conn::http1, service::service_fn};
    use hyper_util::rt::TokioIo;
    use tokio::net::UnixListener;

    use super::*;

    #[derive(Default)]
    pub struct Fake {
        /// `METHOD /path?query`, in order.
        pub calls: Mutex<Vec<String>>,
        /// The container named `hinoko-scanner-once`, and its labels.
        pub once: Mutex<Option<serde_json::Value>>,
        /// Starting a container fails.
        pub start_fails: bool,
    }

    pub fn docker(fake: Fake) -> (Docker, Arc<Fake>) {
        let dir =
            std::env::temp_dir().join(format!("hinoko-fake-scanner-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("docker.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let fake = Arc::new(fake);
        let kept = fake.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let fake = kept.clone();
                let service = service_fn(move |request| answer(fake.clone(), request));
                tokio::spawn(http1::Builder::new().serve_connection(TokioIo::new(stream), service));
            }
        });
        (Docker::at(socket), fake)
    }

    fn json(status: u16, body: &str) -> Result<Response<Full<Bytes>>, Infallible> {
        Ok(Response::builder()
            .status(status)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body.to_owned())))
            .unwrap())
    }

    async fn answer(
        fake: Arc<Fake>,
        request: Request<Incoming>,
    ) -> Result<Response<Full<Bytes>>, Infallible> {
        let path = request.uri().path().to_owned();
        let call = match request.uri().query() {
            Some(query) => format!("{} {path}?{query}", request.method()),
            None => format!("{} {path}", request.method()),
        };
        fake.calls.lock().unwrap().push(call.clone());
        let body = request.into_body().collect().await.unwrap().to_bytes();
        let once = fake.once.lock().unwrap().clone();
        match call.as_str() {
            "GET /containers/hinoko-scanner-once/json" => match once {
                Some(labels) => json(
                    200,
                    &serde_json::json!({
                        "Id": "once1",
                        "State": {"Status": "running"},
                        "Config": {"Labels": labels},
                    })
                    .to_string(),
                ),
                None => json(404, r#"{"message":"no such container"}"#),
            },
            "POST /containers/create?name=hinoko-scanner-once" => {
                let spec: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(spec, one_off_spec());
                *fake.once.lock().unwrap() = Some(spec["Labels"].clone());
                json(201, r#"{"Id":"once1"}"#)
            }
            "POST /containers/once1/start" if fake.start_fails => {
                json(500, r#"{"message":"cannot mount /"}"#)
            }
            "POST /containers/once1/start" => json(204, ""),
            "DELETE /containers/once1?force=1&v=1" => {
                *fake.once.lock().unwrap() = None;
                json(204, "")
            }
            "GET /containers/json" => json(200, "[]"),
            _ if call.starts_with("GET /images/") => json(200, "{}"),
            _ => json(500, r#"{"message":"trivy is not there"}"#),
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn a_one_off_scan_removes_its_scanner_after_it() {
    let (docker, fake) = fake::docker(fake::Fake::default());
    let scanner = Scanner::new(docker, None);
    let scan = scanner.scan_once(&[], &Exploited::default()).await;
    // Trivy could not run: the location failed, the scanner is gone.
    assert!(scan.locations[0].error.is_some());
    assert!(fake.once.lock().unwrap().is_none());
    let calls = fake.calls.lock().unwrap().clone();
    let at = |call: &str| calls.iter().position(|c| c == call).unwrap();
    assert!(
        at("POST /containers/create?name=hinoko-scanner-once") < at("POST /containers/once1/start")
    );
    assert!(at("POST /containers/once1/exec") < at("DELETE /containers/once1?force=1&v=1"));
}

#[cfg(unix)]
#[tokio::test]
async fn a_scanner_that_failed_to_start_is_removed_too() {
    let (docker, fake) = fake::docker(fake::Fake {
        start_fails: true,
        ..fake::Fake::default()
    });
    let scanner = Scanner::new(docker, None);
    let project = ScanProject {
        id: uuid::Uuid::nil(),
        path: "/srv/app".into(),
    };
    let scan = scanner.scan_once(&[project], &Exploited::default()).await;
    assert!(scan.images_error.is_some());
    assert_eq!(scan.locations.len(), 2);
    assert!(fake.once.lock().unwrap().is_none());
    let calls = fake.calls.lock().unwrap().clone();
    assert!(!calls.iter().any(|c| c.ends_with("/exec")));
    assert!(calls.contains(&"DELETE /containers/once1?force=1&v=1".to_owned()));
}

#[cfg(unix)]
#[tokio::test]
async fn removes_a_left_over_scanner_and_no_other_container() {
    let leftover = fake::Fake::default();
    *leftover.once.lock().unwrap() = Some(serde_json::json!({ ROLE_LABEL: ONE_OFF_ROLE }));
    let (docker, fake) = fake::docker(leftover);
    Scanner::new(docker, None).clean_up().await;
    assert!(fake.once.lock().unwrap().is_none());

    let someone_else = fake::Fake::default();
    *someone_else.once.lock().unwrap() = Some(serde_json::json!({}));
    let (docker, fake) = fake::docker(someone_else);
    let scanner = Scanner::new(docker, None);
    scanner.clean_up().await;
    let scan = scanner.scan_once(&[], &Exploited::default()).await;
    assert!(scan.images_error.is_some());
    assert!(
        !fake
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.starts_with("DELETE") || c.starts_with("POST /containers/create"))
    );
}

#[cfg(unix)]
#[tokio::test]
async fn scans_without_a_scanner_only_when_one_off() {
    let (docker, fake) = fake::docker(fake::Fake::default());
    let scanner = Arc::new(Scanner::new(docker, None));
    let refused = scanner.start(Vec::new(), false, Vec::new()).await;
    assert!(matches!(
        refused,
        AgentReply::Error {
            code: AgentError::NoScanner,
            ..
        }
    ));
    assert!(fake.once.lock().unwrap().is_none());
    assert!(matches!(
        scanner.start(Vec::new(), true, Vec::new()).await,
        AgentReply::ScanStarted
    ));
    assert!(scanner.scanning.load(Ordering::SeqCst));
}

#[test]
fn caps_the_report() {
    let mut out = Capped::new(tokio::io::sink(), 4);
    let waker = std::task::Waker::noop();
    let mut cx = Context::from_waker(waker);
    assert!(matches!(
        Pin::new(&mut out).poll_write(&mut cx, b"xxxx"),
        Poll::Ready(Ok(4))
    ));
    assert!(matches!(
        Pin::new(&mut out).poll_write(&mut cx, b"y"),
        Poll::Ready(Err(_))
    ));
}

/// A host's report: the kernel's packages alone print tens of thousands
/// of findings with no fix, past what one location keeps.
fn many_findings(count: usize) -> Vec<u8> {
    let mut vulns: Vec<serde_json::Value> = (0..count)
        .map(|n| {
            serde_json::json!({
                "VulnerabilityID": format!("CVE-2026-{n:06}"),
                "PkgName": "linux-libc-dev",
                "InstalledVersion": "7.0.0-48",
                "Severity": "LOW",
                "Description": "x".repeat(2_000),
            })
        })
        .collect();
    vulns.push(serde_json::json!({
        "VulnerabilityID": "CVE-2026-999999",
        "PkgName": "perl",
        "InstalledVersion": "5.40.1-7ubuntu0.5",
        "FixedVersion": "5.40.1-7ubuntu0.6",
        "Severity": "CRITICAL",
    }));
    vulns.push(serde_json::json!({
        "VulnerabilityID": "CVE-2026-999998",
        "PkgName": "wget",
        "InstalledVersion": "1.25.0-2ubuntu4.4",
        "FixedVersion": "1.25.0-2ubuntu4.5",
        "Severity": "LOW",
    }));
    serde_json::to_vec(&serde_json::json!({
        "Metadata": { "OS": { "Family": "ubuntu", "Name": "26.04" } },
        "Results": [{
            "Target": "host (ubuntu 26.04)",
            "Class": "os-pkgs",
            "Vulnerabilities": vulns,
        }],
    }))
    .unwrap()
}

#[test]
fn keeps_the_most_severe_findings_of_a_large_report() {
    let report = many_findings(3 * MAX_FINDINGS);
    let (host, _) = parse(&report[..], VulnLocation::Host, Exploited::default()).unwrap();
    assert_eq!(host.findings.len(), MAX_FINDINGS);
    assert_eq!(host.left_out as usize, 2 * MAX_FINDINGS + 2);
    assert_eq!(host.findings[0].id, "CVE-2026-999999");
    assert_eq!(host.findings[0].severity, VulnSeverity::Critical);
    // Of one severity, a fix comes before the rest.
    assert_eq!(host.findings[1].id, "CVE-2026-999998");
    assert_eq!(host.findings[2].id, "CVE-2026-000000");
    assert_eq!(host.os.as_deref(), Some("ubuntu 26.04"));
}

#[test]
fn keeps_the_exploited_findings_of_a_large_report() {
    // One the first cut would leave out, and one read after it.
    let ids = [MAX_FINDINGS + 1, 3 * MAX_FINDINGS - 1].map(|n| format!("CVE-2026-{n:06}"));
    let mut exploited = HashSet::from(ids.clone());
    exploited.insert("CVE-2020-0001".to_owned());
    let report = many_findings(3 * MAX_FINDINGS);
    let (host, _) = parse(&report[..], VulnLocation::Host, Arc::new(exploited)).unwrap();
    assert_eq!(host.findings.len(), MAX_FINDINGS);
    assert_eq!(host.left_out as usize, 2 * MAX_FINDINGS + 2);
    let first: Vec<&str> = host.findings[..4].iter().map(|f| f.id.as_str()).collect();
    assert_eq!(
        first,
        [
            ids[0].as_str(),
            ids[1].as_str(),
            "CVE-2026-999999",
            "CVE-2026-999998"
        ]
    );
    assert_eq!(host.findings[0].severity, VulnSeverity::Low);
}

#[tokio::test(flavor = "multi_thread")]
async fn reads_a_report_as_it_comes() {
    let report = many_findings(10);
    let (mut writer, reader) = tokio::io::duplex(64);
    let runtime = tokio::runtime::Handle::current();
    let parser = tokio::task::spawn_blocking(move || {
        parse(
            io::BufReader::new(Blocking { reader, runtime }),
            VulnLocation::Host,
            Exploited::default(),
        )
    });
    let mut out = Capped::new(&mut writer, report.len());
    tokio::io::AsyncWriteExt::write_all(&mut out, &report)
        .await
        .unwrap();
    drop(writer);
    let (host, _) = parser.await.unwrap().unwrap();
    assert_eq!(host.findings.len(), 12);
    assert_eq!(host.left_out, 0);
}
