use super::*;

/// The project of the domain evaluated.
const PROJECT: Uuid = Uuid::from_u128(1);

fn at(day: i64) -> Timestamp {
    Timestamp::from_unix_seconds(1_800_000_000 + day * 86_400).unwrap()
}

fn check_with(cert_days_left: Option<i64>, tweak: impl FnOnce(&mut DomainCheck)) -> DomainCheck {
    let mut check = DomainCheck {
        checked_at: at(0),
        probe: None,
        addresses: vec!["203.0.113.5".into()],
        points_to_server: Some(true),
        dns_error: None,
        https: Some(HttpsCheck {
            status: Some(200),
            error: None,
            latency_ms: Some(80),
        }),
        certificate: cert_days_left.map(|days| CertificateInfo {
            issuer: "Let's Encrypt".into(),
            not_before: at(-60),
            not_after: at(days),
            valid: true,
            error: None,
        }),
        port: None,
        cdn: None,
        origin: None,
    };
    tweak(&mut check);
    check
}

#[test]
fn splits_a_list_on_commas_spaces_and_new_lines() {
    assert_eq!(
        parse_list("Exemple.com, *.exemple.com exemple.fr\ntest.exemple.fr"),
        [
            "exemple.com",
            "*.exemple.com",
            "exemple.fr",
            "test.exemple.fr"
        ]
    );
    assert_eq!(
        parse_list(" a.example.com,,\r\n\tb.example.com ,A.EXAMPLE.COM "),
        ["a.example.com", "b.example.com"],
        "trimmed, lowercase, each once"
    );
    assert!(parse_list(" ,\n ").is_empty());
}

#[test]
fn accepts_a_wildcard_above_a_registrable_name() {
    for (name, stored) in [
        ("*.exemple.com", "*.exemple.com"),
        ("*.Example.CO.UK", "*.example.co.uk"),
        ("*.app.example.com", "*.app.example.com"),
        ("exemple.fr", "exemple.fr"),
    ] {
        assert_eq!(validate(name), Ok(stored.into()), "{name}");
    }
}

#[test]
fn refuses_misplaced_and_too_broad_wildcards() {
    use DomainRefusalReason::*;
    for (name, reason) in [
        ("*.com", WildcardTooBroad),
        ("*.co.uk", WildcardTooBroad),
        ("*.github.io", WildcardTooBroad),
        ("*", WildcardTooBroad),
        ("a.*.exemple.com", WildcardMisplaced),
        ("**.exemple.com", WildcardMisplaced),
        ("*exemple.com", WildcardMisplaced),
        ("*.*.exemple.com", WildcardMisplaced),
        ("exemple.*", WildcardMisplaced),
        ("*.", Invalid),
        ("*.localhost", Invalid),
        ("*.nas.local", Invalid),
        ("*.10.0.0.1", Invalid),
        ("*.1", Invalid),
        ("https://exemple.com", Invalid),
        ("exemple", Invalid),
    ] {
        assert_eq!(validate(name), Err(reason), "{name}");
    }
    let long = format!("*.{}.com", "a.".repeat(125));
    assert_eq!(validate(&long), Err(Invalid), "longer than 253");
}

#[test]
fn a_wildcard_covers_one_label_below_it() {
    assert_eq!(
        covering_wildcard("a.exemple.com").as_deref(),
        Some("*.exemple.com")
    );
    assert_eq!(
        covering_wildcard("a.b.exemple.com").as_deref(),
        Some("*.b.exemple.com"),
        "not *.exemple.com"
    );
    assert_eq!(
        covering_wildcard("exemple.com").as_deref(),
        Some("*.com"),
        "a wildcard that cannot exist"
    );
    assert_eq!(covering_wildcard("*.exemple.com"), None);
}

#[test]
fn checks_a_wildcard_through_a_random_name_below_it() {
    let probe = probe_name("*.exemple.com").unwrap();
    let label = probe.strip_suffix(".exemple.com").unwrap();
    let random = label.strip_prefix(PROBE_PREFIX).unwrap();
    assert_eq!(random.len(), 8);
    assert!(random.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(covering_wildcard(&probe).as_deref(), Some("*.exemple.com"));
    assert_ne!(probe, probe_name("*.exemple.com").unwrap());
    assert_eq!(probe_name("exemple.com"), None);
}

fn socket(protocol: TransportProtocol, port: u16) -> ListeningPort {
    ListeningPort {
        protocol,
        address: "0.0.0.0".into(),
        port,
        process: None,
        pid: None,
    }
}

fn container(name: &str, state: ContainerState, public: u16) -> ContainerInfo {
    ContainerInfo {
        id: name.into(),
        name: name.into(),
        image: "nginx".into(),
        state,
        health: None,
        exit_code: None,
        ports: vec![hinoko_protocol::ContainerPort {
            private: 80,
            public: Some(public),
            ip: Some("0.0.0.0".into()),
            protocol: "tcp".into(),
        }],
        compose_project: None,
        compose_service: None,
        working_dir: None,
        restart_count: 0,
        created_at: at(0),
        started_at: None,
        finished_at: None,
    }
}

#[test]
fn tells_whether_the_port_is_listened_on_and_by_which_container() {
    let sockets = [
        socket(TransportProtocol::Tcp, 22),
        socket(TransportProtocol::Udp, 8080),
    ];
    let web = container("web-1", ContainerState::Running, 8443);
    let stopped = container("old-1", ContainerState::Exited, 8080);

    let check = |port, containers: &[ContainerInfo]| {
        port_check(port, Some(&sockets), publisher(port, containers), None)
    };

    let nothing = check(8080, std::slice::from_ref(&stopped));
    assert_eq!(
        (nothing.listening, nothing.container),
        (Some(false), None),
        "UDP and stopped containers do not count"
    );
    let ssh = check(22, &[]);
    assert_eq!((ssh.listening, ssh.container), (Some(true), None));
    let published = check(8443, &[stopped.clone(), web.clone()]);
    assert_eq!(
        (published.listening, published.container.as_deref()),
        (Some(true), Some("web-1"))
    );
    assert_eq!(
        publisher(8443, &[stopped, web]).map(|c| c.name.as_str()),
        Some("web-1")
    );
    assert_eq!(
        port_check(8080, None, None, None).listening,
        None,
        "not reported"
    );
    assert_eq!(
        port_check(8080, Some(&[]), None, None).listening,
        None,
        "unreadable"
    );
}

#[test]
fn keeps_the_project_of_the_publishing_container_only() {
    let web = container("web-1", ContainerState::Running, 8443);
    let owner = Uuid::from_u128(2);
    assert_eq!(
        port_check(8443, None, Some(&web), Some(owner)).container_project,
        Some(owner)
    );
    assert_eq!(
        port_check(8443, None, None, Some(owner)).container_project,
        None,
        "no container, no project"
    );
}

#[test]
fn a_port_published_by_another_project_needs_attention() {
    let published = |container_project| {
        check_with(Some(80), |c| {
            c.port = Some(PortCheck {
                port: 8080,
                listening: Some(true),
                container: Some("hinoko-hub-1".into()),
                container_project,
            })
        })
    };
    let other = published(Some(Uuid::from_u128(2)));
    assert_eq!(
        evaluate(Some(&other), Some(8080), PROJECT, at(0)),
        (
            DomainStatus::Attention,
            vec![DomainProblem::PortOtherProject]
        )
    );
    assert_eq!(
        evaluate(Some(&other), Some(3000), PROJECT, at(0)).0,
        DomainStatus::Ok,
        "checked for the port it had before"
    );
    let own = published(Some(PROJECT));
    assert_eq!(
        evaluate(Some(&own), Some(8080), PROJECT, at(0)).0,
        DomainStatus::Ok
    );
    let outside = published(None);
    assert_eq!(
        evaluate(Some(&outside), Some(8080), PROJECT, at(0)).0,
        DomainStatus::Ok,
        "a container of no hinoko project is only shown"
    );
}

#[test]
fn a_port_nothing_listens_on_needs_attention() {
    let silent = check_with(Some(80), |c| {
        c.port = Some(PortCheck {
            port: 8080,
            listening: Some(false),
            container: None,
            container_project: None,
        })
    });
    assert_eq!(
        evaluate(Some(&silent), Some(8080), PROJECT, at(0)),
        (
            DomainStatus::Attention,
            vec![DomainProblem::PortNotListening]
        )
    );
    assert_eq!(
        evaluate(Some(&silent), Some(3000), PROJECT, at(0)).0,
        DomainStatus::Ok,
        "checked for the port it had before"
    );
    assert_eq!(
        evaluate(Some(&silent), None, PROJECT, at(0)).0,
        DomainStatus::Ok
    );
    let unknown = check_with(Some(80), |c| {
        c.port = Some(PortCheck {
            port: 8080,
            listening: None,
            container: None,
            container_project: None,
        })
    });
    assert_eq!(
        evaluate(Some(&unknown), Some(8080), PROJECT, at(0)).0,
        DomainStatus::Ok
    );
}

#[test]
fn accepts_public_names_and_normalizes_them() {
    assert_eq!(
        normalize_hostname(" Example.COM "),
        Some("example.com".into())
    );
    assert_eq!(
        normalize_hostname("a-b.sub.example.co.uk"),
        Some("a-b.sub.example.co.uk".into())
    );
    assert_eq!(
        normalize_hostname("xn--bcher-kva.example"),
        Some("xn--bcher-kva.example".into())
    );
}

#[test]
fn rejects_everything_but_a_public_hostname() {
    for bad in [
        "",
        "example",
        "https://example.com",
        "example.com/path",
        "example.com:8080",
        "example.com.",
        "*.example.com",
        "exa mple.com",
        "-a.example.com",
        "a-.example.com",
        "a..example.com",
        "bücher.example",
        "192.168.0.1",
        "1.1.1.1",
        "[::1]",
        "localhost",
        "app.localhost",
        "printer.local",
        "db.internal",
        "router.lan",
        "nas.home.arpa",
        "1.0.0.127.in-addr.arpa",
    ] {
        assert_eq!(normalize_hostname(bad), None, "{bad}");
    }
    assert_eq!(normalize_hostname(&format!("{}.com", "a".repeat(64))), None);
    assert_eq!(
        normalize_hostname(&format!("{}.com", "a.".repeat(130))),
        None
    );
}

#[test]
fn an_unchecked_domain_is_pending() {
    assert_eq!(
        evaluate(None, None, PROJECT, at(0)),
        (DomainStatus::Pending, vec![])
    );
}

#[test]
fn a_healthy_domain_is_ok() {
    let check = check_with(Some(80), |_| {});
    assert_eq!(
        evaluate(Some(&check), None, PROJECT, at(0)),
        (DomainStatus::Ok, vec![])
    );
}

#[test]
fn a_certificate_expiring_within_14_days_needs_attention() {
    let soon = check_with(Some(13), |_| {});
    assert_eq!(
        evaluate(Some(&soon), None, PROJECT, at(0)),
        (DomainStatus::Attention, vec![DomainProblem::CertExpiring])
    );
    let later = check_with(Some(15), |_| {});
    assert_eq!(
        evaluate(Some(&later), None, PROJECT, at(0)).0,
        DomainStatus::Ok
    );
}

#[test]
fn a_name_pointing_elsewhere_needs_attention() {
    let check = check_with(Some(80), |c| c.points_to_server = Some(false));
    assert_eq!(
        evaluate(Some(&check), None, PROJECT, at(0)),
        (
            DomainStatus::Attention,
            vec![DomainProblem::NotPointingToServer]
        )
    );
    // Unknown server addresses are not a problem.
    let unknown = check_with(Some(80), |c| c.points_to_server = None);
    assert_eq!(
        evaluate(Some(&unknown), None, PROJECT, at(0)).0,
        DomainStatus::Ok
    );
}

/// A name behind Cloudflare whose origin answered `status` with a
/// certificate expiring in `cert_days_left` days.
fn behind_cloudflare(status: Option<u16>, cert_days_left: Option<i64>) -> DomainCheck {
    check_with(Some(80), |c| {
        c.addresses = vec!["104.21.3.4".into()];
        c.points_to_server = Some(false);
        c.cdn = Some(hinoko_protocol::Cdn::Cloudflare);
        c.origin = Some(OriginCheck {
            addresses: vec!["198.51.100.7".into()],
            https: HttpsCheck {
                status,
                error: status.is_none().then_some(DomainProblem::ConnectFailed),
                latency_ms: status.map(|_| 12),
            },
            certificate: cert_days_left.map(|days| CertificateInfo {
                issuer: "Let's Encrypt".into(),
                not_before: at(-60),
                not_after: at(days),
                valid: true,
                error: None,
            }),
        });
    })
}

#[test]
fn a_name_behind_a_cdn_is_not_pointing_elsewhere() {
    let check = behind_cloudflare(Some(200), Some(80));
    assert_eq!(
        evaluate(Some(&check), None, PROJECT, at(0)),
        (DomainStatus::Ok, vec![])
    );
    let unchecked = check_with(Some(80), |c| {
        c.points_to_server = Some(false);
        c.cdn = Some(hinoko_protocol::Cdn::Cloudflare);
    });
    assert_eq!(
        evaluate(Some(&unchecked), None, PROJECT, at(0)),
        (DomainStatus::Ok, vec![]),
        "no public address of the server to check the origin at"
    );
}

#[test]
fn a_failing_origin_marks_a_domain_behind_a_cdn_down() {
    let tls_failed = check_with(Some(80), |c| {
        *c = DomainCheck {
            origin: Some(OriginCheck {
                https: HttpsCheck {
                    status: None,
                    error: Some(DomainProblem::TlsFailed),
                    latency_ms: None,
                },
                ..behind_cloudflare(None, None).origin.unwrap()
            }),
            ..behind_cloudflare(Some(200), None)
        }
    });
    assert_eq!(
        evaluate(Some(&tls_failed), None, PROJECT, at(0)),
        (DomainStatus::Down, vec![DomainProblem::OriginUnreachable])
    );
    let broken = behind_cloudflare(Some(502), Some(80));
    assert_eq!(
        evaluate(Some(&broken), None, PROJECT, at(0)),
        (DomainStatus::Down, vec![DomainProblem::OriginServerError])
    );
    let mut invalid = behind_cloudflare(Some(200), Some(80));
    let cert = invalid
        .origin
        .as_mut()
        .unwrap()
        .certificate
        .as_mut()
        .unwrap();
    cert.valid = false;
    cert.error = Some("invalid peer certificate: UnknownIssuer".into());
    assert_eq!(
        evaluate(Some(&invalid), None, PROJECT, at(0)),
        (DomainStatus::Down, vec![DomainProblem::OriginCertInvalid])
    );
}

#[test]
fn an_origin_nobody_connects_to_needs_attention_while_the_cdn_serves() {
    let refused = behind_cloudflare(None, None);
    assert_eq!(
        evaluate(Some(&refused), None, PROJECT, at(0)),
        (DomainStatus::Attention, vec![DomainProblem::OriginBlocked])
    );
    let mut timed_out = behind_cloudflare(None, None);
    timed_out.origin.as_mut().unwrap().https.error = Some(DomainProblem::ConnectTimeout);
    assert_eq!(
        evaluate(Some(&timed_out), None, PROJECT, at(0)),
        (DomainStatus::Attention, vec![DomainProblem::OriginBlocked])
    );
    let mut edge_error = behind_cloudflare(None, None);
    edge_error.https.as_mut().unwrap().status = Some(522);
    assert_eq!(
        evaluate(Some(&edge_error), None, PROJECT, at(0)),
        (
            DomainStatus::Down,
            vec![DomainProblem::ServerError, DomainProblem::OriginUnreachable]
        ),
        "the CDN cannot reach it either"
    );
    let mut edge_down = behind_cloudflare(None, None);
    edge_down.https = None;
    assert_eq!(
        evaluate(Some(&edge_down), None, PROJECT, at(0)).1,
        [DomainProblem::OriginUnreachable]
    );
}

#[test]
fn an_origin_certificate_expiring_within_14_days_needs_attention() {
    let soon = behind_cloudflare(Some(200), Some(13));
    assert_eq!(
        evaluate(Some(&soon), None, PROJECT, at(0)),
        (
            DomainStatus::Attention,
            vec![DomainProblem::OriginCertExpiring]
        )
    );
    let later = behind_cloudflare(Some(200), Some(15));
    assert_eq!(
        evaluate(Some(&later), None, PROJECT, at(0)).0,
        DomainStatus::Ok
    );
    let both = check_with(Some(10), |c| {
        *c = DomainCheck {
            certificate: c.certificate.clone(),
            ..behind_cloudflare(Some(200), Some(5))
        }
    });
    assert_eq!(
        evaluate(Some(&both), None, PROJECT, at(0)).1,
        [
            DomainProblem::CertExpiring,
            DomainProblem::OriginCertExpiring
        ],
        "the edge's and the origin's, each"
    );
}

#[test]
fn unreachable_means_down_with_the_reason() {
    let no_dns = check_with(None, |c| {
        c.addresses.clear();
        c.points_to_server = None;
        c.dns_error = Some(DomainProblem::DnsNotFound);
        c.https = None;
    });
    assert_eq!(
        evaluate(Some(&no_dns), None, PROJECT, at(0)),
        (DomainStatus::Down, vec![DomainProblem::DnsNotFound])
    );
    let refused = check_with(None, |c| {
        c.https = Some(HttpsCheck {
            status: None,
            error: Some(DomainProblem::ConnectFailed),
            latency_ms: None,
        });
    });
    assert_eq!(
        evaluate(Some(&refused), None, PROJECT, at(0)),
        (DomainStatus::Down, vec![DomainProblem::ConnectFailed])
    );
    let broken = check_with(Some(80), |c| c.https.as_mut().unwrap().status = Some(502));
    assert_eq!(
        evaluate(Some(&broken), None, PROJECT, at(0)),
        (DomainStatus::Down, vec![DomainProblem::ServerError])
    );
    // A 404 or a redirect is an answer: a domain that redirects is up.
    for status in [301, 307, 308, 403, 404] {
        let answered = check_with(Some(80), |c| {
            c.https.as_mut().unwrap().status = Some(status)
        });
        assert_eq!(
            evaluate(Some(&answered), None, PROJECT, at(0)).0,
            DomainStatus::Ok
        );
    }
}

#[test]
fn an_invalid_certificate_is_down_and_outranks_attention() {
    let check = check_with(Some(80), |c| {
        let cert = c.certificate.as_mut().unwrap();
        cert.valid = false;
        cert.error = Some("invalid peer certificate: Expired".into());
        c.points_to_server = Some(false);
    });
    assert_eq!(
        evaluate(Some(&check), None, PROJECT, at(0)),
        (
            DomainStatus::Down,
            vec![
                DomainProblem::CertInvalid,
                DomainProblem::NotPointingToServer
            ]
        )
    );
}

#[test]
fn reads_the_status_line() {
    assert_eq!(parse_status(b"HTTP/1.1 200 OK\r\nServer: x\r\n"), Some(200));
    assert_eq!(parse_status(b"HTTP/2 404\r\n"), Some(404));
    assert_eq!(
        parse_status(b"HTTP/1.0 503 Service Unavailable\n"),
        Some(503)
    );
    assert_eq!(parse_status(b"SSH-2.0-OpenSSH\r\n"), None);
    assert_eq!(parse_status(b"HTTP/1.1 abc\r\n"), None);
    assert_eq!(parse_status(b"HTTP/1.1 99\r\n"), None);
    assert_eq!(parse_status(b""), None);
}

#[test]
fn tells_a_missing_name_from_a_failing_resolver() {
    assert_eq!(
        dns_problem("failed to lookup address information: Name or service not known"),
        DomainProblem::DnsNotFound
    );
    assert_eq!(
        dns_problem("failed to lookup address information: Temporary failure in name resolution"),
        DomainProblem::DnsFailed
    );
}

/// Made for this test: issuer `O=Hinoko Test CA`, valid from 2026-12-12 to 2126-11-18.
const CERT: &str = "MIIBozCCAUqgAwIBAgIBATAKBggqhkjOPQQDAjAwMRcwFQYDVQQKDA5IaW5va28gVGVzdCBDQTEVMBMGA1UEAwwMZXhhbXBsZS50ZXN0MCAXDTI2MTIxMjEzNDQyMVoYDzIxMjYxMTE4MTM0NDIxWjAwMRcwFQYDVQQKDA5IaW5va28gVGVzdCBDQTEVMBMGA1UEAwwMZXhhbXBsZS50ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEps5KnvVCGgKSoHal4CpGCZR7IbUvcNmO604FOzHotUGDwi/c0QKQcSzHnW8pAMDsPV4w/ZBo6DajI5rwy6u9oKNTMFEwHQYDVR0OBBYEFDHZrWjcFq0kAh8OlHKlUUh9KGzyMB8GA1UdIwQYMBaAFDHZrWjcFq0kAh8OlHKlUUh9KGzyMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDRwAwRAIgVtpxt4Ra4EQ8pVN7e3OO3Z9ej9lwON/1bKZVtnsZ1vcCICZR1J1S2sSmEHfMZU3/rC4kwrKm1KoP05axMFGF1eno";

#[test]
fn a_hub_not_allowed_on_a_limited_domain_is_no_problem() {
    let refused = check_with(Some(80), |c| c.https = Some(hub_not_allowed()));
    assert_eq!(
        evaluate(Some(&refused), None, PROJECT, at(0)),
        (DomainStatus::Ok, vec![])
    );
    // Its certificate is still checked.
    let expiring = check_with(Some(3), |c| c.https = Some(hub_not_allowed()));
    assert_eq!(
        evaluate(Some(&expiring), None, PROJECT, at(0)),
        (DomainStatus::Attention, vec![DomainProblem::CertExpiring])
    );
    let mut behind = behind_cloudflare(None, Some(80));
    behind.origin.as_mut().unwrap().https = hub_not_allowed();
    behind.https = Some(hub_not_allowed());
    assert_eq!(
        evaluate(Some(&behind), None, PROJECT, at(0)),
        (DomainStatus::Ok, vec![])
    );
}

fn https(status: Option<u16>, error: Option<DomainProblem>) -> HttpsCheck {
    HttpsCheck {
        status,
        error,
        latency_ms: status.map(|_| 30),
    }
}

fn certificate() -> CertificateInfo {
    CertificateInfo {
        issuer: "Let's Encrypt".into(),
        not_before: at(-60),
        not_after: at(30),
        valid: true,
        error: None,
    }
}

#[test]
fn only_a_request_closed_after_the_handshake_of_a_limited_domain_is_a_refusal() {
    let closed = https(None, Some(DomainProblem::RequestFailed));
    let cert = certificate();
    assert_eq!(
        refusals(Some(closed.clone()), Some(&cert), None, None, true),
        (Some(hub_not_allowed()), None)
    );
    assert_eq!(
        refusals(Some(closed.clone()), Some(&cert), None, None, false).0,
        Some(closed.clone()),
        "no allowed addresses: a failure"
    );
    assert_eq!(
        refusals(Some(closed.clone()), None, None, None, true).0,
        Some(closed),
        "no handshake: not its proxy"
    );
    for other in [
        https(None, Some(DomainProblem::TlsFailed)),
        https(None, Some(DomainProblem::RequestTimeout)),
        https(Some(502), None),
        https(Some(200), None),
        https(Some(CDN_EMPTY_ANSWER), None),
    ] {
        assert_eq!(
            refusals(Some(other.clone()), Some(&cert), None, None, true).0,
            Some(other),
            "not behind a CDN"
        );
    }
}

fn origin_failing(error: DomainProblem) -> OriginCheck {
    OriginCheck {
        addresses: vec!["198.51.100.7".into()],
        https: https(None, Some(error)),
        certificate: (error == DomainProblem::RequestFailed).then(certificate),
    }
}

#[test]
fn behind_a_cdn_its_error_for_the_origins_refusal_is_one_too() {
    let cert = certificate();
    let edge = || Some(https(Some(CDN_EMPTY_ANSWER), None));
    let cloudflare = Some(Cdn::Cloudflare);
    let (seen, origin_seen) = refusals(
        edge(),
        Some(&cert),
        cloudflare,
        Some(origin_failing(DomainProblem::RequestFailed)),
        true,
    );
    assert_eq!(seen, Some(hub_not_allowed()));
    assert_eq!(origin_seen.unwrap().https, hub_not_allowed());
    // An origin that answers, or fails its TLS: the CDN's error stays one.
    for error in [DomainProblem::TlsFailed, DomainProblem::RequestTimeout] {
        let (seen, _) = refusals(
            edge(),
            Some(&cert),
            cloudflare,
            Some(origin_failing(error)),
            true,
        );
        assert_eq!(seen, edge(), "{error:?}");
    }
    let answered = OriginCheck {
        https: https(Some(200), None),
        ..origin_failing(DomainProblem::RequestFailed)
    };
    let (seen, _) = refusals(edge(), Some(&cert), cloudflare, Some(answered), true);
    assert_eq!(seen, edge());
    let (seen, _) = refusals(
        Some(https(Some(502), None)),
        Some(&cert),
        cloudflare,
        Some(origin_failing(DomainProblem::RequestFailed)),
        true,
    );
    assert_eq!(seen, Some(https(Some(502), None)));
    // No allowed addresses: the CDN's error is one.
    let (seen, _) = refusals(edge(), Some(&cert), cloudflare, None, false);
    assert_eq!(seen, edge());
}

#[test]
fn behind_a_cdn_an_origin_the_hub_cannot_ask_says_nothing_against_a_refusal() {
    let cert = certificate();
    let edge = || Some(https(Some(CDN_EMPTY_ANSWER), None));
    let cloudflare = Some(Cdn::Cloudflare);
    // No public address of the server: its origin is not checked.
    assert_eq!(
        refusals(edge(), Some(&cert), cloudflare, None, true),
        (Some(hub_not_allowed()), None)
    );
    // A firewall letting only the CDN in.
    for error in [DomainProblem::ConnectFailed, DomainProblem::ConnectTimeout] {
        let (seen, origin_seen) = refusals(
            edge(),
            Some(&cert),
            cloudflare,
            Some(origin_failing(error)),
            true,
        );
        assert_eq!(seen, Some(hub_not_allowed()), "{error:?}");
        assert_eq!(origin_seen.unwrap().https.error, Some(error));
    }
}

#[test]
fn a_limited_domain_behind_a_cdn_the_hub_cannot_check_directly_is_up() {
    // The server has no public address: no origin check.
    let mut unchecked = behind_cloudflare(None, None);
    unchecked.origin = None;
    unchecked.https = Some(https(Some(CDN_EMPTY_ANSWER), None));
    assert_eq!(
        evaluate(Some(&unchecked), None, PROJECT, at(0)).0,
        DomainStatus::Down,
        "not limited: the CDN's error is one"
    );
    let (edge, origin) = refusals(
        unchecked.https.clone(),
        unchecked.certificate.as_ref(),
        unchecked.cdn,
        None,
        true,
    );
    unchecked.https = edge;
    unchecked.origin = origin;
    assert_eq!(
        evaluate(Some(&unchecked), None, PROJECT, at(0)),
        (DomainStatus::Ok, vec![])
    );
    // Its firewall lets only the CDN in: as without limits.
    let mut blocked = behind_cloudflare(None, None);
    let (edge, origin) = refusals(
        Some(https(Some(CDN_EMPTY_ANSWER), None)),
        blocked.certificate.as_ref(),
        blocked.cdn,
        blocked.origin.take(),
        true,
    );
    blocked.https = edge;
    blocked.origin = origin;
    assert_eq!(
        evaluate(Some(&blocked), None, PROJECT, at(0)),
        (DomainStatus::Attention, vec![DomainProblem::OriginBlocked])
    );
}

/// A TLS server for `a.example.com` on loopback, with a certificate of
/// its own: it reads a request, writes `answer` if any, and closes.
async fn tls_server(answer: Option<&'static str>) -> std::net::SocketAddr {
    let key = rcgen::generate_simple_self_signed(vec!["a.example.com".to_owned()]).unwrap();
    let cert = key.cert.der().clone();
    let private = rustls::pki_types::PrivateKeyDer::Pkcs8(key.signing_key.serialize_der().into());
    let config = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], private)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = tls.read(&mut buf).await;
        if let Some(answer) = answer {
            tls.write_all(answer.as_bytes()).await.unwrap();
        }
        let _ = tls.shutdown().await;
    });
    addr
}

#[tokio::test]
async fn a_proxy_closing_the_request_still_shows_its_certificate() {
    let addr = tls_server(None).await;
    let stream = TcpStream::connect(addr).await.unwrap();
    let (outcome, certificate) = talk("a.example.com", stream, Instant::now(), roots()).await;
    assert_eq!(outcome, Err(DomainProblem::RequestFailed));
    let certificate = certificate.expect("the handshake went through");
    let closed = https(None, Some(DomainProblem::RequestFailed));
    assert_eq!(
        refusals(Some(closed), Some(&certificate), None, None, true).0,
        Some(hub_not_allowed())
    );

    let addr = tls_server(Some("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")).await;
    let stream = TcpStream::connect(addr).await.unwrap();
    let (outcome, _) = talk("a.example.com", stream, Instant::now(), roots()).await;
    assert_eq!(outcome.map(|(status, _)| status), Ok(200));
}

fn cert() -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(CERT)
        .unwrap()
}

#[test]
fn describes_a_certificate() {
    let now = Timestamp::from_unix_seconds(1_800_000_000).unwrap(); // 2027-01-15
    let info = certificate_info(&cert(), None, now).unwrap();
    assert_eq!(info.issuer, "Hinoko Test CA");
    assert_eq!(info.not_before.to_string(), "2026-12-12T13:44:21Z");
    assert_eq!(info.not_after.to_string(), "2126-11-18T13:44:21Z");
    assert!(info.valid && info.error.is_none());

    let rejected = certificate_info(&cert(), Some("UnknownIssuer".into()), now).unwrap();
    assert!(!rejected.valid);
    assert_eq!(rejected.error.as_deref(), Some("UnknownIssuer"));

    let too_late = Timestamp::from_unix_seconds(5_000_000_000).unwrap(); // 2128
    assert!(!certificate_info(&cert(), None, too_late).unwrap().valid);
    let too_early = Timestamp::from_unix_seconds(1_700_000_000).unwrap(); // 2023
    assert!(!certificate_info(&cert(), None, too_early).unwrap().valid);
    assert!(certificate_info(b"not a certificate", None, now).is_none());
}
