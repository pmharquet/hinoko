use super::*;

/// Caddy 2.11's metrics for two requests to `app.example.com` (one `200`
/// in 3 ms, one `500` in 40 ms) and one to a name under a wildcard, as
/// read on its admin socket; with the access log's skip route counting
/// one of them again under `vars`, the upstream server's own, and two
/// requests refused: for a name no route serves, and for a routed name
/// with a port.
const METRICS: &str = r#"# HELP caddy_config_last_reload_success_timestamp_seconds Timestamp of the last successful configuration reload.
# TYPE caddy_config_last_reload_success_timestamp_seconds gauge
caddy_config_last_reload_success_timestamp_seconds 1.797261148526416e+09
# HELP caddy_config_last_reload_successful Whether the last configuration reload attempt was successful.
# TYPE caddy_config_last_reload_successful gauge
caddy_config_last_reload_successful 1
# HELP caddy_http_request_duration_seconds Histogram of round-trip request durations.
# TYPE caddy_http_request_duration_seconds histogram
caddy_http_request_duration_seconds_bucket{code="200",handler="headers",host="app.example.com",method="GET",server="https",le="0.005"} 1
caddy_http_request_duration_seconds_bucket{code="200",handler="headers",host="app.example.com",method="GET",server="https",le="0.01"} 1
caddy_http_request_duration_seconds_bucket{code="200",handler="headers",host="app.example.com",method="GET",server="https",le="0.05"} 1
caddy_http_request_duration_seconds_bucket{code="200",handler="headers",host="app.example.com",method="GET",server="https",le="+Inf"} 1
caddy_http_request_duration_seconds_sum{code="200",handler="headers",host="app.example.com",method="GET",server="https"} 0.003
caddy_http_request_duration_seconds_count{code="200",handler="headers",host="app.example.com",method="GET",server="https"} 1
caddy_http_request_duration_seconds_bucket{code="500",handler="headers",host="app.example.com",method="POST",server="https",le="0.005"} 0
caddy_http_request_duration_seconds_bucket{code="500",handler="headers",host="app.example.com",method="POST",server="https",le="0.01"} 0
caddy_http_request_duration_seconds_bucket{code="500",handler="headers",host="app.example.com",method="POST",server="https",le="0.05"} 1
caddy_http_request_duration_seconds_bucket{code="500",handler="headers",host="app.example.com",method="POST",server="https",le="+Inf"} 1
caddy_http_request_duration_seconds_count{code="500",handler="headers",host="app.example.com",method="POST",server="https"} 1
caddy_http_request_duration_seconds_count{code="200",handler="vars",host="app.example.com",method="GET",server="https"} 1
caddy_http_request_duration_seconds_count{code="200",handler="static_response",host="_other",method="GET",server="up"} 7
caddy_http_request_duration_seconds_bucket{code="301",handler="headers",host="Shop.W.Example.com:443",method="GET",server="https",le="0.005"} 1
caddy_http_request_duration_seconds_bucket{code="301",handler="headers",host="Shop.W.Example.com:443",method="GET",server="https",le="+Inf"} 1
caddy_http_request_duration_seconds_count{code="301",handler="headers",host="Shop.W.Example.com:443",method="GET",server="https"} 1
caddy_http_request_size_bytes_sum{code="200",handler="headers",host="app.example.com",method="GET",server="https"} 57
caddy_http_request_size_bytes_sum{code="500",handler="headers",host="app.example.com",method="POST",server="https"} 143
caddy_http_response_size_bytes_sum{code="200",handler="headers",host="app.example.com",method="GET",server="https"} 1024
caddy_http_response_size_bytes_sum{code="500",handler="headers",host="app.example.com",method="POST",server="https"} 4
caddy_http_requests_total{handler="headers",host="app.example.com",server="https"} 2
caddy_http_requests_total{handler="headers",host="_other",server="https"} 3
caddy_http_requests_in_flight{handler="static_response",host="r17.attacker.example",server="https"} 0
caddy_http_requests_in_flight{handler="static_response",host="app.example.com:1001",server="https"} 0
"#;

/// `METRICS` after Caddy loaded a configuration again.
fn reloaded(text: &str) -> String {
    text.replace("1.797261148526416e+09", "1.797261208123e+09")
}

fn route(hostname: &str) -> ProxyRoute {
    ProxyRoute {
        hostname: hostname.into(),
        port: 8080,
        gate: None,
        container: None,
        headers: Vec::new(),
        allowed: Vec::new(),
        max_request_mb: None,
        redirect: None,
        sticky: false,
    }
}

fn at(text: &str) -> Timestamp {
    text.parse().unwrap()
}

#[test]
fn reads_the_counters_of_the_routes_serving_names() {
    let read = parse(METRICS);
    let found = &read.by_host;
    let mut hosts: Vec<&String> = found.keys().collect();
    hosts.sort();
    assert_eq!(hosts, ["app.example.com", "shop.w.example.com"]);
    let app = &found["app.example.com"];
    // Counted once: not again under `vars`, nor the upstream's server.
    assert_eq!(app.requests(), 2.0);
    assert_eq!(app.by_code, BTreeMap::from([(200, 1.0), (500, 1.0)]));
    assert_eq!(
        app.buckets,
        [(0.005, 1.0), (0.01, 1.0), (0.05, 2.0), (f64::INFINITY, 2.0)]
    );
    assert_eq!((app.bytes_in, app.bytes_out), (200.0, 1028.0));
    assert_eq!(read.loaded_at, Some(1_797_261_148.526_416));
    assert!(!read.load_failed);
}

#[test]
fn counts_the_hosts_no_route_serves_as_they_are() {
    let read = parse(METRICS);
    let routes = ["app.example.com".to_owned(), "*.w.example.com".to_owned()];
    // The name no route serves, the routed name with a port, and the
    // name under the wildcard as the client wrote it; not `_other`.
    assert_eq!(read.unknown_hosts(&routes), 3);
    let refused = parse("caddy_config_last_reload_successful 0\n");
    assert!(refused.load_failed);
}

#[test]
fn reads_escaped_labels_and_skips_what_it_cannot_read() {
    let text = concat!(
        "caddy_http_request_duration_seconds_count{code=\"200\",handler=\"headers\",host=\"a.example.com\",method=\"GET\",server=\"https\",extra=\"say \\\"hi\\\"\\\\\"} 4\n",
        "caddy_http_request_duration_seconds_count{code=\"200\",handler=\"headers\",host=\"b.example.com\",server=\"https\" broken\n",
        "caddy_http_request_duration_seconds_count{code=\"200\",handler=\"headers\",host=\"_other\",server=\"https\"} 9\n",
        "caddy_http_request_duration_seconds_count{code=\"200\",handler=\"headers\",host=\"c.example.com\",server=\"https\"} NaN\n",
        "garbage\n",
    );
    let found = parse(text).by_host;
    assert_eq!(found.len(), 1);
    assert_eq!(found["a.example.com"].requests(), 4.0);
}

#[test]
fn estimates_percentiles_within_the_buckets() {
    let buckets = [
        (0.01, 50.0),
        (0.1, 90.0),
        (1.0, 100.0),
        (f64::INFINITY, 100.0),
    ];
    assert!((quantile(&buckets, 0.5).unwrap() - 0.01).abs() < 1e-9);
    // The 95th of 100 falls halfway between 90 and 100, in (0.1, 1].
    assert!((quantile(&buckets, 0.95).unwrap() - 0.55).abs() < 1e-9);
    // Past the last finite bound: that bound.
    let slow = [(0.01, 0.0), (1.0, 1.0), (f64::INFINITY, 10.0)];
    assert_eq!(quantile(&slow, 0.95), Some(1.0));
    assert_eq!(quantile(&[(0.01, 0.0), (f64::INFINITY, 0.0)], 0.5), None);
    assert_eq!(quantile(&[], 0.5), None);
}

#[test]
fn maps_a_name_to_its_route_or_the_wildcard_above_it() {
    let routes = [
        "app.example.com".to_owned(),
        "*.w.example.com".to_owned(),
        "a.w.example.com".to_owned(),
    ];
    assert_eq!(
        route_of("app.example.com", &routes),
        Some("app.example.com")
    );
    assert_eq!(
        route_of("shop.w.example.com", &routes),
        Some("*.w.example.com")
    );
    // A name with its own route keeps it.
    assert_eq!(
        route_of("a.w.example.com", &routes),
        Some("a.w.example.com")
    );
    // One label deep only.
    assert_eq!(route_of("x.shop.w.example.com", &routes), None);
    assert_eq!(route_of("other.example.com", &routes), None);
}

#[test]
fn tells_what_each_route_served_since_the_last_read() {
    let routes = [route("app.example.com"), route("*.w.example.com")];
    let mut counter = Counter::default();
    // The first read only sets where counting starts.
    assert_eq!(
        counter.count(at("2026-12-14T10:00:02Z"), parse(METRICS), &routes),
        None
    );
    let more = METRICS
        .replace(
            r#"method="GET",server="https"} 1"#,
            r#"method="GET",server="https"} 4"#,
        )
        .replace(
            r#"method="GET",server="https",le="+Inf"} 1"#,
            r#"method="GET",server="https",le="+Inf"} 4"#,
        )
        .replace(
            r#"method="GET",server="https",le="0.05"} 1"#,
            r#"method="GET",server="https",le="0.05"} 4"#,
        );
    let (minute, served) = counter
        .count(at("2026-12-14T10:01:02Z"), parse(&more), &routes)
        .unwrap();
    // Stamped with the minute counting began.
    assert_eq!(minute, at("2026-12-14T10:00:00Z"));
    let app = served
        .iter()
        .find(|r| r.hostname == "app.example.com")
        .unwrap();
    assert_eq!((app.requests, app.status_2xx, app.status_5xx), (3, 3, 0));
    let wildcard = served
        .iter()
        .find(|r| r.hostname == "*.w.example.com")
        .unwrap();
    assert_eq!((wildcard.requests, wildcard.status_3xx), (3, 3));
    // Nothing grew: nothing to tell.
    let (_, served) = counter
        .count(at("2026-12-14T10:02:02Z"), parse(&more), &routes)
        .unwrap();
    assert!(served.is_empty());
}

#[test]
fn counts_everything_again_after_caddy_restarts() {
    let routes = [route("app.example.com")];
    let mut counter = Counter::default();
    let busy = METRICS.replace(r#"server="https"} 1"#, r#"server="https"} 50"#);
    counter.count(at("2026-12-14T10:00:02Z"), parse(&busy), &routes);
    let (_, served) = counter
        .count(at("2026-12-14T10:01:02Z"), parse(METRICS), &routes)
        .unwrap();
    let app = &served[0];
    assert_eq!((app.requests, app.status_2xx, app.status_5xx), (2, 1, 1));
    assert_eq!((app.bytes_in, app.bytes_out), (200, 1028));
    // One answer within 5 ms, the other within 50 ms.
    assert!((app.latency_p50_ms.unwrap() - 5.0).abs() < 1e-6);
    assert!(app.latency_p95_ms.unwrap() > 40.0 && app.latency_p95_ms.unwrap() <= 50.0);
}

#[test]
fn counts_everything_again_after_caddy_loads_a_configuration() {
    let routes = [route("app.example.com")];
    let mut counter = Counter::default();
    let busy = METRICS.replace(r#"server="https"} 1"#, r#"server="https"} 50"#);
    counter.count(at("2026-12-14T10:00:02Z"), parse(&busy), &routes);
    // As many requests as before, but all of them since the load.
    let (_, served) = counter
        .count(at("2026-12-14T10:01:02Z"), parse(&reloaded(&busy)), &routes)
        .unwrap();
    let app = &served[0];
    assert_eq!(
        (app.requests, app.status_2xx, app.status_5xx),
        (100, 50, 50)
    );
    // Without a load since, nothing grew.
    let (_, served) = counter
        .count(at("2026-12-14T10:02:02Z"), parse(&reloaded(&busy)), &routes)
        .unwrap();
    assert!(served.is_empty());
}

#[test]
fn counts_from_the_start_over_it_asked_for() {
    let routes = [route("app.example.com")];
    let mut counter = Counter::default();
    counter.count(at("2026-12-14T10:00:02Z"), parse(METRICS), &routes);
    counter.started_over(at("2026-12-14T10:00:03Z"));
    let (minute, served) = counter
        .count(
            at("2026-12-14T10:01:02Z"),
            parse(&reloaded(METRICS)),
            &routes,
        )
        .unwrap();
    assert_eq!(minute, at("2026-12-14T10:00:00Z"));
    assert_eq!(served[0].requests, 2);

    // Caddy did not load anything: nothing to tell, counting goes on
    // from that read.
    let mut counter = Counter::default();
    counter.count(at("2026-12-14T10:00:02Z"), parse(METRICS), &routes);
    counter.started_over(at("2026-12-14T10:00:03Z"));
    assert_eq!(
        counter.count(at("2026-12-14T10:01:02Z"), parse(METRICS), &routes),
        None
    );
    let more = METRICS.replace(
        r#"method="GET",server="https"} 1"#,
        r#"method="GET",server="https"} 3"#,
    );
    let (_, served) = counter
        .count(at("2026-12-14T10:02:02Z"), parse(&more), &routes)
        .unwrap();
    assert_eq!(served[0].requests, 2);
}

#[test]
fn tells_once_when_counting_stops_and_when_it_goes_on() {
    let mut health = Health::default();
    let tell = |health: &mut Health, now: &str, looked: &Looked| {
        health.after(at(now), looked, Replaced::default()).tell
    };
    let read = Looked::Read { unknown: 0 };
    let failed = Looked::Failed("no answer".into());
    assert_eq!(tell(&mut health, "2026-12-14T10:00:02Z", &read), None);
    // Nothing counted since the last read.
    assert_eq!(
        tell(&mut health, "2026-12-14T10:01:02Z", &failed),
        Some(Some(at("2026-12-14T10:00:02Z")))
    );
    assert_eq!(
        tell(&mut health, "2026-12-14T10:02:02Z", &Looked::TooLarge),
        None
    );
    assert_eq!(tell(&mut health, "2026-12-14T10:03:02Z", &read), Some(None));
    // Stopped from the first look: since then.
    let mut health = Health::default();
    assert_eq!(
        tell(&mut health, "2026-12-14T10:00:02Z", &failed),
        Some(Some(at("2026-12-14T10:00:02Z")))
    );
    // Nothing to count any more: no longer stopped, told once.
    assert_eq!(
        tell(&mut health, "2026-12-14T10:01:02Z", &Looked::Idle),
        Some(None)
    );
    assert_eq!(
        tell(&mut health, "2026-12-14T10:02:02Z", &Looked::Idle),
        None
    );
    // Stopped again from the first look after: since then.
    assert_eq!(
        tell(&mut health, "2026-12-14T10:03:02Z", &failed),
        Some(Some(at("2026-12-14T10:03:02Z")))
    );
}

#[test]
fn starts_the_counters_over_when_they_hold_too_many_names() {
    let mut health = Health::default();
    let start_over = |health: &mut Health, now: &str, looked: Looked| {
        health
            .after(at(now), &looked, Replaced::default())
            .start_over
    };
    let crowded = || Looked::Read {
        unknown: MAX_UNKNOWN_HOSTS + 1,
    };
    assert!(!start_over(
        &mut health,
        "2026-12-14T10:00:02Z",
        Looked::Read {
            unknown: MAX_UNKNOWN_HOSTS
        }
    ));
    assert!(!start_over(
        &mut health,
        "2026-12-14T10:00:02Z",
        Looked::Failed("no answer".into())
    ));
    assert!(start_over(&mut health, "2026-12-14T10:01:02Z", crowded()));
    health.started_over(at("2026-12-14T10:01:03Z"));
    // Not again within ten minutes.
    assert!(!start_over(&mut health, "2026-12-14T10:05:02Z", crowded()));
    assert!(!start_over(
        &mut health,
        "2026-12-14T10:10:02Z",
        Looked::TooLarge
    ));
    assert!(start_over(
        &mut health,
        "2026-12-14T10:11:03Z",
        Looked::TooLarge
    ));
}

#[test]
fn starts_over_when_caddy_keeps_too_many_configurations() {
    let mut health = Health::default();
    let start_over = |health: &mut Health, now: &str, looked: &Looked, configs| {
        health
            .after(at(now), looked, Replaced { configs, hosts: 0 })
            .start_over
    };
    let read = Looked::Read { unknown: 0 };
    assert!(!start_over(
        &mut health,
        "2026-12-14T10:00:02Z",
        &read,
        MAX_REPLACED
    ));
    // Whether the counters are read or not, counted or not.
    for looked in [read, Looked::Failed("no answer".into()), Looked::Idle] {
        assert!(start_over(
            &mut health,
            "2026-12-14T10:01:02Z",
            &looked,
            MAX_REPLACED + 1
        ));
    }
    health.started_over(at("2026-12-14T10:01:03Z"));
    // Not again within ten minutes.
    assert!(!start_over(
        &mut health,
        "2026-12-14T10:11:02Z",
        &Looked::Idle,
        MAX_REPLACED + 1
    ));
    assert!(start_over(
        &mut health,
        "2026-12-14T10:11:03Z",
        &Looked::Idle,
        MAX_REPLACED + 1
    ));
}

#[test]
fn counts_the_names_of_the_kept_configurations_with_the_running_ones() {
    let mut health = Health::default();
    let kept = Replaced {
        configs: 3,
        hosts: MAX_UNKNOWN_HOSTS - 10,
    };
    let start_over = |health: &mut Health, looked: &Looked| {
        health
            .after(at("2026-12-14T10:00:02Z"), looked, kept)
            .start_over
    };
    assert!(!start_over(&mut health, &Looked::Read { unknown: 10 }));
    assert!(!start_over(
        &mut health,
        &Looked::Failed("no answer".into())
    ));
    assert!(start_over(&mut health, &Looked::Read { unknown: 11 }));
    // The kept ones alone, while the running one cannot be read.
    let kept = Replaced {
        configs: 3,
        hosts: MAX_UNKNOWN_HOSTS + 1,
    };
    assert!(
        health
            .after(at("2026-12-14T10:00:02Z"), &Looked::Idle, kept)
            .start_over
    );
}

#[test]
fn keeps_count_of_the_configurations_until_their_streams_close() {
    let mut kept = Kept::default();
    assert_eq!(kept.at(at("2026-12-14T10:00:00Z")), Replaced::default());
    kept.replaced(at("2026-12-14T10:00:00Z"), 400);
    kept.replaced(at("2026-12-14T10:05:00Z"), 0);
    kept.replaced(at("2026-12-14T11:00:00Z"), 700);
    assert_eq!(
        kept.at(at("2026-12-14T11:00:00Z")),
        Replaced {
            configs: 3,
            hosts: 1100
        }
    );
    // Caddy closed the streams of the first one 24 hours after.
    assert_eq!(
        kept.at(at("2026-12-15T09:59:59Z")).configs,
        3,
        "kept until the delay ends"
    );
    assert_eq!(
        kept.at(at("2026-12-15T10:00:00Z")),
        Replaced {
            configs: 2,
            hosts: 700
        }
    );
    assert_eq!(kept.at(at("2026-12-15T11:00:00Z")), Replaced::default());
    // A new container keeps none.
    kept.replaced(at("2026-12-15T11:00:00Z"), 5);
    kept.clear();
    assert_eq!(kept.at(at("2026-12-15T11:00:00Z")), Replaced::default());
}

#[test]
fn a_name_seen_for_the_first_time_counts_whole() {
    let routes = [route("app.example.com"), route("*.w.example.com")];
    let mut counter = Counter::default();
    let without: String = METRICS
        .lines()
        .filter(|l| !l.contains("W.Example"))
        .map(|l| format!("{l}\n"))
        .collect();
    counter.count(at("2026-12-14T10:00:02Z"), parse(&without), &routes);
    let (_, served) = counter
        .count(at("2026-12-14T10:01:02Z"), parse(METRICS), &routes)
        .unwrap();
    assert_eq!(served.len(), 1);
    assert_eq!(served[0].hostname, "*.w.example.com");
    assert_eq!(served[0].requests, 1);
}

#[test]
fn reads_after_the_next_minute_starts() {
    assert_eq!(
        until_next_minute(at("2026-12-14T10:00:30Z")),
        Duration::from_secs(32)
    );
    assert_eq!(
        until_next_minute(at("2026-12-14T10:00:00Z")),
        Duration::from_secs(62)
    );
}

#[test]
fn lists_the_paths_and_clients_asked_most() {
    let line = |host: &str, uri: &str, client: &str, ts: f64| {
        serde_json::json!({
                "level": "info", "ts": ts, "logger": "http.log.access.hinoko",
                "msg": "handled request",
                "request": { "remote_ip": "10.0.0.1", "client_ip": client, "host": host, "uri": uri, "method": "GET" },
                "status": 200,
            })
            .to_string()
    };
    let lines = [
        line("app.example.com", "/", "1.1.1.1", 1_797_000_000.5),
        line(
            "app.example.com",
            "/login?next=/admin",
            "1.1.1.1",
            1_797_000_001.0,
        ),
        line("APP.example.com:443", "/login", "2.2.2.2", 1_797_000_002.0),
        line("other.example.com", "/login", "3.3.3.3", 1_797_000_003.0),
        r#"{"level":"info","ts":1797000004,"logger":"tls","msg":"certificate obtained"}"#
            .to_owned(),
        "not json".to_owned(),
    ];
    let routes = ["app.example.com".to_owned(), "other.example.com".to_owned()];
    let top = top_of(lines.iter().map(String::as_str), "app.example.com", &routes);
    assert_eq!(top.requests, 3);
    assert_eq!(top.since, Some(at("2026-12-11T14:40:00.500Z")));
    let entry = |value: &str, requests| TopEntry {
        value: value.into(),
        requests,
    };
    assert_eq!(top.paths, [entry("/login", 2), entry("/", 1)]);
    assert_eq!(top.clients, [entry("1.1.1.1", 2), entry("2.2.2.2", 1)]);

    let none = top_of(
        lines.iter().map(String::as_str),
        "quiet.example.com",
        &routes,
    );
    assert_eq!(none.requests, 0);
    assert_eq!(none.since, None);
    assert!(none.paths.is_empty());
}
