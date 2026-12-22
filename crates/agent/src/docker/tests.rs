use super::*;

fn frame(stream: u8, payload: &str) -> Vec<u8> {
    let mut frame = vec![stream, 0, 0, 0];
    frame.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
    frame.extend_from_slice(payload.as_bytes());
    frame
}

fn texts(lines: &[LogLine]) -> Vec<(&str, LogSource)> {
    lines.iter().map(|l| (l.text.as_str(), l.source)).collect()
}

#[test]
fn splits_multiplexed_logs_into_lines() {
    let mut bytes = frame(1, "2026-12-12T10:00:00.123456789Z listening on :8080\n");
    bytes.extend(frame(2, "2026-12-12T10:00:01.000000000Z warning: slow\n"));
    bytes.extend(frame(1, "2026-12-12T10:00:02Z \n"));
    let mut decoder = LogDecoder::new(false);
    // Cut anywhere, even inside a header: lines come once whole.
    let (a, b) = bytes.split_at(5);
    assert!(decoder.push(a).unwrap().is_empty());
    let lines = decoder.push(b).unwrap();
    assert_eq!(
        texts(&lines),
        [
            ("listening on :8080", LogSource::Stdout),
            ("warning: slow", LogSource::Stderr),
            ("", LogSource::Stdout),
        ]
    );
    assert_eq!(
        lines[0].ts.unwrap().to_string(),
        "2026-12-12T10:00:00.123456789Z"
    );
    assert!(decoder.finish().is_empty());
}

#[test]
fn refuses_absurd_frames() {
    let mut decoder = LogDecoder::new(false);
    assert!(decoder.push(&[1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]).is_err());
}

#[test]
fn reads_terminal_logs_as_they_come() {
    let mut decoder = LogDecoder::new(true);
    let lines = decoder
            .push(b"2026-12-12T10:00:00Z \x1b[32mready\x1b[0m\r\n2026-12-12T10:00:01Z 10%\r50%\r100%\r\n2026-12-12T10:00:02Z no newline")
            .unwrap();
    assert_eq!(
        texts(&lines),
        [("ready", LogSource::Stdout), ("100%", LogSource::Stdout)]
    );
    let rest = decoder.finish();
    assert_eq!(texts(&rest), [("no newline", LogSource::Stdout)]);
    assert!(rest[0].ts.is_some());
}

#[test]
fn cuts_endless_lines() {
    let mut decoder = LogDecoder::new(true);
    let lines = decoder.push(&vec![b'x'; MAX_LINE + 10]).unwrap();
    assert_eq!(lines.len(), 1);
    assert!(lines[0].ts.is_none());
    assert!(lines[0].text.ends_with('…'));
    assert!(lines[0].text.len() <= MAX_LINE + '…'.len_utf8());
}

#[test]
fn cleans_terminal_output() {
    assert_eq!(clean("\x1b]0;title\x07plain\ttext\x00"), "plain\ttext");
    assert_eq!(clean("a\x1b(Bb\x1b7c"), "abc");
    assert_eq!(
        clean("é".repeat(MAX_LINE).as_str()).chars().last(),
        Some('…')
    );
}

#[test]
fn reads_an_inspected_container() {
    let inspect = r#"{
            "Id": "4f1c2a9b8e7d",
            "Name": "/hinoko-hub-1",
            "Created": "2026-12-01T08:00:00.5Z",
            "RestartCount": 2,
            "State": {"Status": "running", "ExitCode": 0, "StartedAt": "2026-12-12T09:00:00Z",
                      "FinishedAt": "0001-01-01T00:00:00Z", "Health": {"Status": "healthy"}},
            "Config": {"Image": "hinoko-hub", "Tty": false,
                       "Labels": {"com.docker.compose.project": "hinoko",
                                  "com.docker.compose.service": "hub",
                                  "com.docker.compose.project.working_dir": "/opt/hinoko"},
                       "ExposedPorts": {"8080/tcp": {}, "9090/udp": {}}},
            "HostConfig": {"PortBindings": {"8080/tcp": [{"HostIp": "", "HostPort": "8080"}]}},
            "NetworkSettings": {"Ports": {
                "8080/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}, {"HostIp": "::", "HostPort": "8080"}],
                "9090/udp": null}}
        }"#;
    let info = container_info(serde_json::from_str(inspect).unwrap());
    assert_eq!(info.name, "hinoko-hub-1");
    assert_eq!(info.state, ContainerState::Running);
    assert_eq!(info.health, Some(ContainerHealth::Healthy));
    assert_eq!(info.exit_code, None);
    assert_eq!(info.restart_count, 2);
    assert_eq!(info.working_dir.as_deref(), Some("/opt/hinoko"));
    assert_eq!(info.compose_service.as_deref(), Some("hub"));
    assert!(info.started_at.is_some());
    assert_eq!(info.finished_at, None);
    assert_eq!(
        info.ports,
        [
            ContainerPort {
                private: 8080,
                public: Some(8080),
                ip: Some("0.0.0.0".into()),
                protocol: "tcp".into()
            },
            ContainerPort {
                private: 9090,
                public: None,
                ip: None,
                protocol: "udp".into()
            },
        ]
    );
}

#[test]
fn reads_how_a_container_keeps_its_output() {
    let log = |inspect: &str| -> LogConfig {
        let inspect: Inspect = serde_json::from_str(inspect).unwrap();
        inspect.host_config.log_config
    };
    let bounded = log(
        r#"{"Id": "a", "HostConfig": {"LogConfig": {"Type": "json-file",
                "Config": {"max-file": "5", "max-size": "20m"}}}}"#,
    );
    assert_eq!(bounded.driver, "json-file");
    assert!(!bounded.is_unbounded());
    // Docker's default: every line is kept.
    let json_file =
        log(r#"{"Id": "a", "HostConfig": {"LogConfig": {"Type": "json-file", "Config": {}}}}"#);
    assert!(json_file.is_unbounded());
    assert!(
        log(r#"{"Id": "a", "HostConfig": {"LogConfig": {"Type": "json-file", "Config": null}}}"#)
            .is_unbounded()
    );
    assert!(log(r#"{"Id": "a", "HostConfig": {"LogConfig": {"Type": "json-file", "Config": {"max-size": "-1"}}}}"#).is_unbounded());
    // Another driver is the user's choice.
    assert!(
        !log(r#"{"Id": "a", "HostConfig": {"LogConfig": {"Type": "local", "Config": {}}}}"#)
            .is_unbounded()
    );
    assert!(
        !log(r#"{"Id": "a", "HostConfig": {"LogConfig": {"Type": "journald"}}}"#).is_unbounded()
    );
    // Nothing said: Docker's default.
    assert!(log(r#"{"Id": "a"}"#).is_unbounded());
}

#[test]
fn reads_a_stopped_container() {
    let inspect = r#"{"Id": "abc", "Name": "/job", "State": {"Status": "exited", "ExitCode": 3},
            "Config": {"Image": "busybox", "Labels": null},
            "HostConfig": {"PortBindings": {"80/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8000"}]}},
            "NetworkSettings": {"Ports": {}}}"#;
    let info = container_info(serde_json::from_str(inspect).unwrap());
    assert_eq!(info.state, ContainerState::Exited);
    assert_eq!(info.exit_code, Some(3));
    assert_eq!(info.compose_project, None);
    assert_eq!(info.created_at, Timestamp::UNIX_EPOCH);
    // Where it would be published once started.
    assert_eq!(info.ports[0].public, Some(8000));
    assert_eq!(info.ports[0].ip.as_deref(), Some("127.0.0.1"));
}

#[test]
fn reads_an_image_reference() {
    assert_eq!(split_image("caddy:2.11.9"), ("caddy", "2.11.9"));
    assert_eq!(split_image("caddy"), ("caddy", "latest"));
    assert_eq!(
        split_image("registry.example.com:5000/web/caddy"),
        ("registry.example.com:5000/web/caddy", "latest")
    );
    assert_eq!(
        split_image("registry.example.com:5000/caddy:2"),
        ("registry.example.com:5000/caddy", "2")
    );
    assert_eq!(split_image("caddy@sha256:abc"), ("caddy", "sha256:abc"));
    assert_eq!(
        split_image("caddy:2.11.9@sha256:abc"),
        ("caddy", "sha256:abc")
    );
    assert_eq!(
        split_image("registry.example.com:5000/caddy:2@sha256:abc"),
        ("registry.example.com:5000/caddy", "sha256:abc")
    );
    assert_eq!(escape("caddy:2.11.9"), "caddy%3A2.11.9");
    assert_eq!(escape("a/b c"), "a%2Fb%20c");
}

#[test]
fn finds_the_failure_of_a_pull() {
    let ok = br#"{"status":"Pulling from library/caddy","id":"2"}
{"status":"Digest: sha256:abc"}
{"status":"Status: Downloaded newer image for caddy:2"}"#;
    assert_eq!(pull_error(ok), None);
    let failed = br#"{"status":"Pulling from library/caddy"}
{"errorDetail":{"message":"manifest unknown"},"error":"manifest unknown"}"#;
    assert_eq!(pull_error(failed).as_deref(), Some("manifest unknown"));
}

#[test]
fn reads_the_mounts_of_a_container() {
    let inspect = r#"{"Id": "abc", "Name": "/agent", "State": {"Status": "running"},
            "Config": {"Image": "hinoko-agent", "Labels": {"hinoko.role": "proxy"}},
            "Mounts": [{"Type": "volume", "Name": "hinoko_dev-host", "Source": "/var/lib/docker/volumes/hinoko_dev-host/_data",
                        "Destination": "/host", "Driver": "local", "RW": true},
                       {"Type": "bind", "Source": "/", "Destination": "/host2", "RW": true}]}"#;
    let inspect: Inspect = serde_json::from_str(inspect).unwrap();
    assert_eq!(
        inspect.mounts,
        [
            Mount {
                kind: "volume".into(),
                name: Some("hinoko_dev-host".into()),
                source: "/var/lib/docker/volumes/hinoko_dev-host/_data".into(),
                destination: "/host".into(),
            },
            Mount {
                kind: "bind".into(),
                name: None,
                source: "/".into(),
                destination: "/host2".into(),
            },
        ]
    );
}

#[test]
fn reads_the_disk_use_totals_of_docker_29() {
    // As Docker 29 answers, its lists cut short.
    let body = br#"{"LayersSize":63753736739,"Images":[{"Containers":1,"Size":10,"SharedSize":0}],
            "Containers":[],"Volumes":null,"BuildCache":[],
            "ImageUsage":{"ActiveCount":25,"Reclaimable":49888579040,"TotalCount":39,"TotalSize":63753736739,"Items":[]},
            "ContainerUsage":{"ActiveCount":4,"Reclaimable":252973056,"TotalCount":30,"TotalSize":265113600,"Items":[]},
            "VolumeUsage":{"ActiveCount":25,"Reclaimable":14210117408,"TotalCount":143,"TotalSize":114832401080,"Items":[]},
            "BuildCacheUsage":{"Reclaimable":12641944391,"TotalCount":644,"TotalSize":37377984165,"Items":[]}}"#;
    let usage = disk_usage(body).unwrap();
    assert_eq!(
        usage.images,
        DockerDiskShare {
            count: 39,
            size: 63_753_736_739,
            reclaimable: 49_888_579_040
        }
    );
    assert_eq!(usage.containers.count, 30);
    assert_eq!(usage.volumes.size, 114_832_401_080);
    assert_eq!(usage.build_cache.reclaimable, 12_641_944_391);
}

#[test]
fn works_out_the_disk_use_of_an_older_docker() {
    // As Docker 28 answers: lists only.
    let body = br#"{"LayersSize":1000,
            "Images":[{"Size":600,"SharedSize":100,"Containers":2},{"Size":400,"SharedSize":100,"Containers":0}],
            "Containers":[{"SizeRw":50,"State":"running"},{"SizeRw":20,"State":"exited"},{"State":"created"}],
            "Volumes":[{"UsageData":{"Size":300,"RefCount":1}},{"UsageData":{"Size":70,"RefCount":0}},
                       {"UsageData":{"Size":-1,"RefCount":-1}},{"Name":"no usage"}],
            "BuildCache":[{"Size":40,"InUse":false,"Shared":false},{"Size":30,"InUse":true,"Shared":false},
                          {"Size":500,"InUse":false,"Shared":true}]}"#;
    let usage = disk_usage(body).unwrap();
    assert_eq!(
        usage,
        DockerDiskUsage {
            images: DockerDiskShare {
                count: 2,
                size: 1000,
                reclaimable: 500
            },
            containers: DockerDiskShare {
                count: 3,
                size: 70,
                reclaimable: 20
            },
            volumes: DockerDiskShare {
                count: 4,
                size: 370,
                reclaimable: 70
            },
            build_cache: DockerDiskShare {
                count: 3,
                size: 70,
                reclaimable: 40
            },
        }
    );
    assert!(disk_usage(b"not json").is_err());
}

#[test]
fn splits_images_and_volumes_by_compose_project() {
    let compose = |project: &str, dir: &str| {
        format!(
            r#"{{"com.docker.compose.project":"{project}","com.docker.compose.project.working_dir":"{dir}"}}"#
        )
    };
    let body = format!(
        r#"{{"Images":[{{"Id":"sha256:web","Size":1000}},{{"Id":"sha256:pg","Size":301}},
                         {{"Id":"sha256:unused","Size":5000}}],
                "Containers":[
                  {{"ImageID":"sha256:web","Labels":{shop},"Mounts":[{{"Type":"volume","Name":"shop_data"}}]}},
                  {{"ImageID":"sha256:pg","Labels":{shop},"Mounts":[{{"Type":"bind","Source":"/srv/shop/db"}}]}},
                  {{"ImageID":"sha256:pg","Labels":{blog},"Mounts":[{{"Type":"volume","Name":"shared"}}]}},
                  {{"ImageID":"sha256:pg","Labels":null,"Mounts":[{{"Type":"volume","Name":"shared"}}]}}],
                "Volumes":[{{"Name":"shop_data","UsageData":{{"Size":200}}}},
                           {{"Name":"shared","UsageData":{{"Size":11}}}},
                           {{"Name":"blog_cache","Labels":{{"com.docker.compose.project":"blog"}},"UsageData":{{"Size":40}}}},
                           {{"Name":"old_data","Labels":{{"com.docker.compose.project":"old"}},"UsageData":{{"Size":7}}}},
                           {{"Name":"stray","UsageData":{{"Size":-1}}}}]}}"#,
        shop = compose("shop", "/srv/shop"),
        blog = compose("blog", "/srv/blog"),
    );
    let disk = |project: Option<&str>, dir: Option<&str>, images, volumes| ComposeDisk {
        compose_project: project.map(Into::into),
        working_dir: dir.map(Into::into),
        images,
        volumes,
    };
    assert_eq!(
        compose_disk(body.as_bytes()).unwrap(),
        vec![
            // The containers Compose did not start. The postgres image,
            // used by three groups, is split in three and the shared
            // volume in two; the first group gets what is left over.
            disk(None, None, 101, 6),
            disk(Some("blog"), Some("/srv/blog"), 100, 45),
            // A project gone but for its volume.
            disk(Some("old"), None, 0, 7),
            disk(Some("shop"), Some("/srv/shop"), 1100, 200),
        ]
    );

    // As Docker 29 may answer: the lists under its totals only.
    let body = br#"{"Images":null,"Containers":[],"Volumes":null,
            "ImageUsage":{"Items":[{"Id":"sha256:a","Size":10}]},
            "ContainerUsage":{"Items":[{"ImageID":"sha256:a","Labels":{},"Mounts":null}]},
            "VolumeUsage":{"Items":null}}"#;
    assert_eq!(compose_disk(body).unwrap(), vec![disk(None, None, 10, 0)]);
    assert!(compose_disk(b"[]").is_err());
}

#[test]
fn tells_the_containers_without_a_network_of_their_own() {
    // As Docker 29 lists them; `b` is Compose's `network_mode: service:a`.
    let body = r#"[
            {"Id":"a1","Names":["/shop-a-1"],"HostConfig":{"NetworkMode":"shop_default"},
             "Labels":{"com.docker.compose.project":"shop","com.docker.compose.project.working_dir":"/srv/shop"}},
            {"Id":"b1","Names":["/shop-b-1"],"HostConfig":{"NetworkMode":"container:a1"},
             "Labels":{"com.docker.compose.project":"shop"}},
            {"Id":"c1","Names":["/c"],"HostConfig":{"NetworkMode":"host"}},
            {"Id":"d1","Names":["/d"],"HostConfig":{"NetworkMode":"none"}},
            {"Id":"e1","Names":["/e"],"HostConfig":{"NetworkMode":"bridge"},"Labels":null},
            {"Id":"f1","Names":["/f"]}
        ]"#;
    let summaries: Vec<Summary> = serde_json::from_str(body).unwrap();
    let running: Vec<Running> = summaries.into_iter().map(Running::from).collect();
    let own: Vec<_> = running
        .iter()
        .map(|r| (r.name.as_str(), r.own_network))
        .collect();
    assert_eq!(
        own,
        [
            ("shop-a-1", true),
            ("shop-b-1", false),
            ("c", false),
            ("d", false),
            ("e", true),
            ("f", true),
        ]
    );
    assert_eq!(
        running[0],
        Running {
            id: "a1".into(),
            name: "shop-a-1".into(),
            compose_project: Some("shop".into()),
            working_dir: Some("/srv/shop".into()),
            own_network: true,
        }
    );
}

#[test]
fn reads_the_traffic_and_disk_io_of_a_container() {
    let stats: Stats = serde_json::from_str(
            r#"{"networks":{"eth0":{"rx_bytes":100,"tx_bytes":10},"eth1":{"rx_bytes":5,"tx_bytes":1}},
                "blkio_stats":{"io_service_bytes_recursive":[{"op":"read","value":7},{"op":"write","value":3},
                                                            {"op":"Read","value":1},{"op":"Total","value":11}]}}"#,
        )
        .unwrap();
    assert_eq!(stats.network_total(), Some((105, 11)));
    assert_eq!(stats.block_total(), (8, 3));
    // On the host's network, and without disk accounting.
    let shared: Stats =
        serde_json::from_str(r#"{"blkio_stats":{"io_service_bytes_recursive":null}}"#).unwrap();
    assert_eq!(shared.network_total(), None);
    assert_eq!(shared.block_total(), (0, 0));
}

#[test]
fn reads_events_as_docker_sends_them() {
    // As Docker 29 sends them, cut anywhere.
    let bytes = concat!(
        r#"{"status":"die","id":"4f1c","from":"busybox","Type":"container","Action":"die","#,
        r#""Actor":{"ID":"4f1c","Attributes":{"exitCode":"1","name":"web"}},"scope":"local","#,
        r#""time":1765530000,"timeNano":1765530000000000000}"#,
        "\n",
        "not an event\n",
        r#"{"Type":"container","Action":"health_status: healthy","Actor":{"ID":"9a2b"}}"#,
        "\n",
        r#"{"Type":"network","Action":"connect","Actor":{"ID":"c260"}}"#,
    )
    .as_bytes();
    let mut decoder = EventDecoder::default();
    let (a, b) = bytes.split_at(40);
    assert!(decoder.push(a));
    assert_eq!(decoder.next(), None, "not a whole line yet");
    assert!(decoder.push(b));
    let event = |kind: &str, action: &str, id: &str| Event {
        kind: kind.into(),
        action: action.into(),
        actor: Actor {
            id: id.into(),
            attributes: HashMap::new(),
        },
    };
    let mut died = event("container", "die", "4f1c");
    died.actor.attributes = HashMap::from([
        ("exitCode".to_owned(), "1".to_owned()),
        ("name".to_owned(), "web".to_owned()),
    ]);
    assert_eq!(decoder.next(), Some(died));
    assert_eq!(
        decoder.next(),
        Some(event("container", "health_status: healthy", "9a2b"))
    );
    assert_eq!(decoder.next(), None, "the last line is not ended");
    assert!(decoder.push(b"\n"));
    assert_eq!(decoder.next(), Some(event("network", "connect", "c260")));
    // Endless: the stream is given up.
    assert!(!decoder.push(&vec![b'x'; MAX_EVENT + 1]));
}

/// A Linux container's stats as Docker 29 sends them on cgroup v2, after
/// two measures (`stream=false`).
const STATS_V2: &str = r#"{"read":"2026-12-14T08:00:01.5Z","preread":"2026-12-14T08:00:00.5Z",
        "pids_stats":{"current":3,"limit":38274},"num_procs":0,"storage_stats":{},
        "cpu_stats":{"cpu_usage":{"total_usage":2500000000,"usage_in_kernelmode":500000000,"usage_in_usermode":2000000000},
                     "system_cpu_usage":1000000000000,"online_cpus":4,
                     "throttling_data":{"periods":0,"throttled_periods":0,"throttled_time":0}},
        "precpu_stats":{"cpu_usage":{"total_usage":2000000000,"usage_in_kernelmode":400000000,"usage_in_usermode":1600000000},
                        "system_cpu_usage":996000000000,"online_cpus":4,
                        "throttling_data":{"periods":0,"throttled_periods":0,"throttled_time":0}},
        "memory_stats":{"usage":104857600,"limit":8589934592,
                        "stats":{"anon":73400320,"file":31457280,"inactive_file":20971520,"active_file":10485760,"pgfault":1234}},
        "name":"/web","id":"4f1c2a9b8e7d"}"#;

#[test]
fn reads_what_a_container_uses() {
    let stats: Stats = serde_json::from_str(STATS_V2).unwrap();
    // Half a second of CPU in 4 s of the server's 4 CPUs: half a core.
    assert_eq!(stats.cpu_since(&stats.precpu_stats), Some(50.0));
    // The inactive page cache is not counted, as in `docker stats`.
    assert_eq!(stats.memory_used(), 104_857_600 - 20_971_520);
    assert_eq!(stats.memory_stats.limit, 8_589_934_592);

    // `one-shot`: no previous measure from Docker.
    let one_shot: Stats = serde_json::from_str(
        r#"{"cpu_stats":{"cpu_usage":{"total_usage":7},"system_cpu_usage":9,"online_cpus":2},
                "precpu_stats":{"cpu_usage":{"total_usage":0},"throttling_data":{}},
                "memory_stats":{"usage":0,"limit":0}}"#,
    )
    .unwrap();
    assert_eq!(one_shot.cpu_since(&one_shot.precpu_stats), None);
    assert_eq!(one_shot.memory_used(), 0);
    // A previous measure that is not older: nothing to compare.
    assert_eq!(stats.cpu_since(&stats.cpu_stats), None);
}

#[test]
fn reads_what_a_container_uses_on_cgroup_v1() {
    let stats: Stats = serde_json::from_str(
            r#"{"cpu_stats":{"cpu_usage":{"total_usage":1300,"percpu_usage":[700,600]},"system_cpu_usage":3000},
                "precpu_stats":{"cpu_usage":{"total_usage":1000,"percpu_usage":[500,500]},"system_cpu_usage":2000},
                "memory_stats":{"usage":5000,"limit":9000,
                                "stats":{"cache":3000,"total_inactive_file":1000,"inactive_file":1500}}}"#,
        )
        .unwrap();
    // No `online_cpus` from older Docker: one per `percpu_usage`.
    assert_eq!(stats.cpu_since(&stats.precpu_stats), Some(60.0));
    assert_eq!(stats.memory_used(), 4000);
    // A counter above the usage is not taken.
    let mut odd = stats.clone();
    odd.memory_stats.usage = 1200;
    assert_eq!(odd.memory_used(), 1200 - 1000);
    odd.memory_stats.usage = 900;
    assert_eq!(odd.memory_used(), 900);
}

#[test]
fn reads_what_a_prune_freed() {
    let answer = br#"{"ImagesDeleted":[{"Untagged":"caddy:2.10"},{"Deleted":"sha256:abc"},{"Deleted":"sha256:def"}],"SpaceReclaimed":52428800}"#;
    assert_eq!(pruned(answer).unwrap(), PrunedImages { space: 52_428_800 });
    let nothing = br#"{"ImagesDeleted":null,"SpaceReclaimed":0}"#;
    assert_eq!(pruned(nothing).unwrap(), PrunedImages { space: 0 });
    assert!(pruned(b"oops").is_err());
    assert_eq!(UNUSED_IMAGES, r#"{"dangling":["false"]}"#);
    assert_eq!(
        escape(UNUSED_IMAGES),
        "%7B%22dangling%22%3A%5B%22false%22%5D%7D"
    );
}

fn frames(frames: &[(u8, &[u8])]) -> Vec<u8> {
    let mut stream = Vec::new();
    for (kind, data) in frames {
        stream.extend_from_slice(&[*kind, 0, 0, 0]);
        stream.extend_from_slice(&u32::try_from(data.len()).unwrap().to_be_bytes());
        stream.extend_from_slice(data);
    }
    stream
}

#[tokio::test]
async fn splits_a_process_s_output() {
    let stream = frames(&[
        (1, b"PGDMP"),
        (2, b"warning: "),
        (1, b""),
        (1, b"rest"),
        (2, b"done"),
    ]);
    let mut out = Vec::new();
    let stderr = demux(&mut &stream[..], &mut out).await.unwrap();
    assert_eq!(
        (out.as_slice(), stderr.as_slice()),
        (&b"PGDMPrest"[..], &b"warning: done"[..])
    );
    // Cut in the middle of a frame: the output is not whole.
    let cut = &stream[..stream.len() - 2];
    assert!(demux(&mut &cut[..], &mut Vec::new()).await.is_err());
}

#[tokio::test]
async fn keeps_the_end_of_stderr() {
    let noise = vec![b'x'; MAX_STDERR * 2];
    let stream = frames(&[(2, &noise), (2, b"the error")]);
    let stderr = demux(&mut &stream[..], &mut Vec::new()).await.unwrap();
    assert_eq!(stderr.len(), MAX_STDERR);
    assert!(stderr.ends_with(b"the error"));
}

#[test]
fn exec_ids_stay_in_their_path() {
    assert_eq!(
        created_id(br#"{"Id":"e2c27a73679d"}"#).unwrap(),
        "e2c27a73679d"
    );
    assert!(valid_exec("e2c27a73679dbf148242711bc1c69b79").is_ok());
    for bad in ["", "../containers/json", "a/b", "abc?x=1", &"a".repeat(129)] {
        assert!(valid_exec(bad).is_err(), "{bad}");
    }
}

#[test]
fn explains_refusals() {
    let failure = refused(
        StatusCode::NOT_FOUND,
        br#"{"message":"No such container: web"}"#,
    );
    assert_eq!(failure.code, AgentError::NotFound);
    assert!(failure.message.ends_with("No such container: web"));
    let failure = refused(StatusCode::CONFLICT, b"busy");
    assert_eq!(failure.code, AgentError::Docker);
}

#[test]
fn finds_the_socket_under_the_server_root() {
    let root = std::env::temp_dir().join(format!("hinoko-docker-{}", std::process::id()));
    let docker = Docker {
        socket: None,
        fs: HostFs::new(root.clone()),
    };
    assert_eq!(docker.socket(), root.join("var/run/docker.sock"));
    std::fs::create_dir_all(root.join("run")).unwrap();
    std::fs::write(root.join("run/docker.sock"), "").unwrap();
    assert_eq!(docker.socket(), root.join("run/docker.sock"));
    std::fs::remove_dir_all(&root).unwrap();
}

/// Against a real Docker: `HINOKO_TEST_CONTAINER` names a running
/// container that logs a line a second to each output; it is restarted.
/// E.g. `docker run -d --name hinoko-test busybox sh -c 'while true; do
/// echo out; echo err >&2; sleep 1; done'`. Passes without it (the CI runs
/// the ignored tests for the database ones).
#[cfg(unix)]
#[tokio::test]
#[ignore = "needs Docker and HINOKO_TEST_CONTAINER"]
async fn drives_a_real_docker() {
    let Ok(name) = std::env::var("HINOKO_TEST_CONTAINER") else {
        eprintln!("HINOKO_TEST_CONTAINER is not set: skipped");
        return;
    };
    let docker = Docker::new(HostFs::new("/".into()));
    let listed = docker.list().await.unwrap();
    let before = listed.iter().find(|c| c.name == name).expect("listed");
    assert_eq!(before.state, ContainerState::Running);

    async fn next(log: &mut LogReader) -> Vec<LogLine> {
        tokio::time::timeout(Duration::from_secs(10), log.next())
            .await
            .expect("lines in time")
            .expect("not ended")
            .expect("read")
    }
    let mut log = docker.follow(&name, 3, None).await.unwrap();
    let lines = next(&mut log).await;
    assert!(
        !lines.is_empty() && lines.iter().all(|l| l.ts.is_some()),
        "{lines:?}"
    );
    let more = next(&mut log).await;
    assert!(more[0].ts > lines.last().unwrap().ts, "new lines follow");

    let restarted = docker.act(&name, ContainerAction::Restart).await.unwrap();
    assert_eq!(restarted.state, ContainerState::Running);
    assert!(restarted.started_at > before.started_at);
    // The log of the stopped run ends.
    let ended = tokio::time::timeout(Duration::from_secs(30), async {
        while let Some(result) = log.next().await {
            result.unwrap();
        }
    })
    .await;
    assert!(ended.is_ok());

    let since = restarted.started_at;
    let mut resumed = docker.follow(&name, MAX_LOG_TAIL, since).await.unwrap();
    let lines = next(&mut resumed).await;
    assert!(
        lines.iter().all(|l| l.ts > since),
        "only the new run: {lines:?}"
    );

    // The last entries of both outputs: a page of as many as asked is full.
    tokio::time::sleep(Duration::from_secs(4)).await;
    let start = since.expect("started");
    let page = docker.lines_since(&name, start, 4).await.unwrap();
    assert!(page.full, "{page:?}");
    assert_eq!(page.lines.len(), 4, "{page:?}");
    for source in [LogSource::Stdout, LogSource::Stderr] {
        assert!(page.lines.iter().any(|l| l.source == source), "{page:?}");
    }
    let all = docker
        .lines_since(&name, start, MAX_LOG_TAIL)
        .await
        .unwrap();
    assert!(!all.full, "{all:?}");

    // From a time on, the oldest first, and only up to the end given.
    let first = page.lines[0].ts.unwrap();
    let until = page.lines.last().unwrap().ts.unwrap();
    let mut between = docker.lines_between(&name, start, until).await.unwrap();
    let mut read = Vec::new();
    while let Some(lines) = between.next().await {
        read.extend(lines.unwrap());
    }
    assert!(
        read.len() > page.lines.len(),
        "older ones than the page: {read:?}"
    );
    assert!(read[0].ts.unwrap() < first);
    assert_eq!(read.last().unwrap().ts, Some(until));
    assert!(read.windows(2).all(|w| w[0].ts <= w[1].ts));
    assert!(read.iter().any(|l| l.source == LogSource::Stderr));
    assert_eq!(
        docker
            .follow("hinoko-surely-missing", 1, None)
            .await
            .err()
            .map(|f| f.code),
        Some(AgentError::NotFound)
    );
}

#[tokio::test]
async fn without_docker_says_so() {
    let docker = Docker {
        socket: Some(std::env::temp_dir().join("hinoko-no-docker.sock")),
        fs: HostFs::new("/".into()),
    };
    let failure = docker.list().await.unwrap_err();
    assert_eq!(failure.code, AgentError::NoDocker);
}
