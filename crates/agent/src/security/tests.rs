use hinoko_protocol::{ContainerPort, ListeningPort};

use super::*;

fn status(check: &SecurityCheck) -> (Id, SecurityStatus, Finding) {
    (check.id, check.status, check.finding)
}

#[test]
fn tells_debian_and_ubuntu() {
    let debian = "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\n";
    let ubuntu = "NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\n";
    let mint = "ID=linuxmint\nID_LIKE=\"ubuntu debian\"\n";
    let fedora = "ID=fedora\nVERSION_ID=41\n";
    let alpine = "ID=alpine\n";
    assert!(is_debian_like(debian) && is_debian_like(ubuntu) && is_debian_like(mint));
    assert!(!is_debian_like(fedora) && !is_debian_like(alpine) && !is_debian_like(""));
}

fn firewall_of(files: FirewallFiles, debian: bool) -> (SecurityStatus, Finding, Option<String>) {
    let check = firewall(&files, debian);
    (
        check.status,
        check.finding,
        check.facts.get("tool").cloned(),
    )
}

#[test]
fn reads_ufw() {
    let on = FirewallFiles {
        ufw: Some("# /etc/ufw/ufw.conf\nENABLED=yes\nLOGLEVEL=low\n".into()),
        ufw_defaults: Some(
            "IPV6=yes\nDEFAULT_INPUT_POLICY=\"DROP\"\nDEFAULT_OUTPUT_POLICY=\"ACCEPT\"\n".into(),
        ),
        ..FirewallFiles::default()
    };
    assert_eq!(
        firewall_of(on, true),
        (
            SecurityStatus::Passed,
            Finding::FirewallOn,
            Some("ufw".into())
        )
    );
    let accepting = FirewallFiles {
        ufw: Some("ENABLED=yes\n".into()),
        ufw_defaults: Some("DEFAULT_INPUT_POLICY=\"ACCEPT\"\n".into()),
        ..FirewallFiles::default()
    };
    assert_eq!(
        firewall_of(accepting, true),
        (
            SecurityStatus::Failed,
            Finding::FirewallAccepts,
            Some("ufw".into())
        )
    );
    // Installed, as on the VPS of the issue, but never enabled.
    let off = FirewallFiles {
        ufw: Some("ENABLED=no\n".into()),
        ufw_defaults: Some("DEFAULT_INPUT_POLICY=\"DROP\"\n".into()),
        ..FirewallFiles::default()
    };
    assert_eq!(
        firewall_of(off, true),
        (SecurityStatus::Failed, Finding::NoFirewall, None)
    );
    // `IPV6=no`: IPv6 goes through, unless the server has none.
    let ipv4_only = || FirewallFiles {
        ufw: Some("ENABLED=yes\n".into()),
        ufw_defaults: Some("IPV6=no\nDEFAULT_INPUT_POLICY=\"DROP\"\n".into()),
        ..FirewallFiles::default()
    };
    assert_eq!(
        firewall_of(ipv4_only(), true),
        (
            SecurityStatus::Failed,
            Finding::FirewallIpv4Only,
            Some("ufw".into())
        )
    );
    assert_eq!(
        firewall_of(
            FirewallFiles {
                ipv6_off: true,
                ..ipv4_only()
            },
            true
        )
        .1,
        Finding::FirewallOn
    );
    assert_eq!(
        ufw_drops(Some("DEFAULT_INPUT_POLICY=\"REJECT\"\n")),
        Drops {
            v4: true,
            v6: false
        },
        "IPv6 is filtered only when ufw says so"
    );
}

#[test]
fn reads_nftables_and_iptables() {
    let nft = "#!/usr/sbin/nft -f\nflush ruleset\n\ntable inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\tct state established,related accept\n\t\tiif lo accept\n\t\ttcp dport { 22, 80, 443 } accept\n\t}\n\tchain forward {\n\t\ttype filter hook forward priority filter; policy drop;\n\t}\n\tchain output {\n\t\ttype filter hook output priority filter;\n\t}\n}\n";
    let both = Drops { v4: true, v6: true };
    let v4 = Drops {
        v4: true,
        v6: false,
    };
    assert_eq!(nft_drops_input(nft), both);
    // Debian's default: an input chain that accepts everything.
    let default = "flush ruleset\ntable inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter;\n\t}\n\tchain forward {\n\t\ttype filter hook forward priority filter; policy drop;\n\t}\n}\n";
    assert_eq!(nft_drops_input(default), Drops::default());
    // A comment does not count.
    assert_eq!(
        nft_drops_input(
            "table ip t {\n chain input {\n type filter hook input priority 0; # policy drop;\n }\n}\n"
        ),
        Drops::default()
    );
    // An `ip` table, named or not, filters IPv4 only; with an `ip6` one, both.
    let ip = "table ip filter {\n chain input {\n type filter hook input priority 0; policy drop;\n }\n}\n";
    assert_eq!(nft_drops_input(ip), v4);
    assert_eq!(nft_drops_input(&ip.replace("ip filter", "filter")), v4);
    let ip6 = ip.replace("table ip ", "table ip6 ");
    assert_eq!(nft_drops_input(&format!("{ip}{ip6}")), both);
    // A table's family does not leak into the next one's chains.
    let accepting_ip6 =
        "table ip6 filter {\n chain input {\n type filter hook input priority 0;\n }\n}\n";
    assert_eq!(nft_drops_input(&format!("{accepting_ip6}{ip}")), v4);
    // Statements that name the family and table of their chain.
    let added = "add table inet filter\nflush table inet filter\nadd chain inet filter input { type filter hook input priority 0; policy drop; }\n";
    assert_eq!(nft_drops_input(added), both);
    assert_eq!(
        nft_drops_input(
            "add chain filter input { type filter hook input priority 0; policy drop; }\n"
        ),
        v4
    );
    assert_eq!(
        firewall_of(
            FirewallFiles {
                nftables: Some(ip.into()),
                ..FirewallFiles::default()
            },
            true
        ),
        (
            SecurityStatus::Failed,
            Finding::FirewallIpv4Only,
            Some("nftables".into())
        )
    );
    assert_eq!(
        firewall_of(
            FirewallFiles {
                nftables: Some(nft.into()),
                ..FirewallFiles::default()
            },
            false
        ),
        (
            SecurityStatus::Passed,
            Finding::FirewallOn,
            Some("nftables".into())
        )
    );

    let policy = "*nat\n:INPUT ACCEPT [0:0]\nCOMMIT\n*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n-A INPUT -i lo -j ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT\n";
    assert!(iptables_drops_input(policy));
    let last_rule = "*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport 22 -j ACCEPT\n-A INPUT -j REJECT --reject-with icmp-host-prohibited\nCOMMIT\n";
    assert!(iptables_drops_input(last_rule));
    let open = "*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport 23 -j DROP\nCOMMIT\n*nat\n:INPUT DROP [0:0]\nCOMMIT\n";
    assert!(!iptables_drops_input(open));
    assert_eq!(
        firewall_of(
            FirewallFiles {
                iptables: Some(open.into()),
                ip6tables: Some(policy.into()),
                ..FirewallFiles::default()
            },
            true
        ),
        (
            SecurityStatus::Failed,
            Finding::FirewallAccepts,
            Some("iptables".into())
        )
    );
    // rules.v4 drops, but rules.v6 keeps Debian's `:INPUT ACCEPT`, or is missing.
    let v6_open =
        "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n";
    for ip6tables in [Some(v6_open.to_owned()), None] {
        assert_eq!(
            firewall_of(
                FirewallFiles {
                    iptables: Some(policy.into()),
                    ip6tables,
                    ..FirewallFiles::default()
                },
                true
            ),
            (
                SecurityStatus::Failed,
                Finding::FirewallIpv4Only,
                Some("iptables".into())
            )
        );
    }
    let v6_drop = "*filter\n:INPUT DROP [0:0]\n-A INPUT -i lo -j ACCEPT\n-A INPUT -p ipv6-icmp -j ACCEPT\nCOMMIT\n";
    assert_eq!(
        firewall_of(
            FirewallFiles {
                iptables: Some(policy.into()),
                ip6tables: Some(v6_drop.into()),
                ..FirewallFiles::default()
            },
            true
        ),
        (
            SecurityStatus::Passed,
            Finding::FirewallOn,
            Some("iptables".into())
        )
    );
}

#[test]
fn no_firewall_fails_on_debian_only() {
    assert_eq!(
        firewall_of(FirewallFiles::default(), true).1,
        Finding::NoFirewall
    );
    assert_eq!(
        firewall_of(FirewallFiles::default(), false),
        (SecurityStatus::NotChecked, Finding::UnsupportedSystem, None)
    );
}

/// `sshd -T` on a Debian 12 VPS as it came: passwords on, root with a key.
const SSHD_T: &str = "port 22\naddressfamily any\nlistenaddress [::]:22\nlistenaddress 0.0.0.0:22\nusepam yes\npermitrootlogin without-password\npasswordauthentication yes\nkbdinteractiveauthentication no\npubkeyauthentication yes\nauthenticationmethods any\nsubsystem sftp /usr/lib/openssh/sftp-server\n";

#[test]
fn reads_sshd_t() {
    let sshd = Sshd::from_dump(SSHD_T);
    assert_eq!(sshd.get("permitrootlogin"), Some("without-password"));
    assert_eq!(
        sshd.get("subsystem"),
        Some("sftp /usr/lib/openssh/sftp-server")
    );
    assert_eq!(
        ssh(Some(&sshd)).map(|c| status(&c)),
        [
            (Id::SshPassword, SecurityStatus::Failed, Finding::Passwords),
            (Id::SshRoot, SecurityStatus::Warning, Finding::RootKeysOnly),
        ]
    );

    let hardened = SSHD_T
        .replace("passwordauthentication yes", "passwordauthentication no")
        .replace("permitrootlogin without-password", "permitrootlogin no");
    assert_eq!(
        ssh(Some(&Sshd::from_dump(&hardened))).map(|c| c.finding),
        [Finding::KeysOnly, Finding::RootRefused]
    );

    // Passwords off, but keyboard-interactive asks PAM for one.
    let keyboard = SSHD_T
        .replace("passwordauthentication yes", "passwordauthentication no")
        .replace(
            "kbdinteractiveauthentication no",
            "kbdinteractiveauthentication yes",
        )
        .replace("permitrootlogin without-password", "permitrootlogin yes");
    assert_eq!(
        ssh(Some(&Sshd::from_dump(&keyboard))).map(|c| status(&c)),
        [
            (
                Id::SshPassword,
                SecurityStatus::Failed,
                Finding::KeyboardInteractive
            ),
            (Id::SshRoot, SecurityStatus::Failed, Finding::RootPassword),
        ]
    );

    // A password counts only where it is enough on its own.
    let both = SSHD_T.replace(
        "authenticationmethods any",
        "authenticationmethods publickey,password",
    );
    assert_eq!(
        ssh(Some(&Sshd::from_dump(&both)))[0].finding,
        Finding::KeysOnly
    );
    let either = SSHD_T.replace(
        "authenticationmethods any",
        "authenticationmethods publickey password",
    );
    assert_eq!(
        ssh(Some(&Sshd::from_dump(&either)))[0].finding,
        Finding::Passwords
    );
}

#[test]
fn reads_sshd_config_and_its_includes() {
    let main = "# Debian's default\nInclude /etc/ssh/sshd_config.d/*.conf\n\nKbdInteractiveAuthentication no\nUsePAM yes\nPasswordAuthentication yes\n\nMatch User backup\n\tPasswordAuthentication yes\n\tPermitRootLogin yes\n";
    // Included first: its value wins, as with sshd.
    let cloud = "PasswordAuthentication no\nPermitRootLogin=prohibit-password\n";
    let include = |pattern: &str| {
        assert_eq!(pattern, "/etc/ssh/sshd_config.d/*.conf");
        vec![cloud.to_owned()]
    };
    let sshd = Sshd::from_config(main, &include);
    assert_eq!(sshd.get("passwordauthentication"), Some("no"));
    assert_eq!(sshd.get("permitrootlogin"), Some("prohibit-password"));
    assert_eq!(sshd.get("usepam"), Some("yes"));
    assert_eq!(
        ssh(Some(&sshd)).map(|c| c.finding),
        [Finding::KeysOnly, Finding::RootKeysOnly]
    );

    // Nothing set: sshd's defaults let passwords in.
    let nothing = Sshd::from_config("# empty\n", &|_| Vec::new());
    assert_eq!(
        ssh(Some(&nothing)).map(|c| status(&c)),
        [
            (Id::SshPassword, SecurityStatus::Failed, Finding::Passwords),
            (Id::SshRoot, SecurityStatus::Warning, Finding::RootKeysOnly),
        ]
    );
    assert_eq!(
        ssh(None).map(|c| status(&c)),
        [
            (
                Id::SshPassword,
                SecurityStatus::NotChecked,
                Finding::NoSshServer
            ),
            (
                Id::SshRoot,
                SecurityStatus::NotChecked,
                Finding::NoSshServer
            ),
        ]
    );
}

fn socket(address: &str, port: u16, process: &str) -> ListeningPort {
    ListeningPort {
        protocol: TransportProtocol::Tcp,
        address: address.into(),
        port,
        process: Some(process.into()),
        pid: Some(1),
    }
}

fn container(name: &str, project: &str, ports: &[(&str, u16, &str)]) -> ContainerInfo {
    ContainerInfo {
        id: name.into(),
        name: name.into(),
        image: "img".into(),
        state: ContainerState::Running,
        health: None,
        exit_code: None,
        ports: ports
            .iter()
            .map(|(ip, public, protocol)| ContainerPort {
                private: *public,
                public: Some(*public),
                ip: Some((*ip).into()),
                protocol: (*protocol).into(),
            })
            .collect(),
        compose_project: Some(project.into()),
        compose_service: Some(name.into()),
        working_dir: None,
        restart_count: 0,
        created_at: "2026-12-01T00:00:00Z".parse().unwrap(),
        started_at: None,
        finished_at: None,
    }
}

#[test]
fn lists_the_ports_open_to_the_network() {
    // The `ss -tlnp` of the issue's VPS, as the agent reads it from /proc.
    let facts = NetworkFacts {
        interfaces: vec![],
        listening: vec![
            socket("0.0.0.0", 22, "sshd"),
            socket("0.0.0.0", 80, "docker-proxy"),
            socket("0.0.0.0", 5432, "docker-proxy"),
            socket("127.0.0.1", 8080, "docker-proxy"),
            socket("127.0.0.53", 53, "systemd-resolve"),
            socket("::", 3000, "node"),
            socket("10.0.0.5", 9100, "node_exporter"),
            socket("203.0.113.7", 2222, "sshd"),
        ],
    };
    let containers = [
        container(
            "proxy",
            "hinoko",
            &[("0.0.0.0", 80, "tcp"), ("::", 80, "tcp")],
        ),
        container(
            "hub",
            "hinoko",
            // Its TCP port is `hub_port`'s to tell.
            &[("0.0.0.0", 51820, "udp"), ("0.0.0.0", 8080, "tcp")],
        ),
        container(
            "db",
            "shop",
            &[("0.0.0.0", 5432, "tcp"), ("::", 5432, "tcp")],
        ),
        container("dns", "other", &[("", 53, "udp")]),
        // hinoko's own database: only its hub's ports are expected.
        ContainerInfo {
            compose_service: Some("db".into()),
            ..container("hinoko-db-1", "hinoko", &[("0.0.0.0", 5433, "tcp")])
        },
    ];
    let check = exposed_ports(Some(&facts), Some(&containers), Some("hinoko"));
    assert_eq!(
        status(&check),
        (
            Id::ExposedPorts,
            SecurityStatus::Warning,
            Finding::UnexpectedPorts
        )
    );
    let listed: Vec<_> = check
        .ports
        .iter()
        .map(|p| {
            (
                p.port,
                p.protocol,
                p.container.as_deref(),
                p.process.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        listed,
        [
            (53, TransportProtocol::Udp, Some("dns"), None),
            (3000, TransportProtocol::Tcp, None, Some("node")),
            (5432, TransportProtocol::Tcp, Some("db"), None),
            (5433, TransportProtocol::Tcp, Some("hinoko-db-1"), None),
        ]
    );
    assert_eq!(check.facts["count"], "4");
    assert_eq!(check.ports[2].compose_project.as_deref(), Some("shop"));

    // Without Docker, its proxy is listed as the program it is.
    let check = exposed_ports(Some(&facts), None, None);
    let ports: Vec<_> = check.ports.iter().map(|p| p.port).collect();
    assert_eq!(ports, [3000, 5432]);

    let quiet = NetworkFacts {
        interfaces: vec![],
        listening: vec![
            socket("0.0.0.0", 22, "sshd"),
            socket("127.0.0.1", 5432, "postgres"),
        ],
    };
    assert_eq!(
        exposed_ports(Some(&quiet), Some(&[]), None).finding,
        Finding::OnlyExpectedPorts
    );
    assert_eq!(
        exposed_ports(None, Some(&[]), None).status,
        SecurityStatus::NotChecked
    );
}

#[test]
fn tells_whether_the_hub_port_is_public() {
    let hub = |ip: &str| {
        container(
            "hinoko-hub-1",
            "hinoko",
            &[(ip, 8080, "tcp"), ("0.0.0.0", 51820, "udp")],
        )
    };
    let mut public = hub("0.0.0.0");
    public.compose_service = Some("hub".into());
    let check = hub_port(Some(&[public.clone()]), Some("hinoko"), true).unwrap();
    assert_eq!(
        status(&check),
        (Id::HubPort, SecurityStatus::Failed, Finding::HubPortPublic)
    );
    assert_eq!(
        check.ports.len(),
        1,
        "the tunnel's UDP port is not the hub's"
    );
    assert_eq!(check.ports[0].port, 8080);

    let mut private = hub("127.0.0.1");
    private.compose_service = Some("hub".into());
    assert_eq!(
        hub_port(Some(&[private]), Some("hinoko"), false)
            .unwrap()
            .finding,
        Finding::HubPortPrivate
    );
    // Another server: nothing to tell.
    assert!(hub_port(Some(&[public.clone()]), Some("other"), false).is_none());
    assert!(hub_port(Some(&[public.clone()]), None, false).is_none());
    assert!(hub_port(None, Some("hinoko"), false).is_none());
    // The hub's server, while Docker is out of reach or the hub restarts:
    // not checked, which keeps an alert open.
    let unknown = (Id::HubPort, SecurityStatus::NotChecked, Finding::CannotRun);
    assert_eq!(
        status(&hub_port(None, Some("hinoko"), true).unwrap()),
        unknown
    );
    assert_eq!(status(&hub_port(Some(&[]), None, true).unwrap()), unknown);
    let restarting = ContainerInfo {
        state: ContainerState::Restarting,
        ..public
    };
    assert_eq!(
        status(&hub_port(Some(&[restarting]), Some("hinoko"), false).unwrap()),
        unknown
    );
}

#[test]
fn tells_public_addresses() {
    for public in [
        "0.0.0.0",
        "::",
        "203.0.113.7",
        "2001:db8::1",
        "[::]",
        "::ffff:203.0.113.7",
    ] {
        assert!(is_public(public), "{public}");
    }
    for private in [
        "127.0.0.1",
        "10.1.2.3",
        "172.17.0.1",
        "192.168.1.15",
        "100.100.1.1",
        "169.254.1.1",
        "::1",
        "fd12::1",
        "fe80::1",
        "::ffff:127.0.0.1",
    ] {
        assert!(!is_public(private), "{private}");
    }
}

/// `apt-get -s dist-upgrade` on Debian 12 and Ubuntu 24.04.
const APT_DEBIAN: &str = "Reading package lists...\nBuilding dependency tree...\nCalculating upgrade...\nThe following packages will be upgraded:\n  libssl3 openssl tzdata\n3 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\nInst libssl3 [3.0.14-1~deb12u1] (3.0.15-1~deb12u1 Debian-Security:12/stable-security [amd64])\nInst openssl [3.0.14-1~deb12u1] (3.0.15-1~deb12u1 Debian-Security:12/stable-security [amd64])\nInst tzdata [2024a-0+deb12u1] (2024b-0+deb12u1 Debian:12.8/stable [all])\nConf libssl3 (3.0.15-1~deb12u1 Debian-Security:12/stable-security [amd64])\n";
const APT_UBUNTU: &str = "Inst libsecurity-utils [1.0-1] (1.0-2 Ubuntu:24.04/noble-updates [amd64])\nInst linux-image-generic [6.8.0.45.45] (6.8.0.48.48 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])\n";

#[test]
fn counts_security_upgrades() {
    assert_eq!(security_upgrades(APT_DEBIAN), 2);
    assert_eq!(
        security_upgrades(APT_UBUNTU),
        1,
        "a package name is not an archive"
    );
    assert_eq!(
        security_upgrades("0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"),
        0
    );
}

#[test]
fn old_package_lists_do_not_pass() {
    let now = SystemTime::now();
    let ago = |days: u64| Some(now - Duration::from_secs(days * 86_400 + 60));
    assert_eq!(
        status(&pending_upgrades(0, ago(1), now)),
        (
            Id::SecurityUpdates,
            SecurityStatus::Passed,
            Finding::UpToDate
        )
    );
    let old = pending_upgrades(0, ago(30), now);
    assert_eq!(
        status(&old),
        (
            Id::SecurityUpdates,
            SecurityStatus::Warning,
            Finding::PackageListsOld
        )
    );
    assert_eq!(old.facts["count"], "30");
    // Updates found in old lists still wait.
    assert_eq!(
        pending_upgrades(2, ago(30), now).finding,
        Finding::UpdatesPending
    );
    assert_eq!(
        pending_upgrades(0, None, now).status,
        SecurityStatus::NotChecked
    );
}

#[test]
fn reads_unattended_upgrades() {
    let auto =
        "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n"
            .to_owned();
    assert!(unattended_upgrades_on(std::slice::from_ref(&auto)));
    let off_later = [
        auto.clone(),
        "// turned off\nAPT::Periodic::Unattended-Upgrade \"0\";\n".into(),
    ];
    assert!(!unattended_upgrades_on(&off_later));
    assert!(!unattended_upgrades_on(&[
        "// APT::Periodic::Unattended-Upgrade \"1\";\n".into()
    ]));
    assert!(!unattended_upgrades_on(&[]));
    assert!(apt_reads("20auto-upgrades") && apt_reads("50unattended-upgrades"));
    assert!(!apt_reads("20auto-upgrades.dpkg-old") && !apt_reads("20auto-upgrades~"));
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hinoko-security-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn write(root: &Path, path: &str, text: &str) {
    let file = root.join(path.trim_start_matches('/'));
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(file, text).unwrap();
}

#[tokio::test]
async fn checks_a_debian_server_from_its_files() {
    let root = scratch("debian");
    write(&root, "/etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n");
    write(&root, "/etc/ufw/ufw.conf", "ENABLED=no\n");
    write(
        &root,
        "/etc/ssh/sshd_config",
        "Include /etc/ssh/sshd_config.d/*.conf\nUsePAM yes\nKbdInteractiveAuthentication no\n",
    );
    write(
        &root,
        "/etc/ssh/sshd_config.d/50-hardening.conf",
        "PasswordAuthentication no\nPermitRootLogin no\n",
    );
    write(
        &root,
        "/run/reboot-required",
        "*** System restart required ***\n",
    );
    write(
        &root,
        "/run/reboot-required.pkgs",
        "linux-image-6.1.0-28-amd64\nlinux-image-6.1.0-28-amd64\nlibc6\n",
    );
    write(&root, "/usr/bin/unattended-upgrade", "#!/usr/bin/python3\n");
    write(
        &root,
        "/etc/apt/apt.conf.d/20auto-upgrades",
        "APT::Periodic::Unattended-Upgrade \"1\";\n",
    );
    let lists = "/var/lib/apt/lists";
    write(&root, &format!("{lists}/lock"), "");
    write(&root, &format!("{lists}/partial/x"), "");
    let dated = |path: &str, days: u64| {
        let at = SystemTime::now() - Duration::from_secs(days * 86_400);
        std::fs::File::options()
            .write(true)
            .open(root.join(path.trim_start_matches('/')))
            .unwrap()
            .set_modified(at)
            .unwrap();
        at
    };
    for (file, days) in [
        ("deb.debian.org_debian_dists_bookworm_InRelease", 40),
        (
            "security.debian.org_debian-security_dists_bookworm-security_InRelease",
            9,
        ),
    ] {
        write(&root, &format!("{lists}/{file}"), "");
        dated(&format!("{lists}/{file}"), days);
    }
    let files = HostFiles::read(&root);
    let days = |at: Option<SystemTime>| {
        SystemTime::now()
            .duration_since(at.unwrap())
            .unwrap()
            .as_secs()
            / 86_400
    };
    assert_eq!(
        days(files.lists_refreshed),
        9,
        "the newest list, folders left out"
    );
    write(&root, "/var/lib/apt/periodic/update-success-stamp", "");
    dated("/var/lib/apt/periodic/update-success-stamp", 2);
    assert_eq!(days(HostFiles::read(&root).lists_refreshed), 2);
    assert!(files.os.as_deref().is_some_and(is_debian_like));
    assert_eq!(firewall(&files.firewall, true).finding, Finding::NoFirewall);

    // No command runs on a volume: SSH is read from its files.
    let sshd = sshd(&root).await;
    assert_eq!(
        ssh(sshd.as_ref()).map(|c| c.finding),
        [Finding::KeysOnly, Finding::RootRefused]
    );
    let [pending, reboot, automatic] = updates(&root, &files, true).await;
    // apt-get cannot run there: not checked, never passed.
    assert_eq!(
        status(&pending),
        (
            Id::SecurityUpdates,
            SecurityStatus::NotChecked,
            Finding::CannotRun
        )
    );
    assert_eq!(reboot.finding, Finding::RebootNeeded);
    assert_eq!(
        reboot.facts["packages"],
        "linux-image-6.1.0-28-amd64, libc6"
    );
    assert_eq!(automatic.finding, Finding::AutomaticUpdatesOn);

    let [_, _, automatic] = updates(&root, &HostFiles::default(), true).await;
    assert_eq!(automatic.status, SecurityStatus::Warning);
    let others = updates(&root, &files, false).await;
    assert!(
        others
            .iter()
            .all(|c| c.finding == Finding::UnsupportedSystem)
    );
    std::fs::remove_dir_all(&root).unwrap();
}

#[cfg(unix)]
#[test]
fn reads_the_services_started_at_boot() {
    let root = scratch("systemd");
    write(
        &root,
        "/etc/nftables.conf",
        "table inet filter {\n chain input {\n type filter hook input priority 0; policy drop;\n }\n}\n",
    );
    std::fs::create_dir_all(root.join("etc/systemd/system/sysinit.target.wants")).unwrap();
    let files = HostFiles::read(&root);
    assert!(files.firewall.nftables.is_none(), "not started at boot");
    // A link to a unit of the server, absent from the agent's container.
    std::os::unix::fs::symlink(
        "/lib/systemd/system/nftables.service",
        root.join("etc/systemd/system/sysinit.target.wants/nftables.service"),
    )
    .unwrap();
    let files = HostFiles::read(&root);
    assert_eq!(firewall(&files.firewall, true).finding, Finding::FirewallOn);
    assert!(files.firewall.iptables.is_none() && files.firewall.ip6tables.is_none());

    write(
        &root,
        "/etc/iptables/rules.v4",
        "*filter\n:INPUT DROP [0:0]\nCOMMIT\n",
    );
    write(
        &root,
        "/etc/iptables/rules.v6",
        "*filter\n:INPUT DROP [0:0]\nCOMMIT\n",
    );
    std::os::unix::fs::symlink(
        "/lib/systemd/system/netfilter-persistent.service",
        root.join("etc/systemd/system/sysinit.target.wants/netfilter-persistent.service"),
    )
    .unwrap();
    let files = HostFiles::read(&root);
    assert!(files.firewall.iptables.is_some() && files.firewall.ip6tables.is_some());
    std::fs::remove_dir_all(&root).unwrap();
}
