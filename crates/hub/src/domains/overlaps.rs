//! Overlaps of the domains, across every project: a wildcard and a name it
//! covers, and a port of a server that several projects share.

use std::collections::{BTreeMap, HashMap};

use hinoko_protocol::{DomainOverlap, OverlapKind};
use uuid::Uuid;

use crate::domains::{
    Endpoint,
    check::{covering_wildcard, wildcard_base},
};

/// For each domain, the others it collides with.
///
/// Names: a name and the wildcard right above it cover the same name. On two
/// projects or targets (ports, containers), both overlap (the exact name wins
/// for itself); on the same project and target, the name is redundant.
///
/// Ports: a port of a server is the entry point of one project. Domains of
/// several projects leading to the same port of the same server share it: each
/// names one domain of every other project there.
pub(super) fn overlaps(all: &[Endpoint]) -> HashMap<Uuid, Vec<DomainOverlap>> {
    let wildcards: HashMap<&str, &Endpoint> = all
        .iter()
        .filter(|e| wildcard_base(&e.hostname).is_some())
        .map(|e| (e.hostname.as_str(), e))
        .collect();
    let mut found: HashMap<Uuid, Vec<DomainOverlap>> = HashMap::new();
    for exact in all {
        let Some(wildcard) =
            covering_wildcard(&exact.hostname).and_then(|w| wildcards.get(w.as_str()).copied())
        else {
            continue;
        };
        if exact.project_id == wildcard.project_id && exact.lead() == wildcard.lead() {
            found
                .entry(exact.id)
                .or_default()
                .push(wildcard.as_overlap(OverlapKind::Redundant));
        } else {
            found
                .entry(exact.id)
                .or_default()
                .push(wildcard.as_overlap(OverlapKind::Overlap));
            found
                .entry(wildcard.id)
                .or_default()
                .push(exact.as_overlap(OverlapKind::Overlap));
        }
    }

    // A container's ports are its own: only ports of the server are shared.
    let mut by_port: HashMap<(Uuid, i32), Vec<&Endpoint>> = HashMap::new();
    for e in all {
        if let Some(port) = e.port {
            by_port.entry((e.server_id, port)).or_default().push(e);
        }
    }
    for group in by_port.values() {
        // Each project there, through its first domain by name.
        let mut projects: BTreeMap<Uuid, &Endpoint> = BTreeMap::new();
        for e in group {
            projects
                .entry(e.project_id)
                .and_modify(|first| {
                    if e.hostname < first.hostname {
                        *first = e;
                    }
                })
                .or_insert(e);
        }
        if projects.len() < 2 {
            continue;
        }
        for e in group {
            for (project_id, other) in &projects {
                if *project_id != e.project_id {
                    found
                        .entry(e.id)
                        .or_default()
                        .push(other.as_overlap(OverlapKind::PortShared));
                }
            }
        }
    }

    for list in found.values_mut() {
        list.sort_by(|a, b| {
            (a.kind == OverlapKind::PortShared, &a.hostname)
                .cmp(&(b.kind == OverlapKind::PortShared, &b.hostname))
        });
    }
    found
}
