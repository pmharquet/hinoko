//! What Docker takes on disk, and what a prune of its images freed.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use hinoko_protocol::{AgentError, ComposeDisk, DockerDiskShare, DockerDiskUsage, PrunedImages};
use serde::Deserialize;

use super::{Mount, PROJECT_LABEL, WORKING_DIR_LABEL};
use crate::files::Failure;

/// What a prune freed, from Docker's answer.
pub(super) fn pruned(body: &[u8]) -> Result<PrunedImages, Failure> {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Pruned {
        #[serde(default)]
        space_reclaimed: u64,
    }
    serde_json::from_slice::<Pruned>(body)
        .map(|p| PrunedImages {
            space: p.space_reclaimed,
        })
        .map_err(|err| Failure::new(AgentError::Docker, format!("unexpected answer: {err}")))
}

/// Docker's disk use from its answer to `/system/df`: the totals it works
/// out since Engine 29 (API 1.52), else worked out from its lists as
/// `docker system df` does.
pub fn disk_usage(body: &[u8]) -> Result<DockerDiskUsage, Failure> {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Totals {
        #[serde(default)]
        total_count: u32,
        #[serde(default)]
        total_size: i64,
        #[serde(default)]
        reclaimable: i64,
    }
    #[derive(Deserialize, Default)]
    #[serde(rename_all = "PascalCase", default)]
    struct Image {
        size: i64,
        shared_size: i64,
        containers: i64,
    }
    #[derive(Deserialize, Default)]
    #[serde(rename_all = "PascalCase", default)]
    struct Container {
        size_rw: i64,
        state: String,
    }
    #[derive(Deserialize, Default)]
    #[serde(rename_all = "PascalCase", default)]
    struct Volume {
        usage_data: Option<VolumeUsage>,
    }
    #[derive(Deserialize, Default)]
    #[serde(rename_all = "PascalCase", default)]
    struct VolumeUsage {
        size: i64,
        ref_count: i64,
    }
    #[derive(Deserialize, Default)]
    #[serde(rename_all = "PascalCase", default)]
    struct Cache {
        size: i64,
        in_use: bool,
        shared: bool,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Df {
        image_usage: Option<Totals>,
        container_usage: Option<Totals>,
        volume_usage: Option<Totals>,
        build_cache_usage: Option<Totals>,
        #[serde(default)]
        layers_size: i64,
        #[serde(default, deserialize_with = "null_as_empty")]
        images: Vec<Image>,
        #[serde(default, deserialize_with = "null_as_empty")]
        containers: Vec<Container>,
        #[serde(default, deserialize_with = "null_as_empty")]
        volumes: Vec<Volume>,
        #[serde(default, deserialize_with = "null_as_empty")]
        build_cache: Vec<Cache>,
    }
    fn share(totals: &Totals) -> DockerDiskShare {
        DockerDiskShare {
            count: totals.total_count,
            size: bytes(totals.total_size),
            reclaimable: bytes(totals.reclaimable),
        }
    }
    fn count<T>(items: &[T]) -> u32 {
        u32::try_from(items.len()).unwrap_or(u32::MAX)
    }

    let df: Df = serde_json::from_slice(body)
        .map_err(|err| Failure::new(AgentError::Docker, format!("unexpected answer: {err}")))?;
    let images = df.image_usage.as_ref().map_or_else(
        || {
            let used: u64 = df
                .images
                .iter()
                .filter(|i| i.containers > 0 && i.size >= 0 && i.shared_size >= 0)
                .map(|i| bytes(i.size - i.shared_size))
                .sum();
            DockerDiskShare {
                count: count(&df.images),
                size: bytes(df.layers_size),
                reclaimable: bytes(df.layers_size).saturating_sub(used),
            }
        },
        share,
    );
    let containers = df.container_usage.as_ref().map_or_else(
        || DockerDiskShare {
            count: count(&df.containers),
            size: df.containers.iter().map(|c| bytes(c.size_rw)).sum(),
            reclaimable: df
                .containers
                .iter()
                .filter(|c| c.state != "running")
                .map(|c| bytes(c.size_rw))
                .sum(),
        },
        share,
    );
    let volumes = df.volume_usage.as_ref().map_or_else(
        || {
            let usage = || df.volumes.iter().filter_map(|v| v.usage_data.as_ref());
            DockerDiskShare {
                count: count(&df.volumes),
                size: usage().map(|u| bytes(u.size)).sum(),
                reclaimable: usage()
                    .filter(|u| u.ref_count == 0)
                    .map(|u| bytes(u.size))
                    .sum(),
            }
        },
        share,
    );
    let build_cache = df.build_cache_usage.as_ref().map_or_else(
        || {
            let own = || df.build_cache.iter().filter(|c| !c.shared);
            DockerDiskShare {
                count: count(&df.build_cache),
                size: own().map(|c| bytes(c.size)).sum(),
                reclaimable: own().filter(|c| !c.in_use).map(|c| bytes(c.size)).sum(),
            }
        },
        share,
    );
    Ok(DockerDiskUsage {
        images,
        containers,
        volumes,
        build_cache,
    })
}

fn null_as_empty<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Option::<Vec<T>>::deserialize(deserializer)?.unwrap_or_default())
}

/// Docker says -1 for a size it did not measure.
fn bytes(size: i64) -> u64 {
    u64::try_from(size).unwrap_or_default()
}

/// The images and volumes the containers of each Compose project use, from
/// Docker's answer to `/system/df` (see `ComposeDisk`). Docker 29 also lists
/// them under `ImageUsage`, `ContainerUsage` and `VolumeUsage`.
pub fn compose_disk(body: &[u8]) -> Result<Vec<ComposeDisk>, Failure> {
    #[derive(Deserialize, Default)]
    #[serde(rename_all = "PascalCase", default)]
    struct Container {
        #[serde(rename = "ImageID")]
        image_id: String,
        labels: Option<HashMap<String, String>>,
        #[serde(deserialize_with = "null_as_empty")]
        mounts: Vec<Mount>,
    }
    #[derive(Deserialize, Default)]
    #[serde(rename_all = "PascalCase", default)]
    struct Image {
        id: String,
        size: i64,
    }
    #[derive(Deserialize, Default)]
    #[serde(rename_all = "PascalCase", default)]
    struct Volume {
        name: String,
        labels: Option<HashMap<String, String>>,
        usage_data: Option<VolumeUsage>,
    }
    #[derive(Deserialize, Default)]
    #[serde(rename_all = "PascalCase", default)]
    struct VolumeUsage {
        size: i64,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase", bound(deserialize = "T: Deserialize<'de>"))]
    struct Usage<T> {
        #[serde(default = "Vec::new", deserialize_with = "null_as_empty")]
        items: Vec<T>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Df {
        #[serde(default, deserialize_with = "null_as_empty")]
        images: Vec<Image>,
        #[serde(default, deserialize_with = "null_as_empty")]
        containers: Vec<Container>,
        #[serde(default, deserialize_with = "null_as_empty")]
        volumes: Vec<Volume>,
        image_usage: Option<Usage<Image>>,
        container_usage: Option<Usage<Container>>,
        volume_usage: Option<Usage<Volume>>,
    }
    /// A Compose project, as its containers' labels give it.
    type Key = (Option<String>, Option<String>);
    /// The list Docker filled: the old one, or its 29's.
    fn either<T>(old: Vec<T>, new: Option<Usage<T>>) -> Vec<T> {
        match new {
            Some(usage) if old.is_empty() => usage.items,
            _ => old,
        }
    }
    /// Shares `size` evenly between its `users`.
    fn split(size: u64, users: &BTreeSet<Key>, into: &mut BTreeMap<Key, (u64, u64)>, volume: bool) {
        let count = u64::try_from(users.len()).unwrap_or(u64::MAX).max(1);
        let (share, mut rest) = (size / count, size % count);
        for key in users {
            let extra = u64::from(rest > 0);
            rest = rest.saturating_sub(1);
            let sizes = into.entry(key.clone()).or_default();
            let slot = if volume { &mut sizes.1 } else { &mut sizes.0 };
            *slot = slot.saturating_add(share + extra);
        }
    }

    let df: Df = serde_json::from_slice(body)
        .map_err(|err| Failure::new(AgentError::Docker, format!("unexpected answer: {err}")))?;
    let containers = either(df.containers, df.container_usage);
    let images = either(df.images, df.image_usage);
    let volumes = either(df.volumes, df.volume_usage);

    let mut sizes: BTreeMap<Key, (u64, u64)> = BTreeMap::new();
    let mut image_users: HashMap<&str, BTreeSet<Key>> = HashMap::new();
    let mut volume_users: HashMap<&str, BTreeSet<Key>> = HashMap::new();
    for container in &containers {
        let label = |key: &str| container.labels.as_ref().and_then(|l| l.get(key)).cloned();
        let key = (label(PROJECT_LABEL), label(WORKING_DIR_LABEL));
        sizes.entry(key.clone()).or_default();
        image_users
            .entry(container.image_id.as_str())
            .or_default()
            .insert(key.clone());
        for mount in &container.mounts {
            if let (true, Some(name)) = (mount.kind == "volume", mount.name.as_deref()) {
                volume_users.entry(name).or_default().insert(key.clone());
            }
        }
    }
    for image in &images {
        if let Some(users) = image_users.get(image.id.as_str()) {
            split(bytes(image.size), users, &mut sizes, false);
        }
    }
    for volume in &volumes {
        let size = volume.usage_data.as_ref().map_or(0, |u| bytes(u.size));
        if let Some(users) = volume_users.get(volume.name.as_str()) {
            split(size, users, &mut sizes, true);
            continue;
        }
        // Not mounted: to the containers of its Compose project, if any left.
        let Some(project) = volume.labels.as_ref().and_then(|l| l.get(PROJECT_LABEL)) else {
            continue;
        };
        let key = sizes
            .keys()
            .find(|(name, _)| name.as_ref() == Some(project))
            .cloned()
            .unwrap_or_else(|| (Some(project.clone()), None));
        split(size, &BTreeSet::from([key]), &mut sizes, true);
    }
    Ok(sizes
        .into_iter()
        .map(
            |((compose_project, working_dir), (images, volumes))| ComposeDisk {
                compose_project,
                working_dir,
                images,
                volumes,
            },
        )
        .collect())
}
