//! The fleet's object store as the orchestrator reaches it.
//!
//! Every node writes only under its own prefix, `nodes/<node>/`, with a key
//! scoped to that prefix and to reading `shared/`. The orchestrator's key
//! reads everything, writes only `shared/`, where published builds are
//! kept, and deletes under `nodes/`. The orchestrator signs short-lived
//! reads of another node's objects for a node taking up a sandbox, snapshot
//! or volume ([`grantable`]), copies a build a node reports from that node's
//! prefix into `shared/`, collects what no build in `shared/` names, and
//! collects the prefix of a node that was written off
//! ([`FleetStore::sweep_node`]), which no node is left to collect.
//!
//! Layout, under the store's prefix:
//!
//! ```text
//! nodes/<node>/sandboxes/...        written by <node> alone
//! nodes/<node>/snapshots/...
//! nodes/<node>/volumes/...
//! nodes/<node>/images/, blobs/, chunks.castr/, builds/
//! shared/builds/<hex>.json          written by the orchestrator alone
//! shared/images/<digest>.caibx
//! shared/chunks.castr/<first 4 hex>/<id>.cacnk
//! ```

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, SystemTime};

use futures::{StreamExt as _, TryStreamExt as _};
use opendal::layers::{RetryLayer, TimeoutLayer};
use opendal::{ErrorKind, HttpTransporter, Operator};
use opendal_http_transport_reqwest::ReqwestTransport;
use tonic::Status;

use burrow_common::datakey::Kind;

pub const NODES: &str = "nodes/";
pub const SHARED: &str = "shared/";
const BUILDS: &str = "builds/";
const IMAGES: &str = "images/";
const BLOBS: &str = "blobs/";

/// Keys one grant may name.
pub const MAX_GRANT: usize = 1000;
/// Indexes whose chunks are kept in memory, each read once per restore.
const INDEX_CACHE: usize = 256;
/// Copies in flight while a build is published.
const COPIES: usize = 16;
/// How old an object in `shared/` must be before the collector may take it.
const GRACE: Duration = Duration::from_secs(24 * 3600);

pub struct Options {
    pub url: String,
    pub endpoint: String,
    pub region: String,
    pub grant_ttl: Duration,
}

#[derive(Clone)]
pub struct FleetStore {
    op: Operator,
    ttl: Duration,
    describe: String,
    /// The chunk keys each index read for a grant names, by its path. An
    /// index is never rewritten under its key, which names its generation.
    indexes: std::sync::Arc<std::sync::Mutex<HashMap<String, std::sync::Arc<HashSet<String>>>>>,
    /// When each object was written and its size, which the in-memory store
    /// does not list.
    #[cfg(test)]
    written: std::sync::Arc<std::sync::Mutex<HashMap<String, (SystemTime, u64)>>>,
}

/// An object as a listing gives it.
#[derive(Debug, Clone)]
struct Listed {
    key: String,
    size: u64,
    modified: Option<SystemTime>,
}

impl Listed {
    fn is_older(&self, cutoff: SystemTime) -> bool {
        self.modified.is_some_and(|at| at <= cutoff)
    }
}

/// What a written-off node's prefix holds, as [`FleetStore::list_node`]
/// read it. Its chunks are listed by the sweep, once it knows what names
/// them.
pub struct NodePrefix {
    pub node: String,
    root: String,
    /// The stored state of each sandbox, snapshot and volume.
    pub objects: Vec<StoredObject>,
    /// Images, blobs, staged builds and probes.
    rest: Vec<Listed>,
}

/// One sandbox's, snapshot's or volume's directory in a node's prefix.
pub struct StoredObject {
    pub kind: Kind,
    pub id: String,
    /// Its manifest, `Null` when it has none.
    pub manifest: serde_json::Value,
    files: Vec<Listed>,
}

#[cfg(test)]
impl StoredObject {
    pub fn new(kind: Kind, id: &str, manifest: serde_json::Value) -> Self {
        Self {
            kind,
            id: id.into(),
            manifest,
            files: Vec::new(),
        }
    }
}

/// What one sweep of a node's prefix removed and left.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Swept {
    pub removed: u64,
    pub removed_bytes: u64,
    pub held: u64,
    pub held_bytes: u64,
}

/// The top-level directories of a node's prefix a sweep reads, chunks aside.
const NODE_DIRS: [&str; 7] = [
    "sandboxes/",
    "snapshots/",
    "volumes/",
    IMAGES,
    BLOBS,
    BUILDS,
    "probes/",
];
/// Deletes a sweep makes between checks that the node is still written off.
const SWEEP_BATCH: usize = 1000;

/// Whether a node is still written off, asked before each batch of a sweep.
pub type IsWrittenOff<'a> = dyn Fn() -> futures::future::BoxFuture<'a, bool> + Send + Sync + 'a;

/// The root of `node`'s objects.
pub fn node_root(node: &str) -> String {
    format!("{NODES}{node}/")
}

/// Whether a node taking up `kind` `id` may be granted a read of `key` under
/// the prefix holding its state: a key under the object's own directory, or
/// a chunk, blob or image, which are named by their content and so only by
/// whoever has read an index or manifest naming them.
pub fn grantable(kind: Kind, id: &str, key: &str) -> bool {
    let dir = object_dir(kind, id);
    let is_clean = !id.is_empty()
        && !id.contains('/')
        && !key.starts_with('/')
        && key
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..");
    is_clean
        && (key.starts_with(&dir)
            || key.starts_with(burrow_common::caibx::CHUNK_STORE)
            || key.starts_with(BLOBS)
            || key.starts_with(IMAGES))
}

/// The directory `kind` `id`'s own objects are under in a node's prefix.
pub fn object_dir(kind: Kind, id: &str) -> String {
    match kind {
        Kind::Sandbox => format!("sandboxes/{id}/"),
        Kind::Snapshot => format!("snapshots/{id}/"),
        Kind::Volume => format!("volumes/{id}/"),
    }
}

impl FleetStore {
    pub fn open(options: &Options) -> anyhow::Result<Self> {
        let rest = options
            .url
            .strip_prefix("s3://")
            .ok_or_else(|| anyhow::anyhow!("--object-store must be s3://bucket[/prefix]"))?;
        let (bucket, prefix) = match rest.split_once('/') {
            Some((bucket, prefix)) => (bucket, prefix.trim_matches('/')),
            None => (rest, ""),
        };
        if bucket.is_empty() {
            anyhow::bail!("--object-store names no bucket");
        }
        let access_key = std::env::var("AWS_ACCESS_KEY_ID").unwrap_or_default();
        let secret_key = std::env::var("AWS_SECRET_ACCESS_KEY").unwrap_or_default();
        if access_key.is_empty() || secret_key.is_empty() {
            anyhow::bail!("--object-store needs AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY");
        }
        let _ = rustls::crypto::ring::default_provider().install_default();
        let endpoint = options.endpoint.trim_end_matches('/');
        let mut http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .pool_idle_timeout(Duration::from_secs(30));
        // A plaintext endpoint needs no roots, and a host without any would
        // otherwise refuse to build the client.
        if endpoint.starts_with("http://") {
            http = http.tls_certs_only([]);
        }
        let http = http.build()?;
        let s3 = opendal::services::S3::default()
            .endpoint(endpoint)
            .region(&options.region)
            .bucket(bucket)
            .root(&format!("/{prefix}"))
            .access_key_id(&access_key)
            .secret_access_key(&secret_key)
            .disable_config_load()
            .disable_ec2_metadata();
        let base = Operator::new(s3)?;
        let transport = HttpTransporter::new(ReqwestTransport::new(http));
        let op = base
            .clone()
            .with_context(base.base_context().with_http_transport(transport))
            .layer(
                TimeoutLayer::new()
                    .with_timeout(Duration::from_secs(30))
                    .with_io_timeout(Duration::from_secs(30)),
            )
            .layer(
                RetryLayer::new()
                    .with_jitter()
                    .with_min_delay(Duration::from_millis(200))
                    .with_max_delay(Duration::from_secs(20))
                    .with_max_times(5),
            );
        Ok(Self {
            op,
            ttl: options.grant_ttl,
            describe: format!("s3://{bucket}/{prefix} at {endpoint}"),
            indexes: Default::default(),
            #[cfg(test)]
            written: Default::default(),
        })
    }

    /// A store held in memory, which signs nothing.
    #[cfg(test)]
    pub fn in_memory() -> Self {
        Self {
            op: Operator::new(opendal::services::Memory::default()).unwrap(),
            ttl: Duration::from_secs(60),
            describe: "memory".into(),
            indexes: Default::default(),
            written: Default::default(),
        }
    }

    /// Puts `bytes` at `key` as written `age` ago.
    #[cfg(test)]
    pub async fn put_aged(&self, key: &str, bytes: Vec<u8>, age: Duration) {
        let len = bytes.len() as u64;
        self.op.write(key, bytes).await.unwrap();
        self.written
            .lock()
            .unwrap()
            .insert(key.to_string(), (SystemTime::now() - age, len));
    }

    #[cfg(test)]
    pub async fn has(&self, key: &str) -> bool {
        self.exists(key).await.unwrap()
    }

    pub fn describe(&self) -> &str {
        &self.describe
    }

    pub(crate) fn operator(&self) -> &Operator {
        &self.op
    }

    /// How long a presigned read stays good.
    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// A presigned GET of `path`, relative to the store's prefix.
    pub async fn presign(&self, path: &str) -> Result<String, Status> {
        self.op
            .presign_read(path, self.ttl)
            .await
            .map(|signed| signed.uri().to_string())
            .map_err(|err| unavailable("presign", path, err))
    }

    /// The chunk keys the index at `path` names: a `.caibx`, or a sandbox's
    /// command log indexes. Read from the store once and kept.
    pub async fn named_chunks(
        &self,
        path: &str,
    ) -> Result<std::sync::Arc<HashSet<String>>, Status> {
        if let Some(named) = self.indexes.lock().unwrap().get(path) {
            return Ok(std::sync::Arc::clone(named));
        }
        let bytes = self
            .read(path)
            .await?
            .ok_or_else(|| Status::not_found(format!("no index at {path}")))?;
        let named = std::sync::Arc::new(chunks_named(path, &bytes)?);
        let mut indexes = self.indexes.lock().unwrap();
        if indexes.len() >= INDEX_CACHE {
            indexes.clear();
        }
        indexes.insert(path.to_string(), std::sync::Arc::clone(&named));
        Ok(named)
    }

    async fn read(&self, path: &str) -> Result<Option<Vec<u8>>, Status> {
        match self.op.read(path).await {
            Ok(bytes) => Ok(Some(bytes.to_vec())),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(unavailable("get", path, err)),
        }
    }

    async fn copy(&self, from: &str, to: &str) -> Result<(), Status> {
        self.op
            .copy(from, to)
            .await
            .map(drop)
            .map_err(|err| unavailable("copy", from, err))
    }

    async fn list_aged(&self, prefix: &str) -> Result<Vec<(String, Option<SystemTime>)>, Status> {
        Ok(self
            .list_sized(prefix)
            .await?
            .into_iter()
            .map(|listed| (listed.key, listed.modified))
            .collect())
    }

    async fn list_sized(&self, prefix: &str) -> Result<Vec<Listed>, Status> {
        let list = |err| unavailable("list", prefix, err);
        let mut lister = self
            .op
            .lister_with(prefix)
            .recursive(true)
            .await
            .map_err(list)?;
        let mut keys = Vec::new();
        while let Some(entry) = lister.try_next().await.map_err(list)? {
            let meta = entry.metadata();
            if meta.is_dir() {
                continue;
            }
            let (modified, size) = (
                meta.last_modified().map(SystemTime::from),
                meta.content_length(),
            );
            #[cfg(test)]
            let (modified, size) = match self.written.lock().unwrap().get(entry.path()) {
                Some(&(at, len)) => (Some(at), len),
                None => (modified, size),
            };
            keys.push(Listed {
                key: entry.path().to_string(),
                size,
                modified,
            });
        }
        Ok(keys)
    }

    async fn exists(&self, path: &str) -> Result<bool, Status> {
        match self.op.stat(path).await {
            Ok(_) => Ok(true),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
            Err(err) => Err(unavailable("head", path, err)),
        }
    }

    async fn modified(&self, path: &str) -> Result<Option<std::time::SystemTime>, Status> {
        match self.op.stat(path).await {
            Ok(meta) => Ok(meta.last_modified().map(std::time::SystemTime::from)),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(unavailable("head", path, err)),
        }
    }

    async fn delete(&self, path: &str) -> Result<(), Status> {
        self.op
            .delete(path)
            .await
            .map_err(|err| unavailable("delete", path, err))
    }

    /// Copies build `digest` from the prefix `from` (`nodes/<node>/`) into
    /// `shared/`: every chunk its files' indexes name, then each index, then
    /// its manifest, verified against the digest before anything is copied.
    pub async fn publish_build(&self, from: &str, digest: &str) -> Result<(), Status> {
        let started = std::time::Instant::now();
        let parsed = burrow_common::build::Digest::parse(digest)
            .ok_or_else(|| Status::invalid_argument(format!("{digest:?} is not a build digest")))?;
        let manifest_key = format!("{BUILDS}{}.json", parsed.hex());
        let source = format!("{from}{manifest_key}");
        let bytes = self.read(&source).await?.ok_or_else(|| {
            Status::failed_precondition(format!(
                "build {parsed} is not in the object store at {source}"
            ))
        })?;
        let text = String::from_utf8(bytes)
            .map_err(|_| Status::data_loss(format!("build {parsed}'s manifest is not UTF-8")))?;
        let manifest =
            burrow_common::build::Manifest::verified(&text, &parsed).map_err(Status::data_loss)?;
        let label = parsed.to_string();
        let mut copied = 0usize;
        for file in artifacts(&manifest)? {
            let index_key = format!("{IMAGES}{file}.caibx");
            let bytes = self
                .read(&format!("{from}{index_key}"))
                .await?
                .ok_or_else(|| {
                    Status::failed_precondition(format!(
                        "build {parsed} names {file}, which is not in the object store under {from}"
                    ))
                })?;
            let (body, _) = burrow_common::caibx::split_mac(&bytes);
            let index = burrow_common::caibx::decode(body)
                .map_err(|err| Status::data_loss(format!("index of {file}: {err}")))?;
            let chunks: HashSet<String> = index
                .digests()
                .map(|id| burrow_common::caibx::chunk_key(&id))
                .collect();
            copied += chunks.len();
            let label = &label;
            // A chunk the build shares with the build it was made from is
            // uploaded with that one alone, which is in `shared/` already.
            futures::stream::iter(chunks)
                .map(|key| async move {
                    let to = format!("{SHARED}{key}");
                    match self.op.copy(&format!("{from}{key}"), &to).await {
                        Ok(_) => Ok(()),
                        Err(err) if err.kind() == ErrorKind::NotFound => {
                            match self.exists(&to).await? {
                                true => Ok(()),
                                false => Err(Status::failed_precondition(format!(
                                    "build {label} names chunk {key}, which is neither under \
                                     {from} nor in {SHARED}"
                                ))),
                            }
                        }
                        Err(err) => Err(unavailable("copy", &key, err)),
                    }
                })
                .buffer_unordered(COPIES)
                .try_collect::<Vec<()>>()
                .await?;
            self.copy(
                &format!("{from}{index_key}"),
                &format!("{SHARED}{index_key}"),
            )
            .await?;
        }
        self.copy(&source, &format!("{SHARED}{manifest_key}"))
            .await?;
        tracing::info!(
            build = %parsed,
            from,
            chunks = copied,
            took_ms = started.elapsed().as_millis() as u64,
            "build published to the shared prefix"
        );
        Ok(())
    }

    /// The builds `shared/` has held for longer than `grace`.
    pub async fn stored_builds(&self, grace: Duration) -> Result<Vec<String>, Status> {
        let cutoff = std::time::SystemTime::now() - grace;
        let prefix = format!("{SHARED}{BUILDS}");
        Ok(self
            .list_aged(&prefix)
            .await?
            .into_iter()
            .filter(|(_, modified)| modified.is_some_and(|at| at <= cutoff))
            .filter_map(|(key, _)| {
                let hex = key.strip_prefix(&prefix)?.strip_suffix(".json")?;
                burrow_common::build::Digest::parse(hex).map(|digest| digest.to_string())
            })
            .collect())
    }

    /// Deletes a build's manifest from `shared/` unless it was published
    /// again within `grace`. Its files go with [`Self::collect_shared`].
    pub async fn purge_build(&self, digest: &str, grace: Duration) -> Result<bool, Status> {
        let parsed = burrow_common::build::Digest::parse(digest)
            .ok_or_else(|| Status::invalid_argument(format!("{digest:?} is not a build digest")))?;
        let key = format!("{SHARED}{BUILDS}{}.json", parsed.hex());
        let cutoff = std::time::SystemTime::now() - grace;
        match self.modified(&key).await? {
            Some(at) if at <= cutoff => {
                self.delete(&key).await?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Deletes the indexes and chunks in `shared/` that no build there names
    /// and that are older than a day. Returns how many of each went.
    pub async fn collect_shared(&self) -> Result<(usize, usize), Status> {
        let builds = format!("{SHARED}{BUILDS}");
        let mut wanted = HashSet::new();
        for (key, _) in self.list_aged(&builds).await? {
            let Some(digest) = key
                .strip_prefix(&builds)
                .and_then(|rest| rest.strip_suffix(".json"))
                .and_then(burrow_common::build::Digest::parse)
            else {
                continue;
            };
            let Some(bytes) = self.read(&key).await? else {
                continue;
            };
            // One that cannot be read stops the pass rather than leaving its
            // files unwanted.
            let text = String::from_utf8(bytes).map_err(|_| {
                Status::data_loss(format!("build {digest}'s manifest is not UTF-8"))
            })?;
            let manifest = burrow_common::build::Manifest::verified(&text, &digest)
                .map_err(Status::data_loss)?;
            wanted.extend(artifacts(&manifest)?);
        }
        let cutoff = std::time::SystemTime::now() - GRACE;
        let images = format!("{SHARED}{IMAGES}");
        let mut referenced = HashSet::new();
        let mut removed_images = 0;
        for (key, modified) in self.list_aged(&images).await? {
            let Some(file) = key
                .strip_prefix(&images)
                .and_then(|rest| rest.strip_suffix(".caibx"))
            else {
                continue;
            };
            if let Some(bytes) = self.read(&key).await? {
                let (body, _) = burrow_common::caibx::split_mac(&bytes);
                let index = burrow_common::caibx::decode(body)
                    .map_err(|err| Status::data_loss(format!("index {key}: {err}")))?;
                referenced.extend(index.digests());
            }
            if !wanted.contains(file) && modified.is_some_and(|at| at <= cutoff) {
                self.delete(&key).await?;
                removed_images += 1;
            }
        }
        let chunks = format!("{SHARED}{}", burrow_common::caibx::CHUNK_STORE);
        let mut removed_chunks = 0;
        for (key, modified) in self.list_aged(&chunks).await? {
            let Some(id) = key
                .rsplit('/')
                .next()
                .and_then(|name| name.strip_suffix(".cacnk"))
            else {
                continue;
            };
            if referenced.contains(id) || modified.is_none_or(|at| at > cutoff) {
                continue;
            }
            self.delete(&key).await?;
            removed_chunks += 1;
        }
        Ok((removed_images, removed_chunks))
    }

    /// Lists what a written-off node's prefix holds, and reads the manifest
    /// of every sandbox, snapshot and volume in it.
    pub async fn list_node(&self, node: &str) -> Result<NodePrefix, Status> {
        if node.is_empty() || node.contains('/') || node == "." || node == ".." {
            return Err(Status::invalid_argument(format!(
                "{node:?} is not a node id"
            )));
        }
        let root = node_root(node);
        let mut objects: BTreeMap<(&str, String), StoredObject> = BTreeMap::new();
        let mut rest = Vec::new();
        for dir in NODE_DIRS {
            let listed = self.list_sized(&format!("{root}{dir}")).await?;
            let kind = match dir {
                "sandboxes/" => Kind::Sandbox,
                "snapshots/" => Kind::Snapshot,
                "volumes/" => Kind::Volume,
                _ => {
                    rest.extend(listed);
                    continue;
                }
            };
            for file in listed {
                let Some((id, _)) = file
                    .key
                    .strip_prefix(&format!("{root}{dir}"))
                    .and_then(|rest| rest.split_once('/'))
                else {
                    rest.push(file);
                    continue;
                };
                objects
                    .entry((kind.as_str(), id.to_string()))
                    .or_insert_with(|| StoredObject {
                        kind,
                        id: id.to_string(),
                        manifest: serde_json::Value::Null,
                        files: Vec::new(),
                    })
                    .files
                    .push(file);
            }
        }
        let mut objects: Vec<StoredObject> = objects.into_values().collect();
        for object in &mut objects {
            let key = format!("{root}{}manifest.json", object_dir(object.kind, &object.id));
            if !object.files.iter().any(|file| file.key == key) {
                continue;
            }
            // One that cannot be read stops the sweep: taken for absent, its
            // state would be collected.
            if let Some(bytes) = self.read(&key).await? {
                object.manifest = serde_json::from_slice(&bytes)
                    .map_err(|err| Status::data_loss(format!("{key} is unreadable: {err}")))?;
            }
        }
        Ok(NodePrefix {
            node: node.to_string(),
            root,
            objects,
            rest,
        })
    }

    /// Collects a written-off node's prefix, which no node is left to
    /// collect. The stored state of every sandbox, snapshot and volume in
    /// `kept` stays, with its current generation, the images its manifest
    /// names, the chunks its indexes name and every blob; the rest goes once
    /// it is older than a day. `is_written_off` is asked before each batch of
    /// deletes, and a node back since stops the sweep: it collects its own.
    pub async fn sweep_node(
        &self,
        prefix: NodePrefix,
        kept: &HashSet<(Kind, String)>,
        is_written_off: &IsWrittenOff<'_>,
    ) -> Result<Swept, Status> {
        let NodePrefix {
            node,
            root,
            objects,
            rest,
        } = prefix;
        let cutoff = SystemTime::now() - GRACE;
        let mut swept = Swept::default();
        let mut doomed: Vec<Listed> = Vec::new();
        let mut named: HashSet<String> = HashSet::new();
        let mut wanted: HashSet<String> = HashSet::new();
        let mut is_any_kept = false;

        for object in objects {
            if !kept.contains(&(object.kind, object.id.clone())) {
                // Taken whole, and only once nothing in it is recent: a
                // node still writing there is not written off in its own
                // eyes, and its objects outlive the grace.
                if object.files.iter().all(|file| file.is_older(cutoff)) {
                    doomed.extend(object.files);
                    continue;
                }
                for file in object.files {
                    if is_index(&file.key)
                        && let Some(bytes) = self.read(&file.key).await?
                    {
                        named.extend(chunks_named(&file.key, &bytes)?);
                    }
                    swept.held += 1;
                    swept.held_bytes += file.size;
                }
                continue;
            }
            is_any_kept = true;
            if let Some(digest) = object.manifest["rootfs_digest"].as_str() {
                wanted.insert(digest.to_string());
            }
            for digest in object.manifest["data_digests"]
                .as_array()
                .into_iter()
                .flatten()
            {
                if let Some(digest) = digest.as_str() {
                    wanted.insert(digest.to_string());
                }
            }
            let dir = format!("{root}{}", object_dir(object.kind, &object.id));
            let current = match object.kind {
                Kind::Sandbox => object.manifest["generation"].as_u64(),
                _ => None,
            };
            for file in object.files {
                let generation = file
                    .key
                    .strip_prefix(&dir)
                    .and_then(|rest| rest.split_once('/'))
                    .and_then(|(generation, _)| generation.parse::<u64>().ok());
                let is_superseded =
                    current.is_some() && generation.is_some() && generation != current;
                if is_superseded && file.is_older(cutoff) {
                    doomed.push(file);
                    continue;
                }
                if is_index(&file.key)
                    && let Some(bytes) = self.read(&file.key).await?
                {
                    named.extend(chunks_named(&file.key, &bytes)?);
                }
                swept.held += 1;
                swept.held_bytes += file.size;
            }
        }

        let builds = format!("{root}{BUILDS}");
        for file in rest.iter().filter(|file| file.key.starts_with(&builds)) {
            if file.is_older(cutoff) {
                continue;
            }
            let Some(digest) = file
                .key
                .strip_prefix(&builds)
                .and_then(|rest| rest.strip_suffix(".json"))
                .and_then(burrow_common::build::Digest::parse)
            else {
                continue;
            };
            let Some(bytes) = self.read(&file.key).await? else {
                continue;
            };
            let text = String::from_utf8(bytes).map_err(|_| {
                Status::data_loss(format!("build {digest}'s manifest is not UTF-8"))
            })?;
            let manifest = burrow_common::build::Manifest::verified(&text, &digest)
                .map_err(Status::data_loss)?;
            wanted.extend(artifacts(&manifest)?);
        }
        let images = format!("{root}{IMAGES}");
        for file in rest {
            let is_doomed = if let Some(digest) = file
                .key
                .strip_prefix(&images)
                .and_then(|rest| rest.strip_suffix(".caibx"))
            {
                // Its chunks count for this pass even when it goes: an
                // upload naming it may be putting it again.
                if let Some(bytes) = self.read(&file.key).await? {
                    named.extend(chunks_named(&file.key, &bytes)?);
                }
                !wanted.contains(digest) && file.is_older(cutoff)
            } else if file.key.starts_with(&format!("{root}{BLOBS}")) {
                // A blob's name is sealed under the key of what uses it, so
                // all of them stay while anything does.
                !is_any_kept && file.is_older(cutoff)
            } else {
                file.is_older(cutoff)
            };
            match is_doomed {
                true => doomed.push(file),
                false => {
                    swept.held += 1;
                    swept.held_bytes += file.size;
                }
            }
        }
        self.delete_fenced(&node, doomed, &mut swept, is_written_off)
            .await?;

        // Listed only now that everything naming them has been read.
        let chunks = format!("{root}{}", burrow_common::caibx::CHUNK_STORE);
        let mut doomed = Vec::new();
        for file in self.list_sized(&chunks).await? {
            let is_named = file
                .key
                .strip_prefix(&root)
                .is_some_and(|key| named.contains(key));
            match !is_named && file.is_older(cutoff) {
                true => doomed.push(file),
                false => {
                    swept.held += 1;
                    swept.held_bytes += file.size;
                }
            }
        }
        self.delete_fenced(&node, doomed, &mut swept, is_written_off)
            .await?;
        Ok(swept)
    }

    /// Deletes `doomed` in batches, each only while `node` is still written
    /// off.
    async fn delete_fenced(
        &self,
        node: &str,
        doomed: Vec<Listed>,
        swept: &mut Swept,
        is_written_off: &IsWrittenOff<'_>,
    ) -> Result<(), Status> {
        for batch in doomed.chunks(SWEEP_BATCH) {
            if !is_written_off().await {
                return Err(Status::aborted(format!(
                    "node {node} is back; it collects its own prefix"
                )));
            }
            let keys: Vec<String> = batch.iter().map(|file| file.key.clone()).collect();
            futures::stream::iter(keys)
                .map(|key| async move {
                    match self.op.delete(&key).await {
                        Ok(()) => Ok(()),
                        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                            Err(Status::permission_denied(format!(
                                "the orchestrator's object-store key may not delete {key}; it \
                                 needs to delete under {NODES} to collect what written-off nodes \
                                 left"
                            )))
                        }
                        Err(err) => Err(unavailable("delete", &key, err)),
                    }
                })
                .buffer_unordered(COPIES)
                .try_collect::<Vec<()>>()
                .await?;
            swept.removed += batch.len() as u64;
            swept.removed_bytes += batch.iter().map(|file| file.size).sum::<u64>();
        }
        Ok(())
    }
}

/// Whether `key` is an index a grant can name chunks by.
pub fn is_index(key: &str) -> bool {
    key.ends_with(".caibx")
        || key.ends_with(burrow_common::pack::INDEX_SUFFIX)
        || key.ends_with(COMMAND_LOGS)
}

/// A sandbox generation's command log indexes, as one object.
const COMMAND_LOGS: &str = "/command-logs.json";

/// The chunk keys an index's bytes name.
pub(crate) fn chunks_named(path: &str, bytes: &[u8]) -> Result<HashSet<String>, Status> {
    let unreadable = |err: String| Status::data_loss(format!("index {path} is unreadable: {err}"));
    if path.ends_with(burrow_common::pack::INDEX_SUFFIX) {
        let (body, _) = burrow_common::caibx::split_mac(bytes);
        return Ok(burrow_common::pack::decode(body)
            .map_err(unreadable)?
            .objects()
            .map(|id| burrow_common::caibx::chunk_key(&id))
            .collect());
    }
    let indexes = match path.ends_with(COMMAND_LOGS) {
        true => serde_json::from_slice::<BTreeMap<String, burrow_common::caibx::ImageIndex>>(bytes)
            .map_err(|err| unreadable(err.to_string()))?
            .into_values()
            .collect(),
        false => {
            let (body, _) = burrow_common::caibx::split_mac(bytes);
            vec![burrow_common::caibx::decode(body).map_err(unreadable)?]
        }
    };
    Ok(indexes
        .iter()
        .flat_map(|index| index.digests())
        .map(|id| burrow_common::caibx::chunk_key(&id))
        .collect())
}

/// The digests of a build's files: its disk, its kernel and the others it
/// names.
fn artifacts(manifest: &burrow_common::build::Manifest) -> Result<Vec<String>, Status> {
    let mut files = vec![manifest.rootfs.digest.clone()];
    if !manifest.kernel.is_empty() {
        files.push(manifest.kernel.clone());
    }
    files.extend(manifest.files.values().cloned());
    for digest in &files {
        let is_digest = digest.len() == 64
            && digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !is_digest {
            return Err(Status::data_loss(format!(
                "{digest:?} is not a sha-256 digest"
            )));
        }
    }
    Ok(files)
}

fn unavailable(what: &str, key: &str, err: opendal::Error) -> Status {
    Status::unavailable(format!("object store {what} {key}: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A grant names a chunk only through an index that lists it: the
    /// chunks of a disk index and of every command log of a generation.
    #[test]
    fn an_index_names_exactly_its_chunks() {
        let index = burrow_common::caibx::ImageIndex {
            size: 2 * burrow_common::caibx::CHUNK_SIZE,
            chunk_size: burrow_common::caibx::CHUNK_SIZE,
            chunks: [(0, "ab".repeat(32))].into(),
        };
        let bytes = burrow_common::caibx::encode(&index).unwrap();
        let named = chunks_named("sandboxes/s/1/root.ext4.caibx", &bytes).unwrap();
        let packed = burrow_common::pack::PackIndex {
            size: burrow_common::pack::SEGMENT,
            segments: [(
                0,
                burrow_common::pack::Segment {
                    id: "cd".repeat(32),
                    place: burrow_common::pack::Place::Packed {
                        pack: "ef".repeat(32),
                        offset: 0,
                        len: 10,
                        pages: Default::default(),
                    },
                },
            )]
            .into(),
            packs: [("ef".repeat(32), 10)].into(),
        };
        let mut bytes = burrow_common::pack::encode(&packed).unwrap();
        bytes.extend_from_slice(&[7; 32]);
        bytes.extend_from_slice(burrow_common::caibx::INDEX_MAC);
        assert!(is_index("sandboxes/s/1/snapshot.mem.bpix"));
        assert_eq!(
            chunks_named("sandboxes/s/1/snapshot.mem.bpix", &bytes).unwrap(),
            [burrow_common::caibx::chunk_key(&"ef".repeat(32))].into()
        );
        assert!(named.contains(&burrow_common::caibx::chunk_key(&"ab".repeat(32))));
        assert!(named.contains(&burrow_common::caibx::chunk_key(
            &burrow_common::caibx::zero_id(burrow_common::caibx::CHUNK_SIZE)
        )));
        assert_eq!(named.len(), 2);
        let logs = serde_json::to_vec(&BTreeMap::from([("a.log", &index)])).unwrap();
        assert_eq!(
            chunks_named("sandboxes/s/1/command-logs.json", &logs).unwrap(),
            named
        );
        assert!(chunks_named("sandboxes/s/1/root.ext4.caibx", b"junk").is_err());
        assert!(is_index("images/abc.caibx"));
        assert!(is_index("sandboxes/s/1/command-logs.json"));
        assert!(!is_index("sandboxes/s/manifest.json"));
    }

    #[test]
    fn a_grant_reaches_only_the_object_and_what_is_named_by_content() {
        let chunk = burrow_common::caibx::chunk_key(&"ab".repeat(32));
        assert!(grantable(
            Kind::Sandbox,
            "sbx_1",
            "sandboxes/sbx_1/manifest.json"
        ));
        assert!(grantable(
            Kind::Sandbox,
            "sbx_1",
            "sandboxes/sbx_1/17/root.ext4.caibx"
        ));
        assert!(grantable(Kind::Snapshot, "snap_1", &chunk));
        assert!(grantable(Kind::Volume, "data", "images/abc.caibx"));
        assert!(grantable(Kind::Volume, "data", "blobs/abc"));
        assert!(!grantable(
            Kind::Sandbox,
            "sbx_1",
            "sandboxes/sbx_2/manifest.json"
        ));
        assert!(!grantable(
            Kind::Sandbox,
            "sbx_1",
            "snapshots/sbx_1/manifest.json"
        ));
        assert!(!grantable(
            Kind::Sandbox,
            "sbx_1",
            "sandboxes/sbx_1/../sbx_2/x"
        ));
        assert!(!grantable(Kind::Sandbox, "sbx_1", "/sandboxes/sbx_1/x"));
        assert!(!grantable(
            Kind::Volume,
            "data",
            "volumes/database/manifest.json"
        ));
        assert!(!grantable(Kind::Sandbox, "", "sandboxes//x"));
        assert!(!grantable(Kind::Snapshot, "snap_1", "builds/x.json"));
    }

    const OLD: Duration = Duration::from_secs(2 * 24 * 3600);
    const NEW: Duration = Duration::ZERO;

    fn digest(n: u8) -> String {
        format!("{n:02x}").repeat(32)
    }

    fn index_of(n: u8) -> Vec<u8> {
        burrow_common::caibx::encode(&burrow_common::caibx::ImageIndex {
            size: burrow_common::caibx::CHUNK_SIZE,
            chunk_size: burrow_common::caibx::CHUNK_SIZE,
            chunks: [(0, digest(n))].into(),
        })
        .unwrap()
    }

    fn chunk(n: u8) -> String {
        format!("nodes/n1/{}", burrow_common::caibx::chunk_key(&digest(n)))
    }

    fn still(is_written_off: bool) -> impl Fn() -> futures::future::BoxFuture<'static, bool> {
        move || Box::pin(async move { is_written_off })
    }

    /// A written-off node's prefix: two sandboxes, one kept with a
    /// superseded generation, one gone; another still being written; a
    /// snapshot; an image its manifest names and one nothing names; a blob;
    /// a staged build; and chunks named, unnamed and recent.
    async fn written_off_prefix() -> FleetStore {
        let store = FleetStore::in_memory();
        let manifest = |generation: u64| {
            serde_json::to_vec(&serde_json::json!({
                "generation": generation,
                "rootfs_digest": digest(9),
            }))
            .unwrap()
        };
        let objects = [
            ("sandboxes/sbx_kept/manifest.json".into(), manifest(2), OLD),
            ("sandboxes/sbx_kept/1/memory.caibx".into(), index_of(1), OLD),
            ("sandboxes/sbx_kept/2/memory.caibx".into(), index_of(2), OLD),
            (
                "sandboxes/sbx_kept/2/vmstate".into(),
                b"state".to_vec(),
                OLD,
            ),
            ("sandboxes/sbx_gone/manifest.json".into(), manifest(5), OLD),
            (
                "sandboxes/sbx_gone/5/memory.caibx".into(),
                index_of(12),
                OLD,
            ),
            ("sandboxes/sbx_busy/manifest.json".into(), manifest(7), NEW),
            ("sandboxes/sbx_busy/6/memory.caibx".into(), index_of(3), OLD),
            (
                "snapshots/snap_kept/manifest.json".into(),
                b"{}".to_vec(),
                OLD,
            ),
            ("snapshots/snap_kept/memory.caibx".into(), index_of(4), OLD),
            (format!("images/{}.caibx", digest(9)), index_of(5), OLD),
            (format!("images/{}.caibx", digest(8)), index_of(6), OLD),
            (format!("blobs/{}", digest(7)), b"kernel".to_vec(), OLD),
            (format!("builds/{}.json", digest(6)), b"{}".to_vec(), OLD),
        ];
        let objects: Vec<(String, Vec<u8>, Duration)> = objects.into_iter().collect();
        for (key, bytes, age) in objects {
            store.put_aged(&format!("nodes/n1/{key}"), bytes, age).await;
        }
        for n in 1..=6 {
            store.put_aged(&chunk(n), vec![n], OLD).await;
        }
        store.put_aged(&chunk(10), vec![10], OLD).await;
        store.put_aged(&chunk(12), vec![12], OLD).await;
        store.put_aged(&chunk(11), vec![11], NEW).await;
        store
    }

    /// What a row keeps stays with its current generation and everything it
    /// names; the rest goes once older than the grace, and a directory still
    /// being written stays whole.
    #[tokio::test]
    async fn a_written_off_prefix_keeps_only_what_rows_reference() {
        let store = written_off_prefix().await;
        let prefix = store.list_node("n1").await.unwrap();
        let ids: Vec<&str> = prefix.objects.iter().map(|o| o.id.as_str()).collect();
        assert_eq!(ids, ["sbx_busy", "sbx_gone", "sbx_kept", "snap_kept"]);
        let kept = HashSet::from([
            (Kind::Sandbox, "sbx_kept".to_string()),
            (Kind::Snapshot, "snap_kept".to_string()),
        ]);
        let swept = store.sweep_node(prefix, &kept, &still(true)).await.unwrap();

        let root = "nodes/n1/";
        for gone in [
            format!("{root}sandboxes/sbx_kept/1/memory.caibx"),
            format!("{root}sandboxes/sbx_gone/manifest.json"),
            format!("{root}sandboxes/sbx_gone/5/memory.caibx"),
            format!("{root}images/{}.caibx", digest(8)),
            format!("{root}builds/{}.json", digest(6)),
            chunk(1),
            chunk(10),
            chunk(12),
        ] {
            assert!(!store.has(&gone).await, "{gone} should be collected");
        }
        for kept in [
            format!("{root}sandboxes/sbx_kept/manifest.json"),
            format!("{root}sandboxes/sbx_kept/2/memory.caibx"),
            format!("{root}sandboxes/sbx_kept/2/vmstate"),
            format!("{root}sandboxes/sbx_busy/manifest.json"),
            format!("{root}sandboxes/sbx_busy/6/memory.caibx"),
            format!("{root}snapshots/snap_kept/memory.caibx"),
            format!("{root}images/{}.caibx", digest(9)),
            format!("{root}blobs/{}", digest(7)),
            chunk(2),
            // Named by a directory still being written.
            chunk(3),
            chunk(4),
            chunk(5),
            // Named by the image that went, for this pass.
            chunk(6),
            chunk(11),
        ] {
            assert!(store.has(&kept).await, "{kept} should be kept");
        }
        assert_eq!(swept.removed, 8);
        assert_eq!(swept.held, 15);

        // The next pass takes what the image named, and nothing else.
        let prefix = store.list_node("n1").await.unwrap();
        let swept = store.sweep_node(prefix, &kept, &still(true)).await.unwrap();
        assert_eq!(swept.removed, 1);
        assert!(!store.has(&chunk(6)).await);
    }

    /// Once no row keeps anything there, everything older than the grace
    /// goes, blobs included.
    #[tokio::test]
    async fn a_prefix_nothing_references_is_emptied() {
        let store = written_off_prefix().await;
        for _ in 0..2 {
            let prefix = store.list_node("n1").await.unwrap();
            store
                .sweep_node(prefix, &HashSet::new(), &still(true))
                .await
                .unwrap();
        }
        let left: std::collections::BTreeSet<String> = store
            .list_sized("nodes/n1/")
            .await
            .unwrap()
            .into_iter()
            .map(|listed| listed.key)
            .collect();
        let busy = [
            "nodes/n1/sandboxes/sbx_busy/6/memory.caibx".to_string(),
            "nodes/n1/sandboxes/sbx_busy/manifest.json".to_string(),
            chunk(3),
            chunk(11),
        ];
        assert_eq!(left, busy.into_iter().collect());
    }

    /// A node that comes back before the sweep deletes anything keeps all
    /// of its prefix: the sweep stops at the first batch.
    #[tokio::test]
    async fn a_node_that_returns_stops_the_sweep() {
        let store = written_off_prefix().await;
        let before = store.list_sized("nodes/n1/").await.unwrap().len();
        let prefix = store.list_node("n1").await.unwrap();
        let stopped = store
            .sweep_node(prefix, &HashSet::new(), &still(false))
            .await
            .unwrap_err();
        assert_eq!(stopped.code(), tonic::Code::Aborted);
        assert_eq!(store.list_sized("nodes/n1/").await.unwrap().len(), before);
        assert!(store.list_node("n1/../n2").await.is_err());
    }

    /// A node that comes back part way through a sweep stops it at the next
    /// batch: what went before stays gone, nothing after is touched.
    #[tokio::test]
    async fn a_node_that_returns_mid_sweep_keeps_the_rest() {
        let store = written_off_prefix().await;
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let returns = {
            let asked = std::sync::Arc::clone(&asked);
            move || -> futures::future::BoxFuture<'static, bool> {
                let first = asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
                Box::pin(async move { first })
            }
        };
        let prefix = store.list_node("n1").await.unwrap();
        let stopped = store
            .sweep_node(prefix, &HashSet::new(), &returns)
            .await
            .unwrap_err();
        assert_eq!(stopped.code(), tonic::Code::Aborted);
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert!(!store.has("nodes/n1/sandboxes/sbx_gone/manifest.json").await);
        assert!(store.has(&chunk(10)).await);
        assert!(store.has(&chunk(12)).await);
    }
}
