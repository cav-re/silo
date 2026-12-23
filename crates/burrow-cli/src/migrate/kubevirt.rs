//! A KubeVirt VirtualMachine, read with `kubectl`.
//!
//! `kubectl` carries every way a kubeconfig authenticates, exec plugins and
//! cloud providers included, which a client of our own would have to
//! reimplement. Every call is a raw REST call, so no discovery runs and the
//! paths are exactly KubeVirt's. A containerDisk is an image the node pulls
//! itself. A PersistentVolumeClaim or DataVolume is exported with a
//! VirtualMachineExport and its gzip image read through the API server's
//! service proxy, then the export and its token are deleted.

use std::io::Read;
use std::process::{Command, Stdio};

use serde_json::{Value, json};

use super::{Firmware, Os, Vm};

/// How long an export may take to become ready.
const EXPORT_READY: std::time::Duration = std::time::Duration::from_secs(600);

/// The boot disk's contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootDisk {
    /// A containerDisk image, holding the disk under `/disk`.
    Image(String),
    /// A PersistentVolumeClaim, or the claim of a DataVolume.
    Claim(String),
}

/// A data disk's contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataDisk {
    /// A containerDisk image.
    Image(String),
    /// A PersistentVolumeClaim, or the claim of a DataVolume.
    Claim(String),
    /// An emptyDisk of this many bytes.
    Empty(u64),
}

/// A quantity as Kubernetes writes one, in bytes.
fn quantity(text: &str) -> Option<u64> {
    let split = text
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(text.len());
    let (number, suffix) = text.split_at(split);
    let number: f64 = number.parse().ok()?;
    let scale = match suffix {
        "" => 1.0,
        "m" => 0.001,
        "k" => 1e3,
        "M" => 1e6,
        "G" => 1e9,
        "T" => 1e12,
        "Ki" => 1024.0,
        "Mi" => 1024.0 * 1024.0,
        "Gi" => 1024.0 * 1024.0 * 1024.0,
        "Ti" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    Some((number * scale).ceil() as u64)
}

fn text<'a>(value: &'a Value, pointer: &str) -> Option<&'a str> {
    value.pointer(pointer).and_then(Value::as_str)
}

/// The OS the VM's labels, annotations or preference name.
fn os_hint(vm: &Value) -> Option<(Os, String)> {
    let named = |name: &str| match name.to_ascii_lowercase().starts_with("win") {
        true => Os::Windows,
        false => Os::Linux,
    };
    for pointer in [
        "/spec/template/metadata/annotations/vm.kubevirt.io~1os",
        "/metadata/annotations/vm.kubevirt.io~1os",
        "/metadata/labels/kubevirt.io~1os",
    ] {
        if let Some(os) = text(vm, pointer) {
            let key = pointer
                .rsplit('/')
                .next()
                .unwrap_or_default()
                .replace("~1", "/");
            return Some((named(os), format!("{key} {os}")));
        }
    }
    for pointer in ["/metadata/labels", "/spec/template/metadata/labels"] {
        if let Some(labels) = vm.pointer(pointer).and_then(Value::as_object)
            && let Some(os) = labels
                .keys()
                .find_map(|key| key.strip_prefix("os.template.kubevirt.io/"))
        {
            return Some((named(os), format!("label os.template.kubevirt.io/{os}")));
        }
    }
    if let Some(preference) = text(vm, "/spec/preference/name") {
        return Some((named(preference), format!("preference {preference}")));
    }
    vm.pointer("/spec/template/spec/domain/features/hyperv")
        .map(|_| (Os::Windows, "Hyper-V enlightenments".into()))
}

/// The buses a data disk may be on. Each becomes virtio in a sandbox.
const DATA_BUSES: [&str; 3] = ["virtio", "scsi", "sata"];

/// Maps a VirtualMachine, as the API returns it: the VM, its boot disk and
/// the disks carried over as data disks, in the VM's order.
pub fn parse(vm: &Value) -> anyhow::Result<(Vm, BootDisk, Vec<DataDisk>)> {
    let namespace = text(vm, "/metadata/namespace").unwrap_or("default");
    let name = text(vm, "/metadata/name").unwrap_or_default().to_string();
    let what = format!("KubeVirt VM {namespace}/{name}");
    let spec = vm
        .pointer("/spec/template/spec")
        .ok_or_else(|| anyhow::anyhow!("the {what} has no template"))?;
    let domain = &spec["domain"];
    let count = |key: &str| domain["cpu"][key].as_u64().unwrap_or(1);
    let vcpus = match domain.get("cpu") {
        Some(_) => count("cores") * count("sockets") * count("threads"),
        None => text(domain, "/resources/requests/cpu")
            .and_then(quantity)
            .unwrap_or(1)
            .max(1),
    };
    let mem_mib = text(domain, "/memory/guest")
        .or(text(domain, "/resources/requests/memory"))
        .and_then(quantity)
        .unwrap_or(0)
        >> 20;
    let firmware = match domain.pointer("/firmware/bootloader/efi") {
        Some(efi) => Firmware::Uefi {
            is_secure_boot: efi["secureBoot"].as_bool().unwrap_or(true),
        },
        None => Firmware::Bios,
    };
    let empty = Vec::new();
    let disks = domain["devices"]["disks"].as_array().unwrap_or(&empty);
    let volumes = spec["volumes"].as_array().unwrap_or(&empty);
    let volume = |name: &str| volumes.iter().find(|volume| volume["name"] == name);
    let is_cdrom = |disk: &Value| disk.get("cdrom").is_some();
    let boot = disks
        .iter()
        .enumerate()
        .filter(|(_, disk)| !is_cdrom(disk))
        .min_by_key(|(index, disk)| (disk["bootOrder"].as_u64().unwrap_or(u64::MAX), *index))
        .map(|(_, disk)| disk)
        .ok_or_else(|| anyhow::anyhow!("the {what} has no disk"))?;
    let boot_name = boot["name"].as_str().unwrap_or_default();
    let boot_volume = volume(boot_name)
        .ok_or_else(|| anyhow::anyhow!("the {what}'s disk {boot_name} has no volume"))?;
    let claim = |volume: &Value| {
        text(volume, "/persistentVolumeClaim/claimName")
            .or(text(volume, "/dataVolume/name"))
            .or(text(volume, "/ephemeral/persistentVolumeClaim/claimName"))
            .map(str::to_string)
    };
    let boot_disk = match (
        text(boot_volume, "/containerDisk/image"),
        claim(boot_volume),
    ) {
        (Some(image), _) => BootDisk::Image(image.to_string()),
        (None, Some(claim)) => BootDisk::Claim(claim),
        (None, None) => anyhow::bail!(
            "the {what} boots from volume {boot_name}, which is not a containerDisk, \
             PersistentVolumeClaim or DataVolume"
        ),
    };
    let bus = |disk: &Value| {
        text(disk, "/disk/bus")
            .or(text(disk, "/lun/bus"))
            .unwrap_or("virtio")
            .to_string()
    };
    let mut dropped = Vec::new();
    let mut data = Vec::new();
    let mut data_disks: Vec<(String, String)> = Vec::new();
    for disk in disks {
        let disk_name = disk["name"].as_str().unwrap_or_default();
        if disk_name == boot_name {
            continue;
        }
        let contents = volume(disk_name).and_then(|volume| {
            match (
                text(volume, "/containerDisk/image"),
                claim(volume),
                text(volume, "/emptyDisk/capacity").and_then(quantity),
            ) {
                (Some(image), _, _) => Some(DataDisk::Image(image.to_string())),
                (None, Some(claim), _) => Some(DataDisk::Claim(claim)),
                (None, None, Some(bytes)) => Some(DataDisk::Empty(bytes)),
                (None, None, None) => None,
            }
        });
        let refused = match contents {
            _ if is_cdrom(disk) => Some("a cdrom is not carried over".to_string()),
            _ if disk.get("lun").is_some() => Some("a lun is not carried over".to_string()),
            Some(_) if !DATA_BUSES.contains(&bus(disk).as_str()) => {
                Some(format!("it is on the {} bus", bus(disk)))
            }
            Some(_) if data.len() == super::MAX_DATA_DISKS => Some(format!(
                "a template has at most {} data disks",
                super::MAX_DATA_DISKS
            )),
            Some(contents) => {
                let taken: Vec<String> = data_disks
                    .iter()
                    .map(|(serial, _)| serial.clone())
                    .collect();
                let names = [disk["serial"].as_str().unwrap_or_default(), disk_name];
                data_disks.push((
                    super::serial_for(&names, &taken),
                    format!(
                        "{disk_name}: {}",
                        match &contents {
                            DataDisk::Image(image) => format!("containerDisk {image}"),
                            DataDisk::Claim(claim) => format!("claim {claim}"),
                            DataDisk::Empty(bytes) => format!("emptyDisk of {} MiB", bytes >> 20),
                        }
                    ),
                ));
                data.push(contents);
                continue;
            }
            None => None,
        };
        let what = volume(disk_name).map_or_else(
            || "no volume".to_string(),
            |volume| {
                let kind = volume
                    .as_object()
                    .and_then(|object| object.keys().find(|key| *key != "name"))
                    .map_or("volume", String::as_str);
                match (kind, claim(volume)) {
                    (_, Some(claim)) => format!("claim {claim}"),
                    ("cloudInitNoCloud" | "cloudInitConfigDrive", _) => {
                        let data = &volume[kind];
                        let user_data =
                            data["userData"]
                                .as_str()
                                .map(str::len)
                                .or(data["userDataBase64"]
                                    .as_str()
                                    .map(|data| data.len() * 3 / 4));
                        format!(
                            "{kind}: {} of user data{}{}; the agent replaces cloud-init, so \
                             apply what it did as steps on a template built from this one",
                            user_data.map_or("no".to_string(), |bytes| format!("{bytes} bytes")),
                            match data.get("networkData").or(data.get("networkDataBase64")) {
                                Some(_) => " and network data",
                                None => "",
                            },
                            match data.get("secretRef").or(data.get("userDataSecretRef")) {
                                Some(_) => " (in a secret)",
                                None => "",
                            }
                        )
                    }
                    (kind, None) => kind.to_string(),
                }
            },
        );
        let device = match is_cdrom(disk) {
            true => "cdrom",
            false if disk.get("lun").is_some() => "lun",
            false => "disk",
        };
        let why = refused.map_or_else(String::new, |why| format!(": {why}"));
        dropped.push(match what.starts_with("cloudInit") {
            true => what,
            false => format!("{device} {disk_name} ({what}){why}; attach a volume for its data"),
        });
    }
    let interfaces = domain["devices"]["interfaces"].as_array().unwrap_or(&empty);
    for interface in interfaces {
        let binding = interface
            .as_object()
            .and_then(|object| {
                object
                    .keys()
                    .find(|key| !matches!(key.as_str(), "name" | "model" | "macAddress" | "ports"))
            })
            .map_or("default", String::as_str);
        dropped.push(format!(
            "interface {} ({binding}, {}): each sandbox gets its own network",
            interface["name"].as_str().unwrap_or_default(),
            interface["model"].as_str().unwrap_or("virtio")
        ));
    }
    let is_virtio_net = (!interfaces.is_empty()).then(|| {
        interfaces
            .iter()
            .all(|interface| interface["model"].as_str().unwrap_or("virtio") == "virtio")
    });
    if let Some(instancetype) = text(vm, "/spec/instancetype/name") {
        dropped.push(format!(
            "instancetype {instancetype}: its shape is not read; give sandboxes theirs"
        ));
    }
    for (pointer, what) in [
        ("/devices/gpus", "GPUs are not passed through"),
        (
            "/devices/hostDevices",
            "host devices are not passed through",
        ),
        (
            "/devices/filesystems",
            "shared filesystems are not carried over; use a volume",
        ),
    ] {
        if domain
            .pointer(pointer)
            .and_then(Value::as_array)
            .is_some_and(|devices| !devices.is_empty())
        {
            dropped.push(what.to_string());
        }
    }
    let status = text(vm, "/status/printableStatus").unwrap_or("Stopped");
    Ok((
        Vm {
            what,
            name,
            os: os_hint(vm),
            firmware,
            is_tpm: domain.pointer("/devices/tpm").is_some(),
            vcpus: vcpus as u32,
            mem_mib,
            is_running: status != "Stopped",
            boot_disk: match &boot_disk {
                BootDisk::Image(image) => format!("{boot_name}: containerDisk {image}"),
                BootDisk::Claim(claim) => format!("{boot_name}: claim {claim}"),
            },
            boot_bus: bus(boot),
            is_virtio_net,
            data_disks,
            dropped,
        },
        boot_disk,
        data,
    ))
}

/// The REST calls a migration makes.
pub trait Api {
    fn get(&self, path: &str) -> anyhow::Result<Value>;
    fn create(&self, path: &str, body: &Value) -> anyhow::Result<()>;
    fn delete(&self, path: &str) -> anyhow::Result<()>;
    /// The body at `path`, read as it arrives.
    fn stream(&self, path: &str) -> anyhow::Result<Box<dyn Read + Send>>;
}

/// `kubectl` on a kubeconfig and context.
pub struct Kubectl {
    pub kubeconfig: Option<String>,
    pub context: Option<String>,
    pub program: String,
}

impl Kubectl {
    pub fn new(kubeconfig: Option<String>, context: Option<String>) -> Self {
        Self {
            kubeconfig,
            context,
            program: "kubectl".into(),
        }
    }

    fn command(&self, verb: &str, path: &str) -> Command {
        let mut command = Command::new(&self.program);
        if let Some(kubeconfig) = &self.kubeconfig {
            command.args(["--kubeconfig", kubeconfig]);
        }
        if let Some(context) = &self.context {
            command.args(["--context", context]);
        }
        command.args([verb, "--raw", path]);
        command
    }

    fn output(&self, mut command: Command, what: &str) -> anyhow::Result<Vec<u8>> {
        let output = command.output().map_err(|err| self.spawn_error(err))?;
        if !output.status.success() {
            anyhow::bail!(
                "kubectl {what}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(output.stdout)
    }

    fn spawn_error(&self, err: std::io::Error) -> anyhow::Error {
        match err.kind() {
            std::io::ErrorKind::NotFound => anyhow::anyhow!(
                "kubectl is not installed; a KubeVirt migration reads the VM with it"
            ),
            _ => anyhow::anyhow!("running kubectl: {err}"),
        }
    }
}

impl Api for Kubectl {
    fn get(&self, path: &str) -> anyhow::Result<Value> {
        let body = self.output(self.command("get", path), &format!("get {path}"))?;
        Ok(serde_json::from_slice(&body)?)
    }

    fn create(&self, path: &str, body: &Value) -> anyhow::Result<()> {
        let mut command = self.command("create", path);
        command.args(["-f", "-"]);
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().map_err(|err| self.spawn_error(err))?;
        let mut stdin = child.stdin.take().expect("piped");
        std::io::Write::write_all(&mut stdin, &serde_json::to_vec(body)?)?;
        drop(stdin);
        let output = child.wait_with_output()?;
        if !output.status.success() {
            anyhow::bail!(
                "kubectl create {path}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(())
    }

    fn delete(&self, path: &str) -> anyhow::Result<()> {
        self.output(self.command("delete", path), &format!("delete {path}"))
            .map(drop)
    }

    fn stream(&self, path: &str) -> anyhow::Result<Box<dyn Read + Send>> {
        let mut command = self.command("get", path);
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn().map_err(|err| self.spawn_error(err))?;
        let stdout = child.stdout.take().expect("piped");
        Ok(Box::new(Streamed { child, stdout }))
    }
}

/// A `kubectl` body that is an error at its end if `kubectl` failed, so a
/// broken download is never taken for a short disk.
struct Streamed {
    child: std::process::Child,
    stdout: std::process::ChildStdout,
}

impl Read for Streamed {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let read = self.stdout.read(buf)?;
        if read == 0 && !buf.is_empty() {
            let status = self.child.wait()?;
            if !status.success() {
                let mut stderr = String::new();
                if let Some(mut pipe) = self.child.stderr.take() {
                    let _ = pipe.read_to_string(&mut stderr);
                }
                return Err(std::io::Error::other(format!(
                    "kubectl stopped reading the export: {}",
                    stderr.trim()
                )));
            }
        }
        Ok(read)
    }
}

/// The VirtualMachine `namespace/name`.
pub fn read_vm(api: &dyn Api, namespace: &str, name: &str) -> anyhow::Result<Value> {
    api.get(&format!(
        "/apis/kubevirt.io/v1/namespaces/{namespace}/virtualmachines/{name}"
    ))
}

/// An export of one claim, removed with its token when dropped.
pub struct Export<'a> {
    api: &'a dyn Api,
    namespace: String,
    name: String,
    token: String,
    claim: String,
}

impl Drop for Export<'_> {
    fn drop(&mut self) {
        let namespace = &self.namespace;
        for path in [
            format!(
                "/apis/export.kubevirt.io/v1beta1/namespaces/{namespace}/virtualmachineexports/{}",
                self.name
            ),
            format!("/api/v1/namespaces/{namespace}/secrets/{}", self.name),
        ] {
            if let Err(err) = self.api.delete(&path) {
                eprintln!("warning: removing {path}: {err:#}");
            }
        }
    }
}

impl<'a> Export<'a> {
    /// Exports `claim` in `namespace`, with a token of its own.
    pub fn create(api: &'a dyn Api, namespace: &str, claim: &str) -> anyhow::Result<Self> {
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let name = format!("cav-silo-migrate-{}", &suffix[..10]);
        let token = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        api.create(
            &format!("/api/v1/namespaces/{namespace}/secrets"),
            &json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": name},
                "type": "Opaque",
                "stringData": {"token": token},
            }),
        )?;
        let export = Self {
            api,
            namespace: namespace.into(),
            name: name.clone(),
            token,
            claim: claim.into(),
        };
        api.create(
            &format!(
                "/apis/export.kubevirt.io/v1beta1/namespaces/{namespace}/virtualmachineexports"
            ),
            &json!({
                "apiVersion": "export.kubevirt.io/v1beta1",
                "kind": "VirtualMachineExport",
                "metadata": {"name": name},
                "spec": {
                    "tokenSecretRef": name,
                    "ttlDuration": "2h",
                    "source": {"apiGroup": "", "kind": "PersistentVolumeClaim", "name": claim},
                },
            }),
        )?;
        Ok(export)
    }

    /// Waits for the export to serve the claim, and returns the API path its
    /// disk image is read from and whether that is gzip.
    pub fn wait(&self, poll: std::time::Duration) -> anyhow::Result<(String, bool)> {
        let path = format!(
            "/apis/export.kubevirt.io/v1beta1/namespaces/{}/virtualmachineexports/{}",
            self.namespace, self.name
        );
        let started = std::time::Instant::now();
        let status = loop {
            let export = self.api.get(&path)?;
            match text(&export, "/status/phase") {
                Some("Ready") => break export["status"].clone(),
                Some(phase @ ("Skipped" | "Terminated")) => {
                    anyhow::bail!("the export of {} is {phase}", self.claim)
                }
                _ if started.elapsed() > EXPORT_READY => {
                    let conditions = export["status"]["conditions"]
                        .as_array()
                        .map(|conditions| {
                            conditions
                                .iter()
                                .filter_map(|c| c["message"].as_str())
                                .collect::<Vec<_>>()
                                .join("; ")
                        })
                        .unwrap_or_default();
                    anyhow::bail!(
                        "the export of {} was not ready in {} minutes: {conditions}",
                        self.claim,
                        EXPORT_READY.as_secs() / 60
                    );
                }
                _ => std::thread::sleep(poll),
            }
        };
        let service = status["serviceName"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("the export names no service"))?;
        let empty = Vec::new();
        let volume = status["links"]["internal"]["volumes"]
            .as_array()
            .unwrap_or(&empty)
            .iter()
            .find(|volume| volume["name"] == self.claim.as_str())
            .ok_or_else(|| anyhow::anyhow!("the export serves no volume {}", self.claim))?;
        let formats = volume["formats"].as_array().unwrap_or(&empty);
        let url = |format: &str| {
            formats
                .iter()
                .find(|f| f["format"] == format)
                .and_then(|f| f["url"].as_str())
        };
        let (url, is_gzip) = match (url("gzip"), url("raw")) {
            (Some(url), _) => (url, true),
            (None, Some(url)) => (url, false),
            (None, None) => anyhow::bail!(
                "the export serves {} as no disk image; it holds no KubeVirt disk",
                self.claim
            ),
        };
        let route = url
            .strip_prefix("https://")
            .and_then(|rest| rest.find('/').map(|at| &rest[at..]))
            .ok_or_else(|| anyhow::anyhow!("the export's URL {url:?} is not https"))?;
        Ok((
            format!(
                "/api/v1/namespaces/{}/services/https:{service}:443/proxy{route}?x-kubevirt-export-token={}",
                self.namespace, self.token
            ),
            is_gzip,
        ))
    }

    /// The claim's disk, read through the API server as it arrives.
    pub fn open(&self, poll: std::time::Duration) -> anyhow::Result<Box<dyn Read + Send>> {
        let (path, is_gzip) = self.wait(poll)?;
        let body = self.api.stream(&path)?;
        Ok(match is_gzip {
            true => Box::new(flate2::read::GzDecoder::new(body)),
            false => body,
        })
    }
}

/// The capacity of `claim`, if the API says.
pub fn claim_bytes(api: &dyn Api, namespace: &str, claim: &str) -> Option<u64> {
    let pvc = api
        .get(&format!(
            "/api/v1/namespaces/{namespace}/persistentvolumeclaims/{claim}"
        ))
        .ok()?;
    quantity(text(&pvc, "/status/capacity/storage")?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::sync::{Arc, Mutex};

    fn container_disk_vm() -> Value {
        json!({
            "apiVersion": "kubevirt.io/v1",
            "kind": "VirtualMachine",
            "metadata": {
                "name": "fedora",
                "namespace": "apps",
                "labels": {"os.template.kubevirt.io/fedora40": "true"},
            },
            "spec": {
                "runStrategy": "Always",
                "template": {"spec": {
                    "domain": {
                        "cpu": {"cores": 2, "sockets": 1, "threads": 2},
                        "memory": {"guest": "4Gi"},
                        "devices": {
                            "disks": [
                                {"name": "containerdisk", "disk": {"bus": "virtio"}},
                                {"name": "cloudinitdisk", "disk": {"bus": "virtio"}},
                            ],
                            "interfaces": [{"name": "default", "masquerade": {}}],
                        },
                    },
                    "networks": [{"name": "default", "pod": {}}],
                    "volumes": [
                        {"name": "containerdisk", "containerDisk": {"image": "quay.io/containerdisks/fedora:40"}},
                        {"name": "cloudinitdisk", "cloudInitNoCloud": {
                            "userData": "#cloud-config\npassword: fedora\n",
                            "networkData": "version: 2\n",
                        }},
                    ],
                }},
            },
            "status": {"printableStatus": "Running"},
        })
    }

    fn data_volume_vm() -> Value {
        json!({
            "metadata": {"name": "win2022", "namespace": "vms"},
            "spec": {
                "preference": {"kind": "VirtualMachineClusterPreference", "name": "windows.2k22"},
                "dataVolumeTemplates": [{"metadata": {"name": "win2022-root"}}],
                "template": {"spec": {
                    "domain": {
                        "resources": {"requests": {"cpu": "4", "memory": "8Gi"}},
                        "firmware": {"bootloader": {"efi": {"secureBoot": false}}},
                        "features": {"hyperv": {"relaxed": {}}},
                        "devices": {
                            "tpm": {},
                            "disks": [
                                {"name": "installer", "cdrom": {"bus": "sata"}, "bootOrder": 2},
                                {"name": "data", "disk": {"bus": "virtio"}},
                                {"name": "root", "disk": {"bus": "sata"}, "bootOrder": 1},
                            ],
                            "interfaces": [{"name": "default", "model": "e1000e", "bridge": {}}],
                        },
                    },
                    "volumes": [
                        {"name": "installer", "dataVolume": {"name": "win-iso"}},
                        {"name": "data", "persistentVolumeClaim": {"claimName": "win2022-data"}},
                        {"name": "root", "dataVolume": {"name": "win2022-root"}},
                    ],
                }},
            },
            "status": {"printableStatus": "Stopped"},
        })
    }

    #[test]
    fn a_container_disk_vm_maps_its_shape_and_reports_cloud_init() {
        let (vm, disk, _) = parse(&container_disk_vm()).unwrap();
        assert_eq!(
            disk,
            BootDisk::Image("quay.io/containerdisks/fedora:40".into())
        );
        assert_eq!(vm.what, "KubeVirt VM apps/fedora");
        assert_eq!((vm.vcpus, vm.mem_mib), (4, 4096));
        assert_eq!(vm.firmware, Firmware::Bios);
        assert_eq!(
            vm.os,
            Some((Os::Linux, "label os.template.kubevirt.io/fedora40".into()))
        );
        assert!(vm.is_running);
        assert!(!vm.is_tpm);
        assert_eq!(vm.boot_bus, "virtio");
        assert_eq!(vm.is_virtio_net, Some(true));
        assert_eq!(vm.dropped.len(), 2, "{:?}", vm.dropped);
        assert!(
            vm.dropped[0].starts_with("cloudInitNoCloud: 31 bytes of user data and network data"),
            "{}",
            vm.dropped[0]
        );
        assert!(vm.dropped[1].starts_with("interface default (masquerade, virtio)"));
    }

    #[test]
    fn a_data_volume_vm_maps_its_claim_firmware_and_windows() {
        let (vm, disk, data) = parse(&data_volume_vm()).unwrap();
        assert_eq!(disk, BootDisk::Claim("win2022-root".into()));
        assert_eq!(data, [DataDisk::Claim("win2022-data".into())]);
        assert_eq!(vm.data_disks[0].0, "data");
        assert_eq!((vm.vcpus, vm.mem_mib), (4, 8192));
        assert_eq!(
            vm.firmware,
            Firmware::Uefi {
                is_secure_boot: false
            }
        );
        assert_eq!(vm.os, Some((Os::Windows, "preference windows.2k22".into())));
        assert!(vm.is_tpm);
        assert!(!vm.is_running);
        assert_eq!(vm.boot_bus, "sata");
        assert_eq!(vm.is_virtio_net, Some(false));
        assert!(
            vm.dropped[0]
                .starts_with("cdrom installer (claim win-iso): a cdrom is not carried over")
        );
        assert!(!vm.dropped.iter().any(|line| line.contains("win2022-data")));
    }

    /// A containerDisk, a claim and an emptyDisk beside the boot disk are
    /// each a data disk, in order; one on a bus a sandbox has no
    /// counterpart of, and a LUN, are left behind.
    #[test]
    fn other_disks_are_carried_over_unless_a_sandbox_cannot_attach_them() {
        let mut vm = container_disk_vm();
        let spec = &mut vm["spec"]["template"]["spec"];
        for (disk, volume) in [
            (
                json!({"name": "tools", "disk": {"bus": "virtio"}}),
                json!({"name": "tools", "containerDisk": {"image": "quay.io/acme/tools:1"}}),
            ),
            (
                json!({"name": "db-data", "serial": "DB", "disk": {"bus": "scsi"}}),
                json!({"name": "db-data", "persistentVolumeClaim": {"claimName": "db"}}),
            ),
            (
                json!({"name": "scratch", "disk": {}}),
                json!({"name": "scratch", "emptyDisk": {"capacity": "10Gi"}}),
            ),
            (
                json!({"name": "stick", "disk": {"bus": "usb"}}),
                json!({"name": "stick", "emptyDisk": {"capacity": "1Gi"}}),
            ),
            (
                json!({"name": "san", "lun": {}}),
                json!({"name": "san", "persistentVolumeClaim": {"claimName": "san"}}),
            ),
        ] {
            spec["domain"]["devices"]["disks"]
                .as_array_mut()
                .unwrap()
                .push(disk);
            spec["volumes"].as_array_mut().unwrap().push(volume);
        }
        let (vm, _, data) = parse(&vm).unwrap();
        assert_eq!(
            data,
            [
                DataDisk::Image("quay.io/acme/tools:1".into()),
                DataDisk::Claim("db".into()),
                DataDisk::Empty(10 << 30),
            ]
        );
        assert_eq!(
            vm.data_disks
                .iter()
                .map(|(serial, _)| serial.as_str())
                .collect::<Vec<_>>(),
            ["tools", "db", ""]
        );
        assert!(
            vm.dropped
                .iter()
                .any(|line| line.starts_with("disk stick (emptyDisk): it is on the usb bus")),
            "{:?}",
            vm.dropped
        );
        assert!(
            vm.dropped
                .iter()
                .any(|line| line.starts_with("lun san (claim san): a lun is not carried over")),
            "{:?}",
            vm.dropped
        );
    }

    #[test]
    fn efi_defaults_to_secure_boot_and_an_unread_volume_is_refused() {
        let mut vm = container_disk_vm();
        vm["spec"]["template"]["spec"]["domain"]["firmware"] = json!({"bootloader": {"efi": {}}});
        assert_eq!(
            parse(&vm).unwrap().0.firmware,
            Firmware::Uefi {
                is_secure_boot: true
            }
        );
        vm["spec"]["template"]["spec"]["volumes"][0] =
            json!({"name": "containerdisk", "emptyDisk": {"capacity": "2Gi"}});
        assert!(parse(&vm).is_err());
    }

    #[test]
    fn quantities_are_read_as_kubernetes_writes_them() {
        assert_eq!(quantity("4Gi"), Some(4 << 30));
        assert_eq!(quantity("512Mi"), Some(512 << 20));
        assert_eq!(quantity("2G"), Some(2_000_000_000));
        assert_eq!(quantity("500m"), Some(1));
        assert_eq!(quantity("3"), Some(3));
        assert_eq!(quantity("lots"), None);
    }

    /// A stand-in for the API server and KubeVirt's export proxy: the
    /// requests it was sent, and the disk it serves.
    fn serve(disk: Vec<u8>) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let log = Arc::clone(&seen);
        std::thread::spawn(move || {
            let mut token = String::new();
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request = String::new();
                if reader.read_line(&mut request).is_err() {
                    continue;
                }
                let (mut length, mut is_chunked) = (0, false);
                loop {
                    let mut header = String::new();
                    reader.read_line(&mut header).unwrap();
                    let header = header.to_ascii_lowercase();
                    if header.trim().is_empty() {
                        break;
                    }
                    if let Some(value) = header.strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap();
                    }
                    is_chunked |=
                        header.starts_with("transfer-encoding:") && header.contains("chunked");
                }
                let mut body = vec![0u8; length];
                reader.read_exact(&mut body).unwrap();
                while is_chunked {
                    let mut size = String::new();
                    reader.read_line(&mut size).unwrap();
                    let size = usize::from_str_radix(size.trim(), 16).unwrap();
                    let mut chunk = vec![0u8; size + 2];
                    reader.read_exact(&mut chunk).unwrap();
                    body.extend(&chunk[..size]);
                    is_chunked = size > 0;
                }
                let mut parts = request.split_whitespace();
                let (method, path) = (
                    parts.next().unwrap().to_string(),
                    parts.next().unwrap().to_string(),
                );
                log.lock().unwrap().push(format!("{method} {path}"));
                let (status, payload): (&str, Vec<u8>) = match method.as_str() {
                    "POST" if path.ends_with("/secrets") => {
                        let secret: Value = serde_json::from_slice(&body).unwrap();
                        token = secret["stringData"]["token"].as_str().unwrap().into();
                        ("201 Created", body)
                    }
                    "POST" => ("201 Created", body),
                    "DELETE" => ("200 OK", b"{}".to_vec()),
                    _ if path.contains("/virtualmachineexports/") => {
                        let name = path.rsplit('/').next().unwrap();
                        ("200 OK", serde_json::to_vec(&json!({"status": {
                            "phase": "Ready",
                            "serviceName": format!("virt-export-{name}"),
                            "links": {"internal": {"cert": "", "volumes": [{
                                "name": "root",
                                "formats": [
                                    {"format": "raw", "url": format!("https://virt-export-{name}.vms.svc/volumes/root/disk.img")},
                                    {"format": "gzip", "url": format!("https://virt-export-{name}.vms.svc/volumes/root/disk.img.gz")},
                                ],
                            }]}},
                        }})).unwrap())
                    }
                    _ if path.contains("/proxy/volumes/root/disk.img.gz") => {
                        match path.ends_with(&format!("x-kubevirt-export-token={token}")) {
                            true => {
                                let mut gz = flate2::write::GzEncoder::new(
                                    Vec::new(),
                                    flate2::Compression::fast(),
                                );
                                gz.write_all(&disk).unwrap();
                                ("200 OK", gz.finish().unwrap())
                            }
                            false => ("401 Unauthorized", b"{}".to_vec()),
                        }
                    }
                    _ => ("404 Not Found", b"{}".to_vec()),
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = stream.write_all(&payload);
            }
        });
        (address, seen)
    }

    /// The export flow against a stand-in server, through the real kubectl:
    /// a token secret and an export are made, the gzip image is read through
    /// the service proxy with the token, and both are removed.
    #[test]
    fn a_claim_is_exported_read_and_cleaned_up() {
        if Command::new("kubectl")
            .arg("version")
            .arg("--client")
            .output()
            .is_err()
        {
            eprintln!("kubectl is not installed; skipping");
            return;
        }
        let disk: Vec<u8> = (0..3 << 20).map(|n: u32| (n % 253) as u8).collect();
        let (server, seen) = serve(disk.clone());
        let dir = tempfile::tempdir().unwrap();
        let kubeconfig = dir.path().join("kubeconfig");
        std::fs::write(
            &kubeconfig,
            format!(
                "apiVersion: v1\nkind: Config\nclusters:\n- name: c\n  cluster:\n    server: {server}\n\
                 users:\n- name: u\n  user: {{}}\ncontexts:\n- name: x\n  context:\n    cluster: c\n    user: u\n\
                 current-context: x\n"
            ),
        )
        .unwrap();
        let kubectl = Kubectl::new(
            Some(kubeconfig.to_string_lossy().into_owned()),
            Some("x".into()),
        );
        {
            let export = Export::create(&kubectl, "vms", "root").unwrap();
            let mut read = Vec::new();
            export
                .open(std::time::Duration::from_millis(10))
                .unwrap()
                .read_to_end(&mut read)
                .unwrap();
            assert_eq!(read, disk);
        }
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 6, "{seen:?}");
        assert_eq!(seen[0], "POST /api/v1/namespaces/vms/secrets");
        assert!(seen[1].starts_with(
            "POST /apis/export.kubevirt.io/v1beta1/namespaces/vms/virtualmachineexports"
        ));
        assert!(seen[3].starts_with(
            "GET /api/v1/namespaces/vms/services/https:virt-export-cav-silo-migrate-"
        ));
        assert!(seen[3].contains(":443/proxy/volumes/root/disk.img.gz?x-kubevirt-export-token="));
        assert!(seen[4].starts_with("DELETE /apis/export.kubevirt.io/v1beta1/namespaces/vms/virtualmachineexports/cav-silo-migrate-"));
        assert!(seen[5].starts_with("DELETE /api/v1/namespaces/vms/secrets/cav-silo-migrate-"));
    }
}
