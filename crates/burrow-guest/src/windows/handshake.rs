//! The host's handshake, on Windows: clock, trust, network, volumes, name,
//! display.
//!
//! Entropy: Windows has no call that credits outside entropy to the kernel's
//! RNG the way Linux's `RNDADDENTROPY` does; `BCryptGenRandom` takes no seed.
//! What reseeds a restored Windows guest is the VM Generation ID: Cloud
//! Hypervisor (v54) gives every VM the ACPI device and draws a new
//! identifier on every restore, the "Microsoft Hyper-V Generation Counter"
//! driver binds to it, and Windows reseeds its root RNG when it changes.
//! Clones of one snapshot therefore draw different random numbers from the
//! start. The host's bytes are accepted and not used, and `reseed_us`
//! reports zero.

#![allow(clippy::result_large_err)]

use std::sync::Mutex;

use tonic::Status;

use burrow_proto::guest::v1 as guestpb;

use crate::progress;
use crate::windows::{netcfg, vsock, win};

const VERSION: &str = env!("CARGO_PKG_VERSION");

pub async fn handshake(
    arrival: Option<vsock::Arrival>,
    req: guestpb::HandshakeRequest,
) -> Result<guestpb::HandshakeResponse, Status> {
    tracing::debug!(restored = req.is_restored, "handshake from host");
    let started = std::time::Instant::now();
    let reseeded = started.elapsed();
    let mut step = progress::step("clock");
    if let Err(err) = set_clock(req.host_time_unix_nanos) {
        tracing::error!(%err, "failed to set guest clock");
        step.fail(err);
    }
    drop(step);
    let clocked = started.elapsed();

    // Fatal, as on Linux: a sandbox told to trust a CA and unable to would
    // fail every HTTPS request through the inspecting proxy.
    let pem = req.inspection_ca_pem.clone();
    let bundles = req.extra_trust_bundles.clone();
    let mut step = progress::step("trust");
    tokio::task::spawn_blocking(move || install_inspection_ca(&pem, &bundles))
        .await
        .map_err(|err| Status::internal(format!("trust install did not run: {err}")))?
        .map_err(|err| {
            tracing::error!(%err, "failed to install the inspection ca");
            step.fail(&err);
            Status::internal(format!("installing the inspection ca: {err}"))
        })?;
    drop(step);
    let trusted = started.elapsed();

    // Applied on every handshake that carries one, cold boot included:
    // Windows has no kernel command line to have brought the address up
    // with. Fatal, as on Linux.
    if let Some(network) = req.network.filter(|network| !network.ip.is_empty()) {
        let mut step = progress::step("network");
        tokio::task::spawn_blocking(move || apply_network(&network))
            .await
            .map_err(|err| Status::internal(format!("network did not run: {err}")))?
            .map_err(|err| {
                tracing::error!(%err, "failed to apply network");
                step.fail(&err);
                Status::internal(format!("applying network: {err}"))
            })?;
    }
    let networked = started.elapsed();

    // Fatal, as on Linux: a sandbox whose volume is missing would write to
    // the directory beneath instead.
    let mut step = progress::step("volumes");
    crate::windows::volumes::mount(&req.volumes)
        .await
        .inspect_err(|err| step.fail(err.message()))?;
    drop(step);
    let sandbox_id = req.sandbox_id.clone();
    let mut step = progress::step("identity");
    match tokio::task::spawn_blocking(move || crate::windows::identity::assume(&sandbox_id)).await {
        Ok(Err(err)) => {
            tracing::error!(%err, "could not take a new machine guid");
            step.fail(err);
        }
        Err(err) => {
            tracing::error!(%err, "taking a new machine guid did not run");
            step.fail(err);
        }
        Ok(Ok(())) => {}
    }
    drop(step);

    // The host names a new sandbox's disk before its first boot, so a cold
    // boot normally has its name already; one the host could not name
    // restarts to take it. A restored guest takes it at its next boot rather
    // than lose the state it was restored for. A TPM provisioned on this
    // boot needs the same restart.
    let step = progress::step("tpm");
    let is_provisioned = !req.is_restored
        && !crate::windows::machine::is_restarting()
        && tokio::task::spawn_blocking(crate::windows::tpm::provision)
            .await
            .unwrap_or(false);
    drop(step);
    let mut step = progress::step("hostname");
    let is_renamed = match req.hostname.as_str() {
        _ if crate::windows::machine::is_restarting() => true,
        "" => false,
        name => match crate::windows::machine::rename(name) {
            Ok(changed) => changed && !req.is_restored,
            Err(err) => {
                tracing::warn!(%err, "could not set the computer name");
                step.fail(err);
                false
            }
        },
    };
    drop(step);
    // After the name, so automatic logon is to the machine it boots as.
    let is_display_attached = req.is_display_attached;
    let step = progress::step("desktop");
    let _ =
        tokio::task::spawn_blocking(move || crate::windows::desktop::prepare(is_display_attached))
            .await;
    drop(step);
    let is_restarting = is_renamed || is_provisioned;
    if is_restarting && !crate::windows::machine::is_restarting() {
        crate::windows::machine::restart_soon();
    }
    // A disk the host grew while the guest was shut down, or a create
    // larger than its template, is filled once the guest has its name.
    if !is_restarting && !req.is_restored {
        crate::windows::rootdisk::fill_in_background();
    }

    let total = started.elapsed();
    let timing = guestpb::GuestResumeTiming {
        parked_us: arrival.map_or(0, |a| a.parked.as_micros() as u64),
        accept_to_call_us: arrival.map_or(0, |a| {
            a.accepted_at.elapsed().saturating_sub(total).as_micros() as u64
        }),
        reseed_us: reseeded.as_micros() as u64,
        clock_us: (clocked - reseeded).as_micros() as u64,
        trust_us: (trusted - clocked).as_micros() as u64,
        trust_write_us: (trusted - clocked).as_micros() as u64,
        network_us: (networked - trusted).as_micros() as u64,
        identity_us: (total - networked).as_micros() as u64,
        total_us: total.as_micros() as u64,
        ..Default::default()
    };
    Ok(guestpb::HandshakeResponse {
        agent_version: VERSION.into(),
        timing: Some(timing),
        agent_digest: crate::windows::self_digest().to_string(),
        features: crate::windows::features(),
        is_systemd_held: false,
        is_restarting,
        ..Default::default()
    })
}

/// Sets the system clock from the host's. Needs SeSystemtimePrivilege,
/// which LocalSystem holds and the agent enables at start.
pub fn set_clock(unix_nanos: i64) -> std::io::Result<()> {
    use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows_sys::Win32::System::SystemInformation::SetSystemTime;
    use windows_sys::Win32::System::Time::FileTimeToSystemTime;
    if unix_nanos <= 0 {
        return Ok(());
    }
    let ticks = crate::windows::mode::unix_ns_to_filetime(unix_nanos) as u64;
    let filetime = FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    let mut system: SYSTEMTIME = unsafe { std::mem::zeroed() };
    // SAFETY: both structures are live locals.
    win::check(unsafe { FileTimeToSystemTime(&filetime, &mut system) })?;
    // SAFETY: as above.
    win::check(unsafe { SetSystemTime(&system) })?;
    tracing::debug!(unix_nanos, "guest clock synced to host");
    Ok(())
}

/// Whether the time service is adjusting the clock, which it turns on once it
/// has a source and off when it loses one.
pub fn is_clock_disciplined() -> bool {
    use windows_sys::Win32::System::SystemInformation::GetSystemTimeAdjustment;
    let (mut adjustment, mut increment, mut is_disabled) = (0, 0, 1);
    // SAFETY: the three outputs are live locals.
    let read =
        unsafe { GetSystemTimeAdjustment(&mut adjustment, &mut increment, &mut is_disabled) };
    read != 0 && is_disabled == 0
}

/// The certificates in a PEM bundle, as DER.
fn pem_certificates(pem: &str) -> anyhow::Result<Vec<Vec<u8>>> {
    use base64::Engine as _;
    let mut out = Vec::new();
    let mut body: Option<String> = None;
    for line in pem.lines() {
        let line = line.trim();
        if line == "-----BEGIN CERTIFICATE-----" {
            body = Some(String::new());
        } else if line == "-----END CERTIFICATE-----" {
            let text = body.take().unwrap_or_default();
            out.push(base64::engine::general_purpose::STANDARD.decode(text)?);
        } else if let Some(body) = &mut body {
            body.push_str(line);
        }
    }
    anyhow::ensure!(!out.is_empty(), "no certificate in the inspection ca");
    Ok(out)
}

/// What this process has already installed, so a repeated handshake has
/// nothing to do.
fn installed() -> &'static Mutex<Option<(String, Vec<guestpb::TrustBundle>)>> {
    static INSTALLED: Mutex<Option<(String, Vec<guestpb::TrustBundle>)>> = Mutex::new(None);
    &INSTALLED
}

/// Installs the CA a sandbox was told to trust: into the machine's Trusted
/// Root store, which Windows' own TLS stack (Schannel) and everything built
/// on it verify against; as a PEM file under the agent's state directory for
/// tools that take a path; and into each extra bundle the image named, for
/// toolchains that carry their own (Python's certifi, Node's
/// `NODE_EXTRA_CA_CERTS`). Whatever an earlier handshake installed is
/// replaced, in the store and in the bundles. An empty PEM leaves every store
/// as it is.
fn install_inspection_ca(pem: &str, extra: &[guestpb::TrustBundle]) -> anyhow::Result<()> {
    if pem.trim().is_empty() {
        return Ok(());
    }
    let mut held = installed().lock().unwrap();
    if held
        .as_ref()
        .is_some_and(|(done, bundles)| done == pem && bundles == extra)
    {
        return Ok(());
    }
    replace_in_root_store(&pem_certificates(pem)?)?;

    let dir = win::state_dir();
    std::fs::create_dir_all(&dir)?;
    std::fs::write(dir.join("inspection-ca.pem"), pem)?;
    for bundle in extra {
        let path = win::map_path(&bundle.path)
            .map_err(|_| anyhow::anyhow!("trust bundle {:?} is not a local path", bundle.path))?;
        let existing = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err)
                if err.kind() == std::io::ErrorKind::NotFound && bundle.is_created_if_missing =>
            {
                Vec::new()
            }
            Err(err) => return Err(anyhow::anyhow!("reading {path}: {err}")),
        };
        let text = crate::trust::with_ca(&existing, pem);
        if text == existing {
            continue;
        }
        // Renamed into place, so nothing reads a half-written bundle.
        let temp = format!("{path}.burrow-new");
        std::fs::write(&temp, text)?;
        std::fs::rename(&temp, &path)?;
    }
    *held = Some((pem.to_string(), extra.to_vec()));
    Ok(())
}

/// Makes `wanted` the certificates of Burrow's in the machine Root store.
///
/// What this adds is tagged with [`crate::trust::FRIENDLY_NAME`], and every
/// tagged certificate that is not wanted is deleted, so a sandbox told
/// another root stops trusting the last one. A certificate the store already
/// held is the image's and is left untagged and alone.
fn replace_in_root_store(wanted: &[Vec<u8>]) -> anyhow::Result<()> {
    use windows_sys::Win32::Security::Cryptography::{
        CERT_CONTEXT, CERT_FRIENDLY_NAME_PROP_ID, CERT_STORE_ADD_NEW, CERT_STORE_PROV_SYSTEM_W,
        CERT_SYSTEM_STORE_LOCAL_MACHINE, CRYPT_INTEGER_BLOB, CertAddEncodedCertificateToStore,
        CertCloseStore, CertDeleteCertificateFromStore, CertDuplicateCertificateContext,
        CertEnumCertificatesInStore, CertFreeCertificateContext, CertGetCertificateContextProperty,
        CertOpenStore, CertSetCertificateContextProperty, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };
    const CRYPT_E_EXISTS: u32 = 0x8009_2005;
    let root = win::wide("ROOT");
    // SAFETY: `root` is NUL-terminated; the store is closed below.
    let store = unsafe {
        CertOpenStore(
            CERT_STORE_PROV_SYSTEM_W,
            0,
            0,
            CERT_SYSTEM_STORE_LOCAL_MACHINE,
            root.as_ptr().cast(),
        )
    };
    anyhow::ensure!(
        !store.is_null(),
        "opening the machine root store: {}",
        win::last_io_error()
    );
    let tag = win::wide(crate::trust::FRIENDLY_NAME);
    let result = (|| {
        // Collected first: deleting while enumerating invalidates the walk.
        let mut tagged: Vec<(Vec<u8>, *const CERT_CONTEXT)> = Vec::new();
        let mut at: *const CERT_CONTEXT = std::ptr::null();
        loop {
            // SAFETY: `at` is null or the context the last call returned,
            // which this call frees.
            at = unsafe { CertEnumCertificatesInStore(store, at) };
            if at.is_null() {
                break;
            }
            let mut name = vec![0u16; tag.len() + 1];
            let mut size = (name.len() * 2) as u32;
            // SAFETY: `name` holds `size` bytes.
            let ok = unsafe {
                CertGetCertificateContextProperty(
                    at,
                    CERT_FRIENDLY_NAME_PROP_ID,
                    name.as_mut_ptr().cast(),
                    &mut size,
                )
            };
            if ok != 0 && name[..(size as usize / 2)] == tag[..] {
                // SAFETY: a live context from the enumeration.
                let der = unsafe {
                    std::slice::from_raw_parts((*at).pbCertEncoded, (*at).cbCertEncoded as usize)
                }
                .to_vec();
                // SAFETY: as above; the duplicate outlives the walk.
                tagged.push((der, unsafe { CertDuplicateCertificateContext(at) }));
            }
        }
        let ders: Vec<&[u8]> = tagged.iter().map(|(der, _)| der.as_slice()).collect();
        let stale = crate::trust::stale(&ders, wanted);
        let mut failed = None;
        for (der, context) in &tagged {
            if stale.contains(&der.as_slice()) {
                // SAFETY: deleting frees the duplicate it is given.
                if unsafe { CertDeleteCertificateFromStore(*context) } == 0 {
                    failed.get_or_insert_with(win::last_io_error);
                }
            } else {
                // SAFETY: the duplicate taken above.
                unsafe { CertFreeCertificateContext(*context) };
            }
        }
        if let Some(err) = failed {
            anyhow::bail!("removing an earlier root from the machine root store: {err}");
        }
        for der in wanted {
            if tagged.iter().any(|(held, _)| held == der) {
                continue;
            }
            let mut added: *mut CERT_CONTEXT = std::ptr::null_mut();
            // SAFETY: `der` is the certificate's bytes, of the length passed.
            let ok = unsafe {
                CertAddEncodedCertificateToStore(
                    store,
                    X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                    der.as_ptr(),
                    der.len() as u32,
                    CERT_STORE_ADD_NEW,
                    &mut added,
                )
            };
            if ok == 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(CRYPT_E_EXISTS as i32) {
                    continue;
                }
                anyhow::bail!("adding to the machine root store: {err}");
            }
            let blob = CRYPT_INTEGER_BLOB {
                cbData: (tag.len() * 2) as u32,
                pbData: tag.as_ptr().cast_mut().cast(),
            };
            // SAFETY: `added` is the context just added; `blob` outlives the call.
            let ok = unsafe {
                CertSetCertificateContextProperty(
                    added,
                    CERT_FRIENDLY_NAME_PROP_ID,
                    0,
                    (&raw const blob).cast(),
                )
            };
            // SAFETY: returned by the add.
            unsafe { CertFreeCertificateContext(added) };
            anyhow::ensure!(
                ok != 0,
                "naming the root in the machine root store: {}",
                win::last_io_error()
            );
        }
        Ok(())
    })();
    // SAFETY: opened above.
    unsafe { CertCloseStore(store, 0) };
    result
}

/// [`adapter`], waited for: on the first boot that has a NIC, Plug and Play
/// installs virtio-net's driver for it while the agent is already serving.
fn wait_for_adapter() -> anyhow::Result<Adapter> {
    let started = std::time::Instant::now();
    loop {
        match adapter() {
            Ok(found) => return Ok(found),
            Err(err) if started.elapsed() > ADAPTER_WAIT => return Err(err),
            Err(_) => std::thread::sleep(std::time::Duration::from_millis(500)),
        }
    }
}

/// How long a handshake waits for the NIC's driver to come up.
const ADAPTER_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

/// The adapter the host's network is on: the first Ethernet adapter, which
/// in a burrow VM is the one virtio-net device.
struct Adapter {
    index: u32,
    /// Whether DHCP still configures its IPv4 side.
    is_dhcp: bool,
    /// The global IPv6 addresses it holds.
    v6: Vec<std::net::Ipv6Addr>,
    /// The IPv4 resolvers it is set to, which are the ones netsh sets.
    dns: Vec<std::net::IpAddr>,
}

fn adapter() -> anyhow::Result<Adapter> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses,
        IF_TYPE_ETHERNET_CSMACD, IP_ADAPTER_ADDRESSES_LH, IP_ADAPTER_DHCP_ENABLED,
    };
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;
    let mut buf = vec![0u64; 2048];
    let mut size = (buf.len() * 8) as u32;
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    loop {
        // SAFETY: `buf` is `size` bytes and 8-aligned.
        let rc = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                flags,
                std::ptr::null(),
                buf.as_mut_ptr().cast(),
                &mut size,
            )
        };
        match rc {
            0 => break,
            // ERROR_BUFFER_OVERFLOW, with the size needed.
            111 => buf.resize((size as usize).div_ceil(8), 0),
            rc => anyhow::bail!(
                "GetAdaptersAddresses: {}",
                std::io::Error::from_raw_os_error(rc as i32)
            ),
        }
    }
    let mut at = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while !at.is_null() {
        // SAFETY: a list the call wrote into `buf`.
        let adapter = unsafe { &*at };
        if adapter.IfType == IF_TYPE_ETHERNET_CSMACD {
            // SAFETY: the union's second form is the one Windows fills.
            let index = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
            // SAFETY: as above.
            let is_dhcp = unsafe { adapter.Anonymous2.Flags } & IP_ADAPTER_DHCP_ENABLED != 0;
            let mut v6 = Vec::new();
            let mut unicast = adapter.FirstUnicastAddress;
            while !unicast.is_null() {
                // SAFETY: as above.
                let address = unsafe { &*unicast };
                if let Some(std::net::IpAddr::V6(ip)) = ip_of(address.Address.lpSockaddr)
                    && !netcfg::is_kept(ip.into())
                {
                    v6.push(ip);
                }
                unicast = address.Next;
            }
            let mut dns = Vec::new();
            let mut server = adapter.FirstDnsServerAddress;
            while !server.is_null() {
                // SAFETY: as above.
                let address = unsafe { &*server };
                dns.extend(ip_of(address.Address.lpSockaddr).filter(std::net::IpAddr::is_ipv4));
                server = address.Next;
            }
            return Ok(Adapter {
                index,
                is_dhcp,
                v6,
                dns,
            });
        }
        at = adapter.Next;
    }
    anyhow::bail!("no Ethernet adapter; is the virtio-net driver installed?")
}

/// The address a `SOCKADDR` of either family holds.
fn ip_of(
    sockaddr: *const windows_sys::Win32::Networking::WinSock::SOCKADDR,
) -> Option<std::net::IpAddr> {
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_IN, SOCKADDR_IN6};
    if sockaddr.is_null() {
        return None;
    }
    // SAFETY: the family says which sockaddr it is, and so how long.
    unsafe {
        match (*sockaddr).sa_family {
            AF_INET => {
                let v4 = &*sockaddr.cast::<SOCKADDR_IN>();
                Some(std::net::Ipv4Addr::from(u32::from_be(v4.sin_addr.S_un.S_addr)).into())
            }
            AF_INET6 => {
                let v6 = &*sockaddr.cast::<SOCKADDR_IN6>();
                Some(std::net::Ipv6Addr::from(v6.sin6_addr.u.Byte).into())
            }
            _ => None,
        }
    }
}

fn from_inet(
    inet: &windows_sys::Win32::Networking::WinSock::SOCKADDR_INET,
) -> Option<std::net::IpAddr> {
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    // SAFETY: the family says which form of the union is filled.
    unsafe {
        match inet.si_family {
            AF_INET => {
                Some(std::net::Ipv4Addr::from(u32::from_be(inet.Ipv4.sin_addr.S_un.S_addr)).into())
            }
            AF_INET6 => Some(std::net::Ipv6Addr::from(inet.Ipv6.sin6_addr.u.Byte).into()),
            _ => None,
        }
    }
}

fn to_inet(ip: std::net::IpAddr) -> windows_sys::Win32::Networking::WinSock::SOCKADDR_INET {
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_INET};
    let mut inet = SOCKADDR_INET::default();
    match ip {
        std::net::IpAddr::V4(v4) => {
            inet.Ipv4.sin_family = AF_INET;
            inet.Ipv4.sin_addr.S_un.S_addr = u32::from(v4).to_be();
        }
        std::net::IpAddr::V6(v6) => {
            inet.Ipv6.sin6_family = AF_INET6;
            inet.Ipv6.sin6_addr.u.Byte = v6.octets();
        }
    }
    inet
}

/// The network last applied, so a handshake that repeats it changes nothing.
fn applied() -> &'static Mutex<Option<guestpb::NetworkConfig>> {
    static APPLIED: Mutex<Option<guestpb::NetworkConfig>> = Mutex::new(None);
    &APPLIED
}

/// Syncs or grows the system volume; the other operations are Linux's.
pub async fn root_disk(req: guestpb::RootDiskRequest) -> Result<guestpb::RootDiskResponse, Status> {
    use guestpb::root_disk_request::Op;
    let op = Op::try_from(req.op).unwrap_or(Op::Unspecified);
    let size_bytes = tokio::task::spawn_blocking(move || match op {
        Op::Grow => crate::windows::rootdisk::grow(req.size_bytes),
        Op::Sync => crate::windows::rootdisk::sync()
            .map(|()| 0)
            .map_err(|err| Status::internal(format!("syncing the system volume: {err}"))),
        _ => Err(Status::unimplemented(format!(
            "a Windows guest's disk takes no {}",
            op.as_str_name()
        ))),
    })
    .await
    .map_err(|err| Status::internal(format!("the root disk operation did not run: {err}")))??;
    Ok(guestpb::RootDiskResponse {
        size_bytes,
        ..Default::default()
    })
}

/// Applies a live attach or detach: the whole configuration again, since
/// the private half is unchanged and costs nothing to repeat.
pub async fn set_public_addresses(network: guestpb::NetworkConfig) -> Result<(), Status> {
    tokio::task::spawn_blocking(move || apply_network(&network))
        .await
        .map_err(|err| Status::internal(format!("network did not run: {err}")))?
        .map_err(|err| Status::internal(format!("applying public addresses: {err}")))
}

pub async fn set_cpus(_online: u32) -> Result<u32, Status> {
    Err(Status::unimplemented(
        "a Windows guest takes vCPUs by ACPI hotplug and never gives them back",
    ))
}

pub async fn scroll(_events: tonic::Streaming<guestpb::ScrollEvent>) -> Result<(), Status> {
    Err(Status::unimplemented(
        "a Windows guest is scrolled through its display's wheel",
    ))
}

pub async fn clear_network() -> Result<(), Status> {
    Err(Status::unimplemented(
        "a Windows guest is not stripped for a warm snapshot",
    ))
}

fn apply_network(config: &guestpb::NetworkConfig) -> anyhow::Result<()> {
    use prost::Message as _;
    let mut held = applied().lock().unwrap();
    if held.as_ref() == Some(config) {
        return Ok(());
    }
    apply(config)?;
    *held = Some(config.clone());
    if let Err(err) = std::fs::create_dir_all(win::state_dir())
        .and_then(|()| std::fs::write(saved_network(), config.encode_to_vec()))
    {
        tracing::warn!(%err, "could not keep the network for the next boot");
    }
    Ok(())
}

/// Where the network last applied is kept. The IP Helper API changes only
/// the running configuration, so a guest that restarts on its own takes it up
/// again from here before the host next handshakes it.
fn saved_network() -> std::path::PathBuf {
    win::state_dir().join("network.pb")
}

/// Applies the network kept by the last boot, unless a handshake got there
/// first.
pub fn restore_network() {
    use prost::Message as _;
    let Ok(bytes) = std::fs::read(saved_network()) else {
        return;
    };
    let Ok(config) = guestpb::NetworkConfig::decode(bytes.as_slice()) else {
        return;
    };
    let mut held = applied().lock().unwrap();
    if held.is_some() {
        return;
    }
    match apply(&config) {
        Ok(()) => *held = Some(config),
        Err(err) => tracing::warn!(%err, "could not apply the network kept from the last boot"),
    }
}

/// Moves the adapter onto `config`: off DHCP with netsh the first time,
/// and by the difference through the IP Helper API once it is static.
fn apply(config: &guestpb::NetworkConfig) -> anyhow::Result<()> {
    let adapter = wait_for_adapter()?;
    if adapter.is_dhcp {
        for step in netcfg::steps(adapter.index, config, &adapter.v6)? {
            netsh(&step)?;
        }
    } else {
        reconcile(adapter.index, config)?;
        if adapter.dns != netcfg::dns_servers(config)? {
            netsh(&netcfg::dns_step(adapter.index, config)?)?;
        }
    }
    tracing::debug!(
        ip = config.ip,
        adapter.index,
        adapter.is_dhcp,
        "network applied"
    );
    Ok(())
}

fn netsh(step: &netcfg::Step) -> anyhow::Result<()> {
    use std::os::windows::process::CommandExt as _;
    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
    let output = std::process::Command::new("netsh")
        .args(&step.args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    if step.is_required && !output.status.success() {
        anyhow::bail!(
            "netsh {} exited {}: {}",
            step.args.join(" "),
            output.status,
            String::from_utf8_lossy(&output.stdout).trim()
        );
    }
    Ok(())
}

/// Moves a static adapter's addresses and routes to `config`'s through the
/// IP Helper API, changing only what differs from what it holds.
fn reconcile(index: u32, config: &guestpb::NetworkConfig) -> anyhow::Result<()> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        CreateIpForwardEntry2, CreateUnicastIpAddressEntry, DeleteIpForwardEntry2,
        DeleteUnicastIpAddressEntry, FreeMibTable, GetIpForwardTable2, GetUnicastIpAddressTable,
        InitializeIpForwardEntry, InitializeUnicastIpAddressEntry, MIB_IPFORWARD_ROW2,
        MIB_IPFORWARD_TABLE2, MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE,
    };
    use windows_sys::Win32::Networking::WinSock::{
        AF_UNSPEC, IpDadStatePreferred, MIB_IPPROTO_NETMGMT,
    };
    const ERROR_NOT_FOUND: u32 = 1168;
    const ERROR_OBJECT_ALREADY_EXISTS: u32 = 5010;
    // Something already there is what was wanted.
    let check = |rc: u32, what: &str| match rc {
        0 | ERROR_OBJECT_ALREADY_EXISTS => Ok(()),
        rc => Err(anyhow::anyhow!(
            "{what}: {}",
            std::io::Error::from_raw_os_error(rc as i32)
        )),
    };

    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    // SAFETY: the call allocates the table, freed below.
    check(
        unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut table) },
        "listing addresses",
    )?;
    // SAFETY: `NumEntries` rows follow, as the call wrote them.
    let held: Vec<(netcfg::Address, MIB_UNICASTIPADDRESS_ROW)> = unsafe {
        std::slice::from_raw_parts(
            std::ptr::addr_of!((*table).Table).cast::<MIB_UNICASTIPADDRESS_ROW>(),
            (*table).NumEntries as usize,
        )
    }
    .iter()
    .filter(|row| row.InterfaceIndex == index)
    .filter_map(|row| {
        let ip = from_inet(&row.Address).filter(|ip| !netcfg::is_kept(*ip))?;
        let address = netcfg::Address {
            ip,
            prefix_len: row.OnLinkPrefixLength,
            is_skip_as_source: row.SkipAsSource,
        };
        Some((address, *row))
    })
    .collect();
    // SAFETY: allocated by the call above, and not read after.
    unsafe { FreeMibTable(table.cast()) };

    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: as above.
    check(
        unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) },
        "listing routes",
    )?;
    // SAFETY: as above.
    let held_routes: Vec<(netcfg::Route, MIB_IPFORWARD_ROW2)> = unsafe {
        std::slice::from_raw_parts(
            std::ptr::addr_of!((*table).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*table).NumEntries as usize,
        )
    }
    .iter()
    .filter(|row| row.InterfaceIndex == index)
    .filter_map(|row| {
        let route = netcfg::Route {
            prefix: from_inet(&row.DestinationPrefix.Prefix)?,
            prefix_len: row.DestinationPrefix.PrefixLength,
            next_hop: from_inet(&row.NextHop)?,
        };
        route
            .is_managed(row.Protocol == MIB_IPPROTO_NETMGMT)
            .then_some((route, *row))
    })
    .collect();
    // SAFETY: as above.
    unsafe { FreeMibTable(table.cast()) };

    let addresses: Vec<netcfg::Address> = held.iter().map(|(address, _)| *address).collect();
    let (stale, missing) = netcfg::changes(&addresses, &netcfg::addresses(config)?);
    let routes: Vec<netcfg::Route> = held_routes.iter().map(|(route, _)| *route).collect();
    let (stale_routes, missing_routes) = netcfg::changes(&routes, &netcfg::routes(config)?);

    // A removal that fails is logged and the rest goes on, as the netsh
    // deletes this replaces were allowed to fail.
    for (route, row) in held_routes.iter().filter(|(r, _)| stale_routes.contains(r)) {
        // SAFETY: a row the table returned.
        match unsafe { DeleteIpForwardEntry2(row) } {
            0 | ERROR_NOT_FOUND => {}
            rc => tracing::warn!(?route, rc, "could not remove a stale route"),
        }
    }
    for (address, row) in held.iter().filter(|(a, _)| stale.contains(a)) {
        // SAFETY: as above.
        match unsafe { DeleteUnicastIpAddressEntry(row) } {
            0 | ERROR_NOT_FOUND => {}
            rc => tracing::warn!(?address, rc, "could not remove a stale address"),
        }
    }
    for address in missing {
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        // SAFETY: `row` is a live local the call fills with defaults.
        unsafe { InitializeUnicastIpAddressEntry(&mut row) };
        row.InterfaceIndex = index;
        row.Address = to_inet(address.ip);
        row.OnLinkPrefixLength = address.prefix_len;
        row.SkipAsSource = address.is_skip_as_source;
        // The host leased the address to this sandbox alone, so it is
        // usable at once rather than after duplicate address detection.
        row.DadState = IpDadStatePreferred;
        // SAFETY: as above.
        let rc = unsafe { CreateUnicastIpAddressEntry(&row) };
        check(rc, &format!("adding {}/{}", address.ip, address.prefix_len))?;
    }
    for route in missing_routes {
        let mut row = MIB_IPFORWARD_ROW2::default();
        // SAFETY: as above.
        unsafe { InitializeIpForwardEntry(&mut row) };
        row.InterfaceIndex = index;
        row.DestinationPrefix.Prefix = to_inet(route.prefix);
        row.DestinationPrefix.PrefixLength = route.prefix_len;
        row.NextHop = to_inet(route.next_hop);
        row.Protocol = MIB_IPPROTO_NETMGMT;
        // SAFETY: as above.
        let rc = unsafe { CreateIpForwardEntry2(&row) };
        check(
            rc,
            &format!("routing {}/{}", route.prefix, route.prefix_len),
        )?;
    }
    Ok(())
}
