//! A network namespace for each VMM that opens its tap by name.
//!
//! Firecracker opens its tap by name, in its own network namespace, so the
//! tap has to be in the namespace the VMM runs in. A VMM in the host's
//! namespace could reach every host interface and every abstract Unix
//! socket on the host. Each such VM gets a namespace of its own instead,
//! holding only its tap, [`TAP`], bridged to one end of a veth pair. The other
//! end is in the host's namespace and takes the place a host tap would: it
//! is named `bt<index>`, holds the gateway address and the guest's routes,
//! and every nftables rule names it. To the guest and to the host's rules
//! nothing changed but the tap's name.
//!
//! Making the namespace, its bridge and its veth pair is what costs, so a
//! pool keeps namespaces ready, each with its tap made and held open. Taking
//! one is three ioctls on that tap, a rename and the same addressing a host
//! tap took.

use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::sync::{Arc, LazyLock, Mutex};

use crate::error::Result;
use crate::ipam::Lease;

/// The tap's name inside every namespace, which the VMM is given.
pub const TAP: &str = "tap0";

/// A namespace ready to be taken: its tap open and unowned, and the host
/// end of its veth pair down under a name of the pool's.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct Prepared {
    netns: Arc<OwnedFd>,
    tap: OwnedFd,
    host: String,
}

/// A namespace held for a host interface name: reserved, its tap and host end
/// still to be handed over, or taken.
struct Held {
    netns: Arc<OwnedFd>,
    pending: Option<Prepared>,
}

static HELD: LazyLock<Mutex<HashMap<String, Held>>> = LazyLock::new(Default::default);
static POOL: LazyLock<Mutex<Vec<Prepared>>> = LazyLock::new(Default::default);
static REFILL: LazyLock<tokio::sync::Notify> = LazyLock::new(Default::default);

fn held() -> std::sync::MutexGuard<'static, HashMap<String, Held>> {
    HELD.lock().unwrap_or_else(|poison| poison.into_inner())
}

/// The namespace for the host interface `name`, reserved now if it has none,
/// so a VMM can start in it while its tap is still being handed over. It
/// stays open for as long as the handle does, whatever becomes of `name`.
pub fn handle(name: &str) -> Option<Arc<OwnedFd>> {
    if let Some(held) = held().get(name) {
        return Some(Arc::clone(&held.netns));
    }
    match reserve() {
        Ok(prepared) => {
            let netns = Arc::clone(&prepared.netns);
            held()
                .entry(name.to_string())
                .or_insert(Held {
                    netns,
                    pending: Some(prepared),
                })
                .netns
                .clone()
                .into()
        }
        Err(err) => {
            tracing::warn!(interface = name, %err, "could not make a network namespace");
            None
        }
    }
}

/// A prepared namespace: the pool's, else one made now.
fn reserve() -> std::io::Result<Prepared> {
    let taken = POOL
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .pop();
    REFILL.notify_one();
    match taken {
        Some(prepared) => Ok(prepared),
        None => linux::prepare(),
    }
}

/// A network namespace with nothing in it, for a VMM with no network.
pub fn empty() -> std::io::Result<OwnedFd> {
    linux::empty()
}

/// Keeps `size` namespaces ready from now on, making more as they are taken.
pub fn keep_ready(size: usize) {
    if size == 0 {
        return;
    }
    tokio::spawn(async move {
        loop {
            while POOL
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .len()
                < size
            {
                match tokio::task::spawn_blocking(linux::prepare).await {
                    Ok(Ok(prepared)) => POOL
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner())
                        .push(prepared),
                    Ok(Err(err)) => {
                        tracing::warn!(%err, "could not make a network namespace ahead");
                        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    }
                    Err(_) => return,
                }
            }
            REFILL.notified().await;
        }
    });
}

/// Gives the VM holding `lease` its namespace, the one [`handle`] reserved
/// for `name` or a new one, with its tap owned by `owner`, and the host
/// interface `name` the tap would have been.
pub async fn create(name: &str, lease: &Lease, owner: (u32, u32)) -> Result<String> {
    let reserved = held().get_mut(name).and_then(|held| held.pending.take());
    let prepared = match reserved {
        Some(prepared) => prepared,
        None => {
            let prepared = tokio::task::spawn_blocking(reserve)
                .await
                .map_err(std::io::Error::other)??;
            held().insert(
                name.to_string(),
                Held {
                    netns: Arc::clone(&prepared.netns),
                    pending: None,
                },
            );
            prepared
        }
    };
    if let Err(err) = linux::take(prepared, name, lease, owner).await {
        release(name);
        return Err(err);
    }
    Ok(name.to_string())
}

/// Lets the namespace held for `name` go, once its VMM has.
pub fn release(name: &str) {
    held().remove(name);
}

#[cfg(target_os = "linux")]
mod linux {
    use std::os::fd::OwnedFd;
    use std::sync::atomic::{AtomicU32, Ordering};

    use rtnetlink::packet_route::link::{InfoData, InfoKind, InfoVeth};
    use rtnetlink::{Handle, LinkBridge, LinkMessageBuilder, LinkUnspec};

    use super::{Prepared, TAP};
    use crate::error::Result;
    use crate::ipam::Lease;

    const BRIDGE: &str = "br0";
    const UPLINK: &str = "up0";

    static NEXT: AtomicU32 = AtomicU32::new(0);

    fn netlink(err: rtnetlink::Error) -> std::io::Error {
        std::io::Error::other(err)
    }

    /// A namespace with its tap, bridge and veth pair, the host end down.
    pub(super) fn prepare() -> std::io::Result<Prepared> {
        let host = format!("bn{}", NEXT.fetch_add(1, Ordering::Relaxed));
        let peer = host.clone();
        // A thread of its own, which the new namespace dies with: unshare
        // moves the calling thread for good.
        let (netns, tap) = std::thread::spawn(move || build(&peer))
            .join()
            .map_err(|_| std::io::Error::other("the namespace thread panicked"))??;
        crate::tap::quiet_ipv6(&host);
        Ok(Prepared {
            netns: std::sync::Arc::new(netns),
            tap,
            host,
        })
    }

    pub(super) fn empty() -> std::io::Result<OwnedFd> {
        std::thread::spawn(unshared)
            .join()
            .map_err(|_| std::io::Error::other("the namespace thread panicked"))?
    }

    /// Moves the calling thread into a new network namespace, for good.
    fn unshared() -> std::io::Result<OwnedFd> {
        // SAFETY: moves this thread alone into a namespace of its own.
        if unsafe { libc::unshare(libc::CLONE_NEWNET) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(std::fs::File::open("/proc/thread-self/ns/net")?.into())
    }

    /// Runs on a thread that is then moved into a new namespace: makes its
    /// tap, its bridge and the veth pair whose other end, `host`, it puts in
    /// this process's namespace.
    fn build(host: &str) -> std::io::Result<(OwnedFd, OwnedFd)> {
        let netns = unshared()?;
        // The namespace's own interfaces never take part in IP, and a host
        // that loaded br_netfilter would otherwise pass every bridged frame
        // through this namespace's empty tables.
        for (key, value) in [
            ("ipv6/conf/all/disable_ipv6", "1"),
            ("ipv6/conf/default/disable_ipv6", "1"),
            ("bridge/bridge-nf-call-iptables", "0"),
            ("bridge/bridge-nf-call-ip6tables", "0"),
            ("bridge/bridge-nf-call-arptables", "0"),
        ] {
            let _ = std::fs::write(format!("/proc/sys/net/{key}"), value);
        }
        let tap = crate::tap::open_tap(TAP, false)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()?;
        runtime.block_on(async {
            let (connection, handle, _) = rtnetlink::new_connection()?;
            tokio::spawn(connection);
            wire(&handle, host).await
        })?;
        Ok((netns, tap))
    }

    async fn wire(handle: &Handle, host: &str) -> std::io::Result<()> {
        handle
            .link()
            .add(LinkBridge::new(BRIDGE).build())
            .execute()
            .await
            .map_err(netlink)?;
        let bridge = index(handle, BRIDGE).await?;
        let peer = LinkMessageBuilder::<LinkUnspec>::new()
            .name(host.to_string())
            .setns_by_pid(std::process::id())
            .build();
        handle
            .link()
            .add(
                LinkMessageBuilder::<rtnetlink::LinkVeth>::new_with_info_kind(InfoKind::Veth)
                    .name(UPLINK.to_string())
                    .set_info_data(InfoData::Veth(InfoVeth::Peer(peer)))
                    .build(),
            )
            .execute()
            .await
            .map_err(netlink)?;
        for port in [UPLINK, TAP] {
            let port = index(handle, port).await?;
            handle
                .link()
                .set(
                    LinkUnspec::new_with_index(port)
                        .controller(bridge)
                        .up()
                        .build(),
                )
                .execute()
                .await
                .map_err(netlink)?;
        }
        Ok(())
    }

    async fn index(handle: &Handle, name: &str) -> std::io::Result<u32> {
        crate::tap::link_index(handle, name)
            .await
            .ok_or_else(|| std::io::Error::other(format!("{name} vanished once made")))
    }

    /// Hands the prepared tap to `owner` and the host end to the lease, as
    /// `name`.
    pub(super) async fn take(
        prepared: Prepared,
        name: &str,
        lease: &Lease,
        owner: (u32, u32),
    ) -> Result<()> {
        crate::tap::settle_tap(&prepared.tap, Some(owner))?;
        drop(prepared.tap);
        let (connection, handle, _) = rtnetlink::new_connection()?;
        let connection = tokio::spawn(connection);
        let taken = async {
            if let Some(stale) = crate::tap::link_index(&handle, name).await {
                let _ = handle.link().del(stale).execute().await;
            }
            let index = crate::tap::link_index(&handle, &prepared.host)
                .await
                .ok_or_else(|| std::io::Error::other(format!("{} is gone", prepared.host)))?;
            handle
                .link()
                .set(
                    LinkUnspec::new_with_index(index)
                        .name(name.to_string())
                        .build(),
                )
                .execute()
                .await
                .map_err(netlink)?;
            let addressed = crate::tap::address(&handle, name, index, lease).await;
            if addressed.is_err() {
                let _ = handle.link().del(index).execute().await;
            }
            addressed
        };
        let taken = taken.await;
        connection.abort();
        taken
    }
}

#[cfg(not(target_os = "linux"))]
mod linux {
    use std::os::fd::OwnedFd;

    use super::Prepared;
    use crate::error::Result;
    use crate::ipam::Lease;

    pub(super) fn prepare() -> std::io::Result<Prepared> {
        Err(std::io::ErrorKind::Unsupported.into())
    }

    pub(super) fn empty() -> std::io::Result<OwnedFd> {
        Err(std::io::ErrorKind::Unsupported.into())
    }

    pub(super) async fn take(_: Prepared, _: &str, _: &Lease, _: (u32, u32)) -> Result<()> {
        Err(std::io::Error::from(std::io::ErrorKind::Unsupported).into())
    }
}
