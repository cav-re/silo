//! The Windows agent.
//!
//! Runs as a Windows service, as LocalSystem, under Cloud Hypervisor with virtio-win's
//! drivers, and serves the node daemon over viosock. See the crate's
//! README for what maps onto what.

pub mod cmdline;
pub mod desktop;
pub mod mode;
pub mod netcfg;

#[cfg(windows)]
pub mod display;
#[cfg(windows)]
pub mod exec;
#[cfg(windows)]
pub mod files;
#[cfg(windows)]
pub mod fs;
#[cfg(windows)]
mod handshake;
pub mod identity;
#[cfg(windows)]
pub mod machine;
#[cfg(windows)]
mod nt;
#[cfg(windows)]
mod process;
pub mod rootdisk;
pub mod scroll;
#[cfg(windows)]
mod service;
#[cfg(windows)]
mod token;
#[cfg(windows)]
mod tpm;
#[cfg(windows)]
pub mod users;
pub mod volumes;
#[cfg(windows)]
mod vsock;
#[cfg(windows)]
mod win;

#[cfg(windows)]
pub use handshake::{
    clear_network, handshake, is_clock_disciplined, restore_network, root_disk, set_clock,
    set_cpus, set_public_addresses,
};
#[cfg(windows)]
pub use machine::{activate, enable_remote_desktop};
#[cfg(windows)]
pub use scroll::scroll;
#[cfg(windows)]
pub use service::{main, self_digest, upgrade};
#[cfg(windows)]
pub use vsock::Arrival;

/// What this agent does beyond the original protocol, for the health response.
#[cfg(windows)]
pub fn features() -> Vec<String> {
    let mut features = vec![
        files::FEATURE_FILES_AS_USER.to_string(),
        "attach-input".to_string(),
        "output-feed".to_string(),
        fs::FEATURE_FS.to_string(),
        "public-addresses".to_string(),
        "set-password".to_string(),
    ];
    if scroll::may_scroll() {
        features.push(scroll::FEATURE_SCROLL.to_string());
    }
    features
}

#[cfg(windows)]
pub use desktop::{is_autologon, is_desktop_ready};

/// What a Windows guest can say of its health beyond the timer. The rest is
/// named as unavailable, with why.
#[cfg(windows)]
pub async fn diagnose(
    _sample: std::time::Duration,
) -> Result<burrow_proto::guest::v1::Diagnosis, tonic::Status> {
    Ok(burrow_proto::guest::v1::Diagnosis {
        unavailable: vec![
            "cpu and steal time: Windows keeps no steal time the agent can read".into(),
            "load averages: Windows keeps none".into(),
            "pressure: Windows keeps no pressure stall information".into(),
            "kernel stall log: Windows reports no RCU stalls, lockups or hung tasks".into(),
            "top processes: not sampled on Windows".into(),
        ],
        ..Default::default()
    })
}

/// Windows scrolls the way the wheel turns.
#[cfg(windows)]
pub fn is_scroll_inverted() -> bool {
    false
}
