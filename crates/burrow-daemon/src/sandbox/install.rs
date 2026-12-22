//! Installing Windows in a build VM: Cloud Hypervisor boots its firmware
//! with an empty disk and the install disk, WinPE installs Windows on the
//! empty one, and Setup's last step installs the agent. Once the agent
//! answers the guest is shut down from inside, and the disk it leaves is the
//! template's.

use std::path::Path;
use std::time::{Duration, Instant};

use tonic::Status;

use burrow_vmm::Hypervisor;

use super::SandboxManager;

/// The longest an install may take before the agent answers.
const INSTALL_TIMEOUT: Duration = Duration::from_secs(2 * 60 * 60);
/// How often progress is reported while Windows installs.
const PROGRESS_EVERY: Duration = Duration::from_secs(60);
/// How long the online scan of the installed volume may take.
const SCAN_TIMEOUT: Duration = Duration::from_secs(600);
/// How long the guest gets to power off once asked.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(300);
/// The install disk, beside the disk Windows is installed on.
const MEDIA: &str = "media.img";

/// What one Windows install boots with.
pub(crate) struct WindowsInstall<'a> {
    pub media: &'a Path,
    pub vcpus: u32,
    pub mem_mib: u32,
    pub disk_mib: u32,
    pub is_tpm: bool,
    pub display: Option<crate::oci::Display>,
}

impl SandboxManager {
    /// The Windows agent this node ships, and its digest.
    pub(crate) fn windows_agent(&self) -> Option<(&Path, &str)> {
        self.config
            .upgrade_for(burrow_vmm::GuestOs::Windows)
            .map(|upgrade| (upgrade.path.as_path(), upgrade.digest.as_str()))
    }

    /// Installs Windows from `install.media` onto a new disk of
    /// `install.disk_mib`, and moves the installed disk to `dest`.
    pub(crate) async fn install_windows(
        &self,
        install: &WindowsInstall<'_>,
        dest: &Path,
        say: &(dyn Fn(String) + Sync),
    ) -> Result<(), Status> {
        let hypervisor = Hypervisor::CloudHypervisor;
        self.require_hypervisor(hypervisor)?;
        if !self
            .config
            .capabilities(hypervisor)
            .runs(burrow_vmm::Guest::WINDOWS)
        {
            return Err(Status::failed_precondition(format!(
                "{hypervisor} on this node cannot run Windows"
            )));
        }
        let id = format!(
            "{}{}",
            crate::template::BUILD_SANDBOX_PREFIX,
            burrow_common::SandboxId::generate()
        );
        let _slot = self.hold_slot(&id, hypervisor.as_str()).await?;
        self.admit_cpu(0, u64::from(install.vcpus) * 1000).await?;
        let lease = self.net.allocate_lease(&id).await?;
        let workdir = self.config.sandbox_dir(&id, hypervisor);
        let tpm = install.is_tpm.then(|| self.config.tpm(&id, lease.index));
        let outcome = self
            .run_install(&id, &workdir, lease.index, tpm.clone(), install, dest, say)
            .await;
        if let Err(err) = self.config.remove_workdir(&workdir).await {
            tracing::warn!(build = id, %err, "could not remove the install's directory");
        }
        if let Some(tpm) = &tpm {
            let _ = tokio::fs::remove_dir_all(&tpm.dir).await;
        }
        self.net.release_lease(&id).await;
        outcome
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_install(
        &self,
        id: &str,
        workdir: &Path,
        lease_index: u32,
        tpm: Option<burrow_vmm::TpmSpec>,
        install: &WindowsInstall<'_>,
        dest: &Path,
        say: &(dyn Fn(String) + Sync),
    ) -> Result<(), Status> {
        let hypervisor = Hypervisor::CloudHypervisor;
        let failed = |what: &str, err: std::io::Error| Status::internal(format!("{what}: {err}"));
        let _ = tokio::fs::remove_dir_all(workdir).await;
        tokio::fs::create_dir_all(workdir)
            .await
            .map_err(|err| failed("making the install's directory", err))?;
        crate::boot::take_firmware(&self.config.cloud_hypervisor.firmware, workdir)
            .await
            .map_err(|err| failed("staging the firmware", err))?;
        let disk = workdir.join(crate::rootdisk::ROOT_DISK);
        tokio::fs::File::create(&disk)
            .await
            .map_err(|err| failed("making the disk", err))?
            .set_len(u64::from(install.disk_mib) * burrow_common::disk::MIB)
            .await
            .map_err(|err| failed("sizing the disk", err))?;
        crate::rootdisk::link_or_clone(install.media, &workdir.join(MEDIA))
            .await
            .map_err(|err| failed("staging the install disk", err))?;
        let owner = self.config.jail_owner(hypervisor, lease_index);
        if let Some(owner) = owner {
            super::storage::grant_to_jail(workdir, owner, &crate::boot::shared())
                .await
                .map_err(|err| failed("preparing the jail", err))?;
        }
        let spec = crate::spec::install(
            &self.config,
            &crate::spec::Install {
                id,
                workdir,
                lease_index,
                media: MEDIA,
                vcpus: install.vcpus,
                mem_mib: install.mem_mib,
                tpm,
                display: install.display,
            },
        );
        let mut vm = burrow_vmm::Vm::boot(spec)
            .await
            .map_err(|err| Status::internal(format!("starting the install VM: {err}")))?;
        let driven = drive(&mut vm, &disk, say).await;
        let console = match &driven {
            Ok(()) => String::new(),
            Err(_) => vm.console_tail(10).await,
        };
        let _ = vm.kill().await;
        if let Err(err) = driven {
            return Err(match console.trim().is_empty() {
                true => err,
                false => Status::new(
                    err.code(),
                    format!(
                        "{}; the guest's console ended with:\n{}",
                        err.message(),
                        console.trim_end()
                    ),
                ),
            });
        }
        if tokio::fs::rename(&disk, dest).await.is_err() {
            crate::rootdisk::clone(&disk, dest)
                .await
                .map_err(|err| failed("keeping the installed disk", err))?;
        }
        if owner.is_some() {
            std::os::unix::fs::chown(dest, Some(0), Some(0))
                .map_err(|err| failed("taking the installed disk back from the jail", err))?;
        }
        Ok(())
    }
}

/// Waits for the agent the install ends with, then has the guest power off.
async fn drive(
    vm: &mut burrow_vmm::Vm,
    disk: &Path,
    say: &(dyn Fn(String) + Sync),
) -> Result<(), Status> {
    let started = Instant::now();
    loop {
        if vm
            .wait_for_vsock(crate::guestconn::AGENT_PORT, PROGRESS_EVERY)
            .await
            .is_ok()
        {
            break;
        }
        if vm.has_exited() {
            return Err(Status::aborted(
                "the install VM stopped before the agent answered",
            ));
        }
        if started.elapsed() >= INSTALL_TIMEOUT {
            return Err(Status::deadline_exceeded(format!(
                "the agent did not answer within {} minutes of the install starting",
                INSTALL_TIMEOUT.as_secs() / 60
            )));
        }
        let written = {
            use std::os::unix::fs::MetadataExt as _;
            std::fs::metadata(disk).map_or(0, |meta| meta.blocks() * 512)
        };
        say(format!(
            "installing: {} min, {:.1} GiB on the disk",
            started.elapsed().as_secs() / 60,
            crate::ipsw::gib(written)
        ));
    }
    say(format!(
        "the agent answered after {} min; shutting Windows down",
        started.elapsed().as_secs() / 60
    ));
    let mut agent = crate::guestconn::connect(vm.guest(), Duration::from_secs(30))
        .await
        .map_err(|err| Status::unavailable(format!("connecting to the agent: {err:#}")))?;
    agent
        .health(burrow_proto::guest::v1::GuestHealthRequest {})
        .await
        .map_err(|err| Status::unavailable(format!("the agent's health: {}", err.message())))?;
    // Windows can leave its volume marked for an online scan, which keeps
    // it dirty at every shutdown until one runs; the node then could not
    // write a sandbox's name into the disk before its first boot. The scan
    // runs now, while the guest is up, and its outcome is Windows' own.
    say("scanning the Windows volume".into());
    run(&mut agent, &["chkdsk.exe", "C:", "/scan"], SCAN_TIMEOUT).await;
    // The agent goes down with the guest, so the command may never report
    // back.
    run(
        &mut agent,
        &["shutdown.exe", "/s", "/t", "0"],
        Duration::from_secs(30),
    )
    .await;
    let deadline = Instant::now() + SHUTDOWN_TIMEOUT;
    while !vm.has_exited() {
        if Instant::now() >= deadline {
            return Err(Status::deadline_exceeded(format!(
                "Windows did not power off within {} s of being asked",
                SHUTDOWN_TIMEOUT.as_secs()
            )));
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    Ok(())
}

/// Runs `cmd` in the guest and waits up to `timeout` for it to finish,
/// whatever it answers.
async fn run(
    agent: &mut burrow_proto::guest::v1::guest_client::GuestClient<tonic::transport::Channel>,
    cmd: &[&str],
    timeout: Duration,
) {
    let start = burrow_proto::guest::v1::ExecInput {
        input: Some(burrow_proto::guest::v1::exec_input::Input::Start(
            burrow_proto::guest::v1::ExecStart {
                cmd: cmd.iter().map(|arg| arg.to_string()).collect(),
                ..Default::default()
            },
        )),
    };
    let _ = tokio::time::timeout(timeout, async {
        use tokio_stream::StreamExt as _;
        let mut output = agent.exec(tokio_stream::iter([start])).await?.into_inner();
        while output.next().await.is_some() {}
        Ok::<_, Status>(())
    })
    .await;
}
