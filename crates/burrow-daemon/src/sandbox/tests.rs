use super::*;
use burrow_net::{Ipam, tap};
use burrow_vmm::DriveSpec;

/// A boot keeps the kernel it last ran, names one, or takes its build's,
/// one of them at most.
#[test]
fn a_boot_names_one_kernel_at_most() {
    assert_eq!(
        BootKernel::of(false, String::new(), false).unwrap(),
        BootKernel::Default
    );
    assert_eq!(
        BootKernel::of(true, String::new(), false).unwrap(),
        BootKernel::Kept
    );
    assert_eq!(
        BootKernel::of(false, "burrow-linux".into(), false).unwrap(),
        BootKernel::Named("burrow-linux".into())
    );
    assert_eq!(
        BootKernel::of(false, String::new(), true).unwrap(),
        BootKernel::Build
    );
    for (is_kept, kernel, is_build) in [
        (true, "burrow-linux", false),
        (true, "", true),
        (false, "burrow-linux", true),
    ] {
        let both = BootKernel::of(is_kept, kernel.into(), is_build).unwrap_err();
        assert_eq!(both.code(), tonic::Code::InvalidArgument);
    }
}

/// A kernel a boot names sticks: plain boots run it again, from this
/// node's image of it where there is one and as last run elsewhere,
/// until a boot names another or takes the build's.
#[test]
fn a_named_kernel_sticks_until_changed() {
    let named = BootKernel::Named("burrow-linux".into());
    assert_eq!(
        named.take("", false),
        KernelTake::Node("burrow-linux".into())
    );
    let chosen = named.chosen_after("");
    assert_eq!(chosen, "burrow-linux");

    assert_eq!(
        BootKernel::Default.take(&chosen, true),
        KernelTake::Node("burrow-linux".into())
    );
    assert_eq!(BootKernel::Default.take(&chosen, false), KernelTake::Last);
    assert_eq!(BootKernel::Default.chosen_after(&chosen), chosen);
    assert_eq!(BootKernel::Kept.take(&chosen, true), KernelTake::Last);
    assert_eq!(BootKernel::Kept.chosen_after(&chosen), chosen);

    assert_eq!(BootKernel::Build.take(&chosen, true), KernelTake::Build);
    let cleared = BootKernel::Build.chosen_after(&chosen);
    assert_eq!(cleared, "");
    assert_eq!(BootKernel::Default.take(&cleared, true), KernelTake::Build);
    assert_eq!(BootKernel::Kept.take(&cleared, true), KernelTake::Last);
}

/// Overcommit raises what a node admits to its cores times the ratio, and
/// a refusal says what it ran into.
#[test]
fn cpu_admission_allows_the_overcommitted_capacity() {
    assert!(cpu_fit(4, 1.0, 3000, 1000).is_ok());
    assert_eq!(
        cpu_fit(4, 1.0, 4000, 500).unwrap_err().message(),
        "this node has 4 CPUs and 4 committed; 0.5 more do not fit"
    );
    assert!(cpu_fit(4, 4.0, 15_000, 1000).is_ok());
    assert_eq!(
        cpu_fit(4, 4.0, 15_000, 2000).unwrap_err().message(),
        "this node has 4 CPUs overcommitted to 16 and 15 committed; 2 more do not fit"
    );
}

/// Memory saved in another snapshot format is refused by name, memory saved
/// with no version, as Burrow 0.1 left it, is refused, and memory another
/// build of the same format saved restores.
#[tokio::test]
async fn memory_restores_only_under_a_build_of_its_format() {
    let mut manager = manager().await;
    let fc = Hypervisor::Firecracker;
    let running = "v1.16.2-burrow.20+4567cdef.snapshot.2";
    manager.config_mut().firecracker_version = running.into();
    assert!(manager.require_restorable("it", fc, running).is_ok());
    assert!(
        manager
            .require_restorable("it", fc, "v1.16.2-burrow.19+0123abcd.snapshot.2")
            .is_ok()
    );
    let err = manager.require_restorable("it", fc, "").unwrap_err();
    assert!(err.message().contains("Burrow 0.1"), "{}", err.message());
    let err = manager
        .require_restorable(
            "sandbox sbx_1's memory",
            fc,
            "v1.16.2-burrow.21+0123abcd.snapshot.1",
        )
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition);
    assert!(
        err.message()
            .contains("firecracker v1.16.2-burrow.21+0123abcd.snapshot.1")
            && err.message().contains(&format!("firecracker {running}")),
        "{}",
        err.message()
    );
}

/// Memory saved by a VMM build the node no longer runs, as a Firecracker
/// upgrade that changes the snapshot format leaves every suspended
/// sandbox's, is discarded on resume and the sandbox boots on its disk.
#[tokio::test]
async fn a_suspended_sandbox_with_unrestorable_memory_boots_on_its_disk() {
    // The resume hands the jail its files, which only root can.
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let mut manager = manager().await;
    manager.config_mut().firecracker_version = "v1.16.2-burrow.1+4567cdef".into();
    let workdir = std::env::temp_dir().join(format!(
        "burrow-resume-unrestorable-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&workdir).unwrap();
    for file in ["snapshot.vmstate", "snapshot.mem"] {
        std::fs::write(workdir.join(file), b"x").unwrap();
    }
    let sandbox = Arc::new(sandbox_in(workdir.clone()));
    sandbox.base_record.lock().unwrap().hypervisor_version = "v1.16.1-burrow.1+0123abcd".into();
    sandbox.enter_suspended();
    *sandbox.memory_chain.lock().await = vec!["snapshot.mem".into()];
    manager
        .sandboxes
        .lock()
        .await
        .insert(sandbox.id().to_string(), Arc::clone(&sandbox));

    // The test has no VMM, so the boot it falls back to fails at launch,
    // for whichever reason the host gives first.
    let err = manager.resume("sbx_a").await.unwrap_err();
    assert!(
        err.message().starts_with("boot failed"),
        "{}",
        err.message()
    );
    assert!(!workdir.join("snapshot.mem").exists());
    assert!(!workdir.join("snapshot.vmstate").exists());
    assert!(sandbox.memory_chain.lock().await.is_empty());
    let record = sandbox.record();
    assert_eq!(record.state, common::SandboxState::Stopped as i32);
    assert!(record.is_memory_discarded);
    assert!(
        record
            .memory_discarded_reason
            .contains("firecracker v1.16.1-burrow.1+0123abcd"),
        "{}",
        record.memory_discarded_reason
    );
    let _ = std::fs::remove_dir_all(&workdir);
}

/// Staging a snapshot reads the record more than once; holding it across
/// those reads used to deadlock the node.
#[tokio::test]
async fn staging_a_snapshot_lets_go_of_the_record() {
    let workdir =
        std::env::temp_dir().join(format!("burrow-stage-{}", uuid::Uuid::new_v4().simple()));
    let dest = workdir.join("staged");
    std::fs::create_dir_all(&dest).unwrap();
    let sandbox = sandbox_in(workdir.clone());
    let layout = sandbox.layout();
    for file in [
        crate::boot::file(sandbox.guest_os()),
        TEMPLATE_ROOTFS,
        layout.state,
        crate::rootdisk::ROOT_DISK,
        "snapshot.mem",
    ] {
        std::fs::write(workdir.join(file), b"x").unwrap();
    }
    *sandbox.memory_chain.lock().await = vec!["snapshot.mem".into()];
    let staged = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        sandbox.stage_snapshot(&dest, None),
    )
    .await
    .expect("staging finished")
    .unwrap();
    assert_eq!(staged.chain, vec!["snapshot.mem".to_string()]);
    let _ = std::fs::remove_dir_all(&workdir);
}

/// Memory saved under another build, by Burrow 0.1, or on a CPU the
/// orchestrator found this node cannot show is discarded for a cold boot
/// of its disk, and refused, naming why, when the caller requires it.
#[tokio::test]
async fn unrestorable_memory_is_discarded_unless_required() {
    let mut manager = manager().await;
    let fc = Hypervisor::Firecracker;
    let running = "v1.16.2-burrow.1+4567cdef";
    manager.config_mut().firecracker_version = running.into();
    let lenient = SavedMemory::default();
    let strict = SavedMemory {
        is_required: true,
        ..Default::default()
    };
    assert_eq!(
        manager
            .memory_to_discard("snapshot snap_a", fc, running, &strict)
            .unwrap(),
        None
    );

    let old = "v1.16.1-burrow.1+0123abcd";
    let reason = manager
        .memory_to_discard("snapshot snap_a", fc, old, &lenient)
        .unwrap()
        .expect("discarded");
    assert!(reason.contains(old) && reason.contains(running), "{reason}");
    let refused = manager
        .memory_to_discard("snapshot snap_a", fc, old, &strict)
        .unwrap_err();
    assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
    assert_eq!(refused.message(), reason);

    let reason = manager
        .memory_to_discard("snapshot snap_a", fc, "", &lenient)
        .unwrap()
        .expect("discarded");
    assert!(reason.contains("Burrow 0.1"), "{reason}");

    let cpu = "node n2 cannot restore snapshot snap_a's memory on its CPU: it lacks avx512f";
    let found = SavedMemory {
        unrestorable: cpu.into(),
        ..Default::default()
    };
    assert_eq!(
        manager
            .memory_to_discard("snapshot snap_a", fc, running, &found)
            .unwrap()
            .as_deref(),
        Some(cpu)
    );
    let refused = manager
        .memory_to_discard(
            "snapshot snap_a",
            fc,
            running,
            &SavedMemory {
                is_required: true,
                ..found
            },
        )
        .unwrap_err();
    assert_eq!(refused.message(), cpu);
}

/// A create from a snapshot of another build's memory goes on to a cold
/// boot of its disk rather than being refused, unless the caller requires
/// the memory; a disk-only snapshot never asks.
#[tokio::test]
async fn a_create_from_unrestorable_memory_boots_its_disk_unless_required() {
    let mut manager = manager().await;
    manager.config_mut().firecracker_version = "v1.16.2-burrow.1+4567cdef".into();
    let old = "v1.16.1-burrow.1+0123abcd";
    let mut manifest =
        crate::snapshot::tests::manifest("snap_old", "sbx_src", "2026-11-01T00:00:00Z");
    manifest.hypervisor_version = old.into();
    manager.storage.snapshots.hold_for_tests(&manifest).await;
    let mut disk = crate::snapshot::tests::manifest("snap_disk", "sbx_src", "2026-11-01T00:00:00Z");
    disk.is_disk_only = true;
    disk.hypervisor_version = old.into();
    manager.storage.snapshots.hold_for_tests(&disk).await;
    let create = |snapshot: &str, memory: SavedMemory| {
        manager.create_from_snapshot(
            "sbx_new".into(),
            snapshot.into(),
            common::Policy::default(),
            HashMap::new(),
            "node1".into(),
            String::new(),
            String::new(),
            memory,
        )
    };
    let strict = SavedMemory {
        is_required: true,
        ..Default::default()
    };
    let refused = create("snap_old", strict.clone()).await.unwrap_err();
    assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
    assert!(
        refused.message().contains(&format!("firecracker {old}")),
        "{}",
        refused.message()
    );
    // The test has no VMM or tap, so the cold boot fails further on.
    let booting = create("snap_old", SavedMemory::default())
        .await
        .unwrap_err();
    assert!(!booting.message().contains(old), "{}", booting.message());
    assert!(manager.creating.lock().await.is_empty());

    let err = create("snap_disk", strict).await.unwrap_err();
    assert!(!err.message().contains(old), "{}", err.message());
}

/// A suspended source whose memory another build saved forks by its
/// disk, unless the caller requires the memory.
#[tokio::test]
async fn a_fork_of_unrestorable_memory_boots_its_disk_unless_required() {
    let mut manager = manager().await;
    manager.config_mut().firecracker_version = "v1.16.2-burrow.1+4567cdef".into();
    let workdir = std::env::temp_dir().join(format!(
        "burrow-fork-unrestorable-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&workdir).unwrap();
    let sandbox = Arc::new(sandbox_in(workdir.clone()));
    sandbox.base_record.lock().unwrap().hypervisor_version = "v1.16.1-burrow.1+0123abcd".into();
    sandbox.enter_suspended();
    manager
        .sandboxes
        .lock()
        .await
        .insert(sandbox.id().to_string(), Arc::clone(&sandbox));
    let fork = |memory: SavedMemory| {
        manager.fork(
            "sbx_a",
            "sbx_child".into(),
            None,
            "node1".into(),
            String::new(),
            memory,
        )
    };
    let refused = fork(SavedMemory {
        is_required: true,
        ..Default::default()
    })
    .await
    .unwrap_err();
    assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
    assert!(
        refused.message().contains("sandbox sbx_a's memory"),
        "{}",
        refused.message()
    );
    let booting = fork(SavedMemory::default()).await.unwrap_err();
    assert!(
        !booting.message().contains("v1.16.1-burrow.1+0123abcd"),
        "{}",
        booting.message()
    );
    assert!(manager.creating.lock().await.is_empty());
    let _ = std::fs::remove_dir_all(&workdir);
}

/// Creates still in flight hold their CPU, so a node refuses the one
/// that would overfill it before any of them registers, and reports them
/// as committed meanwhile.
#[tokio::test]
async fn creates_in_flight_hold_their_cpu() {
    let mut manager = manager().await;
    manager.config_mut().cpu_overcommit = 2.0;
    let one = common::ResourcePolicy {
        vcpus: 1,
        ..Default::default()
    };
    let mut held = Vec::new();
    for _ in 0..node_cpus() * 2 {
        held.push(manager.admit_new_cpu(&one).await.unwrap());
    }
    let refused = manager.admit_new_cpu(&one).await.err().unwrap();
    assert_eq!(refused.code(), tonic::Code::ResourceExhausted);
    assert_eq!(
        manager.committed_cpu_millis().await,
        u64::from(node_cpus()) * 2000
    );
    held.pop();
    manager.admit_new_cpu(&one).await.unwrap();
    drop(held);
    assert_eq!(manager.committed_cpu_millis().await, 0);
}

/// What create, fork, restore and adopt provision comes back with the CPU
/// still charged, and the charge outlives the sandbox's registration
/// rather than leaving a window where it is counted nowhere.
#[tokio::test]
async fn a_new_sandbox_stays_charged_until_it_is_registered() {
    let manager = manager().await;
    let one = common::ResourcePolicy {
        vcpus: 1,
        ..Default::default()
    };
    let admitted = Admitted {
        _disk: manager.admit_disk("", "create a sandbox", 0).await.unwrap(),
        _cpu: manager.admit_new_cpu(&one).await.unwrap(),
    };
    assert_eq!(manager.committed_cpu_millis().await, 1000);
    manager
        .sandboxes
        .lock()
        .await
        .insert("sbx_a".into(), running("sbx_a"));
    assert_eq!(manager.committed_cpu_millis().await, 2000);
    drop(admitted);
    assert_eq!(manager.committed_cpu_millis().await, 1000);
}

/// A standby's CPU fills the node for the node's own admissions, which
/// tear standbys down for room, but placement is never told of it, so it
/// keeps sending the creates that would.
#[tokio::test]
async fn a_standby_is_charged_on_the_node_but_not_to_placement() {
    let manager = manager().await;
    let capacity = burrow_common::cpu::capacity_millis(node_cpus(), manager.config.cpu_overcommit);
    let standby = manager.hold_standby_cpu(1000).await.unwrap();
    assert_eq!(manager.committed_cpu_millis().await, 0);
    let _rest = manager.hold_cpu(capacity - 1000).await.unwrap();
    let refused = manager.hold_cpu(1000).await.err().unwrap();
    assert_eq!(refused.code(), tonic::Code::ResourceExhausted);
    assert_eq!(manager.committed_cpu_millis().await, capacity - 1000);
    drop(standby);
    manager.hold_cpu(1000).await.unwrap();
}

/// A Mac's two vz slots are held by whatever VMs it runs: a template
/// build and a warm build leave no room for a sandbox, and the node
/// reports the warm build's slot, which no orchestrator row records.
#[tokio::test]
async fn builds_and_warm_builds_hold_the_nodes_slots() {
    let mut manager = manager().await;
    manager.slots =
        crate::slots::Slots::new(crate::slots::SlotCaps::default().offering(&[Hypervisor::Vz]));
    let _build = manager.hold_slot("bld_mac", "vz").await.unwrap();
    let warm = manager.reserve_slot("warm:t", "vz", true).await.unwrap();
    assert_eq!(manager.unrecorded_slots()["vz"], 1);
    let refused = manager.hold_slot("sbx_a", "vz").await.err().unwrap();
    assert_eq!(refused.code(), tonic::Code::ResourceExhausted);
    drop(warm);
    assert!(manager.hold_slot("sbx_a", "vz").await.is_ok());
}

/// A node requiring a lease refuses anything without a lessee.
#[tokio::test]
async fn a_node_requiring_a_lease_refuses_what_has_no_lessee() {
    let mut manager = manager().await;
    assert!(manager.require_lessee("").is_ok());
    manager.config_mut().is_lease_required = true;
    let refused = manager.require_lessee("").unwrap_err();
    assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
    assert!(manager.require_lessee("acme").is_ok());
}

/// With --cpu-suspend-release on, a sleeping sandbox leaves the placement
/// ledger, and a resume has to take its charge back before it runs.
#[tokio::test]
async fn suspend_release_frees_the_charge_and_resume_re_admits_it() {
    let mut manager = manager().await;
    let suspended = running("sbx_sleeping");
    suspended.set_state(common::SandboxState::Suspended);
    manager
        .sandboxes
        .lock()
        .await
        .insert("sbx_sleeping".into(), suspended);

    // Off: the old guarantee, a sleeping sandbox keeps its core.
    assert_eq!(manager.committed_cpu_millis().await, 1000);
    assert_eq!(manager.cpu_ledger().await.1, 1000);

    // On: it leaves the placement ledger but is still reported asleep.
    manager.config_mut().cpu_suspend_release = true;
    assert_eq!(manager.committed_cpu_millis().await, 0);
    assert_eq!(manager.cpu_ledger().await.1, 1000);

    // A resume takes the charge back; dropping the guard while still
    // suspended gives it up again.
    let resumed = manager.hold_cpu(1000).await.unwrap();
    assert_eq!(manager.committed_cpu_millis().await, 1000);
    drop(resumed);
    assert_eq!(manager.committed_cpu_millis().await, 0);

    // A full node refuses the re-admission, leaving the sandbox asleep.
    let one = common::ResourcePolicy {
        vcpus: 1,
        ..Default::default()
    };
    let mut held = Vec::new();
    for _ in 0..node_cpus() {
        held.push(manager.admit_new_cpu(&one).await.unwrap());
    }
    let refused = match manager.hold_cpu(1000).await {
        Ok(_) => panic!("a full node admitted the resume charge"),
        Err(err) => err,
    };
    assert!(burrow_common::cpu::is_cpu_refusal(&refused));
    assert_eq!(
        manager.committed_cpu_millis().await,
        u64::from(node_cpus()) * 1000
    );
    drop(held);
    assert_eq!(manager.committed_cpu_millis().await, 0);
}

/// A suspended sandbox has any VMM handle left in its slot cleared, and
/// its charge counted as sleeping.
#[tokio::test]
async fn a_suspended_sandbox_drops_a_stale_vmm() {
    let mut manager = manager().await;
    manager.config_mut().cpu_suspend_release = true;
    let (sandbox, workdir) = under_fake_vmm(&manager, 0).await;
    sandbox.set_state(common::SandboxState::Suspended);
    let charge = sandbox.cpu_charge_millis();

    let zero = std::time::Duration::ZERO;
    assert!(sandbox.clear_stale_vmm(zero).await.unwrap().is_none());
    assert_eq!(manager.committed_cpu_millis().await, 0);
    assert_eq!(manager.cpu_ledger().await.1, charge);

    let _ = std::fs::remove_dir_all(workdir);
}

/// A running sandbox has its handle to a VMM that has exited cleared.
#[tokio::test]
async fn a_running_sandbox_drops_a_vmm_that_has_exited() {
    let manager = manager().await;
    let (sandbox, workdir) = under_fake_vmm(&manager, 0).await;
    reset_fake_vmm(&workdir);
    for _ in 0..500 {
        if sandbox.vm.lock().await.as_mut().is_some_and(Vm::has_exited) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let zero = std::time::Duration::ZERO;
    assert!(sandbox.clear_stale_vmm(zero).await.unwrap().is_none());
    let _ = std::fs::remove_dir_all(workdir);
}

/// A resume that cannot take the VMM slot is refused before it takes the
/// wake charge.
#[tokio::test]
async fn a_resume_with_a_busy_vmm_slot_does_not_take_the_wake_charge() {
    let mut manager = manager().await;
    manager.config_mut().cpu_suspend_release = true;
    let (sandbox, workdir) = under_fake_vmm(&manager, 0).await;
    sandbox.set_state(common::SandboxState::Suspended);
    sandbox.base_record.lock().unwrap().hypervisor_version =
        manager.config.version(Hypervisor::Firecracker).to_string();

    let guard = sandbox.vm.lock().await;
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        manager.resume_now(sandbox.id()),
    )
    .await;
    assert!(result.is_ok(), "a resume waited on a busy VMM slot");
    let err = result.unwrap().unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unavailable);
    assert_eq!(manager.committed_cpu_millis().await, 0);
    drop(guard);

    drop(sandbox.clear_stale_vmm(std::time::Duration::ZERO).await);
    let _ = std::fs::remove_dir_all(workdir);
}

/// A sandbox with no VM — stopped or failed — also leaves the ledger when
/// the flag is on. The FC sleep path can end here rather than Suspended.
#[tokio::test]
async fn suspend_release_covers_stopped_and_failed_sandboxes() {
    let mut manager = manager().await;
    manager.config_mut().cpu_suspend_release = true;
    let stopped = running("sbx_stopped");
    stopped.set_state(common::SandboxState::Stopped);
    let failed = running("sbx_failed");
    failed.set_state(common::SandboxState::Failed);
    let creating = running("sbx_creating");
    creating.set_state(common::SandboxState::Creating);
    {
        let mut sandboxes = manager.sandboxes.lock().await;
        sandboxes.insert("sbx_stopped".into(), stopped);
        sandboxes.insert("sbx_failed".into(), failed);
        sandboxes.insert("sbx_creating".into(), creating);
    }
    // A creating sandbox is about to take a CPU, so it stays committed.
    assert_eq!(manager.committed_cpu_millis().await, 1000);
    // Stopped and failed have no VM and are reported asleep.
    assert_eq!(manager.cpu_ledger().await.1, 2000);
}

#[tokio::test]
async fn a_windows_workdir_boots_the_nodes_firmware() {
    let template = std::env::temp_dir().join(format!("burrow-winwork-{}", std::process::id()));
    std::fs::create_dir_all(&template).unwrap();
    std::fs::write(template.join(TEMPLATE_ROOTFS), b"disk").unwrap();
    let firmware = template.join("CLOUDHV.fd");
    std::fs::write(&firmware, b"edk2").unwrap();
    let workdir = template.join("work");
    storage::prepare_workdir(&template, &workdir, burrow_vmm::Guest::WINDOWS, &firmware)
        .await
        .unwrap();
    assert!(workdir.join(TEMPLATE_ROOTFS).exists());
    assert!(!workdir.join(TEMPLATE_KERNEL).exists());
    assert_eq!(
        std::fs::read(workdir.join(crate::boot::FIRMWARE)).unwrap(),
        b"edk2"
    );
    let missing =
        storage::prepare_workdir(&template, &workdir, burrow_vmm::Guest::LINUX, &firmware)
            .await
            .unwrap_err();
    assert!(missing.to_string().contains(TEMPLATE_KERNEL));
    std::fs::remove_dir_all(&template).unwrap();
}

#[test]
fn a_windows_template_refuses_a_machine_below_its_minimum() {
    use burrow_vmm::Guest;
    let shape = |resources| crate::warm::Shape::wanted(&resources);
    let default = shape(common::ResourcePolicy::default());
    assert!(require_min_machine("alpine", Guest::LINUX, default).is_ok());
    assert!(require_min_machine("win", Guest::WINDOWS, default).is_err());
    let small = shape(common::ResourcePolicy {
        vcpus: 4,
        mem_mib: 2048,
        ..Default::default()
    });
    assert!(require_min_machine("win", Guest::WINDOWS, small).is_err());
    let enough = shape(common::ResourcePolicy {
        vcpus: 2,
        mem_mib: 4096,
        ..Default::default()
    });
    assert!(require_min_machine("win", Guest::WINDOWS, enough).is_ok());
}

/// A sandbox's limits become its cgroup's the way runc makes Docker's:
/// a cap as cpu.max, shares as cpu.weight, Docker's default shares for
/// each CPU charged when none are named, blkio weight as io.weight.
#[test]
fn a_policy_maps_to_cgroup_limits_as_docker_does() {
    let limits = cgroup_limits(
        &common::ResourcePolicy {
            vcpus: 2,
            cpus: 0.5,
            cpuset_cpus: "0-1".into(),
            blkio_weight: 500,
            ..Default::default()
        },
        640,
    );
    assert_eq!(limits.cpu_max_millis, 500);
    assert_eq!(limits.cpu_weight, burrow_common::cpu::shares_to_weight(512));
    assert_eq!(limits.cpuset_cpus, "0-1");
    assert_eq!(limits.io_weight, 4950);
    assert_eq!(limits.memory_mib, 640);

    let uncapped = cgroup_limits(
        &common::ResourcePolicy {
            vcpus: 2,
            cpu_shares: 100,
            ..Default::default()
        },
        640,
    );
    assert_eq!(uncapped.cpu_max_millis, 0);

    let reserved = cgroup_limits(
        &common::ResourcePolicy {
            vcpus: 8,
            reserved_cpus: 4.0,
            ..Default::default()
        },
        640,
    );
    assert_eq!(reserved.cpu_max_millis, 0, "a reservation is no cap");
    assert_eq!(reserved.cpu_reserve_millis, 4000);
    assert_eq!(
        reserved.cpu_weight,
        burrow_common::cpu::shares_to_weight(4096),
        "weighted by the four CPUs reserved, not the eight it may burst to"
    );
    assert_eq!(
        uncapped.cpu_weight,
        burrow_common::cpu::shares_to_weight(100)
    );
    assert_eq!(uncapped.io_weight, 0);
    assert_eq!(
        cgroup_limits(&common::ResourcePolicy::default(), 640).cpu_weight,
        burrow_common::cpu::shares_to_weight(1024)
    );
}

fn restored(hypervisor: Hypervisor) -> RestoredShape {
    RestoredShape {
        hypervisor,
        guest_os: burrow_vmm::Guest::LINUX,
        vcpus: 1,
        max_vcpus: 4,
        mem_mib: 512,
        boot_mem_mib: 512,
        max_mem_mib: 8192,
        disk_mib: 2048,
        cpu_floor_millis: 0,
    }
}

fn wanted(vcpus: u32, mem_mib: u32, disk_mib: u32) -> common::ResourcePolicy {
    common::ResourcePolicy {
        vcpus,
        mem_mib,
        disk_mib,
        ..Default::default()
    }
}

/// A restored guest is resized to what it can take while it runs: more
/// memory within its region, a bigger disk, and vCPUs where they hotplug.
#[test]
fn a_restore_reshapes_what_a_running_guest_can_take() {
    let fc = restored(Hypervisor::Firecracker);
    assert_eq!(
        plan_reshape("a fork", &fc, &wanted(0, 0, 0)).unwrap(),
        Reshape::default()
    );
    assert_eq!(
        plan_reshape("a fork", &fc, &wanted(1, 512, 2048)).unwrap(),
        Reshape::default()
    );
    assert_eq!(
        plan_reshape("a fork", &fc, &wanted(0, 2048, 4096)).unwrap(),
        Reshape {
            mem_mib: Some(2048),
            disk_mib: Some(4096),
            ..Default::default()
        }
    );
    let plugged = RestoredShape {
        mem_mib: 2048,
        ..fc
    };
    assert_eq!(
        plan_reshape("a fork", &plugged, &wanted(0, 1024, 0)).unwrap(),
        Reshape {
            mem_mib: Some(1024),
            ..Default::default()
        }
    );
    for hypervisor in [Hypervisor::Firecracker, Hypervisor::CloudHypervisor] {
        let vcpus = plan_reshape("a fork", &restored(hypervisor), &wanted(4, 0, 0));
        assert_eq!(vcpus.unwrap().vcpus, Some(4));
    }
}

/// What only a boot could give is refused before anything is restored.
#[test]
fn a_restore_refuses_what_a_running_guest_cannot_take() {
    let fc = restored(Hypervisor::Firecracker);
    let refused = |from: &RestoredShape, want: common::ResourcePolicy| {
        plan_reshape("a fork", from, &want).unwrap_err().code()
    };
    let precondition = tonic::Code::FailedPrecondition;
    assert_eq!(refused(&fc, wanted(5, 0, 0)), precondition);
    assert_eq!(refused(&fc, wanted(0, 8194, 0)), precondition);
    assert_eq!(refused(&fc, wanted(0, 256, 0)), precondition);
    assert_eq!(refused(&fc, wanted(0, 0, 1024)), precondition);
    assert_eq!(
        refused(&fc, wanted(0, 513, 0)),
        tonic::Code::InvalidArgument
    );
    assert_eq!(
        refused(
            &fc,
            common::ResourcePolicy {
                max_mem_mib: 4096,
                ..Default::default()
            }
        ),
        tonic::Code::InvalidArgument
    );
    let unplugged = RestoredShape {
        max_mem_mib: 512,
        ..fc
    };
    assert_eq!(refused(&unplugged, wanted(0, 1024, 0)), precondition);
    let ch = RestoredShape {
        max_vcpus: 2,
        ..restored(Hypervisor::CloudHypervisor)
    };
    assert_eq!(refused(&ch, wanted(4, 0, 0)), precondition);
    let capped = RestoredShape {
        vcpus: 4,
        cpu_floor_millis: 3000,
        ..restored(Hypervisor::CloudHypervisor)
    };
    assert_eq!(refused(&capped, wanted(2, 0, 0)), precondition);
    let mac = RestoredShape {
        guest_os: burrow_vmm::Guest::MACOS,
        ..fc
    };
    assert_eq!(refused(&mac, wanted(0, 1024, 0)), precondition);
    assert_eq!(refused(&mac, wanted(0, 0, 4096)), precondition);
    assert_eq!(
        plan_reshape("a fork", &mac, &wanted(1, 512, 2048)).unwrap(),
        Reshape::default()
    );
}

/// A restored Windows guest grows its vCPUs, its memory in ACPI steps
/// and its disk, and gives up none of them while it runs.
#[test]
fn a_windows_restore_only_grows() {
    let windows = RestoredShape {
        guest_os: burrow_vmm::Guest::WINDOWS,
        vcpus: 2,
        mem_mib: 4096,
        boot_mem_mib: 4096,
        max_mem_mib: 16384,
        disk_mib: 24576,
        ..restored(Hypervisor::CloudHypervisor)
    };
    let refused =
        |want: common::ResourcePolicy| plan_reshape("a fork", &windows, &want).unwrap_err().code();
    let precondition = tonic::Code::FailedPrecondition;
    assert_eq!(refused(wanted(0, 0, 16384)), precondition);
    assert_eq!(refused(wanted(0, 2048, 0)), precondition);
    let capabilities = Hypervisor::CloudHypervisor.capabilities();
    if !capabilities.is_acpi_memory_hotplug_supported {
        assert_eq!(refused(wanted(0, 6144, 32768)), precondition);
        return;
    }
    assert_eq!(
        refused(wanted(0, 4096 + 64, 0)),
        tonic::Code::InvalidArgument
    );
    assert_eq!(refused(wanted(1, 0, 0)), precondition);
    assert_eq!(
        plan_reshape("a fork", &windows, &wanted(4, 6144, 32768)).unwrap(),
        Reshape {
            vcpus: Some(4),
            mem_mib: Some(6144),
            disk_mib: Some(32768),
        }
    );
}

/// A smaller shape a running guest could not take is what it boots with.
#[test]
fn a_boot_takes_the_shape_left_pending() {
    let mut resources = common::ResourcePolicy {
        vcpus: 4,
        mem_mib: 8192,
        ..Default::default()
    };
    take_pending(&mut resources, None);
    assert_eq!((resources.vcpus, resources.mem_mib), (4, 8192));
    take_pending(
        &mut resources,
        Some(common::PendingResources {
            vcpus: 2,
            mem_mib: 0,
        }),
    );
    assert_eq!((resources.vcpus, resources.mem_mib), (2, 8192));
    take_pending(
        &mut resources,
        Some(common::PendingResources {
            vcpus: 0,
            mem_mib: 4096,
        }),
    );
    assert_eq!((resources.vcpus, resources.mem_mib), (2, 4096));
}

/// A sandbox grows to 16 times its memory by default, within the node's
/// cap, and its region is rounded up to what both backends size one in.
/// A sandbox can go up to twice its vCPUs within the node's CPUs,
/// and is held to those online while any are parked.
#[test]
fn vcpus_go_up_to_the_default_ceiling() {
    use burrow_vmm::Guest;
    let node = node_cpus();
    assert_eq!(max_vcpus(1, 0), 2.min(node).max(1));
    assert_eq!(max_vcpus(64, 0), 64);
    assert_eq!(max_vcpus(2, 6), 6);
    assert_eq!(max_vcpus(4, 2), 4);
    assert_eq!(cpu_online_millis(2, 8), 3000);
    assert_eq!(cpu_online_millis(2, 2), 0);

    let mut linux = common::ResourcePolicy {
        vcpus: 2,
        max_vcpus: 8,
        ..Default::default()
    };
    pin_boot_vcpus(&mut linux, Hypervisor::Firecracker, Guest::LINUX).unwrap();
    assert_eq!(linux.max_vcpus, 8);
    linux.max_vcpus = 33;
    assert!(pin_boot_vcpus(&mut linux, Hypervisor::Firecracker, Guest::LINUX).is_err());
    let mut mac = common::ResourcePolicy {
        vcpus: 4,
        ..Default::default()
    };
    pin_boot_vcpus(&mut mac, Hypervisor::Vz, Guest::MACOS).unwrap();
    assert_eq!(mac.max_vcpus, 4);
    mac.max_vcpus = 8;
    assert!(pin_boot_vcpus(&mut mac, Hypervisor::Vz, Guest::MACOS).is_err());
}

#[test]
fn memory_grows_to_the_default_limit_through_a_rounded_region() {
    use burrow_vmm::Guest;
    assert_eq!(max_mem_mib(1024, 0), 16384);
    assert_eq!(max_mem_mib(512, 0), 8192);
    assert_eq!(max_mem_mib(4096, 0), 16384);
    assert_eq!(max_mem_mib(32768, 0), 32768);
    assert_eq!(max_mem_mib(1024, 3072), 3072);
    assert_eq!(max_mem_mib(4096, 1024), 4096);

    let fc = Hypervisor::Firecracker;
    assert_eq!(hotplug_region(fc, Guest::LINUX, 1024, 16384), 15360);
    assert_eq!(hotplug_region(fc, Guest::LINUX, 1000, 3000), 2048);
    assert_eq!(hotplug_region(fc, Guest::LINUX, 1024, 1024), 0);
    assert_eq!(hotplug_region(fc, Guest::LINUX, 1024, 0), 0);
    let ch = Hypervisor::CloudHypervisor;
    assert_eq!(hotplug_region(ch, Guest::LINUX, 1024, 8192), 7168);
    let is_acpi = ch.capabilities().is_acpi_memory_hotplug_supported;
    assert_eq!(
        hotplug_region(ch, Guest::WINDOWS, 4096, 8192),
        if is_acpi { 4096 } else { 0 }
    );
    assert_eq!(hotplug_region(Hypervisor::Vz, Guest::MACOS, 4096, 8192), 0);
}

/// A VM about to boot starts with all of its memory as boot memory and
/// its limit resolved, and a guest that cannot take memory live is held
/// to the memory it has.
#[test]
fn a_booting_vm_pins_its_memory() {
    use burrow_vmm::Guest;
    let mut resources = common::ResourcePolicy {
        mem_mib: 3072,
        boot_mem_mib: 1024,
        ..Default::default()
    };
    pin_boot_memory(&mut resources, Hypervisor::Firecracker, Guest::LINUX).unwrap();
    assert_eq!(
        (
            resources.mem_mib,
            resources.boot_mem_mib,
            resources.max_mem_mib
        ),
        (3072, 3072, 16384)
    );

    let mut shrunk = common::ResourcePolicy {
        mem_mib: 8192,
        max_mem_mib: 4096,
        ..Default::default()
    };
    pin_boot_memory(&mut shrunk, Hypervisor::CloudHypervisor, Guest::LINUX).unwrap();
    assert_eq!(shrunk.max_mem_mib, 8192);

    let mut windows = common::ResourcePolicy::default();
    pin_boot_memory(&mut windows, Hypervisor::CloudHypervisor, Guest::WINDOWS).unwrap();
    let windows_max = match Hypervisor::CloudHypervisor
        .capabilities()
        .is_acpi_memory_hotplug_supported
    {
        true => max_mem_mib(512, 0),
        false => 512,
    };
    assert_eq!((windows.mem_mib, windows.max_mem_mib), (512, windows_max));
    let mut grown = common::ResourcePolicy {
        mem_mib: 4096,
        max_mem_mib: 8192,
        ..Default::default()
    };
    assert!(pin_boot_memory(&mut grown, Hypervisor::Vz, Guest::MACOS).is_err());
}

#[test]
fn a_verbose_console_drops_quiet_and_raises_the_log_level() {
    assert_eq!(
        guest_boot_args("quiet loglevel=0 foo=1", false),
        "quiet loglevel=0 foo=1"
    );
    assert_eq!(
        guest_boot_args("quiet loglevel=0 foo=1", true),
        "foo=1 loglevel=7"
    );
    assert_eq!(guest_boot_args("", true), "loglevel=7");
}

#[test]
fn guest_clocks_sync_on_the_interval_or_a_node_clock_jump() {
    use std::time::{Duration, Instant, SystemTime};
    let at = (Instant::now(), SystemTime::now());
    let after = |steady: u64, wall: Duration| (at.0 + Duration::from_secs(steady), at.1 + wall);
    assert!(!clocks_due(at, after(5, Duration::from_secs(5))));
    assert!(!clocks_due(at, after(5, Duration::from_millis(5_900))));
    assert!(clocks_due(at, after(60, Duration::from_secs(60))));
    // The node's host slept for three days.
    assert!(clocks_due(at, after(5, Duration::from_secs(3 * 86_400))));
    assert!(clocks_due(
        at,
        (
            at.0 + Duration::from_secs(5),
            at.1 - Duration::from_secs(10)
        )
    ));
}

#[test]
fn port_rules_reach_the_firewall_whole_and_the_proxy_as_tcp() {
    let rule = |protocol: common::PortProtocol, port, port_end, cidrs: &[&str]| common::PortRule {
        protocol: protocol as i32,
        port,
        port_end,
        cidrs: cidrs.iter().map(|c| (*c).to_string()).collect(),
    };
    let tcp = rule(common::PortProtocol::Tcp, 465, 587, &["10.0.0.0/8"]);
    let both = rule(common::PortProtocol::Unspecified, 25, 0, &[]);
    let udp = rule(common::PortProtocol::Udp, 53, 0, &[]);

    let denial = burrow_net::policy::PortDenial::from(&tcp);
    assert_eq!(denial.protocol, Some(firewall::Protocol::Tcp));
    assert_eq!((denial.first, denial.last), (465, 587));
    assert_eq!(denial.cidrs, vec!["10.0.0.0/8".to_string()]);
    assert_eq!(burrow_net::policy::PortDenial::from(&both).protocol, None);
    assert_eq!(
        burrow_net::policy::PortDenial::from(&udp).protocol,
        Some(firewall::Protocol::Udp)
    );
    // An unknown protocol is the broader reading, both.
    let mut unknown = tcp.clone();
    unknown.protocol = 9;
    assert_eq!(
        burrow_net::policy::PortDenial::from(&unknown).protocol,
        None
    );

    // UDP never reaches the proxy, so it is not handed one.
    assert!(burrow_proxy::policy::DeniedPorts::from_rule(&udp).is_none());
    let proxied = burrow_proxy::policy::DeniedPorts::from_rule(&both).unwrap();
    assert_eq!((proxied.first, proxied.last), (25, 25));
    let proxied = burrow_proxy::policy::DeniedPorts::from_rule(&tcp).unwrap();
    assert_eq!((proxied.first, proxied.last), (465, 587));
    // A range that is not one reads as every port.
    let backwards = rule(common::PortProtocol::Tcp, 600, 599, &[]);
    let proxied = burrow_proxy::policy::DeniedPorts::from_rule(&backwards).unwrap();
    assert_eq!((proxied.first, proxied.last), (0, u16::MAX));
}

/// A manager with no VMs behind it. Shared with the node edge's tests,
/// which need a sandbox map to miss in.
/// What sends a node's first heartbeat as soon as it registers.
#[tokio::test]
async fn a_report_announced_before_the_wait_is_sent_at_once() {
    let manager = manager().await;
    manager.announce_now();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        manager.wait_to_report(std::time::Duration::from_secs(3600)),
    )
    .await
    .expect("the wait returned at once");
}

pub(crate) async fn manager() -> SandboxManager {
    let temp = tempfile::tempdir().unwrap();
    let mut manager = SandboxManager::new(
        NodeConfig {
            bandwidth: Default::default(),
            disk_io: Default::default(),
            data_dir: temp.path().join("data"),
            firecracker_bin: "/nonexistent/firecracker".into(),
            firecracker_io_engine: Default::default(),
            is_firecracker_huge_page_fill_enabled: true,
            is_firecracker_mmio: false,
            extra_boot_args: String::new(),
            is_console_verbose: false,
            min_agent_timeout: std::time::Duration::from_millis(1),
            slow_operation_threshold: crate::opreport::DEFAULT_THRESHOLD,
            command_log_rotation: Default::default(),
            cgroup_root: None,
            is_resource_limits_required: false,
            jail: crate::sandbox::JailConfig {
                jailer: "/nonexistent/jailer".into(),
                layout: burrow_vmm::JailLayout {
                    chroot_base: temp.path().join("jail"),
                },
                uids: burrow_vmm::UidRange {
                    base: std::os::unix::fs::MetadataExt::uid(
                        &std::fs::metadata(temp.path()).unwrap(),
                    ),
                    count: burrow_net::ipam::MAX_ADDRESSES,
                },
            },
            cloud_hypervisor: burrow_vmm::CloudHypervisorConfig {
                bin: "/nonexistent/cloud-hypervisor".into(),
                firmware: burrow_vmm::cloud_hypervisor::DEFAULT_FIRMWARE.into(),
                jail: burrow_vmm::ChJail {
                    helper: "/proc/self/exe".into(),
                    uid: 1_400_000,
                    gid: 1_400_000,
                },
                is_memory_on_demand: false,
                is_snapshot_resident_only: false,
            },
            swtpm: "swtpm".into(),
            tpm_state_dir: None,
            tpm_uid_base: 5_600_000,
            hypervisors: vec![Hypervisor::Firecracker],
            kernels: Default::default(),
            is_nested_virt_allowed: false,
            is_nested_virt_supported: false,
            vmm_memory_overhead_mib: HashMap::new(),
            artifact_retention: std::time::Duration::from_secs(7 * 24 * 60 * 60),
            control_plane: Vec::new(),
            drop_log: firewall::DropLog::Off,
            share: crate::share::ShareOptions {
                is_enabled: false,
                is_transparent: false,
                region: None,
                derp_map_url: None,
            },
            object_store: None,
            store_vault: None,
            data_keys: crate::keys::DataKeys::for_tests(),
            firecracker_version: "v1.16.1-burrow.1+0123abcd".into(),
            cloud_hypervisor_version: "v54.1.0-burrow.6+0123abcd".into(),
            guest_upgrades: Vec::new(),
            initramfs: PathBuf::new(),
            event_delivery: Default::default(),
            disk: crate::diskcap::DiskPolicy {
                reserve_mib: Some(0),
                ..Default::default()
            },
            cpu_overcommit: 1.0,
            cpu_suspend_release: false,
            slot_caps: Default::default(),
            is_lease_required: false,
            cold_boots: 0,
            cold_boot_wait: std::time::Duration::ZERO,
            depends_on: Vec::new(),
            public: Default::default(),
            warm: Default::default(),
            checkpoint_min_secs: 60,
            eviction: None,
        },
        Arc::new(burrow_proxy::PolicyTable::default()),
        Arc::new(burrow_proxy::Resolutions::default()),
        Arc::new(burrow_proxy::DeniedAddresses::default()),
        Arc::new(burrow_proxy::directory::Directory::default()),
        Arc::new(burrow_store::Store::open_in_memory().await.unwrap()),
        burrow_common::vault::Vault::open(&temp.path().join("secrets.key")).unwrap(),
    );
    manager.temp = Some(Arc::new(temp));
    manager
        .set_address_slice(AddressPool::default(), 0)
        .await
        .unwrap();
    manager
}

/// A node creates nothing until it has a slice, and once it holds
/// sandboxes it keeps the slice it has rather than strand them.
#[tokio::test]
async fn the_address_slice_is_taken_once_and_kept_while_sandboxes_exist() {
    let mut manager = manager().await;
    *manager.net.ipam.lock().await = None;
    let refused = manager.net.allocate_lease("sbx_a").await.unwrap_err();
    assert_eq!(refused.code(), tonic::Code::Unavailable);

    let pool = AddressPool::new("100.64.0.0/16", "fd00:b070::/48", 1024).unwrap();
    manager.set_address_slice(pool, 1).await.unwrap();
    assert_eq!(manager.address_slice().await, Some((pool, 1)));
    let lease = manager.net.allocate_lease("sbx_a").await.unwrap();
    assert_eq!(lease.guest_ip, std::net::Ipv4Addr::new(100, 64, 4, 1));
    assert_eq!(lease.pool(), pool);

    manager
        .sandboxes
        .lock()
        .await
        .insert("sbx_a".into(), running("sbx_a"));
    let err = manager
        .set_address_slice(AddressPool::default(), 1)
        .await
        .unwrap_err();
    assert!(err.contains("cannot move"), "{err}");
    manager.set_address_slice(pool, 1).await.unwrap();
    assert_eq!(manager.address_slice().await, Some((pool, 1)));

    manager.sandboxes.lock().await.clear();
    manager.config_mut().control_plane = vec!["100.64.200.1".parse().unwrap()];
    let err = manager.set_address_slice(pool, 0).await.unwrap_err();
    assert!(err.contains("100.64.200.1"), "{err}");
    manager.config.control_plane.clear();
    manager.config_mut().depends_on = vec!["100.64.9.9".parse().unwrap()];
    let err = manager.set_address_slice(pool, 0).await.unwrap_err();
    assert!(err.contains("100.64.9.9"), "{err}");
    assert_eq!(manager.address_slice().await, Some((pool, 1)));
}

/// A manager whose data directory is its own, for recovery tests.
/// Firecracker and Cloud Hypervisor show a guest SVM or VMX only on
/// x86_64, where the node's KVM nests, and only on a node that allows it.
#[tokio::test]
async fn nested_virtualization_is_refused_where_it_cannot_be_given() {
    let mut manager = manager().await;
    let nested = common::ResourcePolicy {
        is_nested_virt_enabled: true,
        ..Default::default()
    };
    for hypervisor in [Hypervisor::Firecracker, Hypervisor::CloudHypervisor] {
        let err = manager
            .require_nested_virt(hypervisor, &nested)
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        assert!(
            err.message().contains("--allow-nested-virt"),
            "{}",
            err.message()
        );
    }
    manager.config_mut().is_nested_virt_allowed = true;
    let why = match cfg!(target_arch = "x86_64") {
        true => "nesting off",
        false => "needs an x86_64 node",
    };
    for hypervisor in [Hypervisor::Firecracker, Hypervisor::CloudHypervisor] {
        assert!(
            manager
                .require_nested_virt(hypervisor, &Default::default())
                .is_ok()
        );
        let err = manager
            .require_nested_virt(hypervisor, &nested)
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        assert!(err.message().contains(why), "{}", err.message());
    }
    manager.config_mut().is_nested_virt_supported = true;
    for hypervisor in [Hypervisor::Firecracker, Hypervisor::CloudHypervisor] {
        let supported = manager.require_nested_virt(hypervisor, &nested);
        assert_eq!(supported.is_ok(), cfg!(target_arch = "x86_64"));
    }
}

/// Nested virtualization needs KVM in the template's own kernel, which
/// the Firecracker CI kernels leave out.
#[test]
fn nested_virtualization_needs_a_kernel_with_kvm() {
    let nested = common::ResourcePolicy {
        is_nested_virt_enabled: true,
        ..Default::default()
    };
    let kernel = |kvm| common::Kernel {
        name: "k".into(),
        capabilities: Some(common::KernelCapabilities {
            is_kvm_built_in: kvm,
            ..Default::default()
        }),
        ..Default::default()
    };
    let linux = burrow_vmm::Guest::LINUX;
    assert!(require_nested_kernel("t", linux, Some(&kernel(false)), &Default::default()).is_ok());
    assert!(require_nested_kernel("t", linux, Some(&kernel(true)), &nested).is_ok());
    let err = require_nested_kernel("t", linux, Some(&kernel(false)), &nested).unwrap_err();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition);
    assert!(
        err.message().contains("has no KVM built in"),
        "{}",
        err.message()
    );
    assert!(require_nested_kernel("t", linux, None, &nested).is_err());
}

/// A Windows guest boots firmware and runs Hyper-V itself, so its
/// template has no kernel to judge.
#[test]
fn a_nested_windows_guest_needs_no_kernel() {
    let nested = common::ResourcePolicy {
        is_nested_virt_enabled: true,
        ..Default::default()
    };
    assert!(require_nested_kernel("w", burrow_vmm::Guest::WINDOWS, None, &nested).is_ok());
}

/// A grow on a kernel without virtio-mem is refused for that reason,
/// rather than plugging nothing.
#[tokio::test]
async fn a_grow_is_refused_on_a_kernel_without_virtio_mem() {
    let dir = std::env::temp_dir().join(format!("burrow-virtio-mem-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut image = vec![0u8; 64];
    image[56..60].copy_from_slice(b"ARM\x64");
    image.extend_from_slice(b"Linux version 6.1.141 #1\0\0vmw_vsock_virtio_transport\0");
    std::fs::write(dir.join(TEMPLATE_KERNEL), &image).unwrap();
    let why = no_virtio_mem(&dir).await.unwrap();
    assert!(why.contains("no virtio-mem built in"), "{why}");
    image.extend_from_slice(b"\0virtio_mem\0");
    std::fs::write(dir.join(TEMPLATE_KERNEL), &image).unwrap();
    assert_eq!(no_virtio_mem(&dir).await, None);
    let _ = std::fs::remove_dir_all(&dir);
}

pub(super) async fn recovering(name: &str) -> (SandboxManager, PathBuf) {
    let data_dir =
        std::env::temp_dir().join(format!("burrow-recovery-{name}-{}", std::process::id()));
    tokio::fs::remove_dir_all(&data_dir).await.ok();
    let mut manager = manager().await;
    manager.config_mut().data_dir.clone_from(&data_dir);
    (manager, data_dir)
}

pub(super) fn row(
    id: &str,
    state: common::SandboxState,
    lease_index: u32,
) -> burrow_store::SandboxRow {
    let record = common::Sandbox {
        id: id.into(),
        template: "default".into(),
        hypervisor: Hypervisor::Firecracker.as_str().into(),
        ..Default::default()
    };
    burrow_store::SandboxRow {
        suspended_at: 1,
        id: id.into(),
        template: "default".into(),
        record: prost::Message::encode_to_vec(&record),
        state: state as i32,
        lease_index,
        tap: format!("bt{lease_index}"),
        ports: vec![],
        share: Default::default(),
        generation: 3,
    }
}

async fn events_of(manager: &SandboxManager, id: &str) -> Vec<burrow_store::EventRow> {
    manager.store.list_events(0, Some(id), 100).await.unwrap()
}

/// A node killed before it could suspend left a sandbox recorded as
/// running with no snapshot of that VM. Recovery used to discard it and
/// its disk without an event. It is kept stopped on its disk, with the
/// reason, and a `stopped` event closes the running interval.
#[tokio::test]
async fn a_sandbox_whose_vm_died_with_the_node_is_kept_stopped() {
    let id = "ghost-lost-vm";
    let (manager, data_dir) = recovering("lost").await;
    let workdir = manager.config.sandbox_dir(id, Hypervisor::Firecracker);
    std::fs::create_dir_all(&workdir).unwrap();
    let layout = Hypervisor::Firecracker.layout();
    // A snapshot from an earlier suspend, older than the disk.
    for file in [layout.state, crate::rootdisk::ROOT_DISK] {
        tokio::fs::write(workdir.join(file), b"old").await.unwrap();
    }
    let stale = row(id, common::SandboxState::Running, 3);
    manager.store.put_sandbox(&stale).await.unwrap();
    let started = burrow_store::EventRow {
        sandbox_id: id.to_string(),
        kind: common::EventKind::Started.into(),
        cpu_usage_usec: 7_000,
        vcpus: 2,
        mem_mib: 1024,
        ..Default::default()
    };
    manager.store.append_event(&started).await.unwrap();

    manager.recover().await;

    let rows = manager.store.list_sandboxes().await.unwrap();
    assert_eq!(rows[0].state, common::SandboxState::Stopped as i32);
    let stored: common::Sandbox = prost::Message::decode(&rows[0].record[..]).unwrap();
    assert_eq!(stored.state_reason, REASON_LOST);
    assert!(workdir.join(crate::rootdisk::ROOT_DISK).exists());
    assert!(!workdir.join(layout.state).exists());
    let events = events_of(&manager, id).await;
    let stopped = &events[1];
    assert_eq!(
        (stopped.kind, stopped.detail.as_str()),
        (EVENT_STOPPED as i32, DETAIL_LOST)
    );
    assert_eq!(stopped.state, common::SandboxState::Stopped as i32);
    assert_eq!(
        (stopped.cpu_usage_usec, stopped.vcpus, stopped.mem_mib),
        (7_000, 2, 1024)
    );
    assert_eq!(events.last().unwrap().kind, EVENT_RECOVERED as i32);
    // Here the tap cannot be made, so it is held rather than restored;
    // either way it is listed.
    assert_eq!(manager.list().await.len(), 1);
    tokio::fs::remove_dir_all(&data_dir).await.ok();
}

/// A recorded lease the node cannot hold, here one from the next node's
/// slice, must not cost the sandbox its snapshot. It is kept out of
/// service with the reason, and can still be deleted.
#[tokio::test]
async fn a_sandbox_whose_lease_cannot_be_reserved_is_held() {
    let id = "ghost-foreign-lease";
    let (manager, data_dir) = recovering("foreign-lease").await;
    let workdir = manager.config.sandbox_dir(id, Hypervisor::Firecracker);
    std::fs::create_dir_all(&workdir).unwrap();
    let layout = Hypervisor::Firecracker.layout();
    for file in [layout.state, crate::rootdisk::ROOT_DISK] {
        tokio::fs::write(workdir.join(file), b"kept").await.unwrap();
    }
    let orphan = data_dir.join("sandboxes").join("ghost-nobody");
    std::fs::create_dir_all(&orphan).unwrap();
    let (tpm, orphan_tpm) = (
        manager.config.tpm_dir(id),
        manager.config.tpm_dir("ghost-nobody"),
    );
    std::fs::create_dir_all(&tpm).unwrap();
    std::fs::create_dir_all(&orphan_tpm).unwrap();
    let capture =
        crate::tpm::capture_path(tpm.parent().unwrap(), id, Path::new(".capture-sbx_child"));
    std::fs::write(&capture, b"captured").unwrap();
    let orphan_capture = crate::tpm::capture_path(
        tpm.parent().unwrap(),
        "ghost-nobody",
        Path::new(".capture-sbx_child"),
    );
    std::fs::write(&orphan_capture, b"captured").unwrap();
    let foreign = row(
        id,
        common::SandboxState::Suspended,
        burrow_net::ipam::DEFAULT_ADDRESSES_PER_NODE,
    );
    manager.store.put_sandbox(&foreign).await.unwrap();

    manager.recover().await;

    assert_eq!(manager.store.list_sandboxes().await.unwrap().len(), 1);
    assert!(workdir.join(layout.state).exists());
    assert!(!orphan.exists());
    assert!(tpm.exists());
    assert!(!orphan_tpm.exists());
    assert!(capture.exists());
    assert!(!orphan_capture.exists());
    let listed = manager.list().await;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].state, common::SandboxState::Failed as i32);
    assert!(
        listed[0].state_reason.contains("address index"),
        "{}",
        listed[0].state_reason
    );
    let reports = manager.state_reports().await;
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].state, common::SandboxState::Failed as i32);
    assert_eq!(reports[0].generation, 3);
    let err = manager.get(id).await.err().unwrap();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition);
    assert_eq!(
        manager.record_of(id).await.unwrap().state,
        common::SandboxState::Failed as i32
    );
    let kinds: Vec<_> = events_of(&manager, id)
        .await
        .iter()
        .map(|event| event.kind)
        .collect();
    assert_eq!(kinds, [EVENT_RECOVERED as i32]);

    manager.delete(id).await.unwrap();
    assert!(manager.store.list_sandboxes().await.unwrap().is_empty());
    assert!(manager.list().await.is_empty());
    assert!(!workdir.exists());
    let last = events_of(&manager, id).await.pop().unwrap();
    assert_eq!(last.kind, EVENT_DELETED as i32);
    tokio::fs::remove_dir_all(&data_dir).await.ok();
}

/// The orchestrator names a copy the store does not list here with the
/// generation the node reported it at. One the node holds at another
/// generation by the time the answer arrives is kept; the one it named is
/// destroyed, and recorded as unlisted rather than deleted.
#[tokio::test]
async fn a_copy_the_store_does_not_list_is_destroyed_only_at_the_generation_reported() {
    let id = "ghost-unlisted";
    let (manager, data_dir) = recovering("unlisted").await;
    let workdir = manager.config.sandbox_dir(id, Hypervisor::Firecracker);
    std::fs::create_dir_all(&workdir).unwrap();
    let layout = Hypervisor::Firecracker.layout();
    for file in [layout.state, crate::rootdisk::ROOT_DISK] {
        tokio::fs::write(workdir.join(file), b"kept").await.unwrap();
    }
    let foreign = row(
        id,
        common::SandboxState::Suspended,
        burrow_net::ipam::DEFAULT_ADDRESSES_PER_NODE,
    );
    manager.store.put_sandbox(&foreign).await.unwrap();
    manager.recover().await;
    assert_eq!(manager.generation_of(id).await, Some(3));

    let unlisted = |generation| burrow_proto::node::v1::SandboxGeneration {
        sandbox_id: id.into(),
        generation,
    };
    manager.destroy_unlisted(&[unlisted(2)]);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(manager.list().await.len(), 1);

    manager.destroy_unlisted(&[unlisted(3)]);
    for _ in 0..100 {
        if manager.list().await.is_empty()
            && manager.store.list_sandboxes().await.unwrap().is_empty()
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(manager.list().await.is_empty());
    assert!(manager.store.list_sandboxes().await.unwrap().is_empty());
    let last = events_of(&manager, id).await.pop().unwrap();
    assert_eq!(
        (last.kind, last.detail.as_str()),
        (EVENT_DELETED as i32, DETAIL_UNLISTED)
    );
    tokio::fs::remove_dir_all(&data_dir).await.ok();
}

/// A copy the store no longer lists here, or lists at a newer
/// generation, is destroyed here only. The stored state may be the only
/// copy of the sandbox, the manifest still naming this node at this
/// generation: another node's adopt failed and handed it back, or is
/// still in flight. Only the collector removes stored state, once no row
/// names the sandbox.
#[tokio::test]
async fn an_unlisted_copy_is_destroyed_without_touching_stored_state() {
    let mut manager = manager().await;
    let store = crate::objstore::fake::store(true).await;
    manager.config_mut().object_store = Some(store.clone());
    let sandbox = running("sbx_1");
    sandbox.base_record.lock().unwrap().node_id = "node-a".into();
    let manifest = crate::durable::tests::manifest("node-a", crate::durable::STATE_SUSPENDED);
    crate::durable::replace_manifest(&store, None, &manifest)
        .await
        .unwrap();
    *sandbox.durable.stored.lock().unwrap() = Some(crate::durable::LocalState {
        manifest,
        is_published: true,
        layers: Vec::new(),
        vmstate: Default::default(),
        disk: Default::default(),
        kernel: Default::default(),
        rootfs: Default::default(),
        memory: Default::default(),
        disk_index: Default::default(),
        data: Vec::new(),
        logs: Default::default(),
        store_node: "test".into(),
    });
    manager
        .sandboxes
        .lock()
        .await
        .insert("sbx_1".into(), Arc::clone(&sandbox));
    let unlisted = |generation| burrow_proto::node::v1::SandboxGeneration {
        sandbox_id: "sbx_1".into(),
        generation,
    };
    manager.destroy_unlisted(&[unlisted(FIRST_GENERATION)]);
    for _ in 0..100 {
        if manager.sandboxes.lock().await.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(manager.sandboxes.lock().await.is_empty());
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(
        crate::durable::read_manifest(&store, "sbx_1")
            .await
            .unwrap()
            .is_some(),
        "the stored state was purged"
    );
}

/// A create or adopt still running is listed, at its generation and
/// marked in flight, so its placement is kept however long it takes.
#[tokio::test]
async fn a_create_in_flight_is_listed() {
    let manager = manager().await;
    manager.creating.lock().await.insert("sbx_slow".into(), 3);
    let reports = manager.state_reports().await;
    let listed = reports.iter().find(|r| r.sandbox_id == "sbx_slow").unwrap();
    assert!(listed.is_in_flight);
    assert_eq!(listed.generation, 3);
}

/// Asked to destroy a copy at one generation, a node now holding the
/// sandbox at another keeps it, however the two calls interleave.
#[tokio::test]
async fn a_destroy_names_the_generation_it_destroys() {
    let manager = manager().await;
    let sandbox = running("sbx_1");
    sandbox
        .generation
        .store(2, std::sync::atomic::Ordering::Relaxed);
    manager
        .sandboxes
        .lock()
        .await
        .insert("sbx_1".into(), Arc::clone(&sandbox));
    manager
        .destroy("sbx_1", Destroy::Unlisted(FIRST_GENERATION))
        .await
        .unwrap();
    assert!(manager.sandboxes.lock().await.contains_key("sbx_1"));
}

/// With the confirm lease set, a node the orchestrator has not confirmed
/// within it fences every running sandbox, so none resumes on its own
/// say, and tries to suspend each; the next confirmation lifts it.
#[tokio::test]
async fn an_unconfirmed_node_fences_its_running_sandboxes() {
    let manager = manager().await;
    let sandbox = running("sbx_unconfirmed");
    manager
        .sandboxes
        .lock()
        .await
        .insert(sandbox.id().to_string(), Arc::clone(&sandbox));
    manager.suspend_if_unconfirmed().await;
    assert!(!sandbox.durable.is_fenced(), "off unless set");

    manager.set_confirm_lease(std::time::Duration::from_secs(3600));
    manager.suspend_if_unconfirmed().await;
    assert!(!sandbox.durable.is_fenced(), "within the lease");

    manager.set_confirm_lease(std::time::Duration::from_millis(1));
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    manager.suspend_if_unconfirmed().await;
    assert!(sandbox.durable.is_fenced());
    assert!(manager.lease.lock().unwrap().is_unconfirmed);

    manager.confirm(&[sandbox.id().to_string()]);
    for _ in 0..100 {
        if !sandbox.durable.is_fenced() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(!sandbox.durable.is_fenced());
    assert!(!manager.lease.lock().unwrap().is_unconfirmed);
}

/// A sandbox with neither memory nor disk left is the one thing recovery
/// drops, and it says so with the last figures the node had.
#[tokio::test]
async fn a_sandbox_with_nothing_on_disk_is_recorded_destroyed() {
    let id = "ghost-empty";
    let (manager, data_dir) = recovering("empty").await;
    let stale = row(id, common::SandboxState::Running, 4);
    manager.store.put_sandbox(&stale).await.unwrap();
    let started = burrow_store::EventRow {
        sandbox_id: id.to_string(),
        kind: common::EventKind::Started.into(),
        cpu_usage_usec: 9_000,
        rx_bytes: 40,
        vcpus: 1,
        mem_mib: 512,
        ..Default::default()
    };
    manager.store.append_event(&started).await.unwrap();

    manager.recover().await;

    assert!(manager.store.list_sandboxes().await.unwrap().is_empty());
    assert!(manager.list().await.is_empty());
    let last = events_of(&manager, id).await.pop().unwrap();
    assert_eq!(
        (last.kind, last.detail.as_str()),
        (EVENT_DELETED as i32, DETAIL_LOST)
    );
    assert_eq!((last.cpu_usage_usec, last.rx_bytes), (9_000, 40));
    tokio::fs::remove_dir_all(&data_dir).await.ok();
}

/// A sandbox under a hypervisor this build does not know used to be read
/// as a Firecracker one, found without a snapshot, and deleted along with
/// its files. It stays recorded and on disk, out of service.
#[tokio::test]
async fn an_unknown_hypervisor_keeps_the_sandbox_on_recovery() {
    let id = "ghost-unknown-hypervisor";
    let data_dir =
        std::env::temp_dir().join(format!("burrow-recovery-unknown-{}", std::process::id()));
    tokio::fs::remove_dir_all(&data_dir).await.ok();
    let mut manager = manager().await;
    manager.config_mut().data_dir.clone_from(&data_dir);
    let workdir = data_dir.join("sandboxes").join(id);
    std::fs::create_dir_all(&workdir).unwrap();
    tokio::fs::write(workdir.join("snapshot.future"), b"snapshot")
        .await
        .unwrap();
    let record = common::Sandbox {
        id: id.into(),
        hypervisor: "future-vmm".into(),
        ..Default::default()
    };
    let persisted = burrow_store::SandboxRow {
        suspended_at: 1,
        id: id.into(),
        template: "default".into(),
        record: prost::Message::encode_to_vec(&record),
        state: common::SandboxState::Suspended.into(),
        lease_index: 0,
        tap: "bt0".into(),
        ports: vec![],
        share: Default::default(),
        generation: 0,
    };
    manager.store.put_sandbox(&persisted).await.unwrap();

    manager.recover().await;

    assert_eq!(manager.store.list_sandboxes().await.unwrap().len(), 1);
    assert_eq!(manager.sandboxes.lock().await.len(), 0);
    assert!(workdir.join("snapshot.future").exists());
    tokio::fs::remove_dir_all(&data_dir).await.ok();
}

#[tokio::test]
async fn a_persisted_record_carries_its_secrets_sealed() {
    let manager = manager().await;
    let mut record = common::Sandbox {
        id: "sbx_a".into(),
        policy: Some(common::Policy {
            network: Some(common::NetworkPolicy {
                rules: vec![common::RequestRule {
                    domain: "api.example.com".into(),
                    r#match: None,
                    action: Some(common::request_rule::Action::SetHeaders(
                        common::SetHeaders {
                            headers: vec![common::HeaderValue {
                                name: "Authorization".into(),
                                value: "Bearer token".into(),
                            }],
                        },
                    )),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        }),
        kit_credentials: [("github".to_string(), "ghp_x".to_string())].into(),
        ..Default::default()
    };
    manager.secrets.seal_record(&mut record).unwrap();
    let encoded = prost::Message::encode_to_vec(&record);
    assert!(!String::from_utf8_lossy(&encoded).contains("Bearer token"));
    assert!(!String::from_utf8_lossy(&encoded).contains("ghp_x"));
    manager.secrets.open_record(&mut record).unwrap();
    assert_eq!(record.kit_credentials["github"], "ghp_x");
    let mut moved = record.clone();
    moved.id = "sbx_b".into();
    manager.secrets.seal_record(&mut moved).unwrap();
    moved.id = "sbx_a".into();
    assert!(manager.secrets.open_record(&mut moved).is_err());
}

/// A fork of a sandbox this node does not hold must fail before it claims
/// an id, or a mistyped source would reserve a child id nothing releases.
#[tokio::test]
async fn forking_an_unknown_sandbox_reserves_nothing() {
    let manager = manager().await;
    let err = manager
        .fork(
            "sbx_missing",
            "sbx_child".into(),
            None,
            "node1".into(),
            String::new(),
            SavedMemory::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::NotFound);
    assert!(
        manager.creating.lock().await.is_empty(),
        "the child id was left claimed"
    );
}

/// Every shape a warm build has been started for, across templates.
fn attempted(manager: &SandboxManager) -> Vec<ShapeKey> {
    manager
        .warm_shapes
        .lock()
        .unwrap()
        .values()
        .flat_map(|shapes| shapes.attempted.iter().map(|(key, _)| key.clone()))
        .collect()
}

fn shape(vcpus: u32, mem_mib: u32) -> common::ResourcePolicy {
    common::ResourcePolicy {
        vcpus,
        mem_mib,
        ..Default::default()
    }
}

/// A warm build costs a boot and blocks every other one, so a burst of
/// creates of one shape must queue a single build, not one each.
#[tokio::test]
async fn a_shape_is_warmed_at_most_once() {
    let manager = manager().await;
    for _ in 0..5 {
        manager.warm_in_background("app".into(), shape(2, 1024));
    }
    assert_eq!(attempted(&manager).len(), 1);

    // A different shape is a different snapshot, so it gets its own
    // attempt; the same shape spelled as defaults does not, and neither
    // does the same machine with another disk.
    manager.warm_in_background("app".into(), shape(4, 1024));
    manager.warm_in_background("app".into(), common::ResourcePolicy::default());
    manager.warm_in_background("app".into(), shape(1, 512));
    manager.warm_in_background(
        "app".into(),
        common::ResourcePolicy {
            disk_mib: 4096,
            ..shape(4, 1024)
        },
    );
    assert_eq!(attempted(&manager).len(), 3);

    // And a template of its own, however alike its shape.
    manager.warm_in_background("other".into(), shape(2, 1024));
    assert_eq!(attempted(&manager).len(), 4);
}

/// Deleting a build discards every shape of its warm snapshots and what
/// was attempted of it, and nothing of any other build.
#[tokio::test]
async fn deleting_a_build_discards_its_warm_snapshots() {
    let manager = manager().await;
    manager.warm_in_background("app".into(), shape(2, 1024));
    manager.warm_in_background("app".into(), shape(4, 2048));
    manager.warm_in_background("other".into(), shape(2, 1024));

    let warm = crate::warm::warm_dir(&manager.config.builds_dir(), "app");
    for name in ["firecracker-2x1024", "firecracker-4x2048"] {
        tokio::fs::create_dir_all(warm.join(name)).await.unwrap();
        tokio::fs::write(
            warm.join(name)
                .join(burrow_vmm::firecracker::SNAPSHOT_MEM_FILE),
            b"stale",
        )
        .await
        .unwrap();
    }

    manager.forget_build_warm("app").await;

    assert!(!tokio::fs::try_exists(&warm).await.unwrap());
    // Every shape of that template, and nothing of any other.
    let attempts = attempted(&manager);
    assert!(attempts.iter().all(|key| key.template == "other"));
    assert_eq!(attempts.len(), 1);
}

/// The shapes come from create requests, so a caller naming a fresh one
/// every time must not be able to grow this for the life of the node.
#[tokio::test]
async fn demand_and_attempts_stay_bounded() {
    let manager = manager().await;
    for mem in 0..1000u32 {
        manager.warm_for_demand(&ShapeKey::of("app", &shape(2, 1000 + mem)));
    }
    let shapes = manager.warm_shapes.lock().unwrap();
    assert!(shapes["app"].demand.len() <= MAX_TRACKED_SHAPES);
    assert_eq!(shapes["app"].attempted.len(), MAX_TRACKED_SHAPES);
    // Oldest first: the earliest shapes are the ones forgotten.
    assert_eq!(shapes["app"].attempted[0].0.mem_mib, 1984);
}

/// Past one create, a shape has to recur `--warm-demand` times before it
/// is worth a boot; pinned shapes are warmed on sight whatever it is.
#[test]
fn demand_is_counted_against_the_threshold() {
    let policy = crate::warm::WarmPolicy {
        demand: 3,
        ..Default::default()
    };
    let mut shapes = WarmShapes::default();
    let key = ShapeKey::of("app", &shape(4, 2048));
    assert!(!shapes.record_demand(&key, &policy));
    assert!(!shapes.record_demand(&key, &policy));
    assert!(shapes.record_demand(&key, &policy));
    let default = ShapeKey::of("app", &common::ResourcePolicy::default());
    assert!(shapes.record_demand(&default, &policy));
    // The default, 1, warms a shape on its first use.
    let mut shapes = WarmShapes::default();
    assert!(shapes.record_demand(&key, &Default::default()));
}

/// A shape firecracker would refuse is not worth an attempt, and must not
/// be recorded as one either.
#[tokio::test]
async fn an_unbuildable_shape_is_not_attempted() {
    let manager = manager().await;
    manager.warm_in_background("app".into(), shape(1, u32::MAX));
    assert!(attempted(&manager).is_empty());
}

/// The demand path warms the shape that was asked for, not the default:
/// a snapshot of the wrong shape is one no create can restore from.
#[tokio::test]
async fn demand_warms_the_shape_that_was_asked_for() {
    let manager = manager().await;
    manager.warm_for_demand(&ShapeKey::of("app", &shape(4, 2048)));
    let attempts = attempted(&manager);
    let key = attempts.first().expect("an attempt was recorded");
    assert_eq!((key.vcpus, key.mem_mib), (4, 2048));
    assert_eq!(key.template, "app");
}

/// A snapshot with a file gone used to stay, its shape still recorded as
/// attempted, so every create of it booted cold until a restart. It
/// goes, and its shape is built again.
#[tokio::test]
async fn a_broken_warm_snapshot_is_discarded_and_rebuilt() {
    let manager = manager().await;
    let dir =
        crate::warm::warm_dir(&manager.config.builds_dir(), "app").join(match max_vcpus(2, 0) {
            2 => "firecracker-2x2048-16384".to_string(),
            ceiling => format!("firecracker-2x2048-16384-c{ceiling}"),
        });
    tokio::fs::create_dir_all(&dir).await.unwrap();
    let layout = Hypervisor::Firecracker.layout();
    for file in layout.files() {
        tokio::fs::write(dir.join(file), b"x").await.unwrap();
    }
    for (file, text) in [
        ("hypervisor", "firecracker"),
        ("shape", "2 2048 1324 16384"),
        ("cpu", "none"),
        ("format", "7"),
    ] {
        tokio::fs::write(dir.join(file), text).await.unwrap();
    }

    let wanted = crate::warm::Shape::wanted(&shape(2, 2048));
    manager
        .rebuild_if_broken("app", Hypervisor::Firecracker, wanted)
        .await;

    assert!(!tokio::fs::try_exists(&dir).await.unwrap());
    assert_eq!(
        attempted(&manager),
        vec![ShapeKey::of("app", &shape(2, 2048))]
    );
}

/// A pass that cannot finish leaves the collector stalled, for the
/// metrics and the heartbeat, until one does.
#[tokio::test]
async fn a_failed_collection_is_reported_until_one_finishes() {
    let manager = manager().await;
    let (store, faults, _) = crate::objstore::fake::controlled().await;
    let manifest = "sandboxes/sbx_1/manifest.json";
    store.put_bytes(manifest, b"{}".to_vec()).await.unwrap();
    *faults.failing_gets.lock().unwrap() = Some(manifest.into());
    assert!(!manager.collect_stored_garbage_once(&store).await);
    let collector = &manager.metrics.collector;
    assert!(collector.error().is_some());
    assert_eq!(collector.succeeded_at(), 0);

    *faults.failing_gets.lock().unwrap() = None;
    store.delete(manifest).await.unwrap();
    assert!(manager.collect_stored_garbage_once(&store).await);
    assert_eq!(collector.error(), None);
    assert!(collector.succeeded_at() > 0);
}

/// A snapshot the hypervisor refuses to restore, its state cut short or
/// failing its checksum, fails every create of its shape until it goes.
#[tokio::test]
async fn a_warm_snapshot_that_will_not_restore_is_discarded_and_rebuilt() {
    let manager = manager().await;
    let dir =
        crate::warm::warm_dir(&manager.config.builds_dir(), "app").join("firecracker-2x2048-16384");
    let workdir = manager.config.data_dir.join("sbx_unrestorable");
    tokio::fs::create_dir_all(&dir).await.unwrap();
    tokio::fs::create_dir_all(&workdir).await.unwrap();
    let layout = Hypervisor::Firecracker.layout();
    for file in layout.files() {
        tokio::fs::write(dir.join(file), b"x").await.unwrap();
    }
    tokio::fs::hard_link(dir.join(layout.state), workdir.join(layout.state))
        .await
        .unwrap();
    let snapshot = crate::warm::Warm {
        dir: dir.clone(),
        hypervisor: Hypervisor::Firecracker,
        shape: crate::warm::Shape::wanted(&shape(2, 2048)),
        cpu: "none".into(),
        bytes: 0,
        used_at: 0,
    };

    let refused = || burrow_vmm::Error::Snapshot("vmstate checksum mismatch".into());
    for _ in 1..WARM_RESTORE_FAILURES {
        manager.discard_unrestorable_warm(
            &snapshot,
            "app",
            &workdir,
            Hypervisor::Firecracker,
            &refused(),
        );
    }
    assert!(attempted(&manager).is_empty());
    assert!(tokio::fs::try_exists(&dir).await.unwrap());
    manager.discard_unrestorable_warm(
        &snapshot,
        "app",
        &workdir,
        Hypervisor::Firecracker,
        &refused(),
    );
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while attempted(&manager).is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();

    assert!(!tokio::fs::try_exists(&dir).await.unwrap());
    assert_eq!(
        attempted(&manager),
        vec![ShapeKey::of("app", &shape(2, 2048))]
    );
}

/// Only the hypervisor refusing the same snapshot again and again
/// condemns it: the host failing to run a VM, or a restore that works in
/// between, does not.
#[test]
fn only_refusals_in_a_row_condemn_a_warm_snapshot() {
    let dir = std::env::temp_dir().join(format!("bwr-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("snapshot.vmstate"), b"x").unwrap();
    let restored = crate::warm::Restored::of(&dir.join("snapshot.vmstate")).unwrap();
    let refused = burrow_vmm::Error::Api {
        method: "PUT".into(),
        path: "/snapshot/load".into(),
        status: 400,
        body: "Load snapshot error".into(),
    };
    let host = burrow_vmm::Error::SocketTimeout {
        path: dir.join("api.sock"),
        timeout_ms: 5000,
    };

    let mut failures = RestoreFailures::default();
    for _ in 0..10 {
        assert!(!failures.record(restored.clone(), &host));
    }
    assert!(!failures.record(restored.clone(), &refused));
    assert!(!failures.record(restored.clone(), &refused));
    failures.0.remove(&restored);
    assert!(!failures.record(restored.clone(), &refused));
    assert!(!failures.record(restored.clone(), &refused));
    assert!(failures.record(restored.clone(), &refused));
    assert!(failures.0.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

/// An evicted shape, and one the node declined to build, are given back
/// so the next create asking for them builds them again.
#[tokio::test]
async fn a_forgotten_shape_can_be_warmed_again() {
    let manager = manager().await;
    manager.warm_in_background("app".into(), shape(2, 2048));
    let key = ShapeKey::of("app", &shape(2, 2048));
    manager.forget_warm(&key);
    assert!(attempted(&manager).is_empty());
    manager.warm_in_background("app".into(), shape(2, 2048));
    assert_eq!(attempted(&manager), vec![key]);
}

/// An attempt is queued when claimed and moves through warming to done or
/// failed. A failure blocks the next attempt unless it was for want of
/// room, and a forgotten shape takes no update from a build still running.
#[test]
fn an_attempt_moves_through_its_states() {
    let mut shapes = WarmShapes::default();
    let key = ShapeKey::of("app", &shape(2, 2048));
    assert!(shapes.claim_attempt(&key));
    assert_eq!(shapes.attempted, vec![(key.clone(), Attempt::Queued)]);
    assert!(shapes.advance(&key, Attempt::Warming));
    assert!(shapes.advance(&key, Attempt::Failed("no kernel".into())));
    assert!(!shapes.claim_attempt(&key));
    assert_eq!(shapes.attempted[0].1, Attempt::Failed("no kernel".into()));

    assert!(shapes.advance(&key, Attempt::Declined("no memory".into())));
    assert!(shapes.claim_attempt(&key));
    assert_eq!(shapes.attempted, vec![(key.clone(), Attempt::Queued)]);

    shapes.forget(&key);
    assert!(!shapes.advance(&key, Attempt::Done));
    assert!(shapes.attempted.is_empty());
}

/// A failed build waiting out its backoff holds its shape, goes back to
/// the queue when the wait is over, and gives up to anything that
/// forgot or claimed the shape again meanwhile.
#[test]
fn a_retry_holds_its_shape_until_it_runs() {
    let mut shapes = WarmShapes::default();
    let key = ShapeKey::of("app", &shape(2, 2048));
    assert!(shapes.claim_attempt(&key));
    assert!(shapes.advance(&key, Attempt::Retrying("boot timed out".into())));
    assert!(!shapes.claim_attempt(&key));
    assert!(shapes.requeue(&key));
    assert_eq!(shapes.attempted, vec![(key.clone(), Attempt::Queued)]);
    assert!(!shapes.requeue(&key));

    assert!(shapes.advance(&key, Attempt::Retrying("boot timed out".into())));
    shapes.forget(&key);
    assert!(shapes.claim_attempt(&key));
    assert!(!shapes.requeue(&key));
}

/// A cause that may pass is retried with a doubling wait, a fixed number
/// of times; one that will not is never retried.
#[test]
fn warm_retries_back_off_and_end() {
    let waits: Vec<_> = (1..=WARM_TRIES)
        .map(|failures| warm_retry_after(tonic::Code::Internal, failures))
        .collect();
    let secs = |secs| Some(std::time::Duration::from_secs(secs));
    assert_eq!(
        waits,
        vec![secs(30), secs(60), secs(120), secs(240), secs(480), None]
    );
    assert_eq!(
        warm_retry_after(tonic::Code::ResourceExhausted, 1),
        secs(30)
    );
    for code in [tonic::Code::FailedPrecondition, tonic::Code::NotFound] {
        assert_eq!(warm_retry_after(code, 1), None);
    }
    assert!((1..64).all(|failures| {
        warm_retry_after(tonic::Code::Unavailable, failures)
            .is_none_or(|wait| wait <= WARM_RETRY_MAX)
    }));
}

/// The node reports queued, warming and failed builds beside its ready
/// snapshots, and nothing for one that finished.
#[tokio::test]
async fn unfinished_and_failed_builds_are_reported() {
    let manager = manager().await;
    let digest = format!("sha256:{}", "a".repeat(64));
    let template = crate::template::key_of(&digest).unwrap();
    let key = |vcpus| ShapeKey::of(&template, &shape(vcpus, 2048));
    manager.warm_shapes.lock().unwrap().insert(
        template.clone(),
        WarmShapes {
            demand: Vec::new(),
            attempted: vec![
                (key(1), Attempt::Queued),
                (key(2), Attempt::Warming),
                (key(3), Attempt::Failed("boot timed out".into())),
                (key(4), Attempt::Declined("no memory".into())),
                (key(5), Attempt::Done),
                (key(6), Attempt::Retrying("agent timed out".into())),
            ],
        },
    );
    let reported: Vec<_> = manager
        .warm_shapes()
        .await
        .into_iter()
        .map(|shape| {
            assert_eq!(shape.build_digest, digest);
            (shape.state(), shape.resources.unwrap().vcpus, shape.error)
        })
        .collect();
    assert_eq!(
        reported,
        vec![
            (common::WarmState::Queued, 1, String::new()),
            (common::WarmState::Warming, 2, String::new()),
            (common::WarmState::Failed, 3, "boot timed out".into()),
            (common::WarmState::Failed, 4, "no memory".into()),
            (common::WarmState::Queued, 6, "agent timed out".into()),
        ]
    );
}

/// A chain longer than the cap is what a failed compaction leaves behind,
/// and it is still valid: flattening happens *after* the diff that exceeds
/// the cap is written.
#[tokio::test]
async fn a_memory_chain_past_the_cap_is_discovered_whole() {
    let dir = std::env::temp_dir().join(format!("burrow-chain-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // Nothing at all until there is a base image to build a chain on.
    assert!(
        discover_memory_chain(&dir, Hypervisor::Firecracker.layout())
            .await
            .is_empty()
    );

    std::fs::write(
        dir.join(burrow_vmm::firecracker::SNAPSHOT_MEM_FILE),
        b"base",
    )
    .unwrap();
    // Two past the cap, and written out of order so nothing can be reading
    // the directory's order as the chain's.
    for index in [3usize, 1, 6, 2, 5, 4] {
        std::fs::write(dir.join(format!("snapshot.diff{index}.mem")), b"diff").unwrap();
    }
    // Names that are nearly a diff but are not one.
    std::fs::write(dir.join("snapshot.diff.mem"), b"no index").unwrap();
    std::fs::write(dir.join("snapshot.diffx.mem"), b"not a number").unwrap();
    std::fs::write(dir.join("scratch.ext4"), b"unrelated").unwrap();

    assert_eq!(
        discover_memory_chain(&dir, Hypervisor::Firecracker.layout()).await,
        vec![
            burrow_vmm::firecracker::SNAPSHOT_MEM_FILE.to_string(),
            "snapshot.diff1.mem".to_string(),
            "snapshot.diff2.mem".to_string(),
            "snapshot.diff3.mem".to_string(),
            "snapshot.diff4.mem".to_string(),
            "snapshot.diff5.mem".to_string(),
            "snapshot.diff6.mem".to_string(),
        ]
    );

    // A gap means a diff is missing, and everything past it describes
    // memory that is no longer on disk.
    std::fs::remove_file(dir.join("snapshot.diff3.mem")).unwrap();
    assert_eq!(
        discover_memory_chain(&dir, Hypervisor::Firecracker.layout()).await,
        vec![
            burrow_vmm::firecracker::SNAPSHOT_MEM_FILE.to_string(),
            "snapshot.diff1.mem".to_string(),
            "snapshot.diff2.mem".to_string(),
        ]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn tagging_a_sandbox_this_node_does_not_hold_is_refused() {
    let err = manager()
        .await
        .update_tags("sbx_missing", HashMap::new())
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::NotFound);
}

fn inspected() -> common::Policy {
    common::Policy {
        network: Some(common::NetworkPolicy {
            is_tls_inspected: true,
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// Records an image config in a build's manifest, the way an import does.
async fn with_image_config(manager: &SandboxManager, template: &str, config: &str) {
    let dir = manager.config.builds_dir().join(template);
    tokio::fs::create_dir_all(&dir).await.unwrap();
    let manifest = burrow_common::build::Manifest {
        rootfs: burrow_common::build::Artifact {
            file: crate::rootdisk::IMAGE.into(),
            ..Default::default()
        },
        config: serde_json::from_str(config).unwrap(),
        ..Default::default()
    };
    tokio::fs::write(dir.join(crate::rootdisk::IMAGE), b"")
        .await
        .unwrap();
    tokio::fs::write(dir.join(crate::template::MANIFEST), manifest.canonical())
        .await
        .unwrap();
}

/// The bundles an image names in its own environment are the whole point
/// of the feature: an image like `curlimages/curl` sets
/// `CURL_CA_BUNDLE=/cacert.pem` and never reads the system store, so an
/// inspected sandbox that is handed no bundles verifies nothing.
///
/// This is also the regression test for a template that reached the node
/// by distribution: `image.json` used not to travel with it, so this
/// returned empty on every node except the one the image was imported on.
#[tokio::test]
async fn an_inspected_sandbox_gets_the_bundles_its_image_names() {
    let manager = manager().await;
    with_image_config(
        &manager,
        "curl-image",
        r#"{"env":["PATH=/usr/bin","CURL_CA_BUNDLE=/cacert.pem"],"working_dir":"/"}"#,
    )
    .await;
    manager.set_inspection_ca("-----BEGIN CERTIFICATE-----\n".into(), "ab".into());

    let bundles = manager.trust_bundles_for("curl-image", &inspected()).await;
    assert_eq!(bundles.len(), 1, "the image's bundle was lost: {bundles:?}");
    assert_eq!(bundles[0].path, "/cacert.pem");
    assert!(
        !bundles[0].is_created_if_missing,
        "a full bundle that is absent must not be invented"
    );
}

/// An image's environment is no reason to touch the trust stores of a
/// sandbox that never asked for inspection.
#[tokio::test]
async fn a_sandbox_that_did_not_opt_in_gets_no_bundles() {
    let manager = manager().await;
    with_image_config(
        &manager,
        "curl-image-2",
        r#"{"env":["CURL_CA_BUNDLE=/cacert.pem"],"working_dir":"/"}"#,
    )
    .await;
    manager.set_inspection_ca("-----BEGIN CERTIFICATE-----\n".into(), "ab".into());

    assert!(
        manager
            .trust_bundles_for("curl-image-2", &common::Policy::default())
            .await
            .is_empty()
    );
}

/// A registered, running sandbox, for tests about what happens after one
/// exists rather than about how it was built.
pub(super) fn running(id: &str) -> Arc<RunningSandbox> {
    let lease = Ipam::for_node(AddressPool::default(), 0)
        .unwrap()
        .allocate(id)
        .unwrap();
    let workdir = std::env::temp_dir().join(format!("burrow-test-{id}"));
    Arc::new(RunningSandbox {
        id: id.into(),
        build: "default".into(),
        hypervisor: Hypervisor::Firecracker,
        generation: std::sync::atomic::AtomicU64::new(FIRST_GENERATION),
        base_record: std::sync::Mutex::new(common::Sandbox::default()),
        state: std::sync::atomic::AtomicI32::new(common::SandboxState::Running as i32),
        vm: Arc::new(Mutex::new(None)),
        retiring: Default::default(),
        spec: std::sync::Mutex::new(MachineSpec::new(
            id,
            &workdir,
            burrow_vmm::Backend::Firecracker(burrow_vmm::FirecrackerConfig {
                bin: "/nonexistent/firecracker".into(),
                jail: burrow_vmm::Jail {
                    jailer: "/nonexistent/jailer".into(),
                    layout: burrow_vmm::JailLayout {
                        chroot_base: "/nonexistent/jail".into(),
                    },
                    uid: 1_400_000,
                    gid: 1_400_000,
                    netns: None,
                },
                io_engine: Default::default(),
                is_huge_page_fill_enabled: true,
                is_pci_enabled: false,
            }),
        )),
        agent_channel: Mutex::new(None),
        agent_features: Mutex::new(None),
        agent_timeout: std::time::Duration::from_millis(1),
        handshake: settled(),
        memory_chain: Mutex::new(Vec::new()),
        last_activity: std::sync::atomic::AtomicI64::new(burrow_common::unix_now()),
        suspended_at: std::sync::atomic::AtomicI64::new(0),
        usage: std::sync::Mutex::new(Usage::default()),
        session: std::sync::Mutex::new(None),
        durable: Default::default(),
        logs: Arc::new(crate::cmdlogs::CommandLogs::new(
            &workdir,
            Default::default(),
        )),
        workdir,
        tap: tap::tap_name(&lease),
        lease,
    })
}

/// A create, fork or adopt whose rules would not apply used to leave the
/// sandbox registered and running while telling the caller it failed. It
/// is now never registered, and is torn down. macOS has no nftables, so
/// the apply always fails here.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn a_sandbox_whose_rules_do_not_apply_is_not_left_running() {
    let manager = manager().await;
    let sandbox = running("sbx_unruled");
    tokio::fs::create_dir_all(&sandbox.workdir).await.unwrap();

    let admitted = Admitted {
        _disk: manager.admit_disk("", "create a sandbox", 0).await.unwrap(),
        _cpu: manager.hold_cpu(1000).await.unwrap(),
    };
    let err = manager
        .register_or_discard(&sandbox, admitted)
        .await
        .unwrap_err();
    assert!(err.message().contains("firewall"), "{}", err.message());
    assert_eq!(manager.sandboxes.lock().await.len(), 0);
    assert!(!sandbox.workdir.exists());
    assert_eq!(manager.committed_cpu_millis().await, 0);
}

/// A registered sandbox is counted once: the charge it was admitted
/// under goes as it is registered, not once its create has finished
/// writing its record, while heartbeats would report it twice.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn a_registered_sandbox_is_charged_once() {
    let manager = manager().await;
    let mut untapped = Arc::into_inner(running("sbx_untapped")).unwrap();
    untapped.hypervisor = Hypervisor::Vz;
    let sandbox = Arc::new(untapped);
    let admitted = Admitted {
        _disk: manager.admit_disk("", "create a sandbox", 0).await.unwrap(),
        _cpu: manager.hold_cpu(sandbox.cpu_charge_millis()).await.unwrap(),
    };
    let charge = manager.committed_cpu_millis().await;
    assert!(charge > 0);
    manager
        .register_or_discard(&sandbox, admitted)
        .await
        .unwrap();
    assert_eq!(manager.committed_cpu_millis().await, charge);
}

#[cfg(target_os = "macos")]
fn team(alias: &str) -> common::NetworkMembership {
    common::NetworkMembership {
        network: "team".into(),
        alias: alias.into(),
        is_egress_allowed: true,
        is_ingress_allowed: true,
        ..Default::default()
    }
}

/// Joining a network puts a sandbox in its peers' directory and leaving
/// takes it out, without the sandbox restarting.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn a_joined_network_resolves_and_a_left_one_does_not() {
    let manager = manager().await;
    let ipam = Ipam::for_node(AddressPool::default(), 0).unwrap();
    let mut members = Vec::new();
    for (id, networks) in [("sbx_api", vec![team("api")]), ("sbx_w", vec![])] {
        let mut sandbox = Arc::try_unwrap(running(id)).ok().unwrap();
        sandbox.hypervisor = Hypervisor::Vz;
        sandbox.lease = ipam.allocate(id).unwrap();
        sandbox.base_record.lock().unwrap().policy = Some(common::Policy {
            networks,
            ..Default::default()
        });
        let sandbox = Arc::new(sandbox);
        manager
            .sandboxes
            .lock()
            .await
            .insert(id.to_string(), Arc::clone(&sandbox));
        members.push(sandbox);
    }
    let api = members[0].lease.guest_ip;
    let worker = members[1].lease.guest_ip;
    manager.sync_firewall().await.unwrap();
    assert_eq!(
        manager.net.directory.resolve(worker, "api.team.internal"),
        None
    );

    let record = manager
        .update_networks("sbx_w", vec![team("w")])
        .await
        .unwrap();
    assert_eq!(record.policy.unwrap().networks, vec![team("w")]);
    assert_eq!(
        manager.net.directory.resolve(worker, "api.team.internal"),
        Some(api)
    );
    assert_eq!(
        manager.net.directory.resolve(api, "w.team.internal"),
        Some(worker)
    );

    manager.update_networks("sbx_w", Vec::new()).await.unwrap();
    assert_eq!(
        manager.net.directory.resolve(worker, "api.team.internal"),
        None
    );
    assert_eq!(manager.net.directory.resolve(api, "w.team.internal"), None);
}

/// A membership change whose rules do not apply leaves the sandbox on the
/// memberships it had. macOS has no nftables, so the apply always fails
/// here for a tapped sandbox.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn a_membership_change_that_does_not_apply_is_undone() {
    let manager = manager().await;
    let sandbox = running("sbx_tapped");
    sandbox.base_record.lock().unwrap().policy = Some(common::Policy {
        networks: vec![team("before")],
        ..Default::default()
    });
    manager
        .sandboxes
        .lock()
        .await
        .insert("sbx_tapped".into(), Arc::clone(&sandbox));
    assert!(
        manager
            .update_networks("sbx_tapped", vec![team("after")])
            .await
            .is_err()
    );
    let networks = sandbox.record().policy.unwrap().networks;
    assert_eq!(networks, vec![team("before")]);
}

/// A sandbox ruled ahead, its rules in force as a create's would be when
/// its caller went away, and the address they name.
async fn ruled_ahead_of(
    manager: &SandboxManager,
    id: &str,
) -> (Arc<RunningSandbox>, std::net::IpAddr) {
    let sandbox = running(id);
    tokio::fs::create_dir_all(&sandbox.workdir).await.unwrap();
    manager
        .net
        .ruled_ahead
        .lock()
        .unwrap()
        .insert(id.to_string(), Ruled::of(&sandbox));
    // The apply fails without nftables; the proxy's table is replaced
    // before it either way.
    let _ = manager.sync_firewall().await;
    let ip = std::net::IpAddr::V4(sandbox.lease.guest_ip);
    assert!(manager.net.proxy_policies.get(ip).is_some());
    (sandbox, ip)
}

/// A create dropped mid-provisioning, a client gone or a deadline passed,
/// left its rules carried as ruled ahead, so the next sandbox on the
/// recycled address inherited them.
#[tokio::test]
async fn a_dropped_create_withdraws_the_rules_it_ruled_ahead() {
    let manager = manager().await;
    let (sandbox, ip) = ruled_ahead_of(&manager, "sbx_dropped").await;

    drop(Provisioning::new(&manager, sandbox.id(), &sandbox.workdir));
    for _ in 0..200 {
        if manager.net.ruled_ahead.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(manager.net.ruled_ahead.lock().unwrap().is_empty());
    assert!(manager.net.proxy_policies.get(ip).is_none());
}

/// An adopt whose handshake failed tore the sandbox down without
/// withdrawing what it had ruled ahead.
#[tokio::test]
async fn a_failed_adopt_withdraws_the_rules_it_ruled_ahead() {
    let manager = manager().await;
    let (sandbox, ip) = ruled_ahead_of(&manager, "sbx_unadopted").await;

    let _ = manager.tear_down(sandbox).await;
    assert!(manager.net.ruled_ahead.lock().unwrap().is_empty());
    assert!(manager.net.proxy_policies.get(ip).is_none());
}

/// What a warm create gave up when it stopped waiting for the guest: a
/// sandbox whose agent never comes up is no longer a failed create, so it
/// has to become a clear error on the first call that needed the guest.
#[tokio::test]
async fn a_guest_that_never_answered_is_named_on_the_call_that_needed_it() {
    let sandbox = running("sbx_never_up");
    sandbox
        .handshake
        .send_replace(Handshake::Failed("no answer within 10s".into()));

    let err = sandbox
        .agent()
        .await
        .expect_err("a sandbox with no agent must not hand back a channel");
    let text = err.to_string();
    assert!(
        text.contains("sbx_never_up"),
        "must name the sandbox: {text}"
    );
    assert!(
        text.contains("guest agent never came up"),
        "must blame the agent rather than the network: {text}"
    );
    // And the record says as much on its own, for a reader who never calls.
    assert!(sandbox.record().is_agent_unconfirmed);
}

/// The other half: while the handshake is still in flight the call waits
/// for it rather than reaching a guest that has not been fixed up yet.
#[tokio::test]
async fn a_caller_waits_for_a_handshake_that_has_not_landed() {
    let sandbox = running("sbx_pending");
    sandbox.handshake.send_replace(Handshake::Pending);
    assert!(
        sandbox.record().is_agent_unconfirmed,
        "a create that has not been confirmed must not read as plain running"
    );

    let mut waiting = tokio::spawn({
        let sandbox = sandbox.clone();
        async move { sandbox.await_handshake().await }
    });
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), &mut waiting)
            .await
            .is_err(),
        "the wait must not resolve while the guest is still waking"
    );

    sandbox.handshake.send_replace(Handshake::Done);
    waiting
        .await
        .expect("the waiter must not panic")
        .expect("a landed handshake releases the wait");
    assert!(!sandbox.record().is_agent_unconfirmed);
}

/// A warm create booting cold after its restore failed is stopped while
/// it boots. A call into it then waits for that boot, rather than being
/// told the sandbox is suspended.
#[tokio::test]
async fn a_call_waits_for_a_cold_boot_in_place() {
    let sandbox = running("sbx_booting_cold");
    sandbox.handshake.send_replace(Handshake::Pending);
    sandbox.set_state(common::SandboxState::Stopped);
    let mut calling = tokio::spawn({
        let sandbox = sandbox.clone();
        async move { sandbox.agent().await.map(drop) }
    });
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), &mut calling)
            .await
            .is_err()
    );
    sandbox.set_state(common::SandboxState::Running);
    sandbox.handshake.send_replace(Handshake::Done);
    let err = calling.await.unwrap().unwrap_err();
    assert!(
        err.message().contains("agent unreachable"),
        "{}",
        err.message()
    );
}

/// A move right after a warm create used to snapshot the guest while its
/// handshake was in flight. The task driving it outlived the VM, retrying
/// the vsock path, and handshook the sandbox's next VM on this node at the
/// same time as that VM's own handshake did: the guest's second address add
/// answered EEXIST and the move back failed.
#[tokio::test]
async fn a_suspend_waits_for_a_handshake_in_flight() {
    let sandbox = running("sbx_waking");
    sandbox.handshake.send_replace(Handshake::Pending);

    let mut suspending = tokio::spawn({
        let sandbox = sandbox.clone();
        async move {
            sandbox
                .suspend("", &crate::opreport::OpTrace::off())
                .await
                .map(drop)
        }
    });
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), &mut suspending)
            .await
            .is_err(),
        "a guest still being handshaken must not be snapshotted"
    );

    sandbox.handshake.send_replace(Handshake::Done);
    // The fixture has no VM, so the suspend gets as far as finding none.
    let err = suspending
        .await
        .expect("the suspend must not panic")
        .expect_err("there is no VM to snapshot");
    assert_eq!(err.code(), tonic::Code::FailedPrecondition);
}

/// Firecracker's API as far as a boot, a pause and a snapshot need it,
/// served when the tests run this binary as their VMM. The snapshot lands
/// after `BURROW_FAKE_FIRECRACKER_SNAPSHOT_MS`.
#[tokio::test]
#[ignore = "run by other tests as a fake VMM"]
async fn fake_firecracker() {
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _};
    let Ok(delay) = std::env::var("BURROW_FAKE_FIRECRACKER_SNAPSHOT_MS") else {
        return;
    };
    let delay = std::time::Duration::from_millis(delay.parse().unwrap());
    let listener = tokio::net::UnixListener::bind(burrow_vmm::firecracker::API_SOCK).unwrap();
    loop {
        let (stream, _) = listener.accept().await.unwrap();
        tokio::spawn(async move {
            let mut stream = tokio::io::BufReader::new(stream);
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            let mut length = 0;
            loop {
                let mut header = String::new();
                stream.read_line(&mut header).await.unwrap();
                let header = header.trim_end().to_ascii_lowercase();
                if header.is_empty() {
                    break;
                }
                if let Some(value) = header.strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; length];
            stream.read_exact(&mut body).await.unwrap();
            // A guest resetting the machine, which Firecracker exits 0 on.
            if line.starts_with("PUT /actions ") && body.ends_with(b"SendCtrlAltDel\"}") {
                std::process::exit(0);
            }
            if line.starts_with("PUT /snapshot/create ") {
                let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
                tokio::time::sleep(delay).await;
                for path in ["snapshot_path", "mem_file_path"] {
                    std::fs::write(request[path].as_str().unwrap(), b"snapshot").unwrap();
                }
            }
            let _ = stream
                .get_mut()
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await;
        });
    }
}

/// A registered sandbox running under [`fake_firecracker`], whose
/// snapshots take `snapshot_ms`.
/// Has the fake VMM in `workdir` exit as a guest reset makes it.
fn reset_fake_vmm(workdir: &Path) {
    use std::io::Write as _;
    let mut api =
        std::os::unix::net::UnixStream::connect(workdir.join(burrow_vmm::firecracker::API_SOCK))
            .unwrap();
    let body = r#"{"action_type":"SendCtrlAltDel"}"#;
    api.write_all(
        format!(
            "PUT /actions HTTP/1.1\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    )
    .unwrap();
}

pub(super) async fn under_fake_vmm(
    manager: &SandboxManager,
    snapshot_ms: u64,
) -> (Arc<RunningSandbox>, PathBuf) {
    use std::os::unix::fs::PermissionsExt as _;
    // Short, since the API socket's path has to fit a socket address.
    let workdir = PathBuf::from(format!(
        "/tmp/burrow-vmm-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..12]
    ));
    std::fs::create_dir_all(&workdir).unwrap();
    let bin = workdir.join("firecracker");
    std::fs::write(
        &bin,
        format!(
            "#!/bin/sh\nBURROW_FAKE_FIRECRACKER_SNAPSHOT_MS={snapshot_ms} exec '{}' --exact \
             sandbox::tests::fake_firecracker --ignored --test-threads=1\n",
            std::env::current_exe().unwrap().display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    // Runs what follows its `--` as the jailer would exec firecracker.
    let jailer = workdir.join("jailer");
    std::fs::write(
        &jailer,
        format!(
            "#!/bin/sh\nwhile [ \"$1\" != -- ]; do shift; done\nshift\nexec '{}' \"$@\"\n",
            bin.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&jailer, std::fs::Permissions::from_mode(0o755)).unwrap();
    let sandbox = Arc::new(sandbox_in(workdir.clone()));
    let spec = {
        let mut spec = sandbox.spec.lock().unwrap();
        spec.backend = burrow_vmm::Backend::Firecracker(burrow_vmm::FirecrackerConfig {
            bin,
            jail: burrow_vmm::Jail {
                jailer,
                layout: burrow_vmm::JailLayout {
                    chroot_base: "/nonexistent/jail".into(),
                },
                uid: std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&workdir).unwrap()),
                gid: std::os::unix::fs::MetadataExt::gid(&std::fs::metadata(&workdir).unwrap()),
                netns: Some(Arc::new(std::fs::File::open("/dev/null").unwrap().into())),
            },
            io_engine: Default::default(),
            is_huge_page_fill_enabled: true,
            is_pci_enabled: false,
        });
        spec.cgroup_root = None;
        spec.clone()
    };
    *sandbox.vm.lock().await = Some(Vm::boot(spec).await.unwrap());
    manager
        .sandboxes
        .lock()
        .await
        .insert(sandbox.id().to_string(), Arc::clone(&sandbox));
    (sandbox, workdir)
}

/// A suspend whose caller gave up mid-snapshot used to drop the VM it had
/// taken out of its slot, leaving a sandbox marked running with no VMM
/// that every later suspend called already suspended. The suspend now runs
/// to its end without the caller, and the sandbox lands suspended.
#[tokio::test]
async fn a_suspend_whose_caller_gives_up_mid_snapshot_still_lands() {
    let manager = manager().await;
    let (sandbox, workdir) = under_fake_vmm(&manager, 300).await;

    let id = sandbox.id().to_string();
    let suspended = manager.detached(move |manager| async move { manager.suspend(&id).await });
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(100), suspended)
            .await
            .is_err(),
        "the caller must give up while the snapshot is still being written"
    );
    assert!(sandbox.is_running(), "the snapshot had not landed yet");

    for _ in 0..500 {
        if !sandbox.is_running() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(sandbox.is_suspended());
    assert!(sandbox.vm.lock().await.is_none());
    assert_eq!(*sandbox.memory_chain.lock().await, vec!["snapshot.mem"]);
    let _ = std::fs::remove_dir_all(&workdir);
}

/// A suspend replies once its snapshot is synced and the store says
/// suspended. Its paused VMM exits behind the reply, holding the slot until
/// it has, so a node lost in between finds a suspended row over a synced
/// snapshot, and a resume finds no VMM left.
#[tokio::test]
async fn a_suspend_replies_once_its_snapshot_is_synced_and_retires_its_vmm_behind() {
    let manager = manager().await;
    let (sandbox, workdir) = under_fake_vmm(&manager, 0).await;
    sandbox.base_record.lock().unwrap().id = sandbox.id().to_string();

    let record = manager.suspend(sandbox.id()).await.unwrap();
    assert_eq!(record.state, common::SandboxState::Suspended as i32);
    let synced = crate::fsync::record::under(&workdir);
    for file in ["snapshot.mem", burrow_vmm::firecracker::SNAPSHOT_FILE] {
        assert!(
            synced.contains(&crate::fsync::Synced::File(workdir.join(file))),
            "{file} was not synced before the reply: {synced:?}"
        );
    }
    assert!(synced.contains(&crate::fsync::Synced::Dir(workdir.clone())));
    let rows = manager.store.list_sandboxes().await.unwrap();
    let row = rows.iter().find(|row| row.id == sandbox.id()).unwrap();
    assert_eq!(row.state, common::SandboxState::Suspended as i32);

    sandbox.retired().await;
    assert!(sandbox.vm.lock().await.is_none());
    assert!(
        std::os::unix::net::UnixStream::connect(workdir.join(burrow_vmm::firecracker::API_SOCK))
            .is_err(),
        "the VMM is gone once the suspend has retired it"
    );
    let _ = std::fs::remove_dir_all(&workdir);
}

/// A resume behind a suspend whose VMM is still exiting waits for it, rather
/// than refusing the slot as busy.
#[tokio::test]
async fn a_resume_waits_for_the_last_suspend_to_retire_its_vmm() {
    let manager = manager().await;
    let (sandbox, workdir) = under_fake_vmm(&manager, 0).await;
    sandbox.set_state(common::SandboxState::Suspended);
    // Memory no VMM here restores, so the resume stops at that check, just
    // past the wait.
    sandbox.base_record.lock().unwrap().hypervisor_version = "Firecracker v0.0.0".to_string();
    let retiring = Arc::clone(&sandbox.retiring).lock_owned().await;
    let slot = Arc::clone(&sandbox.vm).lock_owned().await;
    let (resumer, id) = (manager.clone(), sandbox.id().to_string());
    let mut resuming = tokio::spawn(async move { resumer.resume_now(&id).await });
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(200), &mut resuming)
            .await
            .is_err(),
        "a resume must wait for the retiring VMM"
    );
    drop(slot);
    drop(retiring);
    let err = tokio::time::timeout(std::time::Duration::from_secs(10), resuming)
        .await
        .expect("the resume goes on once the VMM is retired")
        .unwrap()
        .unwrap_err();
    assert_eq!(
        err.code(),
        tonic::Code::FailedPrecondition,
        "{}",
        err.message()
    );
    let _ = std::fs::remove_dir_all(&workdir);
}

/// A sandbox whose VMM went away under it is not "already suspended": it
/// is stopped on its disk with the reason, and the suspend says so.
#[tokio::test]
async fn a_suspend_of_a_sandbox_that_lost_its_vmm_stops_it_with_the_reason() {
    let manager = manager().await;
    let sandbox = running("sbx_vmm_gone");
    manager
        .sandboxes
        .lock()
        .await
        .insert(sandbox.id().to_string(), Arc::clone(&sandbox));

    let err = manager.suspend("sbx_vmm_gone").await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition);
    assert!(
        err.message().contains(REASON_VMM_EXITED),
        "{}",
        err.message()
    );
    let record = sandbox.record();
    assert_eq!(record.state, common::SandboxState::Stopped as i32);
    assert_eq!(record.state_reason, REASON_VMM_EXITED);
}

/// Retires `sandbox` once its VMM has exited, returning how its session
/// ended.
async fn retired(manager: &SandboxManager, sandbox: &Arc<RunningSandbox>) -> i32 {
    let mut retired = false;
    for _ in 0..500 {
        retired = manager.retire_lost_vmm(sandbox).await;
        if retired {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(retired);
    assert_eq!(sandbox.record().state, common::SandboxState::Stopped as i32);
    assert!(sandbox.vm.lock().await.is_none());
    manager.list_sessions(sandbox.id()).await.unwrap()[0].ended_by
}

/// A VMM process that dies is noticed, and its sandbox is stopped with
/// the reason rather than left running with nothing behind it.
#[tokio::test]
async fn a_vmm_that_dies_is_noticed_as_crashed() {
    let manager = manager().await;
    let (sandbox, workdir) = under_fake_vmm(&manager, 0).await;
    manager.open_session(&sandbox, STARTED_BOOT, None).await;
    assert!(!manager.retire_lost_vmm(&sandbox).await);

    let pid = sandbox.vm.lock().await.as_ref().unwrap().pid().unwrap();
    std::process::Command::new("kill")
        .args(["-9", &pid.to_string()])
        .status()
        .unwrap();
    assert_eq!(retired(&manager, &sandbox).await, ENDED_CRASHED as i32);
    let reason = sandbox.record().state_reason;
    assert!(reason.starts_with("its VMM died (signal: 9"), "{reason}");
    let _ = std::fs::remove_dir_all(&workdir);
}

/// A VMM that exits cleanly does so because its guest reset the machine,
/// which is not a crash.
#[tokio::test]
async fn a_vmm_whose_guest_reset_it_is_noticed_as_guest_exited() {
    let manager = manager().await;
    let (sandbox, workdir) = under_fake_vmm(&manager, 0).await;
    manager.open_session(&sandbox, STARTED_BOOT, None).await;

    reset_fake_vmm(&workdir);
    assert_eq!(retired(&manager, &sandbox).await, ENDED_GUEST_EXITED as i32);
    assert_eq!(sandbox.record().state_reason, REASON_GUEST_EXITED);
    let _ = std::fs::remove_dir_all(&workdir);
}

/// A boot that never reached its agent used to say only that it timed
/// out. It names what happened: the guest kernel's panic, the VMM's exit,
/// or which step ran out of time, with the console's last lines.
#[tokio::test]
async fn an_agent_that_never_came_says_why() {
    let manager = manager().await;
    let (sandbox, workdir) = under_fake_vmm(&manager, 0).await;
    let mut slot = sandbox.vm.lock().await;
    let vm = slot.as_mut().unwrap();
    let timeout = std::time::Duration::from_secs(30);

    let reason = no_agent_reason(vm, NoAgent::Unreachable(timeout, "refused".into())).await;
    assert!(
        reason.starts_with("the guest agent made no vsock connection within 30s: refused"),
        "{reason}"
    );
    // The fake VMM is this test binary, whose own output reached the log.
    assert!(reason.contains("running 1 test"), "{reason}");

    let reason = no_agent_reason(vm, NoAgent::Handshake("bad network".into())).await;
    assert!(
        reason.contains("its handshake failed: bad network"),
        "{reason}"
    );

    std::fs::write(
        workdir.join(burrow_vmm::console::LOG),
        "booting\n[ 0.9] Kernel panic - not syncing: No working init found.\n",
    )
    .unwrap();
    let reason = no_agent_reason(vm, NoAgent::Unreachable(timeout, "refused".into())).await;
    assert!(
        reason.starts_with(
            "the guest kernel panicked: [ 0.9] Kernel panic - not syncing: No working init found."
        ),
        "{reason}"
    );
    assert!(
        reason.contains("console, last 30 lines:\nbooting"),
        "{reason}"
    );

    std::fs::write(workdir.join(burrow_vmm::console::LOG), "unknown option\n").unwrap();
    let pid = vm.pid().unwrap();
    std::process::Command::new("kill")
        .args(["-9", &pid.to_string()])
        .status()
        .unwrap();
    for _ in 0..500 {
        if vm.has_exited() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let reason = no_agent_reason(vm, NoAgent::Unreachable(timeout, "refused".into())).await;
    assert!(reason.starts_with("the VMM exited ("), "{reason}");
    assert!(reason.contains("unknown option"), "{reason}");
    drop(slot);
    let _ = std::fs::remove_dir_all(&workdir);
}

/// A sandbox that is not running used to be resized, and a suspended
/// one shut down for it, before anything asked whether the new shape fit
/// the node. A shape that does not fit is refused with the shortfall, and
/// the sandbox is left exactly as it was.
#[tokio::test]
async fn a_shape_the_node_has_no_room_for_changes_nothing() {
    let manager = manager().await;
    let stopped = running("sbx_stopped");
    stopped.set_state(common::SandboxState::Stopped);
    let suspended = running("sbx_suspended");
    suspended.enter_suspended();
    for sandbox in [&stopped, &suspended] {
        manager
            .sandboxes
            .lock()
            .await
            .insert(sandbox.id().to_string(), Arc::clone(sandbox));
    }
    let before = (stopped.vcpus(), stopped.mem_mib());

    let err = manager
        .update_machine(
            "sbx_stopped",
            None,
            Some(64 << 20),
            None,
            LimitsUpdate::default(),
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::ResourceExhausted);
    assert!(
        err.message().contains("MiB more do not fit"),
        "{}",
        err.message()
    );

    let err = manager
        .update_machine(
            "sbx_stopped",
            Some(node_cpus() * 64),
            None,
            None,
            LimitsUpdate::default(),
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::ResourceExhausted);
    assert!(
        err.message().contains("more do not fit"),
        "{}",
        err.message()
    );
    assert_eq!((stopped.vcpus(), stopped.mem_mib()), before);

    let err = manager
        .update_machine(
            "sbx_suspended",
            None,
            Some(64 << 20),
            None,
            LimitsUpdate::default(),
            true,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::ResourceExhausted);
    assert!(
        suspended.is_suspended(),
        "nothing may be discarded for a shape that does not fit"
    );
}

/// A stop used to discard a suspended sandbox's snapshot outright, and
/// with it whatever its guest had not written back. It resumes the guest
/// to shut it down; one that cannot be resumed is still stopped on its
/// disk, and the reason says its memory went and why.
#[tokio::test]
async fn a_suspended_sandbox_that_cannot_resume_is_stopped_with_the_reason() {
    let manager = manager().await;
    let workdir = std::env::temp_dir().join(format!(
        "burrow-stop-suspended-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&workdir).unwrap();
    for file in ["snapshot.vmstate", "snapshot.mem"] {
        std::fs::write(workdir.join(file), b"x").unwrap();
    }
    let sandbox = Arc::new(sandbox_in(workdir.clone()));
    sandbox.base_record.lock().unwrap().hypervisor_version = "v1.16.1-burrow.1+0123abcd".into();
    sandbox.enter_suspended();
    *sandbox.memory_chain.lock().await = vec!["snapshot.mem".into()];
    manager
        .sandboxes
        .lock()
        .await
        .insert(sandbox.id().to_string(), Arc::clone(&sandbox));

    let record = manager.stop("sbx_a").await.unwrap();
    assert_eq!(record.state, common::SandboxState::Stopped as i32);
    assert!(
        record.state_reason.starts_with(REASON_MEMORY_DISCARDED),
        "{}",
        record.state_reason
    );
    assert!(
        record.state_reason.contains("restore failed"),
        "the resume must have been tried first: {}",
        record.state_reason
    );
    assert!(!workdir.join("snapshot.mem").exists());
    assert!(sandbox.memory_chain.lock().await.is_empty());
    let _ = std::fs::remove_dir_all(&workdir);
}

/// A suspend whose upload failed whole, the store throttling every try,
/// used to stay on its node until its next suspend. The upload is tried
/// again behind it until it lands.
#[tokio::test]
async fn a_failed_upload_is_retried_in_the_background_until_it_lands() {
    use std::sync::atomic::Ordering;
    let mut manager = manager().await;
    let (store, faults) =
        crate::objstore::fake::faulty(crate::objstore::fake::options(1, 32, 8)).await;
    manager.config_mut().object_store = Some(store);
    let workdir =
        std::env::temp_dir().join(format!("burrow-requeue-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&workdir).unwrap();
    for file in [
        TEMPLATE_KERNEL,
        TEMPLATE_ROOTFS,
        "snapshot.vmstate",
        "snapshot.mem",
        crate::rootdisk::ROOT_DISK,
    ] {
        std::fs::write(workdir.join(file), vec![7u8; 8192]).unwrap();
    }
    let sandbox = Arc::new(sandbox_in(workdir.clone()));
    sandbox.enter_suspended();
    *sandbox.memory_chain.lock().await = vec!["snapshot.mem".into()];
    faults.slow_downs.store(usize::MAX, Ordering::Relaxed);

    manager.storage.spawn_upload(&sandbox);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(!sandbox.durable.is_current());

    faults.slow_downs.store(0, Ordering::Relaxed);
    for _ in 0..500 {
        if sandbox.durable.is_current() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(sandbox.durable.is_current());
    assert!(sandbox.record().is_durable);
    let _ = std::fs::remove_dir_all(&workdir);
}

/// A resume ends the retries: the guest is running again, and what it was
/// is no longer worth storing.
#[tokio::test]
async fn a_resume_cancels_the_upload_retries() {
    use std::sync::atomic::Ordering;
    let mut manager = manager().await;
    let (store, faults) =
        crate::objstore::fake::faulty(crate::objstore::fake::options(1, 32, 8)).await;
    manager.config_mut().object_store = Some(store);
    let workdir =
        std::env::temp_dir().join(format!("burrow-requeue-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&workdir).unwrap();
    let sandbox = Arc::new(sandbox_in(workdir.clone()));
    sandbox.enter_suspended();
    faults.slow_downs.store(usize::MAX, Ordering::Relaxed);

    manager.storage.spawn_upload(&sandbox);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let uploading = sandbox.durable.stop_uploading().await;
    sandbox.set_state(common::SandboxState::Running);
    drop(uploading);
    faults.slow_downs.store(0, Ordering::Relaxed);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(!sandbox.durable.is_current());
    assert!(!sandbox.durable.has_stored());
    let _ = std::fs::remove_dir_all(&workdir);
}

/// A warm create returns before its guest has answered, so the handshake
/// task is the only thing left that learns the guest never came. It used to
/// delete the sandbox, which its caller then could not delete: the node
/// and the store no longer knew it. It is stopped on its disk instead,
/// with the reason in its record, and a delete of it takes it out of the
/// registry and gives back its address lease.
#[tokio::test]
async fn a_sandbox_whose_agent_never_came_up_is_stopped_and_deletable() {
    let manager = manager().await;
    let sandbox = running("sbx_no_agent");
    let (id, block) = (sandbox.id(), sandbox.lease.index);
    manager
        .net
        .ipam()
        .await
        .unwrap()
        .reserve(id, block)
        .unwrap();
    manager
        .sandboxes
        .lock()
        .await
        .insert(sandbox.id().to_string(), sandbox.clone());
    sandbox.handshake.send_replace(Handshake::Pending);

    // There is no guest behind that working directory, so the handshake can
    // only end one way.
    spawn_handshake(
        &manager,
        &sandbox,
        burrow_proto::guest::v1::HandshakeRequest::default(),
        None,
        None,
        std::time::Duration::from_millis(1),
        None,
        crate::opreport::OpTrace::off(),
    );
    for _ in 0..200 {
        if !sandbox.is_running() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(sandbox.record().state, common::SandboxState::Stopped as i32);
    assert!(
        sandbox
            .record()
            .state_reason
            .contains("its guest agent never came up"),
        "{}",
        sandbox.record().state_reason
    );
    assert!(manager.sandboxes.lock().await.contains_key("sbx_no_agent"));
    drop(sandbox);

    // A host without nftables fails the delete's re-render, after the
    // teardown it reports on.
    if let Err(err) = manager.delete("sbx_no_agent").await {
        assert!(err.message().contains("firewall"), "{}", err.message());
    }
    assert!(manager.sandboxes.lock().await.is_empty());
    assert!(
        manager
            .net
            .ipam()
            .await
            .unwrap()
            .get("sbx_no_agent")
            .is_none(),
        "its address lease was not released"
    );
}

/// A guest whose kernel crashed is given up on as soon as its console
/// says so, long before the handshake's deadline.
#[tokio::test]
async fn a_handshake_ends_at_a_guest_kernel_crash() {
    let manager = manager().await;
    let sandbox = running("sbx_oops");
    tokio::fs::create_dir_all(&sandbox.workdir).await.unwrap();
    tokio::fs::write(
        sandbox.workdir.join(burrow_vmm::console::LOG),
        "[13230.244114] BUG: kernel NULL pointer dereference, address: 0000000000000059\n",
    )
    .await
    .unwrap();
    sandbox.handshake.send_replace(Handshake::Pending);
    let began = std::time::Instant::now();
    spawn_handshake(
        &manager,
        &sandbox,
        burrow_proto::guest::v1::HandshakeRequest::default(),
        None,
        None,
        std::time::Duration::from_secs(60),
        None,
        crate::opreport::OpTrace::off(),
    );
    let mut verdict = sandbox.handshake.subscribe();
    let failed = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        verdict.wait_for(|state| *state != Handshake::Pending),
    )
    .await
    .unwrap()
    .unwrap()
    .clone();
    assert!(began.elapsed() < std::time::Duration::from_secs(10));
    let Handshake::Failed(err) = failed else {
        panic!("{failed:?}");
    };
    assert!(err.contains("the guest kernel crashed"), "{err}");
    let _ = tokio::fs::remove_dir_all(&sandbox.workdir).await;
}

/// A cold boot after a failed warm restore takes a fresh root disk from
/// the template, at the size the sandbox asked for, and a fresh TPM, as a
/// cold create does, rather than booting what the snapshot left.
#[tokio::test]
async fn a_cold_boot_after_a_warm_restore_starts_from_the_template() {
    let manager = manager().await;
    let sandbox = running("sbx_restage");
    tokio::fs::create_dir_all(&sandbox.workdir).await.unwrap();
    let template = manager.config.builds_dir().join("default");
    tokio::fs::create_dir_all(&template).await.unwrap();
    let image = vec![7u8; burrow_common::disk::MIB as usize];
    tokio::fs::write(template.join(TEMPLATE_ROOTFS), &image)
        .await
        .unwrap();
    let disk = sandbox.workdir.join(crate::rootdisk::ROOT_DISK);
    tokio::fs::write(&disk, b"the snapshot's disk")
        .await
        .unwrap();
    tokio::fs::write(sandbox.workdir.join(crate::warm::PREFETCH_PLAN), b"plan")
        .await
        .unwrap();
    let tpm = manager.config.tpm_dir(sandbox.id());
    tokio::fs::create_dir_all(&tpm).await.unwrap();
    tokio::fs::write(tpm.join("tpm2-00.permall"), b"the snapshot's tpm")
        .await
        .unwrap();
    sandbox.base_record.lock().unwrap().policy = Some(common::Policy {
        resources: Some(common::ResourcePolicy {
            disk_mib: 2,
            ..Default::default()
        }),
        ..Default::default()
    });

    manager.restage_cold(&sandbox).await.unwrap();
    let made = tokio::fs::read(&disk).await.unwrap();
    assert_eq!(made.len() as u64, 2 * burrow_common::disk::MIB);
    assert_eq!(&made[..image.len()], &image[..]);
    assert!(!sandbox.workdir.join(crate::warm::PREFETCH_PLAN).exists());
    assert!(!tpm.exists());
    let _ = tokio::fs::remove_dir_all(&sandbox.workdir).await;
}

/// Only a sandbox still registered under its VM is booted cold: one
/// deleted under its handshake, or left with no VM, is not.
#[tokio::test]
async fn a_cold_boot_is_not_tried_for_a_sandbox_gone_or_without_a_vm() {
    let manager = manager().await;
    let sandbox = running("sbx_cold_gone");
    sandbox.handshake.send_replace(Handshake::Pending);
    let warm = WarmOrigin {
        template: "default".into(),
        dir: std::env::temp_dir().join("burrow-warm-unused"),
        shape: crate::warm::Shape {
            vcpus: 1,
            mem_mib: 512,
            disk_mib: 0,
            max_mem_mib: 0,
            max_vcpus: 0,
        },
    };
    let err = anyhow::anyhow!("agent did not accept");
    assert_eq!(
        manager.boot_cold_after_warm(&sandbox, &warm, &err).await,
        ColdFallback::NotTried
    );
    manager
        .sandboxes
        .lock()
        .await
        .insert(sandbox.id().to_string(), sandbox.clone());
    assert_eq!(
        manager.boot_cold_after_warm(&sandbox, &warm, &err).await,
        ColdFallback::NotTried
    );
    assert!(sandbox.is_running());
}

/// A warm sandbox whose handshake failed because it had no VM, as one
/// deleted under its handshake has not, is stopped without its snapshot
/// being blamed.
#[tokio::test]
async fn a_failed_handshake_without_a_vm_keeps_the_warm_snapshot() {
    let manager = manager().await;
    let sandbox = running("sbx_warm_gone");
    let (id, block) = (sandbox.id(), sandbox.lease.index);
    manager
        .net
        .ipam()
        .await
        .unwrap()
        .reserve(id, block)
        .unwrap();
    manager
        .sandboxes
        .lock()
        .await
        .insert(sandbox.id().to_string(), sandbox.clone());
    sandbox.handshake.send_replace(Handshake::Pending);
    let warm_dir = std::env::temp_dir().join(format!(
        "burrow-warm-kept-{}",
        uuid::Uuid::new_v4().simple()
    ));
    let state = sandbox.layout().state;
    std::fs::create_dir_all(&warm_dir).unwrap();
    std::fs::create_dir_all(&sandbox.workdir).unwrap();
    std::fs::write(warm_dir.join(state), b"x").unwrap();
    let _ = std::fs::remove_file(sandbox.workdir.join(state));
    std::fs::hard_link(warm_dir.join(state), sandbox.workdir.join(state)).unwrap();

    spawn_handshake(
        &manager,
        &sandbox,
        burrow_proto::guest::v1::HandshakeRequest::default(),
        None,
        None,
        std::time::Duration::from_millis(1),
        Some(WarmOrigin {
            template: "default".into(),
            dir: warm_dir.clone(),
            shape: crate::warm::Shape {
                vcpus: 1,
                mem_mib: 512,
                disk_mib: 0,
                max_mem_mib: 0,
                max_vcpus: 0,
            },
        }),
        crate::opreport::OpTrace::off(),
    );
    for _ in 0..200 {
        if !sandbox.is_running() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(sandbox.record().state, common::SandboxState::Stopped as i32);
    assert!(warm_dir.join(state).exists(), "the snapshot was blamed");
    let _ = std::fs::remove_dir_all(&warm_dir);
}

/// Only a guest that never came up blames its snapshot: one whose vsock
/// never accepted, or whose connection failed before the agent answered.
#[test]
fn only_a_guest_that_never_answered_blames_its_snapshot() {
    let transport = || {
        anyhow::Error::from(tonic::Status::from_error(Box::new(std::io::Error::other(
            "connection reset",
        ))))
    };
    let refused = || anyhow::Error::from(tonic::Status::internal("mounting /data failed"));
    let stalled = || anyhow::anyhow!("stalled waiting for the agent to answer the handshake");

    assert!(is_snapshot_suspect(
        Reached::Nothing,
        &anyhow::anyhow!("no vsock")
    ));
    assert!(is_snapshot_suspect(Reached::Accepted, &transport()));
    assert!(!is_snapshot_suspect(Reached::Accepted, &refused()));
    assert!(!is_snapshot_suspect(Reached::Accepted, &stalled()));
    assert!(!is_snapshot_suspect(Reached::Answered, &transport()));
    assert!(!is_snapshot_suspect(Reached::Answered, &refused()));
    let crashed = || anyhow::Error::from(guestconn::KernelCrashed("Oops".into()));
    assert!(is_snapshot_suspect(Reached::Accepted, &crashed()));
    assert!(is_snapshot_suspect(Reached::Answered, &crashed()));
}

#[test]
fn a_shape_is_discarded_at_most_once_per_cooldown() {
    let mut discards = HashMap::new();
    let (dir, other) = (Path::new("/w/a"), Path::new("/w/b"));
    let now = std::time::Instant::now();
    assert!(may_discard_warm(&mut discards, dir, now));
    assert!(!may_discard_warm(
        &mut discards,
        dir,
        now + WARM_DISCARD_COOLDOWN / 2
    ));
    assert!(may_discard_warm(&mut discards, other, now));
    assert!(may_discard_warm(
        &mut discards,
        dir,
        now + WARM_DISCARD_COOLDOWN
    ));
}

fn suspended_sandbox() -> RunningSandbox {
    sandbox_in(std::path::PathBuf::from("/tmp/burrow-test"))
}

fn sandbox_in(workdir: std::path::PathBuf) -> RunningSandbox {
    let lease = Ipam::for_node(AddressPool::default(), 0)
        .unwrap()
        .allocate("sbx_a")
        .unwrap();
    RunningSandbox {
        id: "sbx_a".into(),
        build: "default".into(),
        hypervisor: Hypervisor::Firecracker,
        generation: std::sync::atomic::AtomicU64::new(FIRST_GENERATION),
        base_record: std::sync::Mutex::new(common::Sandbox::default()),
        state: std::sync::atomic::AtomicI32::new(common::SandboxState::Running as i32),
        vm: Arc::new(Mutex::new(None)),
        retiring: Default::default(),
        spec: std::sync::Mutex::new(MachineSpec::new(
            "sbx_a",
            &workdir,
            burrow_vmm::Backend::Firecracker(burrow_vmm::FirecrackerConfig {
                bin: "/nonexistent/firecracker".into(),
                jail: burrow_vmm::Jail {
                    jailer: "/nonexistent/jailer".into(),
                    layout: burrow_vmm::JailLayout {
                        chroot_base: "/nonexistent/jail".into(),
                    },
                    uid: 1_400_000,
                    gid: 1_400_000,
                    netns: None,
                },
                io_engine: Default::default(),
                is_huge_page_fill_enabled: true,
                is_pci_enabled: false,
            }),
        )),
        agent_channel: Mutex::new(None),
        agent_features: Mutex::new(None),
        agent_timeout: std::time::Duration::from_millis(1),
        handshake: settled(),
        memory_chain: Mutex::new(Vec::new()),
        last_activity: std::sync::atomic::AtomicI64::new(burrow_common::unix_now()),
        suspended_at: std::sync::atomic::AtomicI64::new(0),
        usage: std::sync::Mutex::new(Usage::default()),
        session: std::sync::Mutex::new(None),
        durable: Default::default(),
        logs: Arc::new(crate::cmdlogs::CommandLogs::new(
            &workdir,
            Default::default(),
        )),
        workdir,
        tap: tap::tap_name(&lease),
        lease,
    }
}

/// A suspend syncs the state, then the memory it wrote, then every disk
/// the guest can write, then the directory, and only then reports. Disks
/// the guest cannot write are not synced: nothing of the guest's is in them.
#[tokio::test]
async fn a_suspend_syncs_state_memory_and_writable_disks_then_the_directory() {
    let workdir = std::env::temp_dir().join(format!(
        "burrow-suspend-sync-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&workdir).unwrap();
    let sandbox = sandbox_in(workdir.clone());
    sandbox.spec.lock().unwrap().devices.drives = vec![
        DriveSpec::root_rw(crate::rootdisk::ROOT_DISK),
        DriveSpec {
            id: "volume0".into(),
            path: volume_image(0),
            is_root: false,
            is_read_only: false,
            partuuid: None,
        },
        DriveSpec {
            id: "volume1".into(),
            path: volume_image(1),
            is_root: false,
            is_read_only: true,
            partuuid: None,
        },
    ];
    let diff = Layout::diff(1);
    for name in [
        "snapshot.vmstate",
        diff.as_str(),
        TEMPLATE_ROOTFS,
        crate::rootdisk::ROOT_DISK,
        &volume_image(0),
        &volume_image(1),
    ] {
        std::fs::write(workdir.join(name), b"x").unwrap();
    }

    sandbox.sync_snapshot(Some(&diff)).await.unwrap();

    use crate::fsync::Synced;
    assert_eq!(
        crate::fsync::record::under(&workdir),
        vec![
            Synced::File(workdir.join("snapshot.vmstate")),
            Synced::File(workdir.join(&diff)),
            Synced::File(workdir.join(crate::rootdisk::ROOT_DISK)),
            Synced::File(workdir.join(volume_image(0))),
            Synced::Dir(workdir.clone()),
        ]
    );
    let _ = std::fs::remove_dir_all(&workdir);
}

/// A suspend whose files cannot be synced fails rather than reporting a
/// state that may not be on the disk.
#[tokio::test]
async fn a_suspend_that_cannot_sync_fails() {
    let workdir = std::env::temp_dir().join(format!(
        "burrow-suspend-nosync-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&workdir).unwrap();
    let sandbox = sandbox_in(workdir.clone());
    sandbox.spec.lock().unwrap().devices.drives =
        vec![DriveSpec::scratch_rw(crate::rootdisk::ROOT_DISK)];
    std::fs::write(workdir.join("snapshot.vmstate"), b"x").unwrap();
    // No memory file: the snapshot did not land, so the suspend must not.
    let err = sandbox
        .sync_snapshot(Some("snapshot.mem"))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::Internal);
    assert!(
        !crate::fsync::record::under(&workdir)
            .contains(&crate::fsync::Synced::Dir(workdir.clone()))
    );
    let _ = std::fs::remove_dir_all(&workdir);
}

#[test]
fn a_full_suspend_of_a_macos_style_layout_syncs_its_state_disk_and_aux() {
    let layout = Layout {
        state: "save.vzvmsave",
        memory: None,
    };
    assert_eq!(
        suspend_sync_order(
            layout,
            layout.memory,
            vec!["disk.img".into(), "aux.img".into()]
        ),
        ["save.vzvmsave", "disk.img", "aux.img"]
    );
}

/// A resume builds a new cgroup and a firewall re-render rebuilds the byte
/// counters, so both restart at zero while the sandbox has not. A total
/// that followed the counters would fall.
#[test]
fn usage_totals_survive_the_counters_being_replaced() {
    let mut usage = Usage::default();
    usage.advance(
        Some(1_000),
        Some(firewall::Traffic {
            rx_bytes: 100,
            tx_bytes: 200,
        }),
    );
    usage.advance(
        Some(1_500),
        Some(firewall::Traffic {
            rx_bytes: 150,
            tx_bytes: 200,
        }),
    );
    assert_eq!(
        (usage.cpu_usec, usage.rx_bytes, usage.tx_bytes),
        (1_500, 150, 200)
    );

    // Both counters are replaced and start again from a smaller value.
    usage.advance(
        Some(40),
        Some(firewall::Traffic {
            rx_bytes: 10,
            tx_bytes: 5,
        }),
    );
    assert_eq!(
        (usage.cpu_usec, usage.rx_bytes, usage.tx_bytes),
        (1_540, 160, 205)
    );

    // A sample with nothing to read leaves the totals where they were.
    usage.advance(None, None);
    assert_eq!(usage.cpu_usec, 1_540);
}

/// What reaches a suspended sandbox's tap reaches no guest, so it moves
/// the baseline and not the total.
#[test]
fn bytes_reaching_a_parked_sandbox_are_not_counted() {
    let traffic = |rx_bytes, tx_bytes| firewall::Traffic { rx_bytes, tx_bytes };
    let mut usage = Usage::default();
    usage.advance(None, Some(traffic(100, 50)));
    usage.rebase(traffic(400, 60));
    usage.advance(None, Some(traffic(450, 70)));
    assert_eq!((usage.rx_bytes, usage.tx_bytes), (150, 60));
}

/// The work of restoring a VM used to land in the suspended interval its
/// `resumed` event ended. That event now carries the totals from before
/// the restore, so the running interval it starts has it.
#[tokio::test]
async fn a_resumed_event_is_bounded_by_the_totals_before_the_vm() {
    let manager = manager().await;
    let sandbox = running("sbx_resumed");
    sandbox.base_record.lock().unwrap().id = "sbx_resumed".into();
    sandbox.usage.lock().unwrap().cpu_usec = 1_000;
    let before = sandbox.totals();
    sandbox.usage.lock().unwrap().advance(Some(5_300_000), None);
    manager
        .open_session(&sandbox, STARTED_RESUME, Some(before))
        .await;
    let started = events_of(&manager, "sbx_resumed").await.pop().unwrap();
    assert_eq!(started.kind, common::EventKind::Resumed as i32);
    assert_eq!(started.cpu_usage_usec, 1_000);
    assert_eq!(sandbox.record().cpu_usage_usec, 5_301_000);
}

/// A sandbox reports what it has spent, not what its current VM has: the
/// figures are read off the record and have to include the VMs it already
/// ran.
#[test]
fn a_record_carries_the_running_totals() {
    let sandbox = suspended_sandbox();
    sandbox.usage.lock().unwrap().advance(
        Some(2_000),
        Some(firewall::Traffic {
            rx_bytes: 42,
            tx_bytes: 7,
        }),
    );
    let record = sandbox.record();
    assert_eq!(record.cpu_usage_usec, 2_000);
    assert_eq!((record.rx_bytes, record.tx_bytes), (42, 7));
}

/// Retention is measured from the moment a sandbox was parked, not from
/// the last time anyone used it: a resume restarts the clock, and a
/// sandbox that was never suspended has no clock at all.
#[test]
fn the_retention_clock_runs_only_while_suspended() {
    let sandbox = suspended_sandbox();
    assert_eq!(sandbox.suspended_secs(), 0);
    assert_eq!(sandbox.suspended_at(), 0);

    sandbox.enter_suspended();
    assert!(sandbox.suspended_at() > 0);
    // Backdated, because a test cannot wait out a real TTL.
    sandbox.suspended_at.store(
        burrow_common::unix_now() - 120,
        std::sync::atomic::Ordering::Relaxed,
    );
    assert!(sandbox.suspended_secs() >= 120);

    sandbox
        .suspended_at
        .store(0, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(sandbox.suspended_secs(), 0);
}

/// The semantics that would be easiest to get wrong: a caller tightening
/// files must not re-open exec on the way past.
#[test]
fn an_absent_section_leaves_that_policy_alone() {
    let mut policy = common::Policy {
        exec: Some(common::ExecPolicy {
            is_exec_allowed: false,
        }),
        fs: Some(common::FsPolicy {
            is_upload_allowed: true,
            is_download_allowed: true,
            path_scopes: vec!["/work".into()],
            max_upload_bytes: 0,
        }),
        ..Default::default()
    };

    apply_access_policy(
        &mut policy,
        None,
        Some(common::FsPolicy {
            is_upload_allowed: false,
            is_download_allowed: true,
            path_scopes: vec!["/data".into()],
            max_upload_bytes: 64,
        }),
    );

    assert!(
        !policy.exec.as_ref().unwrap().is_exec_allowed,
        "an untouched exec policy was re-opened"
    );
    let fs = policy.fs.as_ref().unwrap();
    assert!(!fs.is_upload_allowed);
    assert_eq!(fs.path_scopes, vec!["/data".to_string()]);
    assert_eq!(fs.max_upload_bytes, 64);
}

/// And the other way: exec moves without disturbing the fs scopes.
#[test]
fn a_present_section_replaces_that_policy_wholesale() {
    let mut policy = common::Policy {
        exec: Some(common::ExecPolicy {
            is_exec_allowed: false,
        }),
        fs: Some(common::FsPolicy {
            is_upload_allowed: false,
            is_download_allowed: false,
            path_scopes: vec!["/work".into()],
            max_upload_bytes: 8,
        }),
        ..Default::default()
    };

    apply_access_policy(
        &mut policy,
        Some(common::ExecPolicy {
            is_exec_allowed: true,
        }),
        None,
    );

    assert!(policy.exec.as_ref().unwrap().is_exec_allowed);
    let fs = policy.fs.as_ref().unwrap();
    assert!(!fs.is_upload_allowed, "the fs policy was not left alone");
    assert_eq!(fs.path_scopes, vec!["/work".to_string()]);
    assert_eq!(fs.max_upload_bytes, 8);
}

/// A sandbox created without either section can still be tightened, and
/// gains only the section that was named.
#[test]
fn an_unrestricted_sandbox_gains_only_the_named_section() {
    let mut policy = common::Policy::default();
    apply_access_policy(
        &mut policy,
        Some(common::ExecPolicy {
            is_exec_allowed: false,
        }),
        None,
    );
    assert!(!policy.exec.as_ref().unwrap().is_exec_allowed);
    assert!(
        policy.fs.is_none(),
        "an unnamed section must stay absent rather than become permissive"
    );
}

/// A pinned shape given a larger disk is built again over a snapshot at
/// the template's default disk, and one already at its disk is kept.
#[tokio::test]
async fn build_warm_rebuilds_only_when_existing_snapshot_disk_differs() {
    let manager = manager().await;
    let template = "app";
    let template_dir = manager.config.builds_dir().join(template);
    tokio::fs::create_dir_all(&template_dir).await.unwrap();
    // A 1 MiB image, so a disk left to default is 1025 MiB.
    tokio::fs::write(template_dir.join(TEMPLATE_ROOTFS), vec![0u8; 1 << 20])
        .await
        .unwrap();

    let existing = crate::warm::Shape {
        vcpus: 3,
        mem_mib: 3072,
        disk_mib: 1025,
        max_mem_mib: 0,
        max_vcpus: 0,
    }
    .resolved();
    let dir = crate::warm::warm_dir(&manager.config.builds_dir(), template)
        .join(existing.dir_name(Hypervisor::Firecracker));
    crate::warm::shape_tests::write_snapshot(
        &dir,
        "11",
        &format!(
            "{} {} {} {} {}",
            existing.vcpus,
            existing.mem_mib,
            existing.disk_mib,
            existing.max_mem_mib,
            existing.max_vcpus
        ),
    );

    // The default disk resolves to the snapshot's 1025 MiB.
    let default_shape = crate::warm::Shape {
        disk_mib: 0,
        ..existing
    };
    assert!(
        manager
            .build_warm(template, default_shape)
            .await
            .unwrap()
            .is_none()
    );

    // 30720 MiB is not the snapshot's disk, so the build goes past the
    // check and fails later, on what this test manager lacks.
    let larger = crate::warm::Shape {
        disk_mib: 30720,
        ..existing
    };
    let err = manager.build_warm(template, larger).await.unwrap_err();
    assert_ne!(err.code(), tonic::Code::InvalidArgument, "{err}");
    assert_ne!(err.code(), tonic::Code::NotFound, "{err}");
}

/// A snapshot built again at a new disk size is counted once against the
/// caps, so it evicts no other snapshot.
#[tokio::test]
async fn replacing_a_warm_snapshot_does_not_double_count_against_caps() {
    let mut manager = manager().await;
    let pinned = crate::warm::Shape {
        vcpus: 3,
        mem_mib: 3072,
        disk_mib: 30720,
        max_mem_mib: 0,
        max_vcpus: 0,
    }
    .resolved();
    let unpinned = crate::warm::Shape {
        vcpus: 2,
        mem_mib: 2048,
        disk_mib: 1025,
        max_mem_mib: 0,
        max_vcpus: 0,
    }
    .resolved();
    manager.config_mut().warm = crate::warm::WarmPolicy {
        per_template: 2,
        per_node: 2,
        pinned: vec![pinned],
        ..Default::default()
    };

    let warm_root = crate::warm::warm_dir(&manager.config.builds_dir(), "app");
    let pinned_dir = warm_root.join(pinned.dir_name(Hypervisor::Firecracker));
    let unpinned_dir = warm_root.join(unpinned.dir_name(Hypervisor::Firecracker));
    crate::warm::shape_tests::write_snapshot(
        &pinned_dir,
        "11",
        &format!(
            "{} {} {} {} {}",
            pinned.vcpus, pinned.mem_mib, 1025, pinned.max_mem_mib, pinned.max_vcpus
        ),
    );
    crate::warm::shape_tests::write_snapshot(
        &unpinned_dir,
        "11",
        &format!(
            "{} {} {} {} {}",
            unpinned.vcpus,
            unpinned.mem_mib,
            unpinned.disk_mib,
            unpinned.max_mem_mib,
            unpinned.max_vcpus
        ),
    );

    assert!(
        manager
            .enforce_warm_limits(Some(("app", Hypervisor::Firecracker, pinned, 1)))
            .await
    );
    assert!(
        tokio::fs::try_exists(&unpinned_dir).await.unwrap(),
        "replacing the pinned snapshot evicted the unpinned one"
    );
}

impl SandboxManager {
    /// The node's configuration, for a test to change before the manager is
    /// shared. The drivers take the change once it is dropped.
    pub(crate) fn config_mut(&mut self) -> ConfigMut<'_> {
        ConfigMut(self)
    }
}

pub(crate) struct ConfigMut<'a>(&'a mut SandboxManager);

impl std::ops::Deref for ConfigMut<'_> {
    type Target = NodeConfig;

    fn deref(&self) -> &NodeConfig {
        &self.0.config
    }
}

impl std::ops::DerefMut for ConfigMut<'_> {
    fn deref_mut(&mut self) -> &mut NodeConfig {
        &mut self.0.config
    }
}

impl Drop for ConfigMut<'_> {
    fn drop(&mut self) {
        let config = self.0.config.clone();
        Arc::get_mut(&mut self.0.storage)
            .expect("a test changes the configuration before sharing the manager")
            .config = config.clone();
        Arc::get_mut(&mut self.0.net)
            .expect("a test changes the configuration before sharing the manager")
            .config = config;
    }
}

/// A disk template's data disks follow the root disk, read-write under
/// their serials and in the template's order, and the volumes follow them,
/// as the devices the handshake names do, under either hypervisor.
#[tokio::test]
async fn data_disks_are_attached_between_the_root_disk_and_the_volumes() {
    let manager = manager().await;
    let lease = AddressPool::default().warm_lease();
    let data_disks = [
        crate::datadisk::DataDisk {
            serial: "db".into(),
            bytes: 1 << 30,
        },
        crate::datadisk::DataDisk {
            serial: "logs".into(),
            bytes: 1 << 20,
        },
    ];
    let volumes = [common::VolumeMount {
        volume: "shared".into(),
        path: "/shared".into(),
        ..Default::default()
    }];
    for hypervisor in [Hypervisor::Firecracker, Hypervisor::CloudHypervisor] {
        let spec = crate::spec::sandbox(
            &manager.config,
            &crate::spec::Guest {
                id: "sbx_a",
                workdir: Path::new("/nonexistent"),
                hypervisor,
                guest_os: burrow_vmm::Guest::LINUX_DISK,
                root: crate::spec::Root {
                    partuuid: "f0a5ad09-8f2d-4c9b-9f5b-0d7a5e6b1c2d",
                    fstype: "xfs",
                    is_agent_delivered: true,
                    data_disks: &data_disks,
                },
                lease: &lease,
                tap: "tap0",
            },
            &crate::spec::Sandbox {
                resources: &Default::default(),
                volumes: &volumes,
                systemd: None,
                is_console_verbose: false,
                is_tpm: false,
                display: None,
                bandwidth: Default::default(),
                disk_io: Default::default(),
            },
        );
        let drives: Vec<(&str, &str, bool)> = spec
            .devices
            .drives
            .iter()
            .map(|drive| (drive.id.as_str(), drive.path.as_str(), drive.is_read_only))
            .collect();
        assert_eq!(
            drives,
            [
                ("rootfs", crate::rootdisk::ROOT_DISK, false),
                ("db", "data1.disk", false),
                ("logs", "data2.disk", false),
                ("volume0", volume_image(0).as_str(), false),
            ],
            "{hypervisor}"
        );
    }
    let told = crate::volume::agent_mounts(&volumes, burrow_vmm::Guest::LINUX_DISK, 2);
    assert_eq!(told[0].device, "/dev/vdd");
}

/// A suspended sandbox whose state is in the store, on a manager evicting
/// on demand, with its working directory under the manager's data
/// directory.
async fn stored_suspended() -> (SandboxManager, Arc<RunningSandbox>) {
    let mut manager = manager().await;
    manager.config_mut().object_store = Some(crate::objstore::fake::store(true).await);
    manager.config_mut().eviction = Some(evict::EvictPolicy {
        low: evict::Watermark::Percent(1.0),
        high: evict::Watermark::Percent(2.0),
        is_on_demand: true,
        idle: std::time::Duration::ZERO,
    });
    let workdir = manager.config.data_dir.join("sandboxes/sbx_a");
    std::fs::create_dir_all(&workdir).unwrap();
    for (file, byte) in [
        (TEMPLATE_KERNEL, 1u8),
        (TEMPLATE_ROOTFS, 2),
        ("snapshot.vmstate", 3),
        ("snapshot.mem", 4),
        (crate::rootdisk::ROOT_DISK, 5),
    ] {
        std::fs::write(workdir.join(file), vec![byte; 64 << 10]).unwrap();
    }
    let sandbox = Arc::new(sandbox_in(workdir));
    {
        let mut record = sandbox.base_record.lock().unwrap();
        record.id = "sbx_a".into();
        record.node_id = "node-a".into();
    }
    sandbox.enter_suspended();
    *sandbox.memory_chain.lock().await = vec!["snapshot.mem".into()];
    assert!(manager.storage.make_durable(&sandbox).await.unwrap());
    manager
        .sandboxes
        .lock()
        .await
        .insert("sbx_a".into(), Arc::clone(&sandbox));
    (manager, sandbox)
}

/// An eviction asks the orchestrator first, then removes the sandbox's
/// files and logs `evicted` with why and what it freed. Its stored state
/// stays, and restores byte for byte.
#[tokio::test]
async fn an_evicted_sandbox_restores_from_the_store_as_it_was() {
    let (manager, sandbox) = stored_suspended().await;
    let workdir = sandbox.workdir.clone();
    let before: Vec<Vec<u8>> = [
        "snapshot.vmstate",
        "snapshot.mem",
        crate::rootdisk::ROOT_DISK,
    ]
    .iter()
    .map(|file| std::fs::read(workdir.join(file)).unwrap())
    .collect();
    drop(sandbox);

    let freed = manager
        .evict("sbx_a", common::EvictReason::Watermark)
        .await
        .unwrap();
    assert!(freed >= 3 * (64 << 10), "{freed}");
    assert!(manager.sandboxes.lock().await.is_empty());
    assert!(!workdir.exists());
    let last = events_of(&manager, "sbx_a").await.pop().unwrap();
    assert_eq!(last.kind, EVENT_EVICTED as i32);
    assert_eq!(last.evicted_by, common::EvictReason::Watermark as i32);
    assert_eq!(last.freed_bytes, freed);

    let store = manager.config.object_store.clone().unwrap();
    let held = crate::durable::read_manifest(&store, "sbx_a")
        .await
        .unwrap()
        .expect("the stored state outlives the eviction");
    let dest = manager.config.data_dir.join("restored");
    let logs = manager.config.data_dir.join("restored-logs");
    std::fs::create_dir_all(&dest).unwrap();
    std::fs::create_dir_all(&logs).unwrap();
    let key = manager.secrets.keys().sandbox_key("sbx_a").await.unwrap();
    let (chain, hydrator) = crate::durable::stage(
        &store.sealed(key),
        &manager.storage.snapshots,
        &held.manifest,
        &dest,
        &logs,
    )
    .await
    .unwrap();
    if let Some(hydrator) = hydrator {
        hydrator.wait().await;
    }
    assert_eq!(chain.len(), 1);
    let after: Vec<Vec<u8>> = [
        "snapshot.vmstate",
        chain[0].as_str(),
        crate::rootdisk::ROOT_DISK,
    ]
    .iter()
    .map(|file| std::fs::read(dest.join(file)).unwrap())
    .collect();
    assert_eq!(before, after);
}

/// The orchestrator refusing leaves the sandbox here, whole.
#[tokio::test]
async fn a_refused_eviction_keeps_the_sandbox() {
    let (manager, sandbox) = stored_suspended().await;
    manager
        .config
        .data_keys
        .test_evict_refusals
        .lock()
        .unwrap()
        .insert("sbx_a".into());
    assert!(
        manager
            .evict("sbx_a", common::EvictReason::Watermark)
            .await
            .is_err()
    );
    assert!(manager.sandboxes.lock().await.contains_key("sbx_a"));
    assert!(sandbox.workdir.join("snapshot.mem").exists());
    assert!(sandbox.durable.is_current());
}

/// State not current, a fenced sandbox, one kept local and one an
/// operation is under way on are never evicted.
#[tokio::test]
async fn only_a_settled_sandbox_with_current_stored_state_is_evicted() {
    let (manager, sandbox) = stored_suspended().await;
    let refused = async || {
        manager
            .evict("sbx_a", common::EvictReason::OnDemand)
            .await
            .unwrap_err()
    };

    sandbox.durable.set_fenced(true);
    refused().await;
    assert!(manager.eviction_candidates().await.is_empty());
    sandbox.durable.set_fenced(false);

    let pin = manager.require_settled("sbx_a").unwrap();
    refused().await;
    assert!(manager.eviction_candidates().await.is_empty());
    drop(pin);

    sandbox
        .base_record
        .lock()
        .unwrap()
        .policy
        .get_or_insert_default()
        .lifetime = Some(common::LifetimePolicy {
        is_kept_local: true,
        ..Default::default()
    });
    refused().await;
    sandbox.base_record.lock().unwrap().policy = None;

    sandbox.durable.invalidate();
    refused().await;
    assert!(manager.eviction_candidates().await.is_empty());
    assert!(sandbox.workdir.join("snapshot.mem").exists());
}

/// A sandbox whose upload is still running is a candidate, last, and its
/// eviction waits for the upload to land.
#[tokio::test]
async fn an_eviction_waits_for_an_upload_in_flight() {
    let (manager, sandbox) = stored_suspended().await;
    sandbox.durable.invalidate();
    let uploading = sandbox.durable.upload.lock().await;
    let candidates = manager.eviction_candidates().await;
    assert_eq!(candidates.len(), 1);
    assert!(candidates[0].is_uploading);
    let evicting = {
        let manager = manager.clone();
        tokio::spawn(async move { manager.evict("sbx_a", common::EvictReason::Idle).await })
    };
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(!evicting.is_finished());
    assert!(
        manager.require_settled("sbx_a").is_err(),
        "an operation is refused while it is evicted"
    );
    sandbox
        .durable
        .is_current
        .store(true, std::sync::atomic::Ordering::Relaxed);
    drop(uploading);
    evicting.await.unwrap().unwrap();
    assert!(manager.sandboxes.lock().await.is_empty());
}

fn volume_mount(volume: &str, path: &str) -> common::VolumeMount {
    common::VolumeMount {
        volume: volume.into(),
        path: path.into(),
        ..Default::default()
    }
}

/// A snapshot of a guest that had volume `cache` mounted at `/cache`,
/// held by `manager`'s store and restorable by its hypervisor.
async fn snapshot_with_a_volume(manager: &SandboxManager) {
    let mut manifest =
        crate::snapshot::tests::manifest("snap_vol", "sbx_src", "2026-12-01T00:00:00Z");
    manifest.hypervisor_version = manager.config.firecracker_version.clone();
    manifest.volumes = vec![crate::snapshot::Mount::from(&volume_mount(
        "cache", "/cache",
    ))];
    manager.storage.snapshots.hold_for_tests(&manifest).await;
}

async fn create_from(
    manager: &SandboxManager,
    snapshot: &str,
    volumes: Vec<common::VolumeMount>,
) -> Result<common::Sandbox, Status> {
    manager
        .create_from_snapshot(
            "sbx_new".into(),
            snapshot.into(),
            common::Policy {
                volumes,
                ..Default::default()
            },
            HashMap::new(),
            "node1".into(),
            String::new(),
            String::new(),
            SavedMemory::default(),
        )
        .await
}

/// A snapshot records the mounts its guest had, and a listing reports them,
/// so a create from it is placed where they are.
#[tokio::test]
async fn a_snapshot_records_the_volumes_its_guest_had() {
    let manager = manager().await;
    snapshot_with_a_volume(&manager).await;
    let manifest = manager
        .storage
        .snapshots
        .manifest_for_restore("snap_vol")
        .await
        .unwrap();
    assert_eq!(manifest.mounts(), [volume_mount("cache", "/cache")]);
    let listed = manager.storage.snapshots.get("snap_vol").await.unwrap();
    assert_eq!(listed.volumes, [volume_mount("cache", "/cache")]);
}

/// A create from a snapshot whose guest had a volume mounted is refused,
/// naming the volume, when the volume is gone or another sandbox writes
/// it, and when it names other mounts than the snapshot's.
#[tokio::test]
async fn a_create_from_a_snapshot_with_a_volume_is_refused_plainly() {
    let manager = manager().await;
    snapshot_with_a_volume(&manager).await;

    let gone = create_from(&manager, "snap_vol", Vec::new())
        .await
        .unwrap_err();
    assert_eq!(gone.code(), tonic::Code::FailedPrecondition);
    assert_eq!(
        gone.message(),
        "snapshot snap_vol's guest has volume cache mounted at /cache, and there is no volume \
         cache on this node: it was deleted, or is held by another node"
    );

    manager.storage.volumes.hold_for_tests("cache", 4).await;
    manager
        .storage
        .volumes
        .claim("sbx_other", &[volume_mount("cache", "/cache")])
        .unwrap();
    let held = create_from(&manager, "snap_vol", Vec::new())
        .await
        .unwrap_err();
    assert_eq!(held.code(), tonic::Code::FailedPrecondition);
    assert_eq!(
        held.message(),
        "volume cache is already attached writable to sandbox sbx_other"
    );

    let other = create_from(&manager, "snap_vol", vec![volume_mount("other", "/other")])
        .await
        .unwrap_err();
    assert!(
        other
            .message()
            .starts_with("snapshot snap_vol's guest has volume cache mounted writable at /cache"),
        "{}",
        other.message()
    );
    assert_eq!(
        manager.storage.volumes.writer("cache").as_deref(),
        Some("sbx_other")
    );
    assert!(manager.creating.lock().await.is_empty());
}

/// A create from a snapshot takes the volume its guest had, with or
/// without naming it, and gives the claim back when the restore fails.
#[tokio::test]
async fn a_create_from_a_snapshot_claims_its_volume_and_gives_it_back_on_failure() {
    let manager = manager().await;
    snapshot_with_a_volume(&manager).await;
    manager.storage.volumes.hold_for_tests("cache", 4).await;
    for asked in [Vec::new(), vec![volume_mount("cache", "/cache")]] {
        // The test has no VMM, so the restore fails past the claims.
        let failed = create_from(&manager, "snap_vol", asked).await.unwrap_err();
        assert!(!failed.message().contains("volume"), "{}", failed.message());
        assert_eq!(manager.storage.volumes.writer("cache"), None);
    }
}

/// A sandbox with `volumes` in its record, in `state`.
fn sandbox_with_volumes(
    workdir: std::path::PathBuf,
    volumes: Vec<common::VolumeMount>,
    state: common::SandboxState,
) -> Arc<RunningSandbox> {
    let sandbox = Arc::new(sandbox_in(workdir));
    {
        let mut record = sandbox.base_record.lock().unwrap();
        record.hypervisor_version = "v1.16.1-burrow.1+0123abcd".into();
        record.policy = Some(common::Policy {
            volumes,
            ..Default::default()
        });
    }
    sandbox
        .state
        .store(state as i32, std::sync::atomic::Ordering::Relaxed);
    sandbox
}

/// A fork's guest has its source's volumes mounted too, so a running source
/// writing one is refused before it is paused, and a suspended one's fork
/// takes the volume under the usual claims.
#[tokio::test]
async fn a_fork_mounts_its_sources_volumes_under_the_claims() {
    let manager = manager().await;
    manager.storage.volumes.hold_for_tests("cache", 4).await;
    let workdir = std::env::temp_dir().join(format!(
        "burrow-fork-volume-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&workdir).unwrap();
    let fork = |policy: Option<common::Policy>| {
        manager.fork(
            "sbx_a",
            "sbx_child".into(),
            policy,
            "node1".into(),
            String::new(),
            SavedMemory::default(),
        )
    };

    let running = sandbox_with_volumes(
        workdir.clone(),
        vec![volume_mount("cache", "/cache")],
        common::SandboxState::Running,
    );
    manager
        .sandboxes
        .lock()
        .await
        .insert("sbx_a".into(), running);
    let refused = fork(None).await.unwrap_err();
    assert_eq!(
        refused.message(),
        "sandbox sbx_a has volume cache mounted writable, and its fork's guest has it mounted \
         too; a writable volume takes one sandbox at a time, so suspend sbx_a and fork it \
         suspended"
    );

    let suspended = sandbox_with_volumes(
        workdir.clone(),
        vec![volume_mount("cache", "/cache")],
        common::SandboxState::Suspended,
    );
    manager
        .sandboxes
        .lock()
        .await
        .insert("sbx_a".into(), suspended);
    let other = fork(Some(common::Policy {
        volumes: vec![volume_mount("other", "/other")],
        ..Default::default()
    }))
    .await
    .unwrap_err();
    assert!(
        other
            .message()
            .starts_with("sandbox sbx_a's guest has volume cache mounted writable at /cache"),
        "{}",
        other.message()
    );
    manager
        .storage
        .volumes
        .claim("sbx_other", &[volume_mount("cache", "/cache")])
        .unwrap();
    let held = fork(None).await.unwrap_err();
    assert_eq!(
        held.message(),
        "volume cache is already attached writable to sandbox sbx_other"
    );
    assert!(manager.creating.lock().await.is_empty());
    let _ = std::fs::remove_dir_all(&workdir);
}

/// The volumes a guest's state holds keep the drives they were attached
/// under, after the root disk and the data disks, whether they arrived at
/// boot or by hotplug, under either hypervisor; a mount a restore adds
/// arrives after them under an id of its own.
#[tokio::test]
async fn a_restore_describes_the_volume_drives_its_state_holds() {
    let manager = manager().await;
    let lease = AddressPool::default().warm_lease();
    let data_disks = [crate::datadisk::DataDisk {
        serial: "db".into(),
        bytes: 1 << 30,
    }];
    let saved = [
        volume_mount("cache", "/cache"),
        common::VolumeMount {
            path: "/scratch".into(),
            is_tmpfs: true,
            ..Default::default()
        },
        common::VolumeMount {
            is_read_only: true,
            ..volume_mount("dataset", "/data")
        },
    ];
    let restored = crate::volume::restored_mounts(
        "snapshot snap_vol",
        &saved,
        vec![
            volume_mount("cache", "/cache"),
            common::VolumeMount {
                is_read_only: true,
                ..volume_mount("dataset", "/data")
            },
            volume_mount("more", "/more"),
        ],
    )
    .unwrap();
    for hypervisor in [Hypervisor::Firecracker, Hypervisor::CloudHypervisor] {
        let spec_of = |volumes: &[common::VolumeMount]| {
            crate::spec::sandbox(
                &manager.config,
                &crate::spec::Guest {
                    id: "sbx_a",
                    workdir: Path::new("/nonexistent"),
                    hypervisor,
                    guest_os: burrow_vmm::Guest::LINUX_DISK,
                    root: crate::spec::Root {
                        partuuid: "f0a5ad09-8f2d-4c9b-9f5b-0d7a5e6b1c2d",
                        fstype: "ext4",
                        is_agent_delivered: true,
                        data_disks: &data_disks,
                    },
                    lease: &lease,
                    tap: "tap0",
                },
                &crate::spec::Sandbox {
                    resources: &Default::default(),
                    volumes,
                    systemd: None,
                    is_console_verbose: false,
                    is_tpm: false,
                    display: None,
                    bandwidth: Default::default(),
                    disk_io: Default::default(),
                },
            )
        };
        let drives = |spec: &MachineSpec| -> Vec<(String, String, bool)> {
            spec.devices
                .drives
                .iter()
                .map(|drive| (drive.id.clone(), drive.path.clone(), drive.is_read_only))
                .collect()
        };
        let booted = spec_of(&saved);
        let mut hotplugged = spec_of(&[]);
        storage::describe_volumes(&mut hotplugged, &saved, burrow_vmm::Guest::LINUX_DISK);
        assert_eq!(drives(&hotplugged), drives(&booted), "{hypervisor}");
        assert_eq!(
            drives(&booted),
            [
                ("rootfs".into(), crate::rootdisk::ROOT_DISK.into(), false),
                ("db".into(), "data1.disk".into(), false),
                ("volume0".into(), volume_image(0), false),
                ("volume1".into(), volume_image(1), true),
            ],
            "{hypervisor}"
        );
        let restore = spec_of(&restored);
        assert_eq!(drives(&restore)[..4], drives(&booted)[..], "{hypervisor}");
        let added: Vec<String> = crate::volume::block_mounts(&restored)
            .skip(2)
            .map(|(index, mount)| {
                crate::volume::drive(index, mount, burrow_vmm::Guest::LINUX_DISK).id
            })
            .collect();
        assert_eq!(added, ["volume2"], "{hypervisor}");
        assert_eq!(drives(&restore)[4].0, "volume2", "{hypervisor}");
    }
    let told = crate::volume::agent_mounts(&restored, burrow_vmm::Guest::LINUX_DISK, 1);
    let devices: Vec<&str> = told.iter().map(|mount| mount.device.as_str()).collect();
    assert_eq!(devices, ["/dev/vdc", "/dev/vdd", "/dev/vde"]);
}
