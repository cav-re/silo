use burrow_proto::api::v1 as api;
use burrow_proto::common::v1 as common;
use clap::Args as ClapArgs;

use crate::client::Client;
use crate::cmd::sandbox::{kit_spec, state_name};

#[derive(ClapArgs)]
pub struct StopArgs {
    #[arg(required = true)]
    ids: Vec<String>,
}

#[derive(ClapArgs)]
pub struct StartArgs {
    id: String,
}

#[derive(ClapArgs)]
pub struct ShutdownArgs {
    #[arg(required = true)]
    ids: Vec<String>,
}

#[derive(ClapArgs)]
pub struct BootArgs {
    id: String,
    /// Boot the kernel it last ran.
    #[arg(long = "keep-kernel", conflicts_with_all = ["kernel", "is_build_kernel"])]
    is_kernel_kept: bool,
    /// Boot this kernel of its node's instead (`burrow nodes kernels`),
    /// keeping its disks. Every later boot runs it too, until another
    /// `--kernel` or `--build-kernel`.
    #[arg(long, conflicts_with = "is_build_kernel")]
    kernel: Option<String>,
    /// Boot its template's current kernel, and have later boots run it
    /// again in place of the kernel `--kernel` chose.
    #[arg(long = "build-kernel")]
    is_build_kernel: bool,
}

#[derive(ClapArgs)]
pub struct RecreateArgs {
    id: String,
    /// Template for the new disk; omitted keeps the current one.
    #[arg(long)]
    template: Option<String>,
    /// Copy this absolute path, a directory or a file, from the old root
    /// disk to the new one, with its owners, modes, times, links and
    /// extended attributes. Repeatable. Linux guests only.
    #[arg(long = "keep", value_name = "PATH")]
    keep: Vec<String>,
    /// Kit arg values replacing the recorded ones by name.
    #[arg(long = "arg")]
    kit_args: Vec<String>,
    /// Environment overrides replacing the recorded ones by name.
    #[arg(long = "kit-env")]
    kit_env: Vec<String>,
    /// Capability types to decline, replacing the recorded list. Passing
    /// none clears it.
    #[arg(long = "reject-capability")]
    reject_capabilities: Vec<String>,
}

#[derive(ClapArgs)]
pub struct RemoveArgs {
    #[arg(required = true)]
    ids: Vec<String>,
}

pub async fn stop(mut client: Client, StopArgs { ids }: StopArgs) -> anyhow::Result<()> {
    transition_each(&mut client, ids, Transition::Pause).await;
    Ok(())
}

pub async fn start(mut client: Client, StartArgs { id }: StartArgs) -> anyhow::Result<()> {
    transition_timed(&mut client, id, Transition::Resume).await?;
    Ok(())
}

pub async fn shutdown(
    mut client: Client,
    ShutdownArgs { ids }: ShutdownArgs,
) -> anyhow::Result<()> {
    transition_each(&mut client, ids, Transition::Stop).await;
    Ok(())
}

pub async fn boot(
    mut client: Client,
    BootArgs {
        id,
        is_kernel_kept,
        kernel,
        is_build_kernel,
    }: BootArgs,
) -> anyhow::Result<()> {
    let start = Transition::Start {
        is_kernel_kept,
        kernel: kernel.unwrap_or_default(),
        is_build_kernel,
    };
    transition_timed(&mut client, id, start).await?;
    Ok(())
}

pub async fn recreate(
    mut client: Client,
    RecreateArgs {
        id,
        template,
        keep,
        kit_args,
        kit_env,
        reject_capabilities,
    }: RecreateArgs,
) -> anyhow::Result<()> {
    // Always sent: a recreation's reject list replaces the recorded
    // one, and an empty flag set is how it is cleared.
    let kit = kit_spec(&kit_args, &kit_env, reject_capabilities)?;
    let sandbox = client
        .recreate_sandbox(api::RecreateSandboxRequest {
            sandbox_id: id,
            kit: Some(kit),
            template: template.unwrap_or_default(),
            keep,
        })
        .await?
        .into_inner();
    println!("{} {}", sandbox.id, state_name(sandbox.state));
    Ok(())
}

pub async fn remove(mut client: Client, RemoveArgs { ids }: RemoveArgs) -> anyhow::Result<()> {
    let mut failed = false;
    for id in ids {
        match client
            .delete_sandbox(api::SandboxRef {
                sandbox_id: id.clone(),
            })
            .await
        {
            Ok(_) => println!("deleted {id}"),
            Err(err) => {
                eprintln!("{id}: {}", err.message());
                failed = true;
            }
        }
    }
    if failed {
        std::process::exit(1);
    }
    Ok(())
}

/// The lifecycle moves `stop`, `start`, `shutdown` and `boot` make.
#[derive(Clone)]
enum Transition {
    Pause,
    Resume,
    Stop,
    Start {
        is_kernel_kept: bool,
        kernel: String,
        is_build_kernel: bool,
    },
}

impl Transition {
    async fn call(
        &self,
        client: &mut Client,
        id: String,
    ) -> Result<common::Sandbox, tonic::Status> {
        let resp = match self {
            Transition::Pause => {
                client
                    .pause_sandbox(api::SandboxRef { sandbox_id: id })
                    .await
            }
            Transition::Resume => {
                client
                    .resume_sandbox(api::SandboxRef { sandbox_id: id })
                    .await
            }
            Transition::Stop => {
                client
                    .stop_sandbox(api::SandboxRef { sandbox_id: id })
                    .await
            }
            Transition::Start {
                is_kernel_kept,
                kernel,
                is_build_kernel,
            } => {
                client
                    .start_sandbox(api::StartSandboxRequest {
                        sandbox_id: id,
                        is_kernel_kept: *is_kernel_kept,
                        kernel: kernel.clone(),
                        is_build_kernel: *is_build_kernel,
                    })
                    .await
            }
        }?;
        Ok(resp.into_inner())
    }
}

/// Moves every sandbox in `ids`, reporting each failure and exiting 1 if any.
async fn transition_each(client: &mut Client, ids: Vec<String>, to: Transition) {
    let mut failed = false;
    for id in ids {
        match to.call(client, id.clone()).await {
            Ok(sandbox) => println!("{} {}", sandbox.id, state_name(sandbox.state)),
            Err(err) => {
                eprintln!("{id}: {}", err.message());
                failed = true;
            }
        }
    }
    if failed {
        std::process::exit(1);
    }
}

async fn transition_timed(client: &mut Client, id: String, to: Transition) -> anyhow::Result<()> {
    let started = std::time::Instant::now();
    let sandbox = to.call(client, id).await?;
    println!(
        "{} {} in {}ms",
        sandbox.id,
        state_name(sandbox.state),
        started.elapsed().as_millis()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::Command;
    use crate::tests::parse;

    #[test]
    fn start_is_resume_under_a_docker_name() {
        for spelling in ["start", "resume"] {
            assert!(matches!(
                parse(&["burrow", spelling, "sbx_1"]).command,
                Command::Start { .. }
            ));
        }
    }
}
