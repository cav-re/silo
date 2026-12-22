use burrow_proto::api::v1 as api;
use burrow_proto::common::v1 as common;
use clap::Args as ClapArgs;

use crate::client::Client;
use crate::cmd::sandbox::kit_spec;

#[derive(ClapArgs)]
pub struct SuspendArgs {
    #[arg(required = true)]
    ids: Vec<String>,
}

#[derive(ClapArgs)]
pub struct ResumeArgs {
    id: String,
}

#[derive(ClapArgs)]
pub struct StopArgs {
    #[arg(required = true)]
    ids: Vec<String>,
}

#[derive(ClapArgs)]
pub struct StartArgs {
    id: String,
    /// Boot the kernel it last ran.
    #[arg(long = "keep-kernel", conflicts_with_all = ["kernel", "is_build_kernel"])]
    is_kernel_kept: bool,
    /// Boot this kernel of its node's instead (`burrow nodes kernels`),
    /// keeping its disks. Every later start runs it too, until another
    /// `--kernel` or `--build-kernel`.
    #[arg(long, conflicts_with = "is_build_kernel")]
    kernel: Option<String>,
    /// Boot its template's current kernel, and have later starts run it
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
pub struct DeleteArgs {
    #[arg(required = true)]
    ids: Vec<String>,
}

pub async fn suspend(mut client: Client, SuspendArgs { ids }: SuspendArgs) -> anyhow::Result<()> {
    transition_each(&mut client, ids, Transition::Suspend).await;
    Ok(())
}

pub async fn resume(mut client: Client, ResumeArgs { id }: ResumeArgs) -> anyhow::Result<()> {
    transition_timed(&mut client, id, Transition::Resume).await?;
    Ok(())
}

pub async fn stop(mut client: Client, StopArgs { ids }: StopArgs) -> anyhow::Result<()> {
    transition_each(&mut client, ids, Transition::Stop).await;
    Ok(())
}

pub async fn start(
    mut client: Client,
    StartArgs {
        id,
        is_kernel_kept,
        kernel,
        is_build_kernel,
    }: StartArgs,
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
    println!("{} {}", sandbox.id, sandbox.state().label());
    Ok(())
}

pub async fn delete(mut client: Client, DeleteArgs { ids }: DeleteArgs) -> anyhow::Result<()> {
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

/// The lifecycle moves `suspend`, `resume`, `stop` and `start` make.
#[derive(Clone)]
enum Transition {
    Suspend,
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
            Transition::Suspend => {
                client
                    .suspend_sandbox(api::SandboxRef { sandbox_id: id })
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
            Ok(sandbox) => println!("{} {}", sandbox.id, sandbox.state().label()),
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
        sandbox.state().label(),
        started.elapsed().as_millis()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::Command;
    use crate::tests::parse;

    /// One verb per transition, and none of the old spellings parse.
    #[test]
    fn each_transition_has_one_verb() {
        assert!(matches!(
            parse(&["burrow", "suspend", "sbx_1"]).command,
            Command::Suspend(_)
        ));
        assert!(matches!(
            parse(&["burrow", "resume", "sbx_1"]).command,
            Command::Resume(_)
        ));
        assert!(matches!(
            parse(&["burrow", "stop", "sbx_1"]).command,
            Command::Stop(_)
        ));
        assert!(matches!(
            parse(&["burrow", "start", "sbx_1"]).command,
            Command::Start(_)
        ));
        for spelling in ["delete", "rm"] {
            assert!(matches!(
                parse(&["burrow", spelling, "sbx_1"]).command,
                Command::Delete(_)
            ));
        }
        for gone in ["pause", "shutdown", "boot", "remove", "commit"] {
            assert!(
                <crate::Args as clap::Parser>::try_parse_from(["burrow", gone, "sbx_1"]).is_err(),
                "{gone} still parses"
            );
        }
    }
}
