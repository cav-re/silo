use burrow_proto::api::v1 as api;
use clap::{Args as ClapArgs, Subcommand};

use crate::client::Client;
use crate::safe;

#[derive(ClapArgs)]
pub struct PasswdArgs {
    id: String,
    #[arg(long)]
    user: Option<String>,
    /// Read the password from stdin instead of generating one.
    #[arg(long = "stdin")]
    is_stdin: bool,
    /// Create the account when it does not exist.
    #[arg(long = "create")]
    is_created_if_missing: bool,
}

pub async fn passwd(
    mut client: Client,
    PasswdArgs {
        id,
        user,
        is_stdin,
        is_created_if_missing,
    }: PasswdArgs,
) -> anyhow::Result<()> {
    let password = match is_stdin {
        true => {
            let mut buf = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf)?;
            let password = buf.trim_end_matches(['\r', '\n']).to_string();
            anyhow::ensure!(!password.is_empty(), "no password on stdin");
            password
        }
        false => String::new(),
    };
    let resp = client
        .set_password(api::SetPasswordRequest {
            sandbox_id: id,
            user: user.unwrap_or_default(),
            password,
            is_created_if_missing,
        })
        .await?
        .into_inner();
    let created = if resp.is_created { " (created)" } else { "" };
    match resp.password.as_str() {
        "" => println!("set the password of {}{created}", safe::out(&resp.username)),
        password => {
            eprintln!(
                "password of {}{created}, shown once:",
                safe::err(&resp.username)
            );
            println!("{password}");
        }
    }
    Ok(())
}

pub async fn user(mut client: Client, command: UserCommand) -> anyhow::Result<()> {
    match command {
        UserCommand::Create { id, name } => {
            let resp = client
                .create_user(api::CreateUserRequest {
                    sandbox_id: id,
                    name,
                })
                .await?
                .into_inner();
            println!(
                "{} uid={} gid={} home={}",
                safe::out(&resp.username),
                resp.uid,
                resp.gid,
                safe::out(&resp.home)
            );
        }
        UserCommand::Delete {
            id,
            name,
            is_home_removed,
        } => {
            let resp = client
                .delete_user(api::DeleteUserRequest {
                    sandbox_id: id,
                    name: name.clone(),
                    is_home_removed,
                })
                .await?
                .into_inner();
            match (resp.home.as_str(), resp.is_home_removed) {
                ("", _) => println!("deleted {name}"),
                (home, true) => println!("deleted {name}, removed {}", safe::out(home)),
                (home, false) => println!("deleted {name}, kept {}", safe::out(home)),
            }
        }
    }
    Ok(())
}

pub async fn group(mut client: Client, command: GroupCommand) -> anyhow::Result<()> {
    match command {
        GroupCommand::Create { id, name } => {
            let resp = client
                .create_group(api::CreateGroupRequest {
                    sandbox_id: id,
                    name,
                })
                .await?
                .into_inner();
            println!(
                "{} gid={} dir={}",
                safe::out(&resp.groupname),
                resp.gid,
                safe::out(&resp.shared_dir)
            );
        }
        GroupCommand::Add { id, user, group } => {
            client
                .add_user_to_group(api::GroupMembershipRequest {
                    sandbox_id: id,
                    user: user.clone(),
                    group: group.clone(),
                })
                .await?;
            println!("{user} joined {group}");
        }
        GroupCommand::Remove { id, user, group } => {
            client
                .remove_user_from_group(api::GroupMembershipRequest {
                    sandbox_id: id,
                    user: user.clone(),
                    group: group.clone(),
                })
                .await?;
            println!("{user} left {group}");
        }
        GroupCommand::Delete {
            id,
            name,
            is_shared_dir_removed,
        } => {
            let resp = client
                .delete_group(api::DeleteGroupRequest {
                    sandbox_id: id,
                    name: name.clone(),
                    is_shared_dir_removed,
                })
                .await?
                .into_inner();
            match (resp.shared_dir.as_str(), resp.is_shared_dir_removed) {
                ("", _) => println!("deleted {name}"),
                (dir, true) => println!("deleted {name}, removed {}", safe::out(dir)),
                (dir, false) => println!("deleted {name}, kept {}", safe::out(dir)),
            }
        }
    }
    Ok(())
}

#[derive(Subcommand)]
pub enum UserCommand {
    /// Create a user with a private home directory.
    Create { id: String, name: String },
    /// Delete a user that `user create` could have made. The home is kept,
    /// handed to root, unless --remove-home.
    Delete {
        id: String,
        name: String,
        #[arg(long = "remove-home")]
        is_home_removed: bool,
    },
}

#[derive(Subcommand)]
pub enum GroupCommand {
    /// Create a group with a shared directory.
    Create { id: String, name: String },
    /// Add a user to a group.
    Add {
        id: String,
        user: String,
        group: String,
    },
    /// Remove a user from a group.
    Remove {
        id: String,
        user: String,
        group: String,
    },
    /// Delete a group that `group create` could have made. Its shared
    /// directory is kept, handed to root, unless --remove-shared-dir.
    Delete {
        id: String,
        name: String,
        #[arg(long = "remove-shared-dir")]
        is_shared_dir_removed: bool,
    },
}
