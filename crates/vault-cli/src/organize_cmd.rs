use std::path::PathBuf;

use clap::Subcommand;
use uuid::Uuid;
use vault_store::Vault;

#[derive(Debug, Subcommand)]
pub enum AlbumAction {
    /// Create a new virtual album
    Create {
        vault_dir: PathBuf,
        name: String,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// List virtual albums with item counts
    Ls {
        vault_dir: PathBuf,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Add a file UUID to a virtual album
    Add {
        vault_dir: PathBuf,
        album_id: Uuid,
        file_id: Uuid,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Delete a virtual album (keeps underlying files)
    Delete {
        vault_dir: PathBuf,
        album_id: Uuid,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Rename an album and/or update its description
    Edit {
        vault_dir: PathBuf,
        album_id: Uuid,
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Set or clear an album's cover file UUID
    Cover {
        vault_dir: PathBuf,
        album_id: Uuid,
        file_id: Option<Uuid>,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum TagAction {
    /// Attach a tag to a file UUID
    Add {
        vault_dir: PathBuf,
        file_id: Uuid,
        tag: String,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// Remove a tag from a file UUID
    Rm {
        vault_dir: PathBuf,
        file_id: Uuid,
        tag: String,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
    /// List all tags and file counts
    Ls {
        vault_dir: PathBuf,
        #[arg(long, env = "VAULT_PASSWORD")]
        password: String,
    },
}

pub fn run_album(action: AlbumAction) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        AlbumAction::Create {
            vault_dir,
            name,
            description,
            password,
        } => {
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            let alb = vault.create_album(name, description)?;
            println!("Created album '{}' (id={})", alb.name, alb.uuid());
        }
        AlbumAction::Ls {
            vault_dir,
            password,
        } => {
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            for (alb, count) in vault.list_albums()? {
                println!("  {}  {:>5} items  {}", alb.uuid(), count, alb.name);
            }
        }
        AlbumAction::Add {
            vault_dir,
            album_id,
            file_id,
            password,
        } => {
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            vault.add_file_to_album(album_id, file_id)?;
            println!("Added {file_id} to album {album_id}");
        }
        AlbumAction::Delete {
            vault_dir,
            album_id,
            password,
        } => {
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            if vault.delete_album(album_id)? {
                println!("Deleted album {album_id} (files preserved)");
            } else {
                return Err(format!("album not found: {album_id}").into());
            }
        }
        AlbumAction::Edit {
            vault_dir,
            album_id,
            name,
            description,
            password,
        } => {
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            if let Some(alb) = vault.update_album(album_id, &name, &description)? {
                println!("Updated album '{}' (desc={:?})", alb.name, alb.description);
            } else {
                return Err(format!("album not found: {album_id}").into());
            }
        }
        AlbumAction::Cover {
            vault_dir,
            album_id,
            file_id,
            password,
        } => {
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            if let Some(alb) = vault.set_album_cover(album_id, file_id)? {
                println!(
                    "Updated cover for '{}' -> {:?}",
                    alb.name,
                    alb.cover_file_id.map(Uuid::from_bytes)
                );
            } else {
                return Err(format!("album not found: {album_id}").into());
            }
        }
    }
    Ok(())
}

pub fn run_tag(action: TagAction) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        TagAction::Add {
            vault_dir,
            file_id,
            tag,
            password,
        } => {
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            let ann = vault.add_tag(file_id, &tag)?;
            println!(
                "Tags for {file_id}: {:?}",
                ann.tags.values().collect::<Vec<_>>()
            );
        }
        TagAction::Rm {
            vault_dir,
            file_id,
            tag,
            password,
        } => {
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            let ann = vault.remove_tag(file_id, &tag)?;
            println!(
                "Tags for {file_id}: {:?}",
                ann.tags.values().collect::<Vec<_>>()
            );
        }
        TagAction::Ls {
            vault_dir,
            password,
        } => {
            let vault = Vault::open_with_password(&vault_dir, password.as_bytes())?;
            for t in vault.list_tags()? {
                println!("  #{:<20} ({} files)", t.display_name, t.file_count);
            }
        }
    }
    Ok(())
}
