//! Browser Autofill Native Messaging Host (Chrome / Edge / Firefox stdio protocol).

use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use clap::Subcommand;
use serde::{Deserialize, Serialize};
use vault_crypto::{PasswordGenOptions, generate_password, generate_totp_now};
use vault_store::{SecretEntry, Vault};
use zeroize::Zeroizing;

use crate::autofill_reg::{
    BrowserTarget, check_registration_status, register_native_host, unregister_native_host,
};

const MAX_NATIVE_MESSAGE_BYTES: usize = 1024 * 1024;
const HOST_IDLE_LOCK_SECS: u64 = 15 * 60;

#[derive(Debug, Subcommand)]
pub enum AutofillAction {
    /// Run the browser Native Messaging Host over stdin/stdout (invoked by Chrome/Edge/Firefox)
    Host {
        #[arg(long, env = "VAULT_DIR")]
        vault_dir: Option<PathBuf>,
    },
    /// Register the Native Messaging Host manifest for desktop browsers
    Register {
        /// Target browser: chrome, chromium, edge, firefox, or all
        #[arg(long, default_value = "all")]
        browser: String,
        /// Optional browser extension ID (Chrome 32-char ID or Firefox Gecko ID)
        #[arg(long)]
        extension_id: Option<String>,
    },
    /// Unregister the Native Messaging Host manifest
    Unregister {
        #[arg(long, default_value = "all")]
        browser: String,
    },
    /// Show current browser autofill registration status
    Status,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum HostRequest {
    Ping,
    Status,
    Unlock {
        vault_dir: Option<String>,
        password: String,
    },
    Lock,
    Match {
        origin: String,
    },
    Save {
        title: String,
        username: String,
        password: String,
        origin: String,
    },
    GeneratePassword {
        length: Option<usize>,
        symbols: Option<bool>,
    },
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AutofillMatchItem {
    pub id: String,
    pub title: String,
    pub username: String,
    pub password: String,
    pub totp_code: Option<String>,
    pub totp_remaining: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct HostResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unlocked: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub items: Option<Vec<AutofillMatchItem>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub saved_id: Option<String>,
}

impl HostResponse {
    fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(msg.into()),
            unlocked: None,
            items: None,
            password: None,
            saved_id: None,
        }
    }
}

pub struct HostSession {
    default_vault_dir: Option<PathBuf>,
    vault: Option<Vault>,
    last_activity: Instant,
}

impl HostSession {
    pub fn new(default_vault_dir: Option<PathBuf>) -> Self {
        Self {
            default_vault_dir,
            vault: None,
            last_activity: Instant::now(),
        }
    }

    pub fn handle(&mut self, req: HostRequest) -> HostResponse {
        if self.vault.is_some()
            && self.last_activity.elapsed() >= Duration::from_secs(HOST_IDLE_LOCK_SECS)
        {
            self.vault = None;
        }
        self.last_activity = Instant::now();
        match req {
            HostRequest::Ping | HostRequest::Status => HostResponse {
                ok: true,
                error: None,
                unlocked: Some(self.vault.is_some()),
                items: None,
                password: None,
                saved_id: None,
            },
            HostRequest::Unlock {
                vault_dir,
                password,
            } => {
                let pw = Zeroizing::new(password);
                self.handle_unlock(vault_dir, &pw)
            }
            HostRequest::Lock => {
                self.vault = None;
                HostResponse {
                    ok: true,
                    error: None,
                    unlocked: Some(false),
                    items: None,
                    password: None,
                    saved_id: None,
                }
            }
            HostRequest::Match { origin } => self.handle_match(&origin),
            HostRequest::Save {
                title,
                username,
                password,
                origin,
            } => self.handle_save(title, username, password, origin),
            HostRequest::GeneratePassword { length, symbols } => {
                let pw = generate_password(&PasswordGenOptions {
                    length: length.unwrap_or(20).clamp(8, 128),
                    symbols: symbols.unwrap_or(true),
                    ..Default::default()
                });
                HostResponse {
                    ok: true,
                    error: None,
                    unlocked: Some(self.vault.is_some()),
                    items: None,
                    password: Some(pw),
                    saved_id: None,
                }
            }
        }
    }

    fn handle_unlock(&mut self, dir: Option<String>, password: &str) -> HostResponse {
        let requested = dir.filter(|s| !s.trim().is_empty()).map(PathBuf::from);
        let path = match (&self.default_vault_dir, requested) {
            (Some(def), Some(req)) => {
                let def_canon = def.canonicalize().unwrap_or_else(|_| def.clone());
                let req_canon = req.canonicalize().unwrap_or_else(|_| req.clone());
                if def_canon != req_canon {
                    return HostResponse::err("vault_dir override is not permitted");
                }
                def.clone()
            }
            (Some(def), None) => def.clone(),
            (None, Some(req)) => req,
            (None, None) => return HostResponse::err("vault_dir is required to unlock"),
        };
        match Vault::open_with_password(&path, password.as_bytes()) {
            Ok(v) => {
                self.vault = Some(v);
                self.last_activity = Instant::now();
                HostResponse {
                    ok: true,
                    error: None,
                    unlocked: Some(true),
                    items: None,
                    password: None,
                    saved_id: None,
                }
            }
            Err(e) => HostResponse::err(e.to_string()),
        }
    }

    fn handle_match(&self, origin: &str) -> HostResponse {
        let Some(vault) = self.vault.as_ref() else {
            return HostResponse::err("vault is locked");
        };
        if !is_safe_autofill_origin(origin) {
            return HostResponse::err("autofill requires https:// or loopback http:// origin");
        }
        match vault.find_secrets_for_origin(origin) {
            Ok(entries) => {
                let items = entries
                    .into_iter()
                    .map(|e| {
                        let (totp_code, totp_remaining) = e
                            .totp
                            .as_ref()
                            .and_then(|o| generate_totp_now(o).ok())
                            .map(|c| (Some(c.code), Some(c.remaining_secs)))
                            .unwrap_or((None, None));
                        AutofillMatchItem {
                            id: e.id().to_string(),
                            title: e.title,
                            username: e.username,
                            password: e.password,
                            totp_code,
                            totp_remaining,
                        }
                    })
                    .collect();
                HostResponse {
                    ok: true,
                    error: None,
                    unlocked: Some(true),
                    items: Some(items),
                    password: None,
                    saved_id: None,
                }
            }
            Err(e) => HostResponse::err(e.to_string()),
        }
    }

    fn handle_save(
        &self,
        title: String,
        username: String,
        password: String,
        origin: String,
    ) -> HostResponse {
        let Some(vault) = self.vault.as_ref() else {
            return HostResponse::err("vault is locked");
        };
        let mut entry = SecretEntry::new_login(title, username, password);
        if !origin.trim().is_empty() {
            entry.urls.push(origin.trim().to_string());
        }
        match vault.upsert_secret(entry) {
            Ok(saved) => HostResponse {
                ok: true,
                error: None,
                unlocked: Some(true),
                items: None,
                password: None,
                saved_id: Some(saved.id().to_string()),
            },
            Err(e) => HostResponse::err(e.to_string()),
        }
    }
}

pub fn read_native_frame<R: Read>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_NATIVE_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid native message frame length: {len}"),
        ));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    Ok(Some(payload))
}

pub fn write_native_frame<W: Write>(writer: &mut W, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_NATIVE_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "native messaging response exceeds 1 MiB limit",
        ));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too large"))?;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(payload)?;
    writer.flush()
}

fn is_safe_autofill_origin(origin: &str) -> bool {
    let lower = origin.trim().to_ascii_lowercase();
    lower.starts_with("https://")
        || lower.starts_with("http://localhost:")
        || lower.starts_with("http://localhost/")
        || lower == "http://localhost"
        || lower.starts_with("http://127.0.0.1:")
        || lower.starts_with("http://127.0.0.1/")
        || lower == "http://127.0.0.1"
        || lower.starts_with("http://[::1]:")
        || lower.starts_with("http://[::1]/")
        || lower == "http://[::1]"
}

pub fn run_autofill(action: AutofillAction) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        AutofillAction::Host { vault_dir } => run_stdio_host(vault_dir),
        AutofillAction::Register {
            browser,
            extension_id,
        } => {
            let target = BrowserTarget::parse(&browser)?;
            let exe = std::env::current_exe()?;
            let written = register_native_host(target, &exe, extension_id.as_deref())?;
            for (b, path) in written {
                println!("Registered {} -> {}", b.label(), path.display());
            }
            Ok(())
        }
        AutofillAction::Unregister { browser } => {
            let target = BrowserTarget::parse(&browser)?;
            let removed = unregister_native_host(target)?;
            for (b, existed) in removed {
                let state = if existed { "removed" } else { "not registered" };
                println!("{}: {state}", b.label());
            }
            Ok(())
        }
        AutofillAction::Status => {
            for (b, path, exists) in check_registration_status() {
                let state = if exists {
                    "REGISTERED"
                } else {
                    "not registered"
                };
                println!("{:<16} {:<15} {}", b.label(), state, path.display());
            }
            Ok(())
        }
    }
}

fn run_stdio_host(vault_dir: Option<PathBuf>) -> Result<(), Box<dyn std::error::Error>> {
    let mut session = HostSession::new(vault_dir);
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();

    while let Some(frame) = read_native_frame(&mut reader)? {
        let resp = match serde_json::from_slice::<HostRequest>(&frame) {
            Ok(req) => session.handle(req),
            Err(e) => HostResponse::err(format!("malformed request: {e}")),
        };
        let bytes = serde_json::to_vec(&resp)?;
        write_native_frame(&mut writer, &bytes)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use tempfile::tempdir;
    use vault_crypto::Argon2Params;

    use super::*;

    #[test]
    fn native_messaging_frame_and_session_roundtrip() {
        let mut wire = Vec::new();
        write_native_frame(&mut wire, br#"{"op":"ping"}"#).unwrap();
        let decoded = read_native_frame(&mut Cursor::new(&wire)).unwrap().unwrap();
        assert_eq!(decoded, br#"{"op":"ping"}"#);

        let dir = tempdir().unwrap();
        let (vault, _) =
            Vault::init(dir.path(), b"host-pw", Argon2Params::fast_for_tests()).unwrap();
        let mut entry = SecretEntry::new_login("GitHub", "alice", "s3cr3t!");
        entry.urls.push("https://github.com".into());
        vault.upsert_secret(entry).unwrap();
        drop(vault);

        let mut session = HostSession::new(Some(dir.path().to_path_buf()));
        assert!(
            !session
                .handle(HostRequest::Match {
                    origin: "https://github.com".into()
                })
                .ok
        );

        let unlocked = session.handle(HostRequest::Unlock {
            vault_dir: None,
            password: "host-pw".into(),
        });
        assert!(unlocked.ok && unlocked.unlocked == Some(true));

        let matched = session.handle(HostRequest::Match {
            origin: "https://github.com/login".into(),
        });
        assert!(matched.ok);
        let items = matched.items.unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].username, "alice");
        assert_eq!(items[0].password, "s3cr3t!");

        let locked = session.handle(HostRequest::Lock);
        assert!(locked.ok && locked.unlocked == Some(false));
    }
}
