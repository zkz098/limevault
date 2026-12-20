//! Portable JSON (native & Bitwarden-compatible) and CSV (Chrome/Bitwarden/1Password/KeePass)
//! import & export for encrypted passwords and MFA tokens.

use serde::{Deserialize, Serialize};
use vault_crypto::{OtpConfig, build_otpauth_uri};

use crate::{
    error::StoreError,
    secrets::{SecretEntry, SecretKind},
    vault::Vault,
};

#[derive(Debug, Serialize, Deserialize)]
struct PortableExportEnvelope {
    format: String,
    version: u32,
    items: Vec<PortableSecretItem>,
}

#[derive(Debug, Serialize, Deserialize)]
struct PortableSecretItem {
    #[serde(default)]
    kind: String,
    #[serde(alias = "name")]
    title: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    urls: Vec<String>,
    #[serde(default)]
    totp: Option<String>,
    #[serde(default)]
    recovery_codes: Vec<String>,
    #[serde(default)]
    notes: String,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    favorite: bool,
    /// Optional Bitwarden-style nested `login` object for seamless Bitwarden JSON import.
    #[serde(default, skip_serializing)]
    login: Option<BitwardenLogin>,
}

#[derive(Debug, Deserialize)]
struct BitwardenLogin {
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    totp: Option<String>,
    #[serde(default)]
    uris: Vec<BitwardenUri>,
}

#[derive(Debug, Deserialize)]
struct BitwardenUri {
    #[serde(default)]
    uri: Option<String>,
}

impl Vault {
    /// Export all active secrets to a portable JSON document (with `otpauth://` URIs).
    pub fn export_secrets_json(&self) -> Result<String, StoreError> {
        let entries = self.list_secrets(false)?;
        let items = entries
            .into_iter()
            .map(|e| PortableSecretItem {
                kind: e.kind.as_str().to_string(),
                title: e.title,
                username: e.username,
                password: e.password,
                urls: e.urls,
                totp: e.totp.as_ref().map(build_otpauth_uri),
                recovery_codes: e.recovery_codes,
                notes: e.notes,
                tags: e.tags,
                favorite: e.favorite,
                login: None,
            })
            .collect();
        let envelope = PortableExportEnvelope {
            format: "private-vault-secrets".into(),
            version: 1,
            items,
        };
        serde_json::to_string_pretty(&envelope)
            .map_err(|e| StoreError::Serialization(e.to_string()))
    }

    /// Import secrets from native JSON or Bitwarden JSON export. Returns count imported.
    pub fn import_secrets_json(&self, raw_json: &str) -> Result<usize, StoreError> {
        let val: serde_json::Value = serde_json::from_str(raw_json)
            .map_err(|e| StoreError::InvalidArgument(format!("invalid JSON: {e}")))?;
        let items_val = val.get("items").cloned().unwrap_or_else(|| val.clone());
        let items: Vec<PortableSecretItem> = serde_json::from_value(items_val).map_err(|e| {
            StoreError::InvalidArgument(format!("invalid secrets JSON schema: {e}"))
        })?;

        let mut imported = 0usize;
        for item in items {
            let entry = portable_item_to_entry(item);
            if entry.title.trim().is_empty() {
                continue;
            }
            self.upsert_secret(entry)?;
            imported += 1;
        }
        Ok(imported)
    }

    /// Export all active secrets to standard CSV (`name,url,username,password,totp,notes,tags`).
    pub fn export_secrets_csv(&self) -> Result<String, StoreError> {
        let entries = self.list_secrets(false)?;
        let mut out = String::from("name,url,username,password,totp,notes,tags\n");
        for e in entries {
            let url = e.urls.first().map(String::as_str).unwrap_or("");
            let totp = e.totp.as_ref().map(build_otpauth_uri).unwrap_or_default();
            let tags = e.tags.join(";");
            let cols = [
                csv_escape(&e.title),
                csv_escape(url),
                csv_escape(&e.username),
                csv_escape(&e.password),
                csv_escape(&totp),
                csv_escape(&e.notes),
                csv_escape(&tags),
            ];
            out.push_str(&cols.join(","));
            out.push('\n');
        }
        Ok(out)
    }

    /// Import secrets from CSV (supports Bitwarden, Chrome, 1Password, KeePass, and native headers).
    pub fn import_secrets_csv(&self, raw_csv: &str) -> Result<usize, StoreError> {
        let rows = parse_csv_rows(raw_csv);
        let Some(header) = rows.first() else {
            return Ok(0);
        };
        let cols = CsvHeaderMap::from_header(header);
        let mut imported = 0usize;
        for row in rows.iter().skip(1) {
            let Some(entry) = cols.row_to_entry(row) else {
                continue;
            };
            self.upsert_secret(entry)?;
            imported += 1;
        }
        Ok(imported)
    }
}

fn portable_item_to_entry(item: PortableSecretItem) -> SecretEntry {
    let mut username = item.username;
    let mut password = item.password;
    let mut urls = item.urls;
    let mut totp_str = item.totp;
    if let Some(bw) = item.login {
        if username.is_empty() {
            username = bw.username.unwrap_or_default();
        }
        if password.is_empty() {
            password = bw.password.unwrap_or_default();
        }
        if totp_str.is_none() {
            totp_str = bw.totp;
        }
        if urls.is_empty() {
            urls = bw.uris.into_iter().filter_map(|u| u.uri).collect();
        }
    }
    let mut entry = SecretEntry::new_login(item.title, username, password);
    entry.kind = if item.kind.is_empty() {
        SecretKind::Login
    } else {
        SecretKind::parse(&item.kind)
    };
    entry.urls = urls;
    entry.notes = item.notes;
    entry.tags = item.tags;
    entry.recovery_codes = item.recovery_codes;
    entry.favorite = item.favorite;
    if let Some(raw) = totp_str.filter(|s| !s.trim().is_empty())
        && let Ok(otp) = OtpConfig::from_uri_or_secret(&raw, &entry.title, &entry.username)
    {
        entry.totp = Some(otp);
    }
    entry
}

struct CsvHeaderMap {
    title: Option<usize>,
    url: Option<usize>,
    username: Option<usize>,
    password: Option<usize>,
    totp: Option<usize>,
    notes: Option<usize>,
    tags: Option<usize>,
}

impl CsvHeaderMap {
    fn from_header(header: &[String]) -> Self {
        let mut map = Self {
            title: None,
            url: None,
            username: None,
            password: None,
            totp: None,
            notes: None,
            tags: None,
        };
        for (idx, col) in header.iter().enumerate() {
            match col
                .trim()
                .trim_start_matches('\u{feff}')
                .to_ascii_lowercase()
                .as_str()
            {
                "name" | "title" | "service" => map.title.get_or_insert(idx),
                "url" | "uri" | "login_uri" | "website" => map.url.get_or_insert(idx),
                "username" | "login_username" | "user" | "email" => map.username.get_or_insert(idx),
                "password" | "login_password" | "pass" => map.password.get_or_insert(idx),
                "totp" | "login_totp" | "otp" | "mfa" => map.totp.get_or_insert(idx),
                "notes" | "note" | "comments" => map.notes.get_or_insert(idx),
                "tags" | "folder" | "group" => map.tags.get_or_insert(idx),
                _ => continue,
            };
        }
        map
    }

    fn row_to_entry(&self, row: &[String]) -> Option<SecretEntry> {
        let get = |idx: Option<usize>| -> String {
            idx.and_then(|i| row.get(i))
                .map(|s| s.trim().to_string())
                .unwrap_or_default()
        };
        let url = get(self.url);
        let mut title = get(self.title);
        if title.is_empty() {
            title = url.clone();
        }
        if title.is_empty() {
            return None;
        }
        let username = get(self.username);
        let password = get(self.password);
        let totp_raw = get(self.totp);
        let notes = get(self.notes);
        let tags_raw = get(self.tags);

        let mut entry = SecretEntry::new_login(title, username, password);
        if !url.is_empty() {
            entry.urls.push(url);
        }
        if !notes.is_empty() {
            entry.notes = notes;
        }
        if !tags_raw.is_empty() {
            entry.tags = tags_raw
                .split([';', ','])
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty())
                .collect();
        }
        if !totp_raw.is_empty()
            && let Ok(otp) = OtpConfig::from_uri_or_secret(&totp_raw, &entry.title, &entry.username)
        {
            entry.totp = Some(otp);
            if entry.password.is_empty() {
                entry.kind = SecretKind::TotpOnly;
            }
        }
        Some(entry)
    }
}

fn csv_escape(field: &str) -> String {
    if field.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

fn push_csv_row(rows: &mut Vec<Vec<String>>, row: &mut Vec<String>, field: &mut String) {
    row.push(std::mem::take(field));
    if row.iter().any(|cell| !cell.trim().is_empty()) {
        rows.push(std::mem::take(row));
    } else {
        row.clear();
    }
}

fn parse_csv_rows(input: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' && chars.peek() == Some(&'"') {
                let _ = chars.next();
                field.push('"');
            } else if c == '"' {
                in_quotes = false;
            } else {
                field.push(c);
            }
            continue;
        }
        match c {
            '"' if field.is_empty() => in_quotes = true,
            ',' => row.push(std::mem::take(&mut field)),
            '\n' => push_csv_row(&mut rows, &mut row, &mut field),
            '\r' => {}
            _ => field.push(c),
        }
    }
    if !field.is_empty() || !row.is_empty() {
        push_csv_row(&mut rows, &mut row, &mut field);
    }
    rows
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;
    use vault_crypto::{Argon2Params, OtpConfig};

    use super::*;

    #[test]
    fn json_and_csv_import_export_roundtrip() {
        let dir = tempdir().unwrap();
        let (v1, _) = Vault::init(dir.path(), b"pw", Argon2Params::fast_for_tests()).unwrap();

        let mut e = SecretEntry::new_login("Example", "bob@example.com", "S3cur3,Pass\"123");
        e.urls.push("https://example.com".into());
        e.totp = Some(OtpConfig::new_totp("JBSWY3DPEHPK3PXP", "Example", "bob").unwrap());
        e.notes = "line1\nline2".into();
        e.tags = vec!["work".into(), "dev".into()];
        v1.upsert_secret(e).unwrap();

        let csv = v1.export_secrets_csv().unwrap();
        let json = v1.export_secrets_json().unwrap();

        let dir2 = tempdir().unwrap();
        let (v2, _) = Vault::init(dir2.path(), b"pw", Argon2Params::fast_for_tests()).unwrap();
        assert_eq!(v2.import_secrets_csv(&csv).unwrap(), 1);
        let imported = v2.list_secrets(false).unwrap();
        assert_eq!(imported[0].password, "S3cur3,Pass\"123");
        assert!(imported[0].totp.is_some());

        let dir3 = tempdir().unwrap();
        let (v3, _) = Vault::init(dir3.path(), b"pw", Argon2Params::fast_for_tests()).unwrap();
        assert_eq!(v3.import_secrets_json(&json).unwrap(), 1);
        assert_eq!(v3.list_secrets(false).unwrap()[0].notes, "line1\nline2");

        // Bitwarden-style JSON import
        let bw_json = r#"{"items":[{"name":"AWS","login":{"username":"root","password":"p@ss","totp":"JBSWY3DPEHPK3PXP","uris":[{"uri":"https://aws.amazon.com"}]}}]}"#;
        assert_eq!(v3.import_secrets_json(bw_json).unwrap(), 1);
        assert_eq!(v3.list_secrets(false).unwrap().len(), 2);
    }
}
