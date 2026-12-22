//! Virtual filesystem projection mapping WebDAV paths onto an unlocked `Vault`.

use std::collections::BTreeMap;

use vault_store::{AlbumRecord, FileRecord, Vault};

use crate::config::MountError;

pub const ALBUMS_ROOT: &str = "/_Albums";

#[derive(Debug, Clone)]
pub enum VfsNode {
    Directory {
        href_path: String,
        display_name: String,
        modified_unix: i64,
    },
    File {
        href_path: String,
        record: Box<FileRecord>,
    },
}

impl VfsNode {
    pub fn href_path(&self) -> &str {
        match self {
            Self::Directory { href_path, .. } | Self::File { href_path, .. } => href_path,
        }
    }

    pub fn is_dir(&self) -> bool {
        matches!(self, Self::Directory { .. })
    }
}

/// Normalize and sanitize a URL-decoded WebDAV path; rejects `..` path traversal segments.
pub fn normalize_dav_path(raw_target: &str) -> Result<String, MountError> {
    let path_only = raw_target.split('?').next().unwrap_or(raw_target);
    let stripped = if let Some(rest) = path_only.strip_prefix("http://") {
        rest.find('/').map(|idx| &rest[idx..]).unwrap_or("/")
    } else if let Some(rest) = path_only.strip_prefix("https://") {
        rest.find('/').map(|idx| &rest[idx..]).unwrap_or("/")
    } else {
        path_only
    };
    let decoded = percent_decode(stripped)?;
    let mut parts = Vec::new();
    for seg in decoded.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".."
            || seg.contains('\0')
            || seg.contains('\\')
            || seg.chars().any(char::is_control)
        {
            return Err(MountError::Config("invalid path traversal segment".into()));
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(format!("/{}", parts.join("/")))
    }
}

fn percent_decode(input: &str) -> Result<String, MountError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(MountError::Config("malformed percent-encoding".into()));
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| MountError::Config("invalid UTF-8 in URL path".into()))
}

fn hex_nibble(b: u8) -> Result<u8, MountError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(MountError::Config("invalid hex digit in URL".into())),
    }
}

/// Resolve a path and (for directories with `depth != "0"`) its direct children in one pass.
pub fn propfind_nodes(
    vault: &Vault,
    path: &str,
    depth: &str,
) -> Result<Option<Vec<VfsNode>>, MountError> {
    if path == ALBUMS_ROOT || path.starts_with(&format!("{ALBUMS_ROOT}/")) {
        return propfind_album(vault, path, depth);
    }
    propfind_regular(vault, path, depth)
}

fn propfind_album(
    vault: &Vault,
    path: &str,
    depth: &str,
) -> Result<Option<Vec<VfsNode>>, MountError> {
    let Some(node) = resolve_album_node(vault, path)? else {
        return Ok(None);
    };
    let mut nodes = vec![node.clone()];
    if node.is_dir() && depth != "0" {
        nodes.extend(list_album_children(vault, path)?);
    }
    Ok(Some(nodes))
}

fn propfind_regular(
    vault: &Vault,
    path: &str,
    depth: &str,
) -> Result<Option<Vec<VfsNode>>, MountError> {
    let include_children = depth != "0";
    if path == "/" {
        let root = VfsNode::Directory {
            href_path: "/".into(),
            display_name: "LimeVault".into(),
            modified_unix: 0,
        };
        if !include_children {
            return Ok(Some(vec![root]));
        }
        let mut nodes = vec![root];
        nodes.extend(collect_regular_children(vault.list_files()?, "/"));
        return Ok(Some(nodes));
    }

    let files = vault.list_files()?;
    let prefix = format!("{path}/");
    let mut is_dir = false;
    let mut max_ts = 0i64;
    let mut dirs: BTreeMap<String, i64> = BTreeMap::new();
    let mut direct_files = Vec::new();

    for rec in files {
        if rec.virtual_path == path {
            return Ok(Some(vec![VfsNode::File {
                href_path: path.to_string(),
                record: Box::new(rec),
            }]));
        }
        if !rec.virtual_path.starts_with(&prefix) {
            continue;
        }
        is_dir = true;
        max_ts = max_ts.max(rec.sort_timestamp());
        if include_children {
            push_direct_child(&prefix, rec, &mut dirs, &mut direct_files);
        }
    }

    if !is_dir {
        return Ok(None);
    }
    let name = path.rsplit('/').next().unwrap_or("folder").to_string();
    let mut nodes = vec![VfsNode::Directory {
        href_path: format!("{path}/"),
        display_name: name,
        modified_unix: max_ts,
    }];
    if include_children {
        append_dir_and_file_nodes(&prefix, dirs, direct_files, &mut nodes);
    }
    Ok(Some(nodes))
}

fn collect_regular_children(files: Vec<FileRecord>, dir_path: &str) -> Vec<VfsNode> {
    let mut dirs: BTreeMap<String, i64> = BTreeMap::new();
    let mut children = Vec::new();
    if dir_path == "/" {
        dirs.insert("_Albums".into(), 0);
    }
    let prefix = if dir_path == "/" {
        "/".to_string()
    } else {
        format!("{dir_path}/")
    };
    for rec in files {
        if rec.virtual_path.starts_with(&prefix) {
            push_direct_child(&prefix, rec, &mut dirs, &mut children);
        }
    }
    let mut out = Vec::with_capacity(dirs.len() + children.len());
    append_dir_and_file_nodes(&prefix, dirs, children, &mut out);
    out
}

fn push_direct_child(
    prefix: &str,
    rec: FileRecord,
    dirs: &mut BTreeMap<String, i64>,
    children: &mut Vec<VfsNode>,
) {
    let Some(rest) = rec.virtual_path.strip_prefix(prefix) else {
        return;
    };
    if let Some((dir_name, _)) = rest.split_once('/') {
        let entry = dirs.entry(dir_name.to_string()).or_insert(0);
        *entry = (*entry).max(rec.sort_timestamp());
    } else if !rest.is_empty() {
        children.push(VfsNode::File {
            href_path: rec.virtual_path.clone(),
            record: Box::new(rec),
        });
    }
}

fn append_dir_and_file_nodes(
    prefix: &str,
    dirs: BTreeMap<String, i64>,
    files: Vec<VfsNode>,
    out: &mut Vec<VfsNode>,
) {
    out.extend(dirs.into_iter().map(|(name, ts)| VfsNode::Directory {
        href_path: format!("{prefix}{name}/"),
        display_name: name,
        modified_unix: ts,
    }));
    out.extend(files);
}

pub fn resolve_node(vault: &Vault, path: &str) -> Result<Option<VfsNode>, MountError> {
    if path == "/" {
        return Ok(Some(VfsNode::Directory {
            href_path: "/".into(),
            display_name: "LimeVault".into(),
            modified_unix: 0,
        }));
    }
    if path == ALBUMS_ROOT || path.starts_with(&format!("{ALBUMS_ROOT}/")) {
        return resolve_album_node(vault, path);
    }

    let files = vault.list_files()?;
    let mut max_ts = 0i64;
    let prefix = format!("{path}/");
    let mut is_dir = false;

    for rec in &files {
        if rec.virtual_path == path {
            return Ok(Some(VfsNode::File {
                href_path: path.to_string(),
                record: Box::new(rec.clone()),
            }));
        }
        if rec.virtual_path.starts_with(&prefix) {
            is_dir = true;
            max_ts = max_ts.max(rec.sort_timestamp());
        }
    }

    if is_dir {
        let name = path.rsplit('/').next().unwrap_or("folder").to_string();
        return Ok(Some(VfsNode::Directory {
            href_path: format!("{path}/"),
            display_name: name,
            modified_unix: max_ts,
        }));
    }
    Ok(None)
}

pub fn list_children(vault: &Vault, dir_path: &str) -> Result<Vec<VfsNode>, MountError> {
    if dir_path == ALBUMS_ROOT || dir_path.starts_with(&format!("{ALBUMS_ROOT}/")) {
        return list_album_children(vault, dir_path);
    }
    Ok(collect_regular_children(vault.list_files()?, dir_path))
}

fn resolve_album_node(vault: &Vault, path: &str) -> Result<Option<VfsNode>, MountError> {
    if path == ALBUMS_ROOT {
        return Ok(Some(VfsNode::Directory {
            href_path: format!("{ALBUMS_ROOT}/"),
            display_name: "_Albums".into(),
            modified_unix: 0,
        }));
    }
    let rel = path
        .strip_prefix(&format!("{ALBUMS_ROOT}/"))
        .unwrap_or_default();
    let parts: Vec<&str> = rel.split('/').collect();
    let albums = vault.list_albums()?;
    if parts.len() == 1 {
        let target = sanitize_album_folder(parts[0]);
        if let Some((alb, _)) = find_album_by_folder(&albums, &target) {
            return Ok(Some(VfsNode::Directory {
                href_path: format!("{ALBUMS_ROOT}/{}/", sanitize_album_folder(&alb.name)),
                display_name: alb.name.clone(),
                modified_unix: alb.updated_at_unix,
            }));
        }
        return Ok(None);
    }
    if parts.len() == 2 {
        let folder = sanitize_album_folder(parts[0]);
        if let Some((alb, _)) = find_album_by_folder(&albums, &folder) {
            for id in vault.list_album_file_ids(alb.uuid())? {
                if let Some(rec) = vault.get_file(id)?
                    && rec.name == parts[1]
                {
                    return Ok(Some(VfsNode::File {
                        href_path: format!("{ALBUMS_ROOT}/{folder}/{}", rec.name),
                        record: Box::new(rec),
                    }));
                }
            }
        }
    }
    Ok(None)
}

fn list_album_children(vault: &Vault, dir_path: &str) -> Result<Vec<VfsNode>, MountError> {
    let albums = vault.list_albums()?;
    if dir_path == ALBUMS_ROOT {
        return Ok(albums
            .into_iter()
            .map(|(alb, _)| {
                let folder = sanitize_album_folder(&alb.name);
                VfsNode::Directory {
                    href_path: format!("{ALBUMS_ROOT}/{folder}/"),
                    display_name: alb.name,
                    modified_unix: alb.updated_at_unix,
                }
            })
            .collect());
    }

    let rel = dir_path
        .strip_prefix(&format!("{ALBUMS_ROOT}/"))
        .unwrap_or_default();
    if rel.contains('/') {
        return Ok(Vec::new());
    }
    let Some((alb, _)) = find_album_by_folder(&albums, &sanitize_album_folder(rel)) else {
        return Ok(Vec::new());
    };
    let ids = vault.list_album_file_ids(alb.uuid())?;
    let folder = sanitize_album_folder(&alb.name);
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        if let Some(rec) = vault.get_file(id)? {
            out.push(VfsNode::File {
                href_path: format!("{ALBUMS_ROOT}/{folder}/{}", rec.name),
                record: Box::new(rec),
            });
        }
    }
    Ok(out)
}

fn find_album_by_folder<'a>(
    albums: &'a [(AlbumRecord, u64)],
    folder: &str,
) -> Option<&'a (AlbumRecord, u64)> {
    albums
        .iter()
        .find(|(alb, _)| sanitize_album_folder(&alb.name) == folder)
}

pub fn sanitize_album_folder(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| match c {
            '/' | '\\' | ':' | '\0' => '_',
            other => other,
        })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "Album".to_string()
    } else {
        trimmed.to_string()
    }
}
