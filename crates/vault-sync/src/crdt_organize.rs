use std::collections::BTreeMap;

use foldhash::{HashMap, HashMapExt, HashSet, HashSetExt};
use loro::{LoroDoc, LoroMap, LoroValue};
use uuid::Uuid;
use vault_store::{AlbumRecord, FileAnnotation};

use crate::error::SyncError;

const ALBUMS_MAP: &str = "albums";
const ALBUM_MEMBERS_MAP: &str = "album_members";
const ANNOTATIONS_MAP: &str = "file_annotations";
const TRASHED_MAP: &str = "trashed_files";

/// Reconcile local albums, album memberships, per-file annotations, and trash timestamps
/// into fine-grained Loro CRDT containers so concurrent multi-device edits merge cleanly.
pub fn reconcile_organization(
    doc: &LoroDoc,
    local_albums: &[AlbumRecord],
    local_members: &[(Uuid, Uuid)],
    local_annotations: &BTreeMap<Uuid, FileAnnotation>,
    local_trashed: &BTreeMap<Uuid, i64>,
) -> Result<bool, SyncError> {
    let mut mutated = false;
    mutated |= reconcile_albums(doc, local_albums)?;
    mutated |= reconcile_album_members(doc, local_members)?;
    mutated |= reconcile_annotations(doc, local_annotations)?;
    mutated |= reconcile_trashed(doc, local_trashed)?;
    Ok(mutated)
}

fn reconcile_trashed(
    doc: &LoroDoc,
    local_trashed: &BTreeMap<Uuid, i64>,
) -> Result<bool, SyncError> {
    let root = doc.get_map(TRASHED_MAP);
    let existing = extract_trashed(doc)?;
    let mut mutated = false;

    for (&fid, &ts) in local_trashed {
        if existing.get(&fid) != Some(&ts) {
            root.insert(&fid.to_string(), ts)
                .map_err(|e| SyncError::Crdt(e.to_string()))?;
            mutated = true;
        }
    }
    for &old_fid in existing.keys() {
        if !local_trashed.contains_key(&old_fid) {
            root.delete(&old_fid.to_string())
                .map_err(|e| SyncError::Crdt(e.to_string()))?;
            mutated = true;
        }
    }
    Ok(mutated)
}

fn reconcile_albums(doc: &LoroDoc, local_albums: &[AlbumRecord]) -> Result<bool, SyncError> {
    let root = doc.get_map(ALBUMS_MAP);
    let existing = extract_albums(doc)?;
    let mut local_ids = HashSet::with_capacity(local_albums.len());
    let mut mutated = false;

    for album in local_albums {
        let aid = album.uuid();
        local_ids.insert(aid);
        let prev = existing.get(&aid);
        if prev == Some(album) {
            continue;
        }
        let sub = root
            .ensure_mergeable_map(&aid.to_string())
            .map_err(|e| SyncError::Crdt(e.to_string()))?;
        insert_album_fields(&sub, prev, album)?;
        mutated = true;
    }

    for old_id in existing.keys() {
        if !local_ids.contains(old_id) {
            root.delete(&old_id.to_string())
                .map_err(|e| SyncError::Crdt(e.to_string()))?;
            mutated = true;
        }
    }
    Ok(mutated)
}

fn insert_album_fields(
    sub: &LoroMap,
    prev: Option<&AlbumRecord>,
    album: &AlbumRecord,
) -> Result<(), SyncError> {
    if prev.is_none_or(|p| p.name != album.name) {
        sub.insert("name", album.name.clone())
            .map_err(|e| SyncError::Crdt(e.to_string()))?;
    }
    if prev.is_none_or(|p| p.description != album.description) {
        sub.insert("description", album.description.clone())
            .map_err(|e| SyncError::Crdt(e.to_string()))?;
    }
    if prev.is_none_or(|p| p.cover_file_id != album.cover_file_id) {
        let cover = album
            .cover_file_id
            .map(|b| Uuid::from_bytes(b).to_string())
            .unwrap_or_default();
        sub.insert("cover", cover)
            .map_err(|e| SyncError::Crdt(e.to_string()))?;
    }
    if prev.is_none_or(|p| p.created_at_unix != album.created_at_unix) {
        sub.insert("created_at", album.created_at_unix)
            .map_err(|e| SyncError::Crdt(e.to_string()))?;
    }
    if prev.is_none_or(|p| p.updated_at_unix != album.updated_at_unix) {
        sub.insert("updated_at", album.updated_at_unix)
            .map_err(|e| SyncError::Crdt(e.to_string()))?;
    }
    Ok(())
}

fn reconcile_album_members(
    doc: &LoroDoc,
    local_members: &[(Uuid, Uuid)],
) -> Result<bool, SyncError> {
    let root = doc.get_map(ALBUM_MEMBERS_MAP);
    let existing = extract_album_members(doc)?;
    let local_set: HashSet<(Uuid, Uuid)> = local_members.iter().copied().collect();
    let mut mutated = false;

    for &(aid, fid) in &local_set {
        if !existing.contains(&(aid, fid)) {
            root.insert(&member_key(aid, fid), true)
                .map_err(|e| SyncError::Crdt(e.to_string()))?;
            mutated = true;
        }
    }
    for &(aid, fid) in &existing {
        if !local_set.contains(&(aid, fid)) {
            root.delete(&member_key(aid, fid))
                .map_err(|e| SyncError::Crdt(e.to_string()))?;
            mutated = true;
        }
    }
    Ok(mutated)
}

fn reconcile_annotations(
    doc: &LoroDoc,
    local_annotations: &BTreeMap<Uuid, FileAnnotation>,
) -> Result<bool, SyncError> {
    let root = doc.get_map(ANNOTATIONS_MAP);
    let existing = extract_annotations(doc)?;
    let mut mutated = false;

    let all_ids: HashSet<Uuid> = local_annotations
        .keys()
        .chain(existing.keys())
        .copied()
        .collect();

    for fid in all_ids {
        let local = local_annotations.get(&fid);
        let prev = existing.get(&fid);
        if local == prev {
            continue;
        }
        let target = local.cloned().unwrap_or_default();
        if target.is_empty() {
            root.delete(&fid.to_string())
                .map_err(|e| SyncError::Crdt(e.to_string()))?;
            mutated = true;
            continue;
        }
        let sub = root
            .ensure_mergeable_map(&fid.to_string())
            .map_err(|e| SyncError::Crdt(e.to_string()))?;
        mutated |= reconcile_single_annotation(&sub, prev, &target)?;
    }
    Ok(mutated)
}

fn reconcile_single_annotation(
    sub: &LoroMap,
    prev: Option<&FileAnnotation>,
    target: &FileAnnotation,
) -> Result<bool, SyncError> {
    let mut mutated = false;
    let should_write_fav = match prev {
        Some(p) => p.favorite != target.favorite,
        None => target.favorite,
    };
    if should_write_fav {
        sub.insert("favorite", target.favorite)
            .map_err(|e| SyncError::Crdt(e.to_string()))?;
        mutated = true;
    }
    let should_write_note = match prev {
        Some(p) => p.note != target.note,
        None => !target.note.is_empty(),
    };
    if should_write_note {
        sub.insert("note", target.note.clone())
            .map_err(|e| SyncError::Crdt(e.to_string()))?;
        mutated = true;
    }

    let tags_map = sub
        .ensure_mergeable_map("tags")
        .map_err(|e| SyncError::Crdt(e.to_string()))?;
    let empty_tags = BTreeMap::new();
    let prev_tags = prev.map(|p| &p.tags).unwrap_or(&empty_tags);

    for (norm, display) in &target.tags {
        if prev_tags.get(norm) != Some(display) {
            tags_map
                .insert(norm, display.clone())
                .map_err(|e| SyncError::Crdt(e.to_string()))?;
            mutated = true;
        }
    }
    for old_norm in prev_tags.keys() {
        if !target.tags.contains_key(old_norm) {
            tags_map
                .delete(old_norm)
                .map_err(|e| SyncError::Crdt(e.to_string()))?;
            mutated = true;
        }
    }
    Ok(mutated)
}

pub fn extract_albums(doc: &LoroDoc) -> Result<HashMap<Uuid, AlbumRecord>, SyncError> {
    let deep = doc.get_map(ALBUMS_MAP).get_deep_value();
    let mut out = HashMap::new();
    let LoroValue::Map(entries) = deep else {
        return Ok(out);
    };
    for (key, value) in entries.iter() {
        let Ok(uuid) = Uuid::parse_str(key) else {
            continue;
        };
        let LoroValue::Map(fields) = value else {
            continue;
        };
        let name = str_field(fields.get("name"));
        if name.is_empty() {
            continue;
        }
        let description = str_field(fields.get("description"));
        let cover_str = str_field(fields.get("cover"));
        let cover_file_id = Uuid::parse_str(&cover_str).ok().map(|u| *u.as_bytes());
        let created_at_unix = i64_field(fields.get("created_at"));
        let updated_at_unix = i64_field(fields.get("updated_at"));
        out.insert(
            uuid,
            AlbumRecord {
                album_id: *uuid.as_bytes(),
                name,
                description,
                cover_file_id,
                created_at_unix,
                updated_at_unix,
            },
        );
    }
    Ok(out)
}

pub fn extract_album_members(doc: &LoroDoc) -> Result<HashSet<(Uuid, Uuid)>, SyncError> {
    let deep = doc.get_map(ALBUM_MEMBERS_MAP).get_deep_value();
    let mut out = HashSet::new();
    let LoroValue::Map(entries) = deep else {
        return Ok(out);
    };
    for (key, value) in entries.iter() {
        if matches!(value, LoroValue::Bool(true))
            && let Some((aid, fid)) = parse_member_key(key)
        {
            out.insert((aid, fid));
        }
    }
    Ok(out)
}

pub fn extract_annotations(doc: &LoroDoc) -> Result<BTreeMap<Uuid, FileAnnotation>, SyncError> {
    let deep = doc.get_map(ANNOTATIONS_MAP).get_deep_value();
    let mut out = BTreeMap::new();
    let LoroValue::Map(entries) = deep else {
        return Ok(out);
    };
    for (key, value) in entries.iter() {
        let Ok(fid) = Uuid::parse_str(key) else {
            continue;
        };
        let LoroValue::Map(fields) = value else {
            continue;
        };
        let favorite = matches!(fields.get("favorite"), Some(LoroValue::Bool(true)));
        let note = str_field(fields.get("note"));
        let mut tags = BTreeMap::new();
        if let Some(LoroValue::Map(tag_entries)) = fields.get("tags") {
            for (norm, disp) in tag_entries.iter() {
                let d = str_field(Some(disp));
                if !d.is_empty() {
                    tags.insert(norm.clone(), d);
                }
            }
        }
        let ann = FileAnnotation {
            favorite,
            note,
            tags,
        };
        if !ann.is_empty() {
            out.insert(fid, ann);
        }
    }
    Ok(out)
}

pub fn extract_trashed(doc: &LoroDoc) -> Result<BTreeMap<Uuid, i64>, SyncError> {
    let deep = doc.get_map(TRASHED_MAP).get_deep_value();
    let mut out = BTreeMap::new();
    let LoroValue::Map(entries) = deep else {
        return Ok(out);
    };
    for (key, value) in entries.iter() {
        let Ok(fid) = Uuid::parse_str(key) else {
            continue;
        };
        if let LoroValue::I64(ts) = value {
            out.insert(fid, *ts);
        }
    }
    Ok(out)
}

fn member_key(aid: Uuid, fid: Uuid) -> String {
    format!("{aid}:{fid}")
}

fn parse_member_key(key: &str) -> Option<(Uuid, Uuid)> {
    let (a, f) = key.split_once(':')?;
    Some((Uuid::parse_str(a).ok()?, Uuid::parse_str(f).ok()?))
}

fn str_field(v: Option<&LoroValue>) -> String {
    match v {
        Some(LoroValue::String(s)) => s.to_string(),
        _ => String::new(),
    }
}

fn i64_field(v: Option<&LoroValue>) -> i64 {
    match v {
        Some(LoroValue::I64(n)) => *n,
        _ => 0,
    }
}
