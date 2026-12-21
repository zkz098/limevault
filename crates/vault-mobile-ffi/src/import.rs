use std::io::{self, Read};
use std::path::Path;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
    mpsc::{self, Receiver, SyncSender},
};
use std::thread::{self, JoinHandle};

use vault_media::{is_supported_image_mime, process_image_bytes};
use vault_store::{FileRecord, ImportOptions, Vault, guess_mime};

use crate::error::MobileError;
use crate::types::{FileItem, MediaImportMeta};

const STREAM_CHANNEL_CAPACITY: usize = 4;

/// Streaming encrypted import writer for large mobile files (videos, audio, PDFs).
///
/// Feeds plaintext over a bounded back-pressured channel directly into
/// `Vault::import_reader_with_options` with dynamic chunk sizing (2 MiB for videos, 1 MiB
/// for other large streams), keeping RAM bounded even for multi-GB videos and ensuring zero
/// plaintext ever touches flash storage.
#[derive(uniffi::Object)]
pub struct ImportStreamWriter {
    aborted: Arc<AtomicBool>,
    state: Mutex<StreamWriterState>,
}

struct StreamWriterState {
    tx: Option<SyncSender<Vec<u8>>>,
    worker: Option<JoinHandle<Result<FileItem, MobileError>>>,
}

impl ImportStreamWriter {
    pub(crate) fn start(
        vault: Arc<Vault>,
        filename: String,
        mime_hint: Option<String>,
        meta: Option<MediaImportMeta>,
    ) -> Result<Self, MobileError> {
        let clean_name = sanitize_name(&filename);
        let mime = resolve_mime(&clean_name, mime_hint.as_deref());
        let virtual_path = format!("/{clean_name}");

        let mut opts = ImportOptions {
            chunk_size_override: Some(if mime.starts_with("video/") {
                vault_crypto::LARGE_CHUNK_SIZE
            } else {
                vault_crypto::MEDIUM_CHUNK_SIZE
            }),
            ..ImportOptions::default()
        };
        if let Some(m) = meta {
            apply_external_meta(&mut opts, m);
        }

        let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(STREAM_CHANNEL_CAPACITY);
        let aborted = Arc::new(AtomicBool::new(false));
        let worker_aborted = Arc::clone(&aborted);

        let worker = thread::Builder::new()
            .name("vault-stream-import".into())
            .spawn(move || {
                let reader = ChannelReader::new(rx, worker_aborted);
                let rec = vault.import_reader_with_options(virtual_path, mime, reader, opts)?;
                let ann = vault.get_annotation(rec.uuid())?;
                Ok(FileItem::from_record(&rec, &ann))
            })
            .map_err(|e| MobileError::Internal {
                reason: format!("failed to spawn stream import worker: {e}"),
            })?;

        Ok(Self {
            aborted,
            state: Mutex::new(StreamWriterState {
                tx: Some(tx),
                worker: Some(worker),
            }),
        })
    }
}

#[uniffi::export]
impl ImportStreamWriter {
    /// Push the next plaintext chunk into the streaming encryption pipeline.
    pub fn write_chunk(&self, chunk: Vec<u8>) -> Result<(), MobileError> {
        if chunk.is_empty() {
            return Ok(());
        }
        let tx = {
            let guard = self.state.lock().map_err(|_| MobileError::Internal {
                reason: "import stream mutex poisoned".into(),
            })?;
            guard
                .tx
                .clone()
                .ok_or_else(|| MobileError::InvalidArgument {
                    reason: "import stream already finished or aborted".into(),
                })?
        };
        tx.send(chunk).map_err(|_| MobileError::Storage {
            reason: "import stream worker closed unexpectedly".into(),
        })
    }

    /// Close the input stream, wait for encryption & index commit, and return the imported item.
    pub fn finish(&self) -> Result<FileItem, MobileError> {
        let worker = {
            let mut guard = self.state.lock().map_err(|_| MobileError::Internal {
                reason: "import stream mutex poisoned".into(),
            })?;
            guard.tx.take();
            guard
                .worker
                .take()
                .ok_or_else(|| MobileError::InvalidArgument {
                    reason: "import stream already finished or aborted".into(),
                })?
        };
        worker.join().map_err(|_| MobileError::Internal {
            reason: "import stream worker panicked".into(),
        })?
    }

    /// Abort an in-progress import so no file record is committed to `redb`.
    pub fn abort(&self) {
        self.aborted.store(true, Ordering::SeqCst);
        let worker = if let Ok(mut guard) = self.state.lock() {
            guard.tx.take();
            guard.worker.take()
        } else {
            None
        };
        if let Some(worker) = worker {
            let _ = worker.join();
        }
    }
}

impl Drop for ImportStreamWriter {
    fn drop(&mut self) {
        self.abort();
    }
}

struct ChannelReader {
    rx: Receiver<Vec<u8>>,
    aborted: Arc<AtomicBool>,
    buf: Vec<u8>,
    pos: usize,
}

impl ChannelReader {
    fn new(rx: Receiver<Vec<u8>>, aborted: Arc<AtomicBool>) -> Self {
        Self {
            rx,
            aborted,
            buf: Vec::new(),
            pos: 0,
        }
    }
}

impl Read for ChannelReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.aborted.load(Ordering::SeqCst) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stream import aborted",
            ));
        }
        while self.pos >= self.buf.len() {
            match self.rx.recv() {
                Ok(next) => {
                    if self.aborted.load(Ordering::SeqCst) {
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "stream import aborted",
                        ));
                    }
                    self.buf = next;
                    self.pos = 0;
                }
                Err(_) => return Ok(0),
            }
        }
        let avail = self.buf.len() - self.pos;
        let n = avail.min(out.len());
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Import in-memory bytes (ideal for photos so `vault-media` can extract EXIF, ThumbHash,
/// 320px thumbnail, and 1600px preview in one pass).
pub fn import_bytes_into_vault(
    vault: &Vault,
    filename: &str,
    mime_hint: Option<&str>,
    bytes: &[u8],
    meta: Option<MediaImportMeta>,
) -> Result<FileRecord, MobileError> {
    let clean_name = sanitize_name(filename);
    let mime = resolve_mime(&clean_name, mime_hint);
    let virtual_path = format!("/{clean_name}");
    let mut opts = build_import_options(&mime, bytes, meta);
    opts.size_hint = Some(bytes.len() as u64);

    let rec = vault.import_reader_with_options(virtual_path, mime, bytes, opts)?;
    Ok(rec)
}

fn sanitize_name(raw: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("unnamed")
        .trim();
    if base.is_empty() {
        "unnamed".to_string()
    } else {
        base.to_string()
    }
}

fn resolve_mime(name: &str, hint: Option<&str>) -> String {
    if let Some(h) = hint.map(str::trim).filter(|s| !s.is_empty())
        && h != "application/octet-stream"
    {
        return h.to_string();
    }
    guess_mime(Path::new(name)).to_string()
}

fn build_import_options(mime: &str, bytes: &[u8], meta: Option<MediaImportMeta>) -> ImportOptions {
    if is_supported_image_mime(mime)
        && let Ok(processed) = process_image_bytes(bytes)
    {
        return processed.into_import_options();
    }

    let mut opts = ImportOptions::default();
    if let Some(m) = meta {
        apply_external_meta(&mut opts, m);
    }
    opts
}

fn apply_external_meta(opts: &mut ImportOptions, meta: MediaImportMeta) {
    opts.captured_at_unix = meta.captured_at_unix;
    opts.duration_ms = meta.duration_ms;
    if let (Some(w), Some(h)) = (meta.width, meta.height) {
        opts.media_dimensions = Some((w, h));
    }
    if let Some(poster) = meta.poster_jpeg
        && let Ok(processed) = process_image_bytes(&poster)
    {
        opts.thumbhash = Some(processed.thumbhash);
        opts.thumbnail = Some(processed.thumbnail);
    }
}
