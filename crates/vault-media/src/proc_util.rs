//! Trusted external subprocess invocation with PATH hardening, env sanitization,
//! FFmpeg protocol-injection defense, bounded output reads, and execution timeouts.

use std::ffi::OsString;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::MediaError;

pub(crate) const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(20);
pub(crate) const MAX_PROBE_STDOUT_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_COVER_STDOUT_BYTES: usize = 32 * 1024 * 1024;

pub(crate) fn trusted_cmd(bin: &str) -> Result<Command, MediaError> {
    let exe = vault_store::resolve_trusted_executable(bin).map_err(|e| {
        MediaError::Video(format!("failed to locate '{bin}' in trusted paths: {e}"))
    })?;
    let mut cmd = Command::new(exe);
    cmd.env_remove("VAULT_PASSWORD").stdin(Stdio::null());
    crate::no_window(&mut cmd);
    Ok(cmd)
}

/// Prefix a local filesystem path with `file:` using an absolute `OsString` so FFmpeg/ffprobe
/// cannot interpret leading `-` as flags or `:` as network/concat protocols.
pub(crate) fn safe_ffmpeg_path_arg(path: &Path) -> OsString {
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut arg = OsString::from("file:");
    arg.push(abs.as_os_str());
    arg
}

pub(crate) fn validate_loopback_stream_url(url: &str) -> Result<(), MediaError> {
    if !url.starts_with("http://127.0.0.1:") {
        return Err(MediaError::Video(
            "stream URL must target loopback 127.0.0.1".into(),
        ));
    }
    Ok(())
}

pub(crate) fn run_command_bounded(
    mut cmd: Command,
    max_stdout: usize,
    timeout: Duration,
) -> Result<Vec<u8>, MediaError> {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| MediaError::Video(format!("failed to spawn subprocess: {e}")))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| MediaError::Video("subprocess stdout unavailable".into()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| MediaError::Video("subprocess stderr unavailable".into()))?;

    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.take((max_stdout + 1) as u64).read_to_end(&mut buf);
        buf
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr.take(64 * 1024).read_to_end(&mut buf);
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait()? {
            Some(st) => break st,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_handle.join();
                let _ = err_handle.join();
                return Err(MediaError::Video("subprocess timed out".into()));
            }
            None => std::thread::sleep(Duration::from_millis(15)),
        }
    };

    let out_bytes = out_handle.join().unwrap_or_default();
    let err_bytes = err_handle.join().unwrap_or_default();
    if out_bytes.len() > max_stdout {
        return Err(MediaError::Video(
            "subprocess stdout exceeded memory limit".into(),
        ));
    }
    if !status.success() {
        let stderr_text = String::from_utf8_lossy(&err_bytes).trim().to_string();
        return Err(MediaError::Video(if stderr_text.is_empty() {
            format!("subprocess exited with {status}")
        } else {
            stderr_text
        }));
    }
    Ok(out_bytes)
}
