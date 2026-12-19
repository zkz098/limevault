//! Transfer progress reporting and cooperative cancellation for sync operations.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use crate::error::SyncError;

/// Coarse stage of an active sync cycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncPhase {
    Preparing,
    Uploading,
    PullingLogs,
    Downloading,
    Applying,
    Done,
}

/// Real-time progress snapshot emitted during `SyncEngine::sync_with_progress`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncProgress {
    pub phase: SyncPhase,
    pub done: u64,
    pub total: u64,
    pub bytes_transferred: u64,
}

impl SyncProgress {
    pub fn ratio(&self) -> f32 {
        if self.total == 0 {
            if matches!(self.phase, SyncPhase::Done) {
                1.0
            } else {
                0.0
            }
        } else {
            (self.done as f32 / self.total as f32).clamp(0.0, 1.0)
        }
    }
}

pub(crate) fn check_cancelled(cancel: &Option<Arc<AtomicBool>>) -> Result<(), SyncError> {
    if let Some(flag) = cancel
        && flag.load(Ordering::Relaxed)
    {
        return Err(SyncError::Cancelled);
    }
    Ok(())
}
