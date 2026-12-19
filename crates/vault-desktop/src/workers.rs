//! Isolated thread pools and shared Tokio runtime for `vault-desktop`.
//!
//! Keeps latency-sensitive UI thumbnail/lightbox image decoding strictly isolated from
//! long-running or blocking I/O workloads (batch import, sync, verify, export, KDF).

use std::future::Future;
use std::sync::OnceLock;

use rayon::{ThreadPool, ThreadPoolBuilder};
use tokio::runtime::{Builder as TokioBuilder, Runtime};

fn decode_pool() -> &'static ThreadPool {
    static POOL: OnceLock<ThreadPool> = OnceLock::new();
    POOL.get_or_init(|| {
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(2, 6);
        ThreadPoolBuilder::new()
            .num_threads(threads)
            .thread_name(|i| format!("vault-decode-{i}"))
            .build()
            .expect("failed to build image decode thread pool")
    })
}

fn shared_runtime() -> &'static Runtime {
    static RT: OnceLock<Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        TokioBuilder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(16)
            .thread_name("vault-io")
            .enable_all()
            .build()
            .expect("failed to build shared tokio runtime")
    })
}

/// Dispatch low-latency thumbnail / lightbox image decoding onto the dedicated decode pool.
pub fn spawn_decode<F>(job: F)
where
    F: FnOnce() + Send + 'static,
{
    decode_pool().spawn(job);
}

/// Dispatch blocking I/O, crypto KDF, batch import, verify, or export onto the isolated I/O pool.
pub fn spawn_io<F>(job: F)
where
    F: FnOnce() + Send + 'static,
{
    drop(shared_runtime().spawn_blocking(job));
}

/// Spawn an async task (e.g. OpenDAL cross-device sync) on the persistent shared Tokio runtime,
/// reusing worker threads and HTTP connection pools across sync runs.
pub fn spawn_async<F>(future: F)
where
    F: Future<Output = ()> + Send + 'static,
{
    drop(shared_runtime().spawn(future));
}
