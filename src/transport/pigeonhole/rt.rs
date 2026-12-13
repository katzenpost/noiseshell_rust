//! The tokio runtime the service framework and the thin client run on,
//! confined to this module as `transport::quic` confines its own: one
//! process-wide runtime, and each blocking call here waits on it from the
//! caller's own thread until the future ends or the caller's [`Ctx`] does.

use std::future::Future;
use std::sync::{Arc, OnceLock};

use tokio::runtime::Runtime;
use tokio::sync::Notify;

use super::{Ctx, Error};

/// The runtime's worker threads.
const RUNTIME_THREADS: usize = 2;

/// The process-wide runtime.
pub(super) fn runtime() -> Result<&'static Runtime, Error> {
    static RUNTIME: OnceLock<Result<Runtime, String>> = OnceLock::new();
    RUNTIME
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(RUNTIME_THREADS)
                .thread_name("noisesh-pigeonhole")
                .enable_time()
                .enable_io()
                .build()
                .map_err(|e| e.to_string())
        })
        .as_ref()
        .map_err(|e| Error::Service(format!("runtime: {e}")))
}

/// Ends when `ctx` is cancelled or its deadline passes, with that error.
async fn until_done(ctx: &Ctx) -> Error {
    let notify = Arc::new(Notify::new());
    let _hook = {
        let notify = Arc::clone(&notify);
        ctx.on_cancel(move || notify.notify_one())
    };
    match ctx.deadline() {
        Some(deadline) => {
            tokio::select! {
                () = notify.notified() => Error::Cancelled,
                () = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
                    Error::TimedOut
                }
            }
        }
        None => {
            notify.notified().await;
            Error::Cancelled
        }
    }
}

/// Runs `fut` on the runtime until it ends, or until `ctx` does, which
/// drops it.
pub(super) fn run<T>(ctx: &Ctx, fut: impl Future<Output = T>) -> Result<T, Error> {
    ctx.check()?;
    let rt = runtime()?;
    rt.block_on(async {
        tokio::select! {
            r = fut => Ok(r),
            e = until_done(ctx) => Err(e),
        }
    })
}

/// Waits for a spawned task until it ends, or until `ctx` does, which
/// leaves it running.
pub(super) fn join<T>(ctx: &Ctx, task: &mut tokio::task::JoinHandle<T>) -> Result<T, Error> {
    run(ctx, task)?.map_err(|e| Error::Service(format!("task: {e}")))
}
