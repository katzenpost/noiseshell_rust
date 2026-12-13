//! A cancellation token: what Go's contexts do for noiseshell_go's server
//! shutdown and client interrupts. Waiters register a hook that runs once
//! when the token is cancelled.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

type Hook = Box<dyn Fn() + Send>;

/// A cancellation token; clones share it.
#[derive(Clone, Default)]
pub struct Cancel {
    inner: Arc<Inner>,
}

#[derive(Default)]
struct Inner {
    cancelled: AtomicBool,
    next: AtomicU64,
    hooks: Mutex<HashMap<u64, Hook>>,
}

/// A registered hook; dropping it unregisters it.
pub struct Registration {
    inner: Arc<Inner>,
    id: u64,
}

impl Cancel {
    /// A token that is not cancelled.
    #[must_use]
    pub fn new() -> Cancel {
        Cancel::default()
    }

    /// Cancels the token and runs every hook, once.
    pub fn cancel(&self) {
        if self.inner.cancelled.swap(true, Ordering::AcqRel) {
            return;
        }
        let hooks: Vec<Hook> = self
            .inner
            .hooks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain()
            .map(|(_, h)| h)
            .collect();
        for hook in hooks {
            hook();
        }
    }

    /// Whether the token is cancelled.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::Acquire)
    }

    /// Runs `hook` when the token is cancelled, or now if it already is.
    pub fn on_cancel(&self, hook: impl Fn() + Send + 'static) -> Registration {
        let id = self.inner.next.fetch_add(1, Ordering::Relaxed);
        self.inner
            .hooks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, Box::new(hook));
        if self.is_cancelled() {
            let hook = self
                .inner
                .hooks
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&id);
            if let Some(hook) = hook {
                hook();
            }
        }
        Registration {
            inner: Arc::clone(&self.inner),
            id,
        }
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.inner
            .hooks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.id);
    }
}

impl std::fmt::Debug for Cancel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cancel")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn hooks_run_once_and_unregister() {
        let c = Cancel::new();
        let runs = Arc::new(AtomicUsize::new(0));
        let r = Arc::clone(&runs);
        let kept = c.on_cancel(move || {
            r.fetch_add(1, Ordering::SeqCst);
        });
        let r = Arc::clone(&runs);
        drop(c.on_cancel(move || {
            r.fetch_add(10, Ordering::SeqCst);
        }));
        c.cancel();
        c.cancel();
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        drop(kept);
        let r = Arc::clone(&runs);
        let _late = c.on_cancel(move || {
            r.fetch_add(100, Ordering::SeqCst);
        });
        assert_eq!(runs.load(Ordering::SeqCst), 101, "a late hook runs at once");
    }
}
