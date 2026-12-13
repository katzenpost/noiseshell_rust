//! Cancellation for waiting calls, in place of Go's `context.Context`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use super::error::Error;

/// Tells a waiting call to give up: when [`Cancel::cancel`] is called on it
/// or an ancestor, or when its deadline passes. Clones share the same
/// state; [`Cancel::child`] makes one that its parent cancels too.
/// [`Cancel::never`] (the default) is never cancelled.
#[derive(Clone, Default)]
pub struct Cancel {
    inner: Option<Arc<Inner>>,
}

struct Inner {
    cancelled: AtomicBool,
    deadline: Option<Instant>,
    parent: Cancel,
}

impl Cancel {
    /// A token that is never cancelled.
    #[must_use]
    pub fn never() -> Cancel {
        Cancel { inner: None }
    }

    /// A token that only [`Cancel::cancel`] cancels.
    #[must_use]
    pub fn new() -> Cancel {
        Cancel::never().child()
    }

    /// A token that times out after `timeout` and can also be cancelled.
    #[must_use]
    pub fn with_timeout(timeout: Duration) -> Cancel {
        let deadline = Instant::now().checked_add(timeout);
        Cancel::make(deadline, Cancel::never())
    }

    /// A token cancelled with this one, or on its own.
    #[must_use]
    pub fn child(&self) -> Cancel {
        Cancel::make(None, self.clone())
    }

    fn make(deadline: Option<Instant>, parent: Cancel) -> Cancel {
        Cancel {
            inner: Some(Arc::new(Inner {
                cancelled: AtomicBool::new(false),
                deadline,
                parent,
            })),
        }
    }

    /// Cancels this token and its children. A [`Cancel::never`] token
    /// ignores it.
    pub fn cancel(&self) {
        if let Some(inner) = &self.inner {
            inner.cancelled.store(true, Ordering::SeqCst);
        }
    }

    /// Whether this token can ever be cancelled.
    #[must_use]
    pub fn is_never(&self) -> bool {
        self.inner.is_none()
    }

    /// Fails once the token is cancelled or past its deadline.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Cancelled`] or [`Error::TimedOut`].
    pub fn check(&self) -> Result<(), Error> {
        let mut token = self;
        while let Some(inner) = &token.inner {
            if inner.cancelled.load(Ordering::SeqCst) {
                return Err(Error::Cancelled);
            }
            if inner.deadline.is_some_and(|d| Instant::now() >= d) {
                return Err(Error::TimedOut);
            }
            token = &inner.parent;
        }
        Ok(())
    }
}

impl std::fmt::Debug for Cancel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cancel")
            .field("never", &self.is_never())
            .field("state", &self.check().err())
            .finish()
    }
}
