//! What a blocking operation gives up on, in place of Go's
//! `context.Context`: a cancellation token that its parent's cancellation
//! also cancels, and an optional deadline no later than the parent's.

use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::Error;
use crate::cancel::{Cancel, Registration};

/// A cancellation token with a deadline; clones share it. [`Ctx::child`]
/// and [`Ctx::with_timeout`] make tokens that this one's cancellation
/// cancels too.
#[derive(Clone)]
pub struct Ctx {
    inner: Arc<Inner>,
}

struct Inner {
    cancel: Cancel,
    deadline: Option<Instant>,
    /// The parent's hook that cancels this token; dropping it unhooks.
    _parent: Option<Registration>,
}

impl Default for Ctx {
    fn default() -> Ctx {
        Ctx::background()
    }
}

impl Ctx {
    /// A token with no deadline that only [`Ctx::cancel`] cancels.
    #[must_use]
    pub fn background() -> Ctx {
        Ctx {
            inner: Arc::new(Inner {
                cancel: Cancel::new(),
                deadline: None,
                _parent: None,
            }),
        }
    }

    /// A token cancelled with this one, or on its own.
    #[must_use]
    pub fn child(&self) -> Ctx {
        self.with_deadline(None)
    }

    /// A child that also ends `timeout` from now.
    #[must_use]
    pub fn with_timeout(&self, timeout: Duration) -> Ctx {
        self.with_deadline(Instant::now().checked_add(timeout))
    }

    /// A child that also ends at `deadline`, if any.
    #[must_use]
    pub fn with_deadline(&self, deadline: Option<Instant>) -> Ctx {
        let cancel = Cancel::new();
        let hook = {
            let cancel = cancel.clone();
            self.inner.cancel.on_cancel(move || cancel.cancel())
        };
        let deadline = match (self.inner.deadline, deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        Ctx {
            inner: Arc::new(Inner {
                cancel,
                deadline,
                _parent: Some(hook),
            }),
        }
    }

    /// Cancels this token and its children.
    pub fn cancel(&self) {
        self.inner.cancel.cancel();
    }

    /// The deadline, if any.
    #[must_use]
    pub fn deadline(&self) -> Option<Instant> {
        self.inner.deadline
    }

    /// Whether the token is cancelled or past its deadline.
    #[must_use]
    pub fn is_done(&self) -> bool {
        self.check().is_err()
    }

    /// Fails once the token is cancelled or past its deadline.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Cancelled`] or [`Error::TimedOut`].
    pub fn check(&self) -> Result<(), Error> {
        if self.inner.cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        if self.inner.deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(Error::TimedOut);
        }
        Ok(())
    }

    /// Runs `hook` once when the token is cancelled (not when its deadline
    /// passes), or now if it already is.
    pub(crate) fn on_cancel(&self, hook: impl Fn() + Send + 'static) -> Registration {
        self.inner.cancel.on_cancel(hook)
    }

    /// Waits `duration`, or less if the token ends first.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Cancelled`] or [`Error::TimedOut`] if the token
    /// ended before `duration` passed.
    pub fn sleep(&self, duration: Duration) -> Result<(), Error> {
        self.check()?;
        let wake = Instant::now().checked_add(duration);
        let until = match (wake, self.inner.deadline) {
            (Some(w), Some(d)) => Some(w.min(d)),
            (w, d) => w.or(d),
        };
        let signal = Arc::new((Mutex::new(false), Condvar::new()));
        let _hook = {
            let signal = Arc::clone(&signal);
            self.on_cancel(move || {
                *signal.0.lock().unwrap_or_else(PoisonError::into_inner) = true;
                signal.1.notify_all();
            })
        };
        let mut cancelled = signal.0.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if *cancelled {
                return Err(Error::Cancelled);
            }
            let now = Instant::now();
            match until {
                Some(u) if now >= u => break,
                Some(u) => {
                    cancelled = signal
                        .1
                        .wait_timeout(cancelled, u - now)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0;
                }
                None => {
                    cancelled = signal
                        .1
                        .wait(cancelled)
                        .unwrap_or_else(PoisonError::into_inner);
                }
            }
        }
        drop(cancelled);
        self.check()
    }
}

impl std::fmt::Debug for Ctx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ctx")
            .field("state", &self.check().err())
            .field("deadline", &self.inner.deadline)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn children_and_deadlines() {
        let root = Ctx::background();
        let child = root.child();
        let timed = child.with_timeout(Duration::from_millis(20));
        assert!(timed.check().is_ok());
        assert!(matches!(
            timed.sleep(Duration::from_secs(5)),
            Err(Error::TimedOut)
        ));
        assert!(child.check().is_ok(), "a child's deadline is its own");
        let waiting = child.child();
        let sleeper = std::thread::spawn(move || waiting.sleep(Duration::from_secs(30)));
        std::thread::sleep(Duration::from_millis(20));
        root.cancel();
        assert!(matches!(sleeper.join().ok(), Some(Err(Error::Cancelled))));
        assert!(matches!(child.check(), Err(Error::Cancelled)));
        assert!(matches!(root.child().check(), Err(Error::Cancelled)));
        assert!(Ctx::background().sleep(Duration::from_millis(1)).is_ok());
    }
}
