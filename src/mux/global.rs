//! A peer's connection-wide (global) request, on either multiplexer.

use super::Error;
use crate::frame::Params;

/// How a [`GlobalRequest`] sends its `global_reply`.
pub(super) type ReplyFn = Box<dyn FnOnce(bool, Params) -> Result<(), Error> + Send>;

/// A peer's `global` request (RFC 4254 section 4), such as
/// `tcpip_forward`; answer it with [`GlobalRequest::reply`]. Dropping it
/// unanswered answers `false`, so the peer never waits on a request
/// nobody serves.
pub struct GlobalRequest {
    kind: String,
    params: Params,
    reply: Option<ReplyFn>,
}

impl GlobalRequest {
    pub(super) fn new(kind: String, params: Params, reply: ReplyFn) -> GlobalRequest {
        GlobalRequest {
            kind,
            params,
            reply: Some(reply),
        }
    }

    /// The request kind.
    #[must_use]
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// The request's params.
    #[must_use]
    pub fn params(&self) -> &[u8] {
        &self.params
    }

    /// Answers the request.
    ///
    /// # Errors
    ///
    /// The connection's error once it has ended.
    pub fn reply(mut self, ok: bool, params: Params) -> Result<(), Error> {
        match self.reply.take() {
            Some(reply) => reply(ok, params),
            None => Ok(()),
        }
    }
}

impl Drop for GlobalRequest {
    fn drop(&mut self) {
        if let Some(reply) = self.reply.take() {
            // The connection may have ended; then nobody waits for it.
            let _ = reply(false, Params::new());
        }
    }
}

impl std::fmt::Debug for GlobalRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GlobalRequest")
            .field("kind", &self.kind)
            .field("params", &self.params.len())
            .finish_non_exhaustive()
    }
}
