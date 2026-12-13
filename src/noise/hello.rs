//! The hello: the initiator's first encrypted handshake payload (spec
//! section 2), naming the account the client asks to log in as.
//!
//! It travels in message 3 of XX and pqXX, encrypted to the responder's
//! keys and authenticated by the initiator's static key, so the server
//! learns the requested user and the client identity together.

use crate::cbor::{self, IntMap, Limits, Value};

/// The index, among the initiator's own messages, of the one that carries
/// the hello: its second, the first encrypted one in XX and pqXX.
pub const HELLO_MESSAGE_INDEX: usize = 1;
/// The longest user name, in bytes.
pub const MAX_USER_LEN: usize = 256;

const LIMITS: Limits = Limits {
    max_depth: 4,
    max_array_len: 16,
    max_map_pairs: 16,
};
const KEY_USER: u64 = 0;
const KEY_COUNT: u64 = 1;

/// A malformed hello.
#[derive(Debug, thiserror::Error)]
#[error("noise: malformed hello payload: {0}")]
pub struct HelloError(String);

/// The hello payload `{0: user}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    /// The account to log in as, 1 to [`MAX_USER_LEN`] bytes.
    pub user: String,
}

impl Hello {
    /// Encodes the hello deterministically.
    ///
    /// # Errors
    ///
    /// Returns [`HelloError`] for an empty or overlong user.
    pub fn encode(&self) -> Result<Vec<u8>, HelloError> {
        check_user(&self.user)?;
        let map = IntMap::build(vec![(KEY_USER, Value::Text(self.user.clone()))]);
        Ok(cbor::encode(&map))
    }

    /// Decodes a hello strictly: one map with only the user key.
    ///
    /// # Errors
    ///
    /// Returns [`HelloError`] for anything else.
    pub fn decode(bytes: &[u8]) -> Result<Hello, HelloError> {
        let bad = |e: cbor::Error| HelloError(e.to_string());
        let value = cbor::decode(bytes, &LIMITS).map_err(bad)?;
        let mut fields = IntMap::new(value, KEY_COUNT).map_err(bad)?;
        let user = fields.text(KEY_USER).map_err(bad)?;
        check_user(&user)?;
        Ok(Hello { user })
    }

    /// The initiator's payloads for [`super::run`] with the hello in place.
    ///
    /// # Errors
    ///
    /// As [`Hello::encode`].
    pub fn payloads(&self) -> Result<Vec<Vec<u8>>, HelloError> {
        let mut payloads = vec![Vec::new(); HELLO_MESSAGE_INDEX + 1];
        payloads[HELLO_MESSAGE_INDEX] = self.encode()?;
        Ok(payloads)
    }
}

fn check_user(user: &str) -> Result<(), HelloError> {
    if user.is_empty() || user.len() > MAX_USER_LEN {
        return Err(HelloError(format!(
            "user must be 1 to {MAX_USER_LEN} bytes"
        )));
    }
    Ok(())
}
