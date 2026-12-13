//! A completed handshake in transferable form, for handing a session from
//! the process that ran the handshake to the one that uses it (PLAN
//! section 4 step 4), as noiseshell_go's `noise.Material`.

use secrecy::{ExposeSecret, SecretBox};

use super::cipher_state;
use super::session::Session;
use super::{Error, KEY_SIZE};
use crate::protocol::Instance;

/// A session's protocol, role, handshake hash, peer key and Split keys.
/// It is only valid while no record has been encrypted on stream 0:
/// [`import`] starts every nonce at zero. The keys are wiped on drop.
pub struct Material {
    /// The protocol instance both sides ran.
    pub instance: Instance,
    /// Whether this side was the initiator.
    pub initiator: bool,
    /// The handshake hash h.
    pub handshake_hash: Vec<u8>,
    /// The peer's static public key.
    pub peer_static: Vec<u8>,
    initiator_to_responder: SecretBox<[u8; KEY_SIZE]>,
    responder_to_initiator: SecretBox<[u8; KEY_SIZE]>,
}

impl Material {
    /// Material from its parts; `k1` and `k2` are copied.
    ///
    /// # Errors
    ///
    /// Returns [`Error::KeySize`] unless both keys are [`KEY_SIZE`] bytes.
    pub fn new(
        instance: Instance,
        initiator: bool,
        handshake_hash: Vec<u8>,
        peer_static: Vec<u8>,
        k1: &[u8],
        k2: &[u8],
    ) -> Result<Material, Error> {
        if k1.len() != KEY_SIZE || k2.len() != KEY_SIZE {
            return Err(Error::KeySize);
        }
        Ok(Material {
            instance,
            initiator,
            handshake_hash,
            peer_static,
            initiator_to_responder: cipher_state::secret_key(k1),
            responder_to_initiator: cipher_state::secret_key(k2),
        })
    }

    /// The Split keys: k1 (initiator to responder) and k2 (responder to
    /// initiator).
    #[must_use]
    pub fn keys(&self) -> (&[u8; KEY_SIZE], &[u8; KEY_SIZE]) {
        (
            self.initiator_to_responder.expose_secret(),
            self.responder_to_initiator.expose_secret(),
        )
    }
}

impl std::fmt::Debug for Material {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Material")
            .field("instance", &self.instance)
            .field("initiator", &self.initiator)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// Copies the session's secrets out, with `instance`, the instance the
    /// handshake ran (a validated [`Protocol`](crate::protocol::Protocol)
    /// no longer has its name). The session stays usable; drop it once the
    /// material has gone where it is going.
    ///
    /// # Errors
    ///
    /// Returns [`Error::MaterialUsed`] once a record was sent or received
    /// on stream 0, whose nonces the importer could not reproduce, and
    /// [`Error::Material`] if `instance` is not the session's protocol.
    pub fn export(&self, instance: &Instance) -> Result<Material, Error> {
        if self.send.nonce() != 0 || self.recv.nonce() != 0 {
            return Err(Error::MaterialUsed);
        }
        let named = instance
            .validate()
            .map_err(|e| Error::Material(e.to_string()))?;
        if named.to_string() != self.protocol.to_string() {
            return Err(Error::Material(format!(
                "instance {named} is not the session's {}",
                self.protocol
            )));
        }
        let (k1, k2) = self.split_keys();
        Material::new(
            instance.clone(),
            self.initiator,
            self.handshake_hash.clone(),
            self.peer_static.clone(),
            k1,
            k2,
        )
    }
}

/// Rebuilds a session from exported material, its stream-0 cipher states
/// at nonce 0. The keys are copied; drop the material afterwards.
///
/// # Errors
///
/// Returns [`Error::Material`] for an instance that does not validate.
pub fn import(material: &Material) -> Result<Session, Error> {
    let protocol = material
        .instance
        .validate()
        .map_err(|e| Error::Material(e.to_string()))?;
    let (k1, k2) = material.keys();
    Ok(Session::new(
        protocol,
        material.initiator,
        material.handshake_hash.clone(),
        material.peer_static.clone(),
        (cipher_state::secret_key(k1), cipher_state::secret_key(k2)),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assert_wiped_on_drop;
    use crate::noise::Direction;

    const XX: &str = "Noise_XX_x25519_ChaChaPoly_BLAKE2b";

    fn session(instance: &Instance) -> Session {
        Session::new(
            instance.validate().unwrap(),
            false,
            vec![7; 64],
            vec![9; 32],
            (
                cipher_state::secret_key(&[1; KEY_SIZE]),
                cipher_state::secret_key(&[2; KEY_SIZE]),
            ),
        )
    }

    #[test]
    fn round_trip_keeps_every_stream_key() {
        let instance = Instance::parse("test", XX).unwrap();
        let mut original = session(&instance);
        let material = original.export(&instance).unwrap();
        assert_wiped_on_drop(&material.initiator_to_responder);
        assert_wiped_on_drop(&material.responder_to_initiator);
        let mut imported = import(&material).unwrap();
        assert_eq!(imported.handshake_hash, original.handshake_hash);
        assert_eq!(imported.peer_static, original.peer_static);
        assert!(!imported.initiator);
        let a = original.send.encrypt(&[], b"stream 0").unwrap();
        let b = imported.send.encrypt(&[], b"stream 0").unwrap();
        assert_eq!(a, b);
        let a = original
            .stream_cipher(4, Direction::Recv)
            .encrypt(&[], b"x")
            .unwrap();
        let b = imported
            .stream_cipher(4, Direction::Recv)
            .encrypt(&[], b"x")
            .unwrap();
        assert_eq!(a, b);
        assert!(!format!("{material:?}").contains("[1, 1"));
    }

    #[test]
    fn a_used_session_or_another_instance_is_refused() {
        let instance = Instance::parse("test", XX).unwrap();
        let mut s = session(&instance);
        let other = Instance::parse("test", "Noise_XX_x25519_AESGCM_BLAKE2b").unwrap();
        assert!(matches!(s.export(&other), Err(Error::Material(_))));
        s.send.encrypt(&[], b"used").unwrap();
        assert!(matches!(s.export(&instance), Err(Error::MaterialUsed)));
        assert!(matches!(
            Material::new(instance, true, Vec::new(), Vec::new(), &[0; 31], &[0; 32]),
            Err(Error::KeySize)
        ));
    }
}
