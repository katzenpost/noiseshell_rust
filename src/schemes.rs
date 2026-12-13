//! Lookups in hpqc's KEM and NIKE registries.
//!
//! noisesh never names a concrete scheme in code: a protocol instance or a
//! key file names one and it is looked up here, ignoring ASCII case. The
//! Rust port of hpqc does not yet have every scheme the Go hpqc registers;
//! [`GO_ONLY_KEMS`] and [`GO_ONLY_NIKES`] list the missing ones so that
//! errors can say so instead of calling a valid name unknown.

use std::sync::Arc;

use hpqc::{kem, nike};

/// KEM names in hpqc Go v0.0.96 (the version `noiseshell_go` uses) that the
/// Rust hpqc registry does not have yet.
pub const GO_ONLY_KEMS: &[&str] = &[
    "MLKEMHedged512",
    "MLKEMHedged768",
    "MLKEMHedged1024",
    "sntrup4591761",
    "HQC-128",
    "HQC-192",
    "HQC-256",
    "FrodoKEM-640-SHAKE",
    "XWING",
    "Kyber768-X25519",
    "MLKEMHedged512-X25519",
    "MLKEMHedged768-X25519",
    "MLKEMHedged1024-X25519",
    "HQC-128-X25519",
    "HQC-192-X25519",
    "HQC-256-X25519",
    "HQC-256-X448",
    "FrodoKEM-640-SHAKE-X448",
    "sntrup4591761-X448",
    "ctidh511",
    "ctidh512",
    "ctidh1024",
    "ctidh2048",
    "CTIDH512-X25519",
    "CTIDH1024-X448",
];

/// NIKE names in hpqc Go v0.0.96 that the Rust hpqc registry does not have
/// yet.
pub const GO_ONLY_NIKES: &[&str] = &[
    "ctidh511",
    "ctidh512",
    "ctidh2048",
    "CTIDH512-X25519",
    "CTIDH512-X448",
    "CTIDH1024-X448",
    "CTIDH2048-X448",
];

/// Looks up a KEM by name, ignoring ASCII case.
#[must_use]
pub fn kem(name: &str) -> Option<Arc<dyn kem::Scheme>> {
    kem::schemes::by_name(name)
}

/// Looks up a NIKE by name, ignoring ASCII case.
#[must_use]
pub fn nike(name: &str) -> Option<Arc<dyn nike::Scheme>> {
    nike::schemes::by_name(name)
}

/// The registered KEM names, sorted.
#[must_use]
pub fn kem_names() -> Vec<String> {
    sorted(kem::schemes::all().iter().map(|s| s.name().to_string()))
}

/// The registered NIKE names, sorted.
#[must_use]
pub fn nike_names() -> Vec<String> {
    sorted(nike::schemes::all().iter().map(|s| s.name().to_string()))
}

/// Reports whether `name` is a KEM that only hpqc Go has.
#[must_use]
pub fn is_go_only_kem(name: &str) -> bool {
    GO_ONLY_KEMS.iter().any(|n| n.eq_ignore_ascii_case(name))
}

/// Reports whether `name` is a NIKE that only hpqc Go has.
#[must_use]
pub fn is_go_only_nike(name: &str) -> bool {
    GO_ONLY_NIKES.iter().any(|n| n.eq_ignore_ascii_case(name))
}

fn sorted(names: impl Iterator<Item = String>) -> Vec<String> {
    let mut names: Vec<String> = names.collect();
    names.sort();
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_only_lists_name_no_registered_scheme() {
        for name in GO_ONLY_KEMS {
            assert!(kem(name).is_none(), "{name} is now in the Rust registry");
        }
        for name in GO_ONLY_NIKES {
            assert!(nike(name).is_none(), "{name} is now in the Rust registry");
        }
    }
}
