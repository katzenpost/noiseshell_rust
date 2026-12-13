//! The throwaway self-signed ed25519 certificate a QUIC server mints at
//! start, encoded by hand in DER (RFC 5280) as Go's
//! `x509.CreateCertificate` lays it out for the same template: version 3,
//! a random positive serial, common name `noisesh`, valid from a day ago
//! for a year, key usage digital signature, extended key usage server
//! authentication. Nobody verifies it; it only has to parse.

use std::time::{SystemTime, UNIX_EPOCH};

use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair};
use zeroize::Zeroizing;

/// The certificate's common name; it carries no meaning.
pub const CERT_SUBJECT: &str = "noisesh";
/// The certificate's lifetime; it only has to outlive the process.
pub const CERT_VALIDITY_DAYS: u64 = 365;

const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_UTF8_STRING: u8 = 0x0c;
const TAG_UTC_TIME: u8 = 0x17;
const TAG_GENERALIZED_TIME: u8 = 0x18;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;
const TAG_BOOLEAN: u8 = 0x01;
const TAG_EXPLICIT_0: u8 = 0xa0;
const TAG_EXPLICIT_3: u8 = 0xa3;

/// 1.3.101.112, id-Ed25519.
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
/// 2.5.4.3, commonName.
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
/// 2.5.29.15, keyUsage.
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
/// 2.5.29.37, extKeyUsage.
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
/// 1.3.6.1.5.5.7.3.1, id-kp-serverAuth.
const OID_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

const SECONDS_PER_DAY: u64 = 24 * 60 * 60;

/// A certificate and its private key (PKCS#8), the key wiped on drop.
pub struct SelfSigned {
    /// The certificate, DER.
    pub cert_der: Vec<u8>,
    /// The private key, PKCS#8 DER.
    pub key_pkcs8: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for SelfSigned {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SelfSigned")
            .field("cert_der", &self.cert_der.len())
            .finish_non_exhaustive()
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap_or(0));
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | u8::try_from(bytes.len() - skip).unwrap_or(0));
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(content);
    out
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(TAG_SEQUENCE, &parts.concat())
}

fn algorithm_ed25519() -> Vec<u8> {
    seq(&[tlv(TAG_OID, OID_ED25519)])
}

fn name() -> Vec<u8> {
    let attribute = seq(&[
        tlv(TAG_OID, OID_COMMON_NAME),
        tlv(TAG_UTF8_STRING, CERT_SUBJECT.as_bytes()),
    ]);
    seq(&[tlv(TAG_SET, &attribute)])
}

/// Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    (year, month, day)
}

/// UTCTime before 2050 and GeneralizedTime from then on, as RFC 5280
/// section 4.1.2.5 requires.
fn time(unix_seconds: u64) -> Vec<u8> {
    let (year, month, day) = civil_from_days(unix_seconds / SECONDS_PER_DAY);
    let secs = unix_seconds % SECONDS_PER_DAY;
    let (h, m, s) = (secs / 3600, secs % 3600 / 60, secs % 60);
    if year < 2050 {
        let text = format!("{:02}{month:02}{day:02}{h:02}{m:02}{s:02}Z", year % 100);
        tlv(TAG_UTC_TIME, text.as_bytes())
    } else {
        let text = format!("{year:04}{month:02}{day:02}{h:02}{m:02}{s:02}Z");
        tlv(TAG_GENERALIZED_TIME, text.as_bytes())
    }
}

fn extensions() -> Vec<u8> {
    // keyUsage: critical, BIT STRING with only digitalSignature (bit 0)
    // set, encoded as Go does: 7 unused bits, 0x80.
    let key_usage = seq(&[
        tlv(TAG_OID, OID_KEY_USAGE),
        tlv(TAG_BOOLEAN, &[0xff]),
        tlv(TAG_OCTET_STRING, &tlv(TAG_BIT_STRING, &[0x07, 0x80])),
    ]);
    let ext_key_usage = seq(&[
        tlv(TAG_OID, OID_EXT_KEY_USAGE),
        tlv(TAG_OCTET_STRING, &seq(&[tlv(TAG_OID, OID_SERVER_AUTH)])),
    ]);
    tlv(TAG_EXPLICIT_3, &seq(&[key_usage, ext_key_usage]))
}

/// Mints a fresh key and certificate.
///
/// # Errors
///
/// Fails only if the system random number generator does.
pub fn generate() -> Result<SelfSigned, ring::error::Unspecified> {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)?;
    let key_pkcs8 = Zeroizing::new(pkcs8.as_ref().to_vec());
    let pair = Ed25519KeyPair::from_pkcs8(&key_pkcs8)?;

    let mut serial = [0u8; 8];
    rng.fill(&mut serial)?;
    serial[0] = (serial[0] & 0x3f) | 0x01; // positive, minimal, at most 62 bits

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let not_before = now.saturating_sub(SECONDS_PER_DAY);
    let not_after = now + CERT_VALIDITY_DAYS * SECONDS_PER_DAY;

    let mut public_key = vec![0x00]; // no unused bits
    public_key.extend_from_slice(pair.public_key().as_ref());
    let spki = seq(&[algorithm_ed25519(), tlv(TAG_BIT_STRING, &public_key)]);

    let tbs = seq(&[
        tlv(TAG_EXPLICIT_0, &tlv(TAG_INTEGER, &[0x02])),
        tlv(TAG_INTEGER, &serial),
        algorithm_ed25519(),
        name(),
        seq(&[time(not_before), time(not_after)]),
        name(),
        spki,
        extensions(),
    ]);
    let mut signature = vec![0x00];
    signature.extend_from_slice(pair.sign(&tbs).as_ref());
    let cert_der = seq(&[tbs, algorithm_ed25519(), tlv(TAG_BIT_STRING, &signature)]);
    Ok(SelfSigned {
        cert_der,
        key_pkcs8,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
        assert_eq!(civil_from_days(20_819), (2027, 1, 1));
        assert_eq!(time(0), tlv(TAG_UTC_TIME, b"700101000000Z"));
        assert_eq!(
            time(2_524_608_000),
            tlv(TAG_GENERALIZED_TIME, b"20500101000000Z")
        );
    }

    #[test]
    fn long_lengths() {
        assert_eq!(&tlv(TAG_SEQUENCE, &[0; 200])[..3], &[0x30, 0x81, 200]);
        assert_eq!(
            &tlv(TAG_SEQUENCE, &[0; 300])[..4],
            &[0x30, 0x82, 0x01, 0x2c]
        );
    }

    #[test]
    fn the_certificate_carries_a_verifiable_signature() {
        let c = generate().unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(&c.key_pkcs8).unwrap();
        let public = pair.public_key().as_ref();
        assert!(
            c.cert_der.windows(public.len()).any(|w| w == public),
            "public key in the certificate"
        );
        let signature = &c.cert_der[c.cert_der.len() - 64..];
        // The TBS is the first element of the outer sequence.
        let header = |at: usize| -> (usize, usize) {
            let first = usize::from(c.cert_der[at + 1]);
            if first < 0x80 {
                return (2, first);
            }
            let n = first & 0x7f;
            let len = c.cert_der[at + 2..at + 2 + n]
                .iter()
                .fold(0, |acc, b| acc << 8 | usize::from(*b));
            (2 + n, len)
        };
        let (outer_header, _) = header(0);
        let (tbs_header, tbs_len) = header(outer_header);
        let tbs = &c.cert_der[outer_header..outer_header + tbs_header + tbs_len];
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public)
            .verify(tbs, signature)
            .unwrap();
    }
}
