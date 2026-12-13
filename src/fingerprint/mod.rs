//! A key fingerprint ([`keyfile::fingerprint`], `BLAKE2b:<base64>`)
//! rendered for people to compare, as noiseshell_go's `fingerprint`: a
//! phrase of words and a coloured identicon.
//!
//! The words carry the comparison. User studies of fingerprint
//! representations (Tan et al., "Can Unicorns Help Users Compare Crypto
//! Key Fingerprints?", CHI 2017) found word phrases the most accurate and
//! fastest against an attacker's near-miss key, and pictures, OpenSSH's
//! randomart included, the weakest: the picture is for spotting at a
//! glance that a key changed, not for verifying one.
//!
//! Words: the first [`WORD_COUNT`] * 11 bits of the digest index the
//! BIP-39 English word list (2048 words, unambiguous by their first four
//! letters). Six words carry 66 bits.
//!
//! Identicon: an [`ART_SIZE`] x [`ART_SIZE`] grid mirrored left to right,
//! each cell empty or one of three colours derived from the digest;
//! without colour, three shades of block.
//!
//! `wordlist.txt` is the BIP-39 English list (bitcoin/bips,
//! bip-0039/english.txt, 2-clause BSD), SHA-256
//! 2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda, as
//! Go embeds it.
//!
//! [`keyfile::fingerprint`]: crate::keyfile::fingerprint

use std::fmt::Write as _;
use std::os::fd::AsFd;
use std::sync::OnceLock;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;

use crate::keyfile::FINGERPRINT_PREFIX;

/// The size of the BLAKE2b-256 digest a fingerprint encodes.
pub const DIGEST_SIZE: usize = 32;
/// How many words: 66 bits.
pub const WORD_COUNT: usize = 6;
/// The identicon's width and height in cells.
pub const ART_SIZE: usize = 8;

const WORDLIST_SIZE: usize = 2048;
const WORD_BITS: usize = 11;
/// The first digest byte of the identicon cells, after the bytes the
/// words use ...
const ART_OFFSET: usize = 9;
/// ... and the byte that turns the colour wheel.
const COLOUR_OFFSET: usize = ART_OFFSET + ART_SIZE * ART_SIZE / 2 * CELL_BITS / 8;
const CELL_BITS: usize = 2;
const CELL_WIDTH: usize = 2;
/// Three hues a third of the wheel apart.
const SATURATION: f64 = 0.7;
const LIGHTNESS: f64 = 0.55;

/// The cells without colour, by cell value.
const PLAIN_CELLS: [&str; 4] = ["  ", "██", "▓▓", "░░"];
const FRAME_TOP_LEFT: &str = "┌";
const FRAME_TOP_RIGHT: &str = "┐";
const FRAME_BOTTOM_LEFT: &str = "└";
const FRAME_BOTTOM_RIGHT: &str = "┘";
const FRAME_SIDE: &str = "│";
const FRAME_LINE: &str = "─";
const ANSI_RESET: &str = "\x1b[0m";

/// `NO_COLOR` and `TERM=dumb` turn colour off, by the no-color.org
/// convention and for terminals that cannot draw it.
const ENV_NO_COLOUR: &str = "NO_COLOR";
const ENV_TERM: &str = "TERM";
const TERM_DUMB: &str = "dumb";

const WORDLIST_TEXT: &str = include_str!("wordlist.txt");

/// A string that is not a BLAKE2b fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("fingerprint: not a {FINGERPRINT_PREFIX} fingerprint: {0:?}")]
pub struct Error(String);

fn words_list() -> &'static [&'static str] {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| {
        let mut words = Vec::with_capacity(WORDLIST_SIZE);
        words.extend(WORDLIST_TEXT.split_whitespace());
        words
    })
}

fn digest(fp: &str) -> Result<[u8; DIGEST_SIZE], Error> {
    let bad = || Error(fp.to_string());
    let b64 = fp.strip_prefix(FINGERPRINT_PREFIX).ok_or_else(bad)?;
    let d = STANDARD_NO_PAD.decode(b64).map_err(|_| bad())?;
    <[u8; DIGEST_SIZE]>::try_from(d).map_err(|_| bad())
}

/// The fingerprint's word phrase: [`WORD_COUNT`] BIP-39 words.
///
/// # Errors
///
/// [`Error`] for a string that is not a fingerprint.
pub fn words(fp: &str) -> Result<String, Error> {
    let d = digest(fp)?;
    let list = words_list();
    let out: Vec<&str> = (0..WORD_COUNT)
        .map(|i| {
            let idx = (0..WORD_BITS).fold(0usize, |idx, b| {
                let bit = i * WORD_BITS + b;
                idx << 1 | usize::from(d[bit / 8] >> (7 - bit % 8) & 1)
            });
            list.get(idx).copied().unwrap_or_default()
        })
        .collect();
    Ok(out.join(" "))
}

/// The fingerprint's identicon in a frame, one line per row, with 24-bit
/// ANSI colour when `colour` is set.
///
/// # Errors
///
/// [`Error`] for a string that is not a fingerprint.
pub fn art(fp: &str, colour: bool) -> Result<String, Error> {
    let d = digest(fp)?;
    let mut palette: [String; 4] = Default::default();
    palette[0] = PLAIN_CELLS[0].to_string();
    for (i, cell) in palette.iter_mut().enumerate().skip(1) {
        let turn = f64::from(d[COLOUR_OFFSET]) * 360.0 / 256.0;
        let hue = (turn + (i - 1) as f64 * 120.0) % 360.0;
        let (r, g, b) = hsl(hue, SATURATION, LIGHTNESS);
        *cell = format!("\x1b[38;2;{r};{g};{b}m{}{ANSI_RESET}", PLAIN_CELLS[1]);
    }
    let mut out = String::new();
    let edge = FRAME_LINE.repeat(ART_SIZE * CELL_WIDTH);
    let _ = writeln!(out, "{FRAME_TOP_LEFT}{edge}{FRAME_TOP_RIGHT}");
    let half = ART_SIZE / 2;
    for row in 0..ART_SIZE {
        let mut cells = [0usize; ART_SIZE];
        for col in 0..half {
            let bit = (row * half + col) * CELL_BITS;
            let v = usize::from(d[ART_OFFSET + bit / 8] >> (6 - bit % 8)) & ((1 << CELL_BITS) - 1);
            cells[col] = v;
            cells[ART_SIZE - 1 - col] = v;
        }
        out.push_str(FRAME_SIDE);
        for v in cells {
            if colour {
                out.push_str(&palette[v]);
            } else {
                out.push_str(PLAIN_CELLS[v]);
            }
        }
        out.push_str(FRAME_SIDE);
        out.push('\n');
    }
    let _ = writeln!(out, "{FRAME_BOTTOM_LEFT}{edge}{FRAME_BOTTOM_RIGHT}");
    Ok(out)
}

/// The identicon, the fingerprint with its scheme, and the words: what a
/// person compares.
///
/// # Errors
///
/// [`Error`] for a string that is not a fingerprint.
pub fn show(fp: &str, scheme: &str, colour: bool) -> Result<String, Error> {
    let art = art(fp, colour)?;
    let words = words(fp)?;
    Ok(format!("{art}{fp} {scheme}\nwords: {words}\n"))
}

/// Hue (degrees), saturation and lightness to 8-bit RGB, as Go's `hsl`.
fn hsl(h: f64, s: f64, l: f64) -> (u8, u8, u8) {
    let c = (1.0 - (2.0 * l - 1.0).abs()) * s;
    let x = c * (1.0 - ((h / 60.0) % 2.0 - 1.0).abs());
    let m = l - c / 2.0;
    let (r, g, b) = if h < 60.0 {
        (c, x, 0.0)
    } else if h < 120.0 {
        (x, c, 0.0)
    } else if h < 180.0 {
        (0.0, c, x)
    } else if h < 240.0 {
        (0.0, x, c)
    } else if h < 300.0 {
        (x, 0.0, c)
    } else {
        (c, 0.0, x)
    };
    let conv = |v: f64| {
        let scaled = ((v + m) * 255.0).round();
        // In 0..=255 for the constants above; clamped all the same.
        scaled.clamp(0.0, 255.0) as u8
    };
    (conv(r), conv(g), conv(b))
}

/// Whether art written to `f` should be in colour: `f` is a terminal,
/// `NO_COLOR` is unset or empty and `TERM` is not `dumb`.
#[must_use]
pub fn use_colour(f: impl AsFd) -> bool {
    crate::sys::is_terminal(f)
        && std::env::var_os(ENV_NO_COLOUR).is_none_or(|v| v.is_empty())
        && std::env::var_os(ENV_TERM).is_none_or(|v| v != TERM_DUMB)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn fp(b: u8) -> String {
        format!(
            "{FINGERPRINT_PREFIX}{}",
            STANDARD_NO_PAD.encode([b; DIGEST_SIZE])
        )
    }

    #[test]
    fn wordlist_is_bip39() {
        let sum = Sha256::digest(WORDLIST_TEXT.as_bytes());
        let hex: String = sum.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
        );
        assert_eq!(words_list().len(), WORDLIST_SIZE);
    }

    #[test]
    fn words_vectors() {
        assert_eq!(
            words(&fp(0)).unwrap(),
            "abandon abandon abandon abandon abandon abandon"
        );
        assert_eq!(words(&fp(0xff)).unwrap(), "zoo zoo zoo zoo zoo zoo");
        let (a, b) = (words(&fp(1)).unwrap(), words(&fp(2)).unwrap());
        assert_ne!(a, b);
        assert_eq!(a.split(' ').count(), WORD_COUNT);
    }

    #[test]
    fn bad_fingerprints() {
        let body = fp(1)[FINGERPRINT_PREFIX.len()..].to_string();
        for s in [
            String::new(),
            FINGERPRINT_PREFIX.to_string(),
            format!("SHA256:{body}"),
            format!("{FINGERPRINT_PREFIX}!!"),
            format!("{FINGERPRINT_PREFIX}AAAA"),
        ] {
            assert!(words(&s).is_err(), "{s:?}");
            assert!(art(&s, false).is_err(), "{s:?}");
        }
    }

    #[test]
    fn art_shape() {
        let plain = art(&fp(0x5a), false).unwrap();
        let lines: Vec<&str> = plain.trim_end_matches('\n').split('\n').collect();
        assert_eq!(lines.len(), ART_SIZE + 2);
        for l in &lines {
            assert_eq!(l.chars().count(), ART_SIZE * CELL_WIDTH + 2, "{l:?}");
        }
        for l in &lines[1..lines.len() - 1] {
            let r: Vec<char> = l.chars().collect();
            assert!(r.iter().eq(r.iter().rev()), "not mirrored: {l:?}");
        }
        assert!(!plain.contains('\x1b'));
        assert!(art(&fp(0x5a), true).unwrap().contains("\x1b[38;2;"));
        assert_ne!(art(&fp(0xa5), false).unwrap(), plain);
        assert_eq!(art(&fp(0x5a), false).unwrap(), plain);
    }

    /// Go's ExampleShow.
    #[test]
    fn go_example() {
        let s = show(
            "BLAKE2b:YkgUdM/pK2Gw9yExm5Y8WWbWEQN9sRD5B+LYjjqW6oQ",
            "X448-CTIDH1024-sntrup761-HQC256",
            false,
        )
        .unwrap();
        assert_eq!(
            s,
            "┌────────────────┐\n\
             │░░░░██░░░░██░░░░│\n\
             │  ▓▓  ████  ▓▓  │\n\
             │  ░░  ████  ░░  │\n\
             │▓▓██▓▓░░░░▓▓██▓▓│\n\
             │▓▓████▓▓▓▓████▓▓│\n\
             │  ░░░░    ░░░░  │\n\
             │████▓▓████▓▓████│\n\
             │██▓▓██▓▓▓▓██▓▓██│\n\
             └────────────────┘\n\
             BLAKE2b:YkgUdM/pK2Gw9yExm5Y8WWbWEQN9sRD5B+LYjjqW6oQ X448-CTIDH1024-sntrup761-HQC256\n\
             words: girl doll brush panther naive radio\n"
        );
    }
}
