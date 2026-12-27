//! `#![no_std]` implementation of **CCSDS 131.0-B-5** Channel Access Data Unit (CADU)
//! framing, §10 Pseudo-Randomizer, and §4 **Reed-Solomon RS(255,223)** forward error
//! correction.
//!
//! # Guarantees
//!
//! * **`#![no_std]`, zero dependencies, zero heap allocations.** Every encoder, decoder,
//!   randomizer, and sync-marker scanner operates on caller-supplied slices and fixed-size
//!   stack arrays.
//! * **Zero `unsafe`, panic-free.** Lookup tables of length 256 are indexed exclusively by
//!   `usize::from(byte)`, the 512-byte antilog table is indexed strictly by sums of two
//!   `u8` logarithms (`<= 508 < 512`), and variable-index accesses use `.get()` / `.get_mut()`
//!   and bounded iterators.
//! * **Conventional basis per CCSDS 131.0-B-5 §4.** Uses field generator polynomial
//!   `x^8 + x^7 + x^2 + x + 1` (`0x187`), primitive element `α = 2`, first consecutive root
//!   `FCR = 112`, `T = 16` correctable symbol errors, and `32` parity symbols.

use core::fmt;

/// CCSDS 131.0-B-5 32-bit Attached Sync Marker (ASM): `0x1ACFFC1D`.
pub const CADU_ASM: [u8; 4] = [0x1A, 0xCF, 0xFC, 0x1D];

/// Reed-Solomon RS(255,223) codeword length in symbols (bytes).
pub const RS_N: usize = 255;

/// Reed-Solomon RS(255,223) message length in symbols (bytes).
pub const RS_K: usize = 223;

/// Maximum number of correctable symbol errors in RS(255,223).
pub const RS_T: usize = 16;

/// Number of RS(255,223) parity check symbols (`2 * RS_T`).
pub const RS_PARITY_LEN: usize = 32;

/// First consecutive root (FCR) exponent for CCSDS 131.0-B-5 RS(255,223).
pub const RS_FCR: u8 = 112;

/// Total length of a CCSDS CADU carrying one RS(255,223) codeword (`4 + 255`).
pub const CADU_RS255_LEN: usize = CADU_ASM.len() + RS_N;

/// Maximum CCSDS 131.0-B-5 §4.4 Reed-Solomon interleaving depth (`I = 1..=5`).
pub const RS_MAX_INTERLEAVE: usize = 5;

/// Message length in bytes for an `I=5` interleaved RS(255,223) codeblock (`5 * 223 = 1115`).
pub const RS_I5_MSG_LEN: usize = RS_MAX_INTERLEAVE * RS_K;

/// Codeblock length in bytes for an `I=5` interleaved RS(255,223) codeblock (`5 * 255 = 1275`).
pub const RS_I5_CODEBLOCK_LEN: usize = RS_MAX_INTERLEAVE * RS_N;

/// Total length of a CCSDS CADU carrying an `I=5` interleaved RS(255,223) codeblock (`4 + 1275 = 1279`).
pub const CADU_RS255_I5_LEN: usize = CADU_ASM.len() + RS_I5_CODEBLOCK_LEN;

/// Field reduction polynomial tail for `GF(2^8)`: `x^8 + x^7 + x^2 + x + 1` (`0x187`).
const GF_POLY_LOW: u8 = 0x87;

/// Errors returned by CCSDS 131.0-B-5 CADU framing and RS(255,223) decoding operations.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CodingError {
    /// Supplied frame length does not match the expected CADU or codeword size.
    InvalidFrameLength {
        /// Actual byte length supplied.
        actual: usize,
        /// Expected byte length.
        expected: usize,
    },
    /// Caller-supplied output buffer is smaller than required.
    BufferTooSmall {
        /// Minimum number of bytes required.
        required: usize,
        /// Actual byte capacity available.
        actual: usize,
    },
    /// Frame does not start with the 4-byte CCSDS Attached Sync Marker (`0x1ACFFC1D`).
    MissingSyncMarker,
    /// Received RS(255,223) codeword cannot be corrected (more than 16 symbol errors
    /// or post-correction syndrome verification failed).
    Uncorrectable {
        /// True when one or more syndromes remain non-zero.
        syndromes_nonzero: bool,
    },
    /// Interleaving depth is outside the supported CCSDS 131.0-B-5 range `1..=5`.
    InvalidInterleave {
        /// Interleaving depth supplied by the caller.
        actual: usize,
    },
}

impl fmt::Display for CodingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFrameLength { actual, expected } => {
                write!(f, "invalid frame length {actual} (expected {expected})")
            }
            Self::BufferTooSmall { required, actual } => {
                write!(f, "buffer too small: need {required} bytes, got {actual}")
            }
            Self::MissingSyncMarker => {
                write!(f, "missing CCSDS CADU attached sync marker 0x1ACFFC1D")
            }
            Self::Uncorrectable { syndromes_nonzero } => {
                write!(
                    f,
                    "RS(255,223) codeword uncorrectable (syndromes_nonzero={syndromes_nonzero})"
                )
            }
            Self::InvalidInterleave { actual } => {
                write!(
                    f,
                    "invalid RS interleaving depth {actual} (expected 1..={RS_MAX_INTERLEAVE})"
                )
            }
        }
    }
}

impl core::error::Error for CodingError {}

/// Compile-time `GF(2^8)` antilog table (`α^i` for `i ∈ 0..512`, duplicated modulo 255).
const GF_EXP: [u8; 512] = {
    let mut exp = [0u8; 512];
    let mut val: u8 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = val;
        exp[i + 255] = val;
        let carry = val & 0x80;
        val <<= 1;
        if carry != 0 {
            val ^= GF_POLY_LOW;
        }
        i += 1;
    }
    exp[510] = exp[0];
    exp[511] = exp[1];
    exp
};

/// Compile-time `GF(2^8)` discrete logarithm table (`log_α(x)` for `x ∈ 1..=255`; entry 0 unused).
const GF_LOG: [u8; 256] = {
    let mut log = [0u8; 256];
    let mut i = 0;
    while i < 255 {
        log[GF_EXP[i] as usize] = i as u8;
        i += 1;
    }
    log
};

/// Multiply two elements of `GF(2^8)` using compile-time log/exp tables.
#[inline]
const fn gf_mul_const(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        let sum = (GF_LOG[a as usize] as usize) + (GF_LOG[b as usize] as usize);
        GF_EXP[sum]
    }
}

/// Multiply two elements of `GF(2^8)`.
#[inline]
fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        // Both logarithms are in 0..=254, so `sum` is in 0..=508 < GF_EXP.len() (512).
        let sum = usize::from(GF_LOG[usize::from(a)]) + usize::from(GF_LOG[usize::from(b)]);
        GF_EXP[sum]
    }
}

/// Multiplicative inverse in `GF(2^8)`; returns `0` for input `0`.
#[inline]
fn gf_inv(a: u8) -> u8 {
    if a == 0 {
        0
    } else {
        let inv_exp = 255u8 - GF_LOG[usize::from(a)];
        GF_EXP[usize::from(inv_exp)]
    }
}

/// Compile-time generator polynomial coefficients `[g_0, g_1, ..., g_31]` for
/// `g(x) = ∏_{j=0..31} (x + α^(112 + j))` (leading `x^32` coefficient is implicitly `1`).
const RS_GEN_POLY: [u8; RS_PARITY_LEN] = {
    let mut g = [0u8; RS_PARITY_LEN + 1];
    g[0] = 1;
    let mut j = 0;
    while j < RS_PARITY_LEN {
        let root_exp = (RS_FCR as usize + j) % 255;
        let root = GF_EXP[root_exp];
        // Multiply current polynomial g(x) by (x + root).
        let mut k = j + 1;
        while k > 0 {
            g[k] = g[k - 1] ^ gf_mul_const(g[k], root);
            k -= 1;
        }
        g[0] = gf_mul_const(g[0], root);
        j += 1;
    }
    let mut low = [0u8; RS_PARITY_LEN];
    let mut i = 0;
    while i < RS_PARITY_LEN {
        low[i] = g[i];
        i += 1;
    }
    low
};

/// Precomputed syndrome evaluation roots `α^(112 + j)` for `j = 0..32`.
const RS_SYNDROME_ROOTS: [u8; RS_PARITY_LEN] = {
    let mut roots = [0u8; RS_PARITY_LEN];
    let mut j = 0;
    while j < RS_PARITY_LEN {
        roots[j] = GF_EXP[(RS_FCR as usize + j) % 255];
        j += 1;
    }
    roots
};

/// Precomputed Forney scaling factors `x^(RS_FCR - 1) = x^111` for `x ∈ 0..=255`.
///
/// For an error locator root `x = X_k^(-1)`, multiplying `Ω(x) / Λ'(x)` by `x^(m0 - 1)`
/// cancels the `X_k^(m0 - 1)` factor introduced by `FCR = m0 = 112`.
const POW_FCR_M1: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut x = 1usize;
    while x < 256 {
        let log_x = GF_LOG[x] as usize;
        let exp = (log_x * (RS_FCR as usize - 1)) % 255;
        table[x] = GF_EXP[exp];
        x += 1;
    }
    table
};

/// Compile-time 255-byte CCSDS 131.0-B-5 §10 pseudo-randomizer sequence generated from
/// `h(x) = x^8 + x^7 + x^5 + x^3 + 1` initialized to `0xFF`.
const CCSDS_PN_SEQ: [u8; 255] = {
    let mut seq = [0u8; 255];
    let mut state: u8 = 0xFF;
    let mut byte_idx = 0;
    while byte_idx < 255 {
        let mut out: u8 = 0;
        let mut bit_idx = 0;
        while bit_idx < 8 {
            let bit = state & 1;
            out = (out << 1) | bit;
            let fb = (state ^ (state >> 3) ^ (state >> 5) ^ (state >> 7)) & 1;
            state = (state >> 1) | (fb << 7);
            bit_idx += 1;
        }
        seq[byte_idx] = out;
        byte_idx += 1;
    }
    seq
};

/// XORs `buf` in place with the repeating 255-byte CCSDS 131.0-B-5 §10 pseudo-randomizer
/// sequence (`h(x) = x^8 + x^7 + x^5 + x^3 + 1`, initial state `0xFF`).
///
/// Applying this function twice restores the original contents of `buf`.
pub fn ccsds_randomize_in_place(buf: &mut [u8]) {
    for chunk in buf.chunks_mut(CCSDS_PN_SEQ.len()) {
        for (byte, &pn) in chunk.iter_mut().zip(CCSDS_PN_SEQ.iter()) {
            *byte ^= pn;
        }
    }
}

/// Evaluates all 32 syndromes `S_j = C(α^(112 + j))` for `j = 0..32` using Horner's method.
fn compute_syndromes(codeword: &[u8; RS_N]) -> ([u8; RS_PARITY_LEN], bool) {
    let mut syndromes = [0u8; RS_PARITY_LEN];
    let mut any_nonzero = false;

    for (syn, &root) in syndromes.iter_mut().zip(RS_SYNDROME_ROOTS.iter()) {
        let mut acc = 0u8;
        for &byte in codeword {
            acc = gf_mul(acc, root) ^ byte;
        }
        *syn = acc;
        if acc != 0 {
            any_nonzero = true;
        }
    }

    (syndromes, any_nonzero)
}

/// Encodes a 223-byte message into a systematic 255-byte CCSDS 131.0-B-5 RS(255,223) codeword.
///
/// `codeword[..223]` receives an exact copy of `msg`, and `codeword[223..255]` receives the
/// 32 parity symbols such that all 32 syndromes `C(α^(112 + j))` evaluate to zero.
pub fn rs255_223_encode(msg: &[u8; RS_K], codeword: &mut [u8; RS_N]) {
    // rem[k] stores the coefficient of x^k in (M(x) * x^32) mod g(x).
    let mut rem = [0u8; RS_PARITY_LEN];

    for (&byte, dst) in msg.iter().zip(codeword.iter_mut()) {
        *dst = byte;
        let feedback = byte ^ rem[RS_PARITY_LEN - 1];
        if feedback == 0 {
            let mut k = RS_PARITY_LEN - 1;
            while k > 0 {
                rem[k] = rem[k - 1];
                k -= 1;
            }
            rem[0] = 0;
        } else {
            let mut k = RS_PARITY_LEN - 1;
            while k > 0 {
                rem[k] = rem[k - 1] ^ gf_mul(feedback, RS_GEN_POLY[k]);
                k -= 1;
            }
            rem[0] = gf_mul(feedback, RS_GEN_POLY[0]);
        }
    }

    if let Some(parity_dst) = codeword.get_mut(RS_K..) {
        for (dst, &src) in parity_dst.iter_mut().zip(rem.iter().rev()) {
            *dst = src;
        }
    }
}

/// Runs the Berlekamp-Massey algorithm to find the error locator polynomial `Λ(x)`.
///
/// Returns `(lambda, degree)` where `1 <= degree <= RS_T`, or `None` if more than `RS_T`
/// errors are indicated.
fn berlekamp_massey(syndromes: &[u8; RS_PARITY_LEN]) -> Option<([u8; RS_PARITY_LEN + 1], usize)> {
    let mut lambda = [0u8; RS_PARITY_LEN + 1];
    let mut prev_lambda = [0u8; RS_PARITY_LEN + 1];
    lambda[0] = 1;
    prev_lambda[0] = 1;

    let mut lfsr_len = 0usize;
    let mut shift = 1usize;
    let mut prev_disc = 1u8;

    for n in 0..RS_PARITY_LEN {
        let mut disc = *syndromes.get(n)?;
        for i in 1..=lfsr_len {
            let li = lambda.get(i).copied().unwrap_or(0);
            let si = n
                .checked_sub(i)
                .and_then(|idx| syndromes.get(idx))
                .copied()
                .unwrap_or(0);
            disc ^= gf_mul(li, si);
        }

        if disc == 0 {
            shift = shift.saturating_add(1);
        } else {
            let snapshot = lambda;
            let coef = gf_mul(disc, gf_inv(prev_disc));
            for (i, &b_i) in prev_lambda.iter().enumerate() {
                if b_i != 0 {
                    if let Some(dst) = i.checked_add(shift).and_then(|idx| lambda.get_mut(idx)) {
                        *dst ^= gf_mul(coef, b_i);
                    }
                }
            }

            if lfsr_len.saturating_mul(2) <= n {
                lfsr_len = n.saturating_add(1).saturating_sub(lfsr_len);
                prev_lambda = snapshot;
                prev_disc = disc;
                shift = 1;
            } else {
                shift = shift.saturating_add(1);
            }
        }
    }

    if lfsr_len == 0 || lfsr_len > RS_T {
        None
    } else {
        Some((lambda, lfsr_len))
    }
}

/// Evaluates `Λ(x)` at `x_inv` for Chien search.
#[inline]
fn eval_lambda(lambda: &[u8; RS_PARITY_LEN + 1], degree: usize, x_inv: u8) -> u8 {
    let mut val = lambda[0];
    let mut x_pow = x_inv;
    for i in 1..=degree {
        let coef = lambda.get(i).copied().unwrap_or(0);
        val ^= gf_mul(coef, x_pow);
        x_pow = gf_mul(x_pow, x_inv);
    }
    val
}

/// Computes the error evaluator polynomial `Ω(x) = S(x) · Λ(x) mod x^32`.
fn compute_omega(
    syndromes: &[u8; RS_PARITY_LEN],
    lambda: &[u8; RS_PARITY_LEN + 1],
    degree: usize,
) -> [u8; RS_PARITY_LEN] {
    let mut omega = [0u8; RS_PARITY_LEN];
    for (i, dst) in omega.iter_mut().enumerate() {
        let max_j = if degree < i { degree } else { i };
        let mut sum = 0u8;
        for j in 0..=max_j {
            let lj = lambda.get(j).copied().unwrap_or(0);
            let sj = i
                .checked_sub(j)
                .and_then(|idx| syndromes.get(idx))
                .copied()
                .unwrap_or(0);
            sum ^= gf_mul(lj, sj);
        }
        *dst = sum;
    }
    omega
}

/// Decodes and repairs a 255-byte CCSDS 131.0-B-5 RS(255,223) codeword in place.
///
/// Uses syndrome evaluation, Berlekamp-Massey, Chien search, and Forney's algorithm to
/// correct up to `16` symbol errors, then re-verifies that all 32 syndromes are zero.
/// If more than 16 errors are present or a miscorrection is detected, the codeword is
/// restored to its original contents and [`CodingError::Uncorrectable`] is returned.
///
/// # Errors
///
/// Returns [`CodingError::Uncorrectable`] with `syndromes_nonzero: true` when the codeword
/// cannot be uniquely corrected back to a valid RS(255,223) codeword.
pub fn rs255_223_decode(codeword: &mut [u8; RS_N]) -> Result<usize, CodingError> {
    let (syndromes, any_nonzero) = compute_syndromes(codeword);
    if !any_nonzero {
        return Ok(0);
    }

    let Some((lambda, degree)) = berlekamp_massey(&syndromes) else {
        return Err(CodingError::Uncorrectable {
            syndromes_nonzero: true,
        });
    };

    // Chien search: for byte index `pos` (polynomial degree `254 - pos`),
    // `X_k = α^(254 - pos)` so `X_k^(-1) = α^((pos + 1) mod 255)`.
    let mut err_pos = [0usize; RS_T];
    let mut err_x_inv = [0u8; RS_T];
    let mut num_roots = 0usize;

    for pos in 0..RS_N {
        let exp = if pos == RS_N - 1 { 0 } else { pos + 1 };
        let x_inv = GF_EXP[usize::from(exp as u8)];
        if eval_lambda(&lambda, degree, x_inv) == 0 {
            if let (Some(p_dst), Some(x_dst)) =
                (err_pos.get_mut(num_roots), err_x_inv.get_mut(num_roots))
            {
                *p_dst = pos;
                *x_dst = x_inv;
            }
            num_roots = num_roots.saturating_add(1);
            if num_roots > RS_T {
                return Err(CodingError::Uncorrectable {
                    syndromes_nonzero: true,
                });
            }
        }
    }

    if num_roots != degree {
        return Err(CodingError::Uncorrectable {
            syndromes_nonzero: true,
        });
    }

    // Forney algorithm: Y_k = X_k^(1 - FCR) * Ω(X_k^(-1)) / Λ'(X_k^(-1)).
    let omega = compute_omega(&syndromes, &lambda, degree);
    let mut err_mag = [0u8; RS_T];

    for k in 0..num_roots {
        let x_inv = err_x_inv.get(k).copied().unwrap_or(0);
        if x_inv == 0 {
            return Err(CodingError::Uncorrectable {
                syndromes_nonzero: true,
            });
        }

        // Evaluate Ω(x_inv).
        let mut omega_val = 0u8;
        let mut x_pow = 1u8;
        for &w in &omega {
            omega_val ^= gf_mul(w, x_pow);
            x_pow = gf_mul(x_pow, x_inv);
        }

        // Evaluate formal derivative Λ'(x_inv) in GF(2^8): odd terms Λ_i * x_inv^(i-1).
        let mut denom = 0u8;
        let mut x_pow_even = 1u8;
        let x_inv_sq = gf_mul(x_inv, x_inv);
        let mut i = 1usize;
        while i <= degree {
            let coef = lambda.get(i).copied().unwrap_or(0);
            denom ^= gf_mul(coef, x_pow_even);
            x_pow_even = gf_mul(x_pow_even, x_inv_sq);
            i = i.saturating_add(2);
        }

        if denom == 0 {
            return Err(CodingError::Uncorrectable {
                syndromes_nonzero: true,
            });
        }

        let scale = POW_FCR_M1[usize::from(x_inv)];
        let mag = gf_mul(scale, gf_mul(omega_val, gf_inv(denom)));
        if let Some(m_dst) = err_mag.get_mut(k) {
            *m_dst = mag;
        }
    }

    // Apply tentative corrections.
    for k in 0..num_roots {
        if let (Some(&pos), Some(&mag)) = (err_pos.get(k), err_mag.get(k)) {
            if let Some(sym) = codeword.get_mut(pos) {
                *sym ^= mag;
            }
        }
    }

    // Re-verify all 32 syndromes are zero; revert if miscorrection occurred.
    let (_, still_nonzero) = compute_syndromes(codeword);
    if still_nonzero {
        for k in 0..num_roots {
            if let (Some(&pos), Some(&mag)) = (err_pos.get(k), err_mag.get(k)) {
                if let Some(sym) = codeword.get_mut(pos) {
                    *sym ^= mag;
                }
            }
        }
        return Err(CodingError::Uncorrectable {
            syndromes_nonzero: true,
        });
    }

    Ok(num_roots)
}

/// Encodes a 223-byte transfer frame payload into a 259-byte CCSDS 131.0-B-5 CADU:
/// RS(255,223) encode, apply the §10 pseudo-randomizer, and prepend [`CADU_ASM`].
pub fn encode_cadu_rs255_223(msg: &[u8; RS_K], out: &mut [u8; CADU_RS255_LEN]) {
    let mut codeword = [0u8; RS_N];
    rs255_223_encode(msg, &mut codeword);
    ccsds_randomize_in_place(&mut codeword);

    for (dst, &src) in out.iter_mut().zip(CADU_ASM.iter()) {
        *dst = src;
    }
    if let Some(body) = out.get_mut(CADU_ASM.len()..) {
        for (dst, &src) in body.iter_mut().zip(codeword.iter()) {
            *dst = src;
        }
    }
}

/// Decodes a 259-byte CCSDS 131.0-B-5 CADU into a 223-byte message: verifies [`CADU_ASM`],
/// derandomizes the 255-byte codeword, runs RS(255,223) decoding, and copies the payload.
///
/// Returns the number of corrected RS symbol errors on success.
///
/// # Errors
///
/// * [`CodingError::MissingSyncMarker`] if the first 4 bytes do not equal [`CADU_ASM`].
/// * [`CodingError::Uncorrectable`] if the RS(255,223) decoder cannot repair the codeword.
pub fn decode_cadu_rs255_223(
    cadu: &[u8; CADU_RS255_LEN],
    out_msg: &mut [u8; RS_K],
) -> Result<usize, CodingError> {
    let prefix = cadu.get(..CADU_ASM.len()).unwrap_or(&[]);
    if prefix != CADU_ASM {
        return Err(CodingError::MissingSyncMarker);
    }

    let mut codeword = [0u8; RS_N];
    if let Some(body) = cadu.get(CADU_ASM.len()..) {
        for (dst, &src) in codeword.iter_mut().zip(body.iter()) {
            *dst = src;
        }
    }

    ccsds_randomize_in_place(&mut codeword);
    let corrected = rs255_223_decode(&mut codeword)?;

    for (dst, &src) in out_msg.iter_mut().zip(codeword.iter()) {
        *dst = src;
    }

    Ok(corrected)
}

/// Validates that `interleave` is within the supported CCSDS 131.0-B-5 range `1..=5`.
#[inline]
const fn validate_interleave(interleave: usize) -> Result<usize, CodingError> {
    if interleave == 0 || interleave > RS_MAX_INTERLEAVE {
        Err(CodingError::InvalidInterleave { actual: interleave })
    } else {
        Ok(interleave)
    }
}

/// Encodes `interleave * 223` payload bytes into a symbol-interleaved CCSDS 131.0-B-5 CADU
/// of length `4 + interleave * 255` (`interleave` in `1..=5`).
///
/// # Layout
///
/// * **Input (`msg`)**: chunked by codeword — codeword `cw` (`0..interleave`) takes bytes
///   `msg[cw * RS_K .. (cw + 1) * RS_K]`.
/// * **Codeblock**: symbol-interleaved — symbol `sym` (`0..RS_N`) of codeword `cw` is placed
///   at byte offset `sym * interleave + cw` within the `interleave * RS_N`-byte codeblock.
///   A contiguous burst error of up to `16 * interleave` bytes (e.g. `80` bytes for `I=5`)
///   affects at most `16` symbols per codeword and is fully corrected on decode.
/// * **Output (`out`)**: [`CADU_ASM`] followed by the §10-randomized interleaved codeblock.
///
/// For `interleave == 1`, the output is byte-for-byte identical to [`encode_cadu_rs255_223`].
///
/// Returns the total number of CADU bytes written (`4 + interleave * RS_N`).
///
/// # Errors
///
/// * [`CodingError::InvalidInterleave`] if `interleave` is not in `1..=5`.
/// * [`CodingError::InvalidFrameLength`] if `msg.len() != interleave * RS_K`.
/// * [`CodingError::BufferTooSmall`] if `out.len() < 4 + interleave * RS_N`.
pub fn encode_cadu_interleaved(
    interleave: usize,
    msg: &[u8],
    out: &mut [u8],
) -> Result<usize, CodingError> {
    let depth = validate_interleave(interleave)?;
    let expected_msg = depth.saturating_mul(RS_K);
    let codeblock_len = depth.saturating_mul(RS_N);
    let total_len = CADU_ASM.len().saturating_add(codeblock_len);

    if msg.len() != expected_msg {
        return Err(CodingError::InvalidFrameLength {
            actual: msg.len(),
            expected: expected_msg,
        });
    }
    if out.len() < total_len {
        return Err(CodingError::BufferTooSmall {
            required: total_len,
            actual: out.len(),
        });
    }

    for (dst, &src) in out.iter_mut().zip(CADU_ASM.iter()) {
        *dst = src;
    }

    let Some(body) = out.get_mut(CADU_ASM.len()..total_len) else {
        return Err(CodingError::BufferTooSmall {
            required: total_len,
            actual: out.len(),
        });
    };

    let mut cw_msg = [0u8; RS_K];
    let mut cw_out = [0u8; RS_N];
    for cw in 0..depth {
        let start = cw.saturating_mul(RS_K);
        let end = start.saturating_add(RS_K);
        if let Some(src_slice) = msg.get(start..end) {
            for (dst, &src) in cw_msg.iter_mut().zip(src_slice.iter()) {
                *dst = src;
            }
        }
        rs255_223_encode(&cw_msg, &mut cw_out);
        for (sym, &byte) in cw_out.iter().enumerate() {
            if let Some(dst) = sym
                .saturating_mul(depth)
                .checked_add(cw)
                .and_then(|idx| body.get_mut(idx))
            {
                *dst = byte;
            }
        }
    }

    ccsds_randomize_in_place(body);
    Ok(total_len)
}

/// Decodes a symbol-interleaved CCSDS 131.0-B-5 CADU of length `4 + interleave * 255`
/// (`interleave` in `1..=5`) into `interleave * 223` payload bytes.
///
/// Verifies [`CADU_ASM`], derandomizes the `interleave * 255`-byte codeblock, de-interleaves
/// each RS(255,223) codeword (matching [`encode_cadu_interleaved`]'s layout), repairs up to
/// `16` symbol errors per codeword, and writes the chunked payload into `out_msg`.
///
/// Returns the total number of corrected RS symbol errors across all `interleave` codewords.
/// On error, the contents of `out_msg` are unspecified.
///
/// # Errors
///
/// * [`CodingError::InvalidInterleave`] if `interleave` is not in `1..=5`.
/// * [`CodingError::InvalidFrameLength`] if `cadu.len() != 4 + interleave * RS_N`.
/// * [`CodingError::BufferTooSmall`] if `out_msg.len() < interleave * RS_K`.
/// * [`CodingError::MissingSyncMarker`] if the first 4 bytes do not equal [`CADU_ASM`].
/// * [`CodingError::Uncorrectable`] if any RS(255,223) codeword cannot be corrected.
pub fn decode_cadu_interleaved(
    interleave: usize,
    cadu: &[u8],
    out_msg: &mut [u8],
) -> Result<usize, CodingError> {
    let depth = validate_interleave(interleave)?;
    let expected_msg = depth.saturating_mul(RS_K);
    let codeblock_len = depth.saturating_mul(RS_N);
    let expected_cadu = CADU_ASM.len().saturating_add(codeblock_len);

    if cadu.len() != expected_cadu {
        return Err(CodingError::InvalidFrameLength {
            actual: cadu.len(),
            expected: expected_cadu,
        });
    }
    if out_msg.len() < expected_msg {
        return Err(CodingError::BufferTooSmall {
            required: expected_msg,
            actual: out_msg.len(),
        });
    }

    let prefix = cadu.get(..CADU_ASM.len()).unwrap_or(&[]);
    if prefix != CADU_ASM {
        return Err(CodingError::MissingSyncMarker);
    }

    let mut codeblock = [0u8; RS_I5_CODEBLOCK_LEN];
    let Some(cb_buf) = codeblock.get_mut(..codeblock_len) else {
        return Err(CodingError::InvalidInterleave { actual: depth });
    };
    if let Some(src_body) = cadu.get(CADU_ASM.len()..expected_cadu) {
        for (dst, &src) in cb_buf.iter_mut().zip(src_body.iter()) {
            *dst = src;
        }
    }
    ccsds_randomize_in_place(cb_buf);

    let mut codeword = [0u8; RS_N];
    let mut total_corrected = 0usize;
    for cw in 0..depth {
        for (sym, dst) in codeword.iter_mut().enumerate() {
            *dst = sym
                .saturating_mul(depth)
                .checked_add(cw)
                .and_then(|idx| cb_buf.get(idx))
                .copied()
                .unwrap_or(0);
        }
        let corrected = rs255_223_decode(&mut codeword)?;
        total_corrected = total_corrected.saturating_add(corrected);

        let start = cw.saturating_mul(RS_K);
        let end = start.saturating_add(RS_K);
        if let Some(dst_slice) = out_msg.get_mut(start..end) {
            for (dst, &src) in dst_slice.iter_mut().zip(codeword.iter()) {
                *dst = src;
            }
        }
    }

    Ok(total_corrected)
}

/// Scans `stream` for the first occurrence of [`CADU_ASM`] (`0x1ACFFC1D`) within a Hamming
/// distance of at most `max_bit_errors` bits.
///
/// Returns the byte offset of the matching sync marker, or `None` if no match is found.
#[must_use]
pub fn find_cadu_asm(stream: &[u8], max_bit_errors: u32) -> Option<usize> {
    let asm_word = u32::from_be_bytes(CADU_ASM);
    for (idx, window) in stream.windows(CADU_ASM.len()).enumerate() {
        let [b0, b1, b2, b3] = *window else {
            return None;
        };
        let word = u32::from_be_bytes([b0, b1, b2, b3]);
        if (word ^ asm_word).count_ones() <= max_bit_errors {
            return Some(idx);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::format;

    fn sample_message(seed: u8) -> [u8; RS_K] {
        let mut msg = [0u8; RS_K];
        for (i, byte) in msg.iter_mut().enumerate() {
            *byte = seed.wrapping_add((i as u8).wrapping_mul(37)) ^ ((i >> 2) as u8);
        }
        msg
    }

    #[test]
    fn gf_tables_and_generator_polynomial_are_valid() {
        assert_eq!(GF_EXP[0], 1);
        assert_eq!(GF_EXP[255], 1);

        let mut seen = [false; 256];
        for &val in &GF_EXP[..255] {
            assert_ne!(val, 0);
            assert!(!seen[usize::from(val)]);
            seen[usize::from(val)] = true;
            assert_eq!(GF_EXP[usize::from(GF_LOG[usize::from(val)])], val);
        }

        // CCSDS FCR=112 produces a palindromic generator polynomial (g_k == g_{32-k}, with g_32 = 1).
        assert_eq!(RS_GEN_POLY[0], 1);
        for k in 1..RS_PARITY_LEN {
            assert_eq!(RS_GEN_POLY[k], RS_GEN_POLY[RS_PARITY_LEN - k]);
        }
    }

    #[test]
    fn randomizer_matches_ccsds_131_0_figure_10_1_and_is_involution() {
        let mut zeros = [0u8; 300];
        ccsds_randomize_in_place(&mut zeros);
        assert_eq!(
            &zeros[..8],
            &[0xFF, 0x48, 0x0E, 0xC0, 0x9A, 0x0D, 0x70, 0xBC]
        );
        // Sequence repeats with period 255.
        assert_eq!(zeros[255..263], zeros[..8]);

        let original = sample_message(0x5A);
        let mut data = original;
        ccsds_randomize_in_place(&mut data);
        assert_ne!(data, original);
        ccsds_randomize_in_place(&mut data);
        assert_eq!(data, original);
    }

    #[test]
    fn rs255_223_encodes_and_decodes_0_1_8_16_errors_and_rejects_17() {
        let msg = sample_message(0x13);
        let mut clean = [0u8; RS_N];
        rs255_223_encode(&msg, &mut clean);
        assert_eq!(&clean[..RS_K], &msg);

        let (_, nonzero) = compute_syndromes(&clean);
        assert!(!nonzero);

        // 0 errors.
        let mut cw = clean;
        assert_eq!(rs255_223_decode(&mut cw), Ok(0));
        assert_eq!(cw, clean);

        // 1 error (in message).
        let mut cw = clean;
        cw[42] ^= 0xA5;
        assert_eq!(rs255_223_decode(&mut cw), Ok(1));
        assert_eq!(cw, clean);

        // 1 error (in parity).
        let mut cw = clean;
        cw[254] ^= 0x01;
        assert_eq!(rs255_223_decode(&mut cw), Ok(1));
        assert_eq!(cw, clean);

        // 8 errors across message and parity.
        let mut cw = clean;
        let pos8 = [0, 17, 64, 128, 199, 222, 230, 254];
        for (idx, &p) in pos8.iter().enumerate() {
            cw[p] ^= (idx as u8).wrapping_mul(19).wrapping_add(1);
        }
        assert_eq!(rs255_223_decode(&mut cw), Ok(8));
        assert_eq!(cw, clean);

        // 16-byte burst error spanning message/parity boundary.
        let mut cw = clean;
        for i in 0..16 {
            cw[215 + i] ^= 0x55u8.wrapping_add(i as u8);
        }
        assert_eq!(rs255_223_decode(&mut cw), Ok(16));
        assert_eq!(cw, clean);

        // 16 scattered errors across message + parity bytes (including endpoints 0 and 254).
        let mut cw = clean;
        let pos16 = [
            0, 1, 15, 33, 57, 89, 111, 134, 160, 188, 205, 222, 223, 235, 247, 254,
        ];
        for (idx, &p) in pos16.iter().enumerate() {
            cw[p] ^= 0x80u8 ^ (idx as u8).wrapping_mul(11);
        }
        assert_eq!(rs255_223_decode(&mut cw), Ok(16));
        assert_eq!(cw, clean);

        // 17 errors must be rejected and leave codeword unchanged.
        let mut cw = clean;
        let pos17 = [
            0, 12, 24, 36, 48, 60, 72, 84, 96, 108, 120, 132, 144, 156, 223, 240, 254,
        ];
        for (idx, &p) in pos17.iter().enumerate() {
            cw[p] ^= 0x3Du8.wrapping_add((idx as u8).wrapping_mul(7));
        }
        let corrupted = cw;
        assert_eq!(
            rs255_223_decode(&mut cw),
            Err(CodingError::Uncorrectable {
                syndromes_nonzero: true
            })
        );
        assert_eq!(cw, corrupted);
    }

    #[test]
    fn rs255_223_all_zero_and_all_ff_messages() {
        for fill in [0x00u8, 0xFFu8] {
            let msg = [fill; RS_K];
            let mut clean = [0u8; RS_N];
            rs255_223_encode(&msg, &mut clean);
            let mut cw = clean;
            for i in 0..16 {
                cw[i * 16] ^= 0xC3;
            }
            assert_eq!(rs255_223_decode(&mut cw), Ok(16));
            assert_eq!(cw, clean);
        }
    }

    #[test]
    fn cadu_round_trip_with_0_and_16_errors_and_missing_asm() {
        let msg = sample_message(0xC7);
        let mut cadu = [0u8; CADU_RS255_LEN];
        encode_cadu_rs255_223(&msg, &mut cadu);
        assert_eq!(&cadu[..4], &CADU_ASM);

        // 0 errors.
        let mut decoded = [0u8; RS_K];
        assert_eq!(decode_cadu_rs255_223(&cadu, &mut decoded), Ok(0));
        assert_eq!(decoded, msg);

        // 16 corrupted bytes in the randomized codeword section.
        let mut noisy = cadu;
        for i in 0..16 {
            noisy[4 + i * 15] ^= 0x5A ^ (i as u8);
        }
        let mut decoded = [0u8; RS_K];
        assert_eq!(decode_cadu_rs255_223(&noisy, &mut decoded), Ok(16));
        assert_eq!(decoded, msg);

        // Missing sync marker.
        let mut bad_asm = cadu;
        bad_asm[2] ^= 0x01;
        assert_eq!(
            decode_cadu_rs255_223(&bad_asm, &mut decoded),
            Err(CodingError::MissingSyncMarker)
        );
    }

    #[test]
    fn find_cadu_asm_handles_0_1_2_bit_errors_and_threshold() {
        // Exact match at offset 5.
        let mut stream = [0xAAu8; 16];
        stream[5..9].copy_from_slice(&CADU_ASM);
        assert_eq!(find_cadu_asm(&stream, 0), Some(5));

        // 1-bit error in ASM.
        let mut s1 = stream;
        s1[5] ^= 0x01;
        assert_eq!(find_cadu_asm(&s1, 0), None);
        assert_eq!(find_cadu_asm(&s1, 1), Some(5));

        // 2-bit errors across two bytes in ASM.
        let mut s2 = stream;
        s2[6] ^= 0x80;
        s2[8] ^= 0x04;
        assert_eq!(find_cadu_asm(&s2, 1), None);
        assert_eq!(find_cadu_asm(&s2, 2), Some(5));

        // 3-bit errors exceed threshold 2.
        let mut s3 = s2;
        s3[7] ^= 0x02;
        assert_eq!(find_cadu_asm(&s3, 2), None);
        assert_eq!(find_cadu_asm(&s3, 3), Some(5));

        // Stream shorter than ASM.
        assert_eq!(find_cadu_asm(&[0x1A, 0xCF, 0xFC], 4), None);
    }

    #[test]
    fn coding_error_display_covers_all_variants() {
        assert_eq!(
            format!(
                "{}",
                CodingError::InvalidFrameLength {
                    actual: 100,
                    expected: 259
                }
            ),
            "invalid frame length 100 (expected 259)"
        );
        assert_eq!(
            format!(
                "{}",
                CodingError::BufferTooSmall {
                    required: 259,
                    actual: 128
                }
            ),
            "buffer too small: need 259 bytes, got 128"
        );
        assert_eq!(
            format!("{}", CodingError::MissingSyncMarker),
            "missing CCSDS CADU attached sync marker 0x1ACFFC1D"
        );
        assert_eq!(
            format!(
                "{}",
                CodingError::Uncorrectable {
                    syndromes_nonzero: true
                }
            ),
            "RS(255,223) codeword uncorrectable (syndromes_nonzero=true)"
        );
        assert_eq!(
            format!("{}", CodingError::InvalidInterleave { actual: 6 }),
            "invalid RS interleaving depth 6 (expected 1..=5)"
        );
    }

    fn sample_interleaved_message(interleave: usize, seed: u8) -> [u8; RS_I5_MSG_LEN] {
        let mut msg = [0u8; RS_I5_MSG_LEN];
        for (i, byte) in msg[..interleave * RS_K].iter_mut().enumerate() {
            *byte = seed.wrapping_add((i as u8).wrapping_mul(41)) ^ ((i >> 3) as u8);
        }
        msg
    }

    #[test]
    fn interleaved_cadu_i1_matches_single_cadu_and_round_trips_i1_i2_i5() {
        for &depth in &[1usize, 2, 5] {
            let msg_len = depth * RS_K;
            let cadu_len = CADU_ASM.len() + depth * RS_N;
            let msg = sample_interleaved_message(depth, 0x2B ^ (depth as u8));
            let mut cadu = [0u8; CADU_RS255_I5_LEN];
            let written = encode_cadu_interleaved(depth, &msg[..msg_len], &mut cadu[..cadu_len])
                .expect("encodes interleaved CADU");
            assert_eq!(written, cadu_len);
            assert_eq!(&cadu[..CADU_ASM.len()], &CADU_ASM);

            if depth == 1 {
                let single_msg: [u8; RS_K] = msg[..RS_K].try_into().unwrap();
                let mut single_cadu = [0u8; CADU_RS255_LEN];
                encode_cadu_rs255_223(&single_msg, &mut single_cadu);
                assert_eq!(&cadu[..CADU_RS255_LEN], &single_cadu);
            }

            let mut decoded = [0u8; RS_I5_MSG_LEN];
            let corrected =
                decode_cadu_interleaved(depth, &cadu[..cadu_len], &mut decoded[..msg_len])
                    .expect("decodes clean interleaved CADU");
            assert_eq!(corrected, 0);
            assert_eq!(&decoded[..msg_len], &msg[..msg_len]);
        }
    }

    #[test]
    fn interleaved_cadu_i5_corrects_80_byte_burst_and_rejects_81_byte_burst() {
        let msg = sample_interleaved_message(5, 0x91);
        let mut cadu = [0u8; CADU_RS255_I5_LEN];
        let written = encode_cadu_interleaved(5, &msg, &mut cadu).expect("encodes I=5 CADU");
        assert_eq!(written, CADU_RS255_I5_LEN);

        // 80 contiguous corrupted bytes = 640 bits = 16 symbols per codeword (exact capacity).
        let mut burst80 = cadu;
        for i in 0..80 {
            burst80[CADU_ASM.len() + 300 + i] ^= 0xA5u8.wrapping_add(i as u8);
        }
        let mut decoded = [0u8; RS_I5_MSG_LEN];
        assert_eq!(decode_cadu_interleaved(5, &burst80, &mut decoded), Ok(80));
        assert_eq!(decoded, msg);

        // 80-byte burst crossing an odd symbol alignment (not a multiple of 5).
        let mut burst80_unaligned = cadu;
        for i in 0..80 {
            burst80_unaligned[CADU_ASM.len() + 503 + i] ^= 0xFF;
        }
        let mut decoded = [0u8; RS_I5_MSG_LEN];
        assert_eq!(
            decode_cadu_interleaved(5, &burst80_unaligned, &mut decoded),
            Ok(80)
        );
        assert_eq!(decoded, msg);

        // 81 contiguous corrupted bytes hits 17 symbols in one codeword -> Uncorrectable.
        let mut burst81 = cadu;
        for i in 0..81 {
            burst81[CADU_ASM.len() + 300 + i] ^= 0x5Cu8.wrapping_add(i as u8);
        }
        let mut decoded = [0u8; RS_I5_MSG_LEN];
        assert_eq!(
            decode_cadu_interleaved(5, &burst81, &mut decoded),
            Err(CodingError::Uncorrectable {
                syndromes_nonzero: true
            })
        );
    }

    #[test]
    fn interleaved_cadu_rejects_invalid_interleave_lengths_and_asm() {
        let msg = [0x42u8; RS_I5_MSG_LEN];
        let mut cadu = [0u8; CADU_RS255_I5_LEN];
        let mut out_msg = [0u8; RS_I5_MSG_LEN];

        for bad in [0usize, 6, usize::MAX] {
            assert_eq!(
                encode_cadu_interleaved(bad, &msg, &mut cadu),
                Err(CodingError::InvalidInterleave { actual: bad })
            );
            assert_eq!(
                decode_cadu_interleaved(bad, &cadu, &mut out_msg),
                Err(CodingError::InvalidInterleave { actual: bad })
            );
        }

        // Wrong message length.
        assert_eq!(
            encode_cadu_interleaved(2, &msg[..RS_K], &mut cadu),
            Err(CodingError::InvalidFrameLength {
                actual: RS_K,
                expected: 2 * RS_K
            })
        );
        // Output buffer too small for encode.
        assert_eq!(
            encode_cadu_interleaved(5, &msg, &mut cadu[..CADU_RS255_I5_LEN - 1]),
            Err(CodingError::BufferTooSmall {
                required: CADU_RS255_I5_LEN,
                actual: CADU_RS255_I5_LEN - 1
            })
        );

        // Wrong CADU length on decode.
        assert_eq!(
            decode_cadu_interleaved(5, &cadu[..CADU_RS255_I5_LEN - 1], &mut out_msg),
            Err(CodingError::InvalidFrameLength {
                actual: CADU_RS255_I5_LEN - 1,
                expected: CADU_RS255_I5_LEN
            })
        );
        // Output buffer too small on decode.
        assert_eq!(
            decode_cadu_interleaved(5, &cadu, &mut out_msg[..RS_I5_MSG_LEN - 1]),
            Err(CodingError::BufferTooSmall {
                required: RS_I5_MSG_LEN,
                actual: RS_I5_MSG_LEN - 1
            })
        );

        // Missing ASM on decode.
        encode_cadu_interleaved(2, &msg[..2 * RS_K], &mut cadu[..CADU_ASM.len() + 2 * RS_N])
            .unwrap();
        cadu[0] ^= 0x01;
        assert_eq!(
            decode_cadu_interleaved(
                2,
                &cadu[..CADU_ASM.len() + 2 * RS_N],
                &mut out_msg[..2 * RS_K]
            ),
            Err(CodingError::MissingSyncMarker)
        );
    }
}
