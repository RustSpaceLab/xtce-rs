//! `#![no_std]` implementation of **CCSDS 355.0-B-2** Space Data Link Security (SDLS)
//! using **AES-128-GCM** (FIPS 197 and NIST SP 800-38D).
//!
//! # Guarantees
//!
//! * **`#![no_std]`, zero dependencies, zero heap allocations.** All encryption, decryption,
//!   authentication, header codecs, and sliding replay-window checks operate on caller-supplied
//!   slices and fixed-size stack arrays.
//! * **Zero `unsafe`, panic-free.** Variable-length slices are accessed exclusively through
//!   `.get()`, `.get_mut()`, `chunks_exact`, and `TryFrom`; the 256-byte AES S-box is indexed
//!   exclusively by `usize::from(byte)`.
//! * **Constant-time GHASH and tag verification.** `GF(2^128)` multiplication uses branchless
//!   bit-by-bit mask arithmetic without lookup tables or secret-dependent branches. Tag
//!   comparison uses bitwise OR accumulation and runs before decryption or replay-window updates.
//! * **Anti-replay safety.** The 64-frame sliding replay window is updated only after successful
//!   authentication so forged or corrupted frames cannot shift or poison the window.
//!
//! # Note on Side-Channel Resistance
//!
//! The FIPS 197 AES-128 S-box uses a standard 256-byte constant table indexed by byte value,
//! whereas GHASH multiplication and GCM tag comparison are branchless and constant-time.

use core::fmt;

/// Length of an AES-128 / SDLS symmetric key in octets.
pub const SDLS_KEY_LEN: usize = 16;

/// Length of a 96-bit GCM initialization vector (IV) in octets.
pub const SDLS_IV_LEN: usize = 12;

/// Length of the fixed per-SA IV salt prefix in octets.
pub const SDLS_IV_SALT_LEN: usize = 4;

/// Length of the anti-replay sequence number suffix inside the IV in octets.
pub const SDLS_SEQ_LEN: usize = 8;

/// Length of the AES-128-GCM authentication tag in octets.
pub const SDLS_TAG_LEN: usize = 16;

/// Length of the CCSDS SDLS security header (`2-byte SPI || 12-byte IV`) in octets.
pub const SDLS_HEADER_LEN: usize = 14;

/// Total SDLS framing overhead (`14-byte header + 16-byte tag`) in octets.
pub const SDLS_OVERHEAD_LEN: usize = 30;

/// Width of the sliding anti-replay window in frames.
pub const SDLS_REPLAY_WINDOW_SIZE: u64 = 64;

/// GF(2^128) reduction polynomial constant `0xE1 || 0^120` (NIST SP 800-38D §6.3).
const GHASH_R: u128 = 0xE100_0000_0000_0000_0000_0000_0000_0000;

/// Standard FIPS 197 AES forward S-box.
const SBOX: [u8; 256] = [
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
];

/// AES-128 round constants (FIPS 197 §5.2).
const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36];

/// CCSDS 355.0-B-2 security service type associated with a Security Association.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SdlsServiceType {
    /// Integrity and origin authentication only; payload remains in plaintext.
    AuthenticationOnly,
    /// Authenticated encryption (confidentiality + integrity + origin authentication).
    AuthenticatedEncryption,
}

/// Errors returned by CCSDS SDLS header codecs, AES-GCM decryption, and SA processing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SdlsError {
    /// Caller-supplied input buffer is shorter than required.
    BufferTooShort {
        /// Bytes available in the input buffer.
        actual: usize,
        /// Minimum bytes required.
        minimum: usize,
    },
    /// Caller-supplied output buffer cannot hold the encoded or decrypted bytes.
    OutputTooSmall {
        /// Bytes required.
        required: usize,
        /// Bytes available.
        actual: usize,
    },
    /// Frame Security Parameter Index does not match this Security Association.
    UnknownSpi {
        /// Expected SPI configured on the SA.
        expected: u16,
        /// SPI parsed from the incoming security header.
        actual: u16,
    },
    /// Frame sequence number is a duplicate or older than the 64-frame replay window.
    ReplayRejected {
        /// Sequence number carried in the incoming frame IV.
        seq: u64,
        /// Highest authenticated sequence number accepted so far.
        highest_seq: u64,
    },
    /// Constant-time AES-128-GCM tag verification failed.
    AuthenticationFailed,
    /// Transmit sequence number reached `u64::MAX` and cannot be reused safely.
    SequenceExhausted,
}

impl fmt::Display for SdlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::BufferTooShort { actual, minimum } => {
                write!(
                    f,
                    "SDLS buffer too short: got {actual} bytes, need at least {minimum}"
                )
            }
            Self::OutputTooSmall { required, actual } => {
                write!(
                    f,
                    "SDLS output buffer too small: need {required} bytes, got {actual}"
                )
            }
            Self::UnknownSpi { expected, actual } => {
                write!(
                    f,
                    "SDLS SPI mismatch: expected 0x{expected:04X}, got 0x{actual:04X}"
                )
            }
            Self::ReplayRejected { seq, highest_seq } => {
                write!(
                    f,
                    "SDLS replay rejected: seq {seq} (highest accepted {highest_seq})"
                )
            }
            Self::AuthenticationFailed => f.write_str("SDLS AES-128-GCM authentication failed"),
            Self::SequenceExhausted => f.write_str("SDLS transmit sequence number exhausted"),
        }
    }
}

/// CCSDS 355.0-B-2 security header (`2-byte big-endian SPI || 12-byte GCM IV`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SdlsSecurityHeader {
    /// Security Parameter Index identifying the Security Association.
    pub spi: u16,
    /// 96-bit AES-GCM initialization vector (`4-byte salt || 8-byte big-endian sequence`).
    pub iv: [u8; SDLS_IV_LEN],
}

impl SdlsSecurityHeader {
    /// Parses a 14-byte SDLS security header from the start of `input`.
    ///
    /// # Errors
    ///
    /// Returns [`SdlsError::BufferTooShort`] if `input.len() < SDLS_HEADER_LEN`.
    pub fn parse(input: &[u8]) -> Result<Self, SdlsError> {
        let header = input
            .get(..SDLS_HEADER_LEN)
            .ok_or(SdlsError::BufferTooShort {
                actual: input.len(),
                minimum: SDLS_HEADER_LEN,
            })?;
        let raw =
            <[u8; SDLS_HEADER_LEN]>::try_from(header).map_err(|_| SdlsError::BufferTooShort {
                actual: input.len(),
                minimum: SDLS_HEADER_LEN,
            })?;
        Ok(Self {
            spi: u16::from_be_bytes([raw[0], raw[1]]),
            iv: [
                raw[2], raw[3], raw[4], raw[5], raw[6], raw[7], raw[8], raw[9], raw[10], raw[11],
                raw[12], raw[13],
            ],
        })
    }

    /// Serializes this header as a fixed 14-byte array.
    #[must_use]
    const fn to_bytes(self) -> [u8; SDLS_HEADER_LEN] {
        let spi = self.spi.to_be_bytes();
        [
            spi[0],
            spi[1],
            self.iv[0],
            self.iv[1],
            self.iv[2],
            self.iv[3],
            self.iv[4],
            self.iv[5],
            self.iv[6],
            self.iv[7],
            self.iv[8],
            self.iv[9],
            self.iv[10],
            self.iv[11],
        ]
    }

    /// Encodes this 14-byte SDLS security header into the start of `out`.
    ///
    /// # Errors
    ///
    /// Returns [`SdlsError::OutputTooSmall`] if `out.len() < SDLS_HEADER_LEN`.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, SdlsError> {
        let actual = out.len();
        let dst = out
            .get_mut(..SDLS_HEADER_LEN)
            .ok_or(SdlsError::OutputTooSmall {
                required: SDLS_HEADER_LEN,
                actual,
            })?;
        dst.copy_from_slice(&self.to_bytes());
        Ok(SDLS_HEADER_LEN)
    }

    /// Extracts the 64-bit big-endian anti-replay sequence number from IV bytes `4..12`.
    #[must_use]
    pub const fn sequence_number(&self) -> u64 {
        u64::from_be_bytes([
            self.iv[4],
            self.iv[5],
            self.iv[6],
            self.iv[7],
            self.iv[8],
            self.iv[9],
            self.iv[10],
            self.iv[11],
        ])
    }
}

/// CCSDS 355.0-B-2 Security Association state for AES-128-GCM framing and anti-replay.
#[derive(Clone)]
pub struct SdlsSecurityAssociation {
    spi: u16,
    service_type: SdlsServiceType,
    key: [u8; SDLS_KEY_LEN],
    iv_salt: [u8; SDLS_IV_SALT_LEN],
    tx_seq: u64,
    rx_highest_seq: u64,
    rx_initialized: bool,
    rx_window_bitmap: u64,
}

impl fmt::Debug for SdlsSecurityAssociation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SdlsSecurityAssociation")
            .field("spi", &self.spi)
            .field("service_type", &self.service_type)
            .field("key", &"[REDACTED]")
            .field("iv_salt", &self.iv_salt)
            .field("tx_seq", &self.tx_seq)
            .field("rx_highest_seq", &self.rx_highest_seq)
            .field("rx_initialized", &self.rx_initialized)
            .field("rx_window_bitmap", &self.rx_window_bitmap)
            .finish()
    }
}

impl SdlsSecurityAssociation {
    /// Constructs a new Security Association with transmit sequence `0` and an empty RX window.
    #[must_use]
    pub const fn new(
        spi: u16,
        service_type: SdlsServiceType,
        key: [u8; SDLS_KEY_LEN],
        iv_salt: [u8; SDLS_IV_SALT_LEN],
    ) -> Self {
        Self {
            spi,
            service_type,
            key,
            iv_salt,
            tx_seq: 0,
            rx_highest_seq: 0,
            rx_initialized: false,
            rx_window_bitmap: 0,
        }
    }

    /// Returns the Security Parameter Index configured for this SA.
    #[must_use]
    pub const fn spi(&self) -> u16 {
        self.spi
    }

    /// Returns the SDLS security service type configured for this SA.
    #[must_use]
    pub const fn service_type(&self) -> SdlsServiceType {
        self.service_type
    }

    /// Returns the next transmit sequence number that will be assigned.
    #[must_use]
    pub const fn tx_seq(&self) -> u64 {
        self.tx_seq
    }

    /// Returns the highest authenticated receive sequence number accepted so far.
    #[must_use]
    pub const fn rx_highest_seq(&self) -> u64 {
        self.rx_highest_seq
    }

    /// Pure anti-replay check against the 64-frame sliding window without mutating state.
    const fn check_replay_window(&self, seq: u64) -> Result<(), SdlsError> {
        if !self.rx_initialized || seq > self.rx_highest_seq {
            return Ok(());
        }
        let delta = self.rx_highest_seq - seq;
        if delta >= SDLS_REPLAY_WINDOW_SIZE {
            return Err(SdlsError::ReplayRejected {
                seq,
                highest_seq: self.rx_highest_seq,
            });
        }
        if (self.rx_window_bitmap & (1u64 << delta)) != 0 {
            return Err(SdlsError::ReplayRejected {
                seq,
                highest_seq: self.rx_highest_seq,
            });
        }
        Ok(())
    }

    /// Records `seq` in the 64-frame sliding replay window after authentication succeeds.
    const fn update_replay_window(&mut self, seq: u64) {
        if !self.rx_initialized {
            self.rx_initialized = true;
            self.rx_highest_seq = seq;
            self.rx_window_bitmap = 1;
            return;
        }
        if seq > self.rx_highest_seq {
            let shift = seq - self.rx_highest_seq;
            if shift >= SDLS_REPLAY_WINDOW_SIZE {
                self.rx_window_bitmap = 1;
            } else {
                self.rx_window_bitmap = (self.rx_window_bitmap << shift) | 1;
            }
            self.rx_highest_seq = seq;
        } else {
            let delta = self.rx_highest_seq - seq;
            if delta < SDLS_REPLAY_WINDOW_SIZE {
                self.rx_window_bitmap |= 1u64 << delta;
            }
        }
    }

    /// Applies SDLS security to `payload`, writing `header || body || tag` into `out`.
    ///
    /// For [`SdlsServiceType::AuthenticatedEncryption`], `payload` is encrypted in place inside
    /// `out` and authenticated together with `aad || header`. For
    /// [`SdlsServiceType::AuthenticationOnly`], `payload` is copied in plaintext and authenticated
    /// as part of `aad || header || payload`.
    ///
    /// # Errors
    ///
    /// Returns [`SdlsError::OutputTooSmall`] if `out` cannot fit `payload.len() + SDLS_OVERHEAD_LEN`,
    /// or [`SdlsError::SequenceExhausted`] if `tx_seq` has reached `u64::MAX`.
    pub fn apply_security(
        &mut self,
        aad: &[u8],
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, SdlsError> {
        let out_len = out.len();
        let required =
            payload
                .len()
                .checked_add(SDLS_OVERHEAD_LEN)
                .ok_or(SdlsError::OutputTooSmall {
                    required: usize::MAX,
                    actual: out_len,
                })?;
        if out_len < required {
            return Err(SdlsError::OutputTooSmall {
                required,
                actual: out_len,
            });
        }
        let next_seq = self
            .tx_seq
            .checked_add(1)
            .ok_or(SdlsError::SequenceExhausted)?;

        let seq_bytes = self.tx_seq.to_be_bytes();
        let iv = [
            self.iv_salt[0],
            self.iv_salt[1],
            self.iv_salt[2],
            self.iv_salt[3],
            seq_bytes[0],
            seq_bytes[1],
            seq_bytes[2],
            seq_bytes[3],
            seq_bytes[4],
            seq_bytes[5],
            seq_bytes[6],
            seq_bytes[7],
        ];
        let header = SdlsSecurityHeader { spi: self.spi, iv };
        let header_bytes = header.to_bytes();

        let body_end = SDLS_HEADER_LEN + payload.len();
        let tag_end = body_end + SDLS_TAG_LEN;

        let hdr_dst = out
            .get_mut(..SDLS_HEADER_LEN)
            .ok_or(SdlsError::OutputTooSmall {
                required,
                actual: out_len,
            })?;
        hdr_dst.copy_from_slice(&header_bytes);

        let body_dst = out
            .get_mut(SDLS_HEADER_LEN..body_end)
            .ok_or(SdlsError::OutputTooSmall {
                required,
                actual: out_len,
            })?;
        body_dst.copy_from_slice(payload);

        let rk = expand_key(&self.key);
        let j0 = initial_counter_block(&iv);

        if matches!(self.service_type, SdlsServiceType::AuthenticatedEncryption) {
            gctr_in_place(&rk, inc32(j0), body_dst);
        }

        let tag = compute_sdls_tag(&rk, j0, self.service_type, aad, &header_bytes, body_dst);

        let tag_dst = out
            .get_mut(body_end..tag_end)
            .ok_or(SdlsError::OutputTooSmall {
                required,
                actual: out_len,
            })?;
        tag_dst.copy_from_slice(&tag);

        self.tx_seq = next_seq;
        Ok(required)
    }

    /// Verifies and (if configured) decrypts an SDLS-protected frame into `out`.
    ///
    /// Performs SPI validation, pure replay-window screening, and constant-time tag verification
    /// before decrypting or updating the replay window.
    ///
    /// # Errors
    ///
    /// Returns [`SdlsError`] if `secured` is too short, the SPI mismatches, the sequence number is
    /// rejected by the replay window, `out` is too small, or tag verification fails.
    pub fn process_security(
        &mut self,
        aad: &[u8],
        secured: &[u8],
        out: &mut [u8],
    ) -> Result<usize, SdlsError> {
        let secured_len = secured.len();
        if secured_len < SDLS_OVERHEAD_LEN {
            return Err(SdlsError::BufferTooShort {
                actual: secured_len,
                minimum: SDLS_OVERHEAD_LEN,
            });
        }

        let header = SdlsSecurityHeader::parse(secured)?;
        if header.spi != self.spi {
            return Err(SdlsError::UnknownSpi {
                expected: self.spi,
                actual: header.spi,
            });
        }

        let seq = header.sequence_number();
        self.check_replay_window(seq)?;

        let payload_len = secured_len - SDLS_OVERHEAD_LEN;
        let out_len = out.len();
        if out_len < payload_len {
            return Err(SdlsError::OutputTooSmall {
                required: payload_len,
                actual: out_len,
            });
        }

        let body_end = SDLS_HEADER_LEN + payload_len;
        let header_slice = secured
            .get(..SDLS_HEADER_LEN)
            .ok_or(SdlsError::BufferTooShort {
                actual: secured_len,
                minimum: SDLS_OVERHEAD_LEN,
            })?;
        let header_bytes = <[u8; SDLS_HEADER_LEN]>::try_from(header_slice).map_err(|_| {
            SdlsError::BufferTooShort {
                actual: secured_len,
                minimum: SDLS_OVERHEAD_LEN,
            }
        })?;
        let body = secured
            .get(SDLS_HEADER_LEN..body_end)
            .ok_or(SdlsError::BufferTooShort {
                actual: secured_len,
                minimum: SDLS_OVERHEAD_LEN,
            })?;
        let tag_slice =
            secured
                .get(body_end..body_end + SDLS_TAG_LEN)
                .ok_or(SdlsError::BufferTooShort {
                    actual: secured_len,
                    minimum: SDLS_OVERHEAD_LEN,
                })?;
        let received_tag =
            <[u8; SDLS_TAG_LEN]>::try_from(tag_slice).map_err(|_| SdlsError::BufferTooShort {
                actual: secured_len,
                minimum: SDLS_OVERHEAD_LEN,
            })?;

        let rk = expand_key(&self.key);
        let j0 = initial_counter_block(&header.iv);
        let expected_tag = compute_sdls_tag(&rk, j0, self.service_type, aad, &header_bytes, body);
        if !ct_eq_16(&expected_tag, &received_tag) {
            return Err(SdlsError::AuthenticationFailed);
        }

        let dst = out
            .get_mut(..payload_len)
            .ok_or(SdlsError::OutputTooSmall {
                required: payload_len,
                actual: out_len,
            })?;
        dst.copy_from_slice(body);
        if matches!(self.service_type, SdlsServiceType::AuthenticatedEncryption) {
            gctr_in_place(&rk, inc32(j0), dst);
        }

        self.update_replay_window(seq);
        Ok(payload_len)
    }
}

/// Encrypts a single 16-byte block with AES-128 (FIPS 197).
#[must_use]
pub fn aes128_encrypt_block(key: &[u8; SDLS_KEY_LEN], block: [u8; 16]) -> [u8; 16] {
    let rk = expand_key(key);
    aes128_encrypt_block_with_keys(&rk, block)
}

/// Encrypts `buf` in place using AES-128-GCM (NIST SP 800-38D) and returns the 16-byte tag.
#[must_use]
pub fn aes128_gcm_encrypt_in_place(
    key: &[u8; SDLS_KEY_LEN],
    iv: &[u8; SDLS_IV_LEN],
    aad: &[u8],
    buf: &mut [u8],
) -> [u8; SDLS_TAG_LEN] {
    let rk = expand_key(key);
    let h = aes128_encrypt_block_with_keys(&rk, [0u8; 16]);
    let j0 = initial_counter_block(iv);

    gctr_in_place(&rk, inc32(j0), buf);

    let mut ghash = GhashState::new(h);
    ghash.update_aad(aad);
    ghash.finish_aad();
    ghash.update_ciphertext(buf);
    let s = ghash.finalize();

    xor_block(s, aes128_encrypt_block_with_keys(&rk, j0))
}

/// Authenticates and decrypts `buf` in place using AES-128-GCM (NIST SP 800-38D).
///
/// The 16-byte authentication tag is verified in constant time **before** `buf` is modified.
/// On mismatch, `buf` is left untouched and [`SdlsError::AuthenticationFailed`] is returned.
///
/// # Errors
///
/// Returns [`SdlsError::AuthenticationFailed`] if the computed tag does not match `tag`.
pub fn aes128_gcm_decrypt_in_place(
    key: &[u8; SDLS_KEY_LEN],
    iv: &[u8; SDLS_IV_LEN],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; SDLS_TAG_LEN],
) -> Result<(), SdlsError> {
    let rk = expand_key(key);
    let h = aes128_encrypt_block_with_keys(&rk, [0u8; 16]);
    let j0 = initial_counter_block(iv);

    let mut ghash = GhashState::new(h);
    ghash.update_aad(aad);
    ghash.finish_aad();
    ghash.update_ciphertext(buf);
    let s = ghash.finalize();
    let expected_tag = xor_block(s, aes128_encrypt_block_with_keys(&rk, j0));

    if !ct_eq_16(&expected_tag, tag) {
        return Err(SdlsError::AuthenticationFailed);
    }

    gctr_in_place(&rk, inc32(j0), buf);
    Ok(())
}

/// Computes an AES-128-GCM authentication tag over `aad` with an empty ciphertext.
#[must_use]
pub fn aes128_gcm_auth_tag(
    key: &[u8; SDLS_KEY_LEN],
    iv: &[u8; SDLS_IV_LEN],
    aad: &[u8],
) -> [u8; SDLS_TAG_LEN] {
    aes128_gcm_encrypt_in_place(key, iv, aad, &mut [])
}

fn compute_sdls_tag(
    rk: &[[u8; 16]; 11],
    j0: [u8; 16],
    service_type: SdlsServiceType,
    aad: &[u8],
    header: &[u8; SDLS_HEADER_LEN],
    body: &[u8],
) -> [u8; SDLS_TAG_LEN] {
    let h = aes128_encrypt_block_with_keys(rk, [0u8; 16]);
    let mut ghash = GhashState::new(h);
    ghash.update_aad(aad);
    ghash.update_aad(header);
    match service_type {
        SdlsServiceType::AuthenticationOnly => {
            ghash.update_aad(body);
            ghash.finish_aad();
        }
        SdlsServiceType::AuthenticatedEncryption => {
            ghash.finish_aad();
            ghash.update_ciphertext(body);
        }
    }
    let s = ghash.finalize();
    xor_block(s, aes128_encrypt_block_with_keys(rk, j0))
}

fn next_round_key(prev: [u8; 16], rcon: u8) -> [u8; 16] {
    let w0_0 = prev[0] ^ SBOX[usize::from(prev[13])] ^ rcon;
    let w0_1 = prev[1] ^ SBOX[usize::from(prev[14])];
    let w0_2 = prev[2] ^ SBOX[usize::from(prev[15])];
    let w0_3 = prev[3] ^ SBOX[usize::from(prev[12])];

    let w1_0 = prev[4] ^ w0_0;
    let w1_1 = prev[5] ^ w0_1;
    let w1_2 = prev[6] ^ w0_2;
    let w1_3 = prev[7] ^ w0_3;

    let w2_0 = prev[8] ^ w1_0;
    let w2_1 = prev[9] ^ w1_1;
    let w2_2 = prev[10] ^ w1_2;
    let w2_3 = prev[11] ^ w1_3;

    let w3_0 = prev[12] ^ w2_0;
    let w3_1 = prev[13] ^ w2_1;
    let w3_2 = prev[14] ^ w2_2;
    let w3_3 = prev[15] ^ w2_3;

    [
        w0_0, w0_1, w0_2, w0_3, w1_0, w1_1, w1_2, w1_3, w2_0, w2_1, w2_2, w2_3, w3_0, w3_1, w3_2,
        w3_3,
    ]
}

fn expand_key(key: &[u8; SDLS_KEY_LEN]) -> [[u8; 16]; 11] {
    let k0 = *key;
    let k1 = next_round_key(k0, RCON[0]);
    let k2 = next_round_key(k1, RCON[1]);
    let k3 = next_round_key(k2, RCON[2]);
    let k4 = next_round_key(k3, RCON[3]);
    let k5 = next_round_key(k4, RCON[4]);
    let k6 = next_round_key(k5, RCON[5]);
    let k7 = next_round_key(k6, RCON[6]);
    let k8 = next_round_key(k7, RCON[7]);
    let k9 = next_round_key(k8, RCON[8]);
    let k10 = next_round_key(k9, RCON[9]);
    [k0, k1, k2, k3, k4, k5, k6, k7, k8, k9, k10]
}

fn sub_bytes(s: [u8; 16]) -> [u8; 16] {
    [
        SBOX[usize::from(s[0])],
        SBOX[usize::from(s[1])],
        SBOX[usize::from(s[2])],
        SBOX[usize::from(s[3])],
        SBOX[usize::from(s[4])],
        SBOX[usize::from(s[5])],
        SBOX[usize::from(s[6])],
        SBOX[usize::from(s[7])],
        SBOX[usize::from(s[8])],
        SBOX[usize::from(s[9])],
        SBOX[usize::from(s[10])],
        SBOX[usize::from(s[11])],
        SBOX[usize::from(s[12])],
        SBOX[usize::from(s[13])],
        SBOX[usize::from(s[14])],
        SBOX[usize::from(s[15])],
    ]
}

const fn shift_rows(s: [u8; 16]) -> [u8; 16] {
    [
        s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3], s[8], s[13], s[2], s[7], s[12], s[1],
        s[6], s[11],
    ]
}

const fn xtime(b: u8) -> u8 {
    let shifted = b << 1;
    let mask = 0u8.wrapping_sub(b >> 7);
    shifted ^ (0x1B & mask)
}

const fn mix_column(a0: u8, a1: u8, a2: u8, a3: u8) -> [u8; 4] {
    let t = a0 ^ a1 ^ a2 ^ a3;
    [
        a0 ^ t ^ xtime(a0 ^ a1),
        a1 ^ t ^ xtime(a1 ^ a2),
        a2 ^ t ^ xtime(a2 ^ a3),
        a3 ^ t ^ xtime(a3 ^ a0),
    ]
}

const fn mix_columns(s: [u8; 16]) -> [u8; 16] {
    let c0 = mix_column(s[0], s[1], s[2], s[3]);
    let c1 = mix_column(s[4], s[5], s[6], s[7]);
    let c2 = mix_column(s[8], s[9], s[10], s[11]);
    let c3 = mix_column(s[12], s[13], s[14], s[15]);
    [
        c0[0], c0[1], c0[2], c0[3], c1[0], c1[1], c1[2], c1[3], c2[0], c2[1], c2[2], c2[3], c3[0],
        c3[1], c3[2], c3[3],
    ]
}

const fn xor_block(a: [u8; 16], b: [u8; 16]) -> [u8; 16] {
    [
        a[0] ^ b[0],
        a[1] ^ b[1],
        a[2] ^ b[2],
        a[3] ^ b[3],
        a[4] ^ b[4],
        a[5] ^ b[5],
        a[6] ^ b[6],
        a[7] ^ b[7],
        a[8] ^ b[8],
        a[9] ^ b[9],
        a[10] ^ b[10],
        a[11] ^ b[11],
        a[12] ^ b[12],
        a[13] ^ b[13],
        a[14] ^ b[14],
        a[15] ^ b[15],
    ]
}

fn aes_round(state: [u8; 16], round_key: [u8; 16]) -> [u8; 16] {
    xor_block(mix_columns(shift_rows(sub_bytes(state))), round_key)
}

fn aes128_encrypt_block_with_keys(rk: &[[u8; 16]; 11], block: [u8; 16]) -> [u8; 16] {
    let [k0, ref middle @ .., k10] = *rk;
    let mut state = xor_block(block, k0);
    for round_key in middle {
        state = aes_round(state, *round_key);
    }
    xor_block(shift_rows(sub_bytes(state)), k10)
}

const fn initial_counter_block(iv: &[u8; SDLS_IV_LEN]) -> [u8; 16] {
    [
        iv[0], iv[1], iv[2], iv[3], iv[4], iv[5], iv[6], iv[7], iv[8], iv[9], iv[10], iv[11], 0, 0,
        0, 1,
    ]
}

const fn inc32(block: [u8; 16]) -> [u8; 16] {
    let ctr = u32::from_be_bytes([block[12], block[13], block[14], block[15]]).wrapping_add(1);
    let c = ctr.to_be_bytes();
    [
        block[0], block[1], block[2], block[3], block[4], block[5], block[6], block[7], block[8],
        block[9], block[10], block[11], c[0], c[1], c[2], c[3],
    ]
}

fn gctr_in_place(rk: &[[u8; 16]; 11], mut counter: [u8; 16], buf: &mut [u8]) {
    let mut chunks = buf.chunks_exact_mut(16);
    for chunk in &mut chunks {
        let keystream = aes128_encrypt_block_with_keys(rk, counter);
        for (b, k) in chunk.iter_mut().zip(keystream.iter()) {
            *b ^= *k;
        }
        counter = inc32(counter);
    }
    let rem = chunks.into_remainder();
    if !rem.is_empty() {
        let keystream = aes128_encrypt_block_with_keys(rk, counter);
        for (b, k) in rem.iter_mut().zip(keystream.iter()) {
            *b ^= *k;
        }
    }
}

/// Branchless bit-by-bit multiplication in `GF(2^128)` (NIST SP 800-38D Algorithm 1).
const fn gf128_mul(lhs: u128, rhs: u128) -> u128 {
    let mut product = 0u128;
    let mut acc = rhs;
    let mut bit_idx = 0u32;
    while bit_idx < 128 {
        let bit = (lhs >> (127 - bit_idx)) & 1;
        let product_mask = 0u128.wrapping_sub(bit);
        product ^= acc & product_mask;

        let lsb = acc & 1;
        let reduce_mask = 0u128.wrapping_sub(lsb);
        acc = (acc >> 1) ^ (GHASH_R & reduce_mask);

        bit_idx += 1;
    }
    product
}

/// Constant-time 16-byte equality check using bitwise OR accumulation.
const fn ct_eq_16(a: &[u8; SDLS_TAG_LEN], b: &[u8; SDLS_TAG_LEN]) -> bool {
    let diff = (a[0] ^ b[0])
        | (a[1] ^ b[1])
        | (a[2] ^ b[2])
        | (a[3] ^ b[3])
        | (a[4] ^ b[4])
        | (a[5] ^ b[5])
        | (a[6] ^ b[6])
        | (a[7] ^ b[7])
        | (a[8] ^ b[8])
        | (a[9] ^ b[9])
        | (a[10] ^ b[10])
        | (a[11] ^ b[11])
        | (a[12] ^ b[12])
        | (a[13] ^ b[13])
        | (a[14] ^ b[14])
        | (a[15] ^ b[15]);
    diff == 0
}

/// Zero-allocation streaming GHASH accumulator over chained AAD and ciphertext slices.
struct GhashState {
    h: u128,
    state: u128,
    buf: [u8; 16],
    buf_len: usize,
    aad_bytes: u64,
    ct_bytes: u64,
}

impl GhashState {
    const fn new(h_bytes: [u8; 16]) -> Self {
        Self {
            h: u128::from_be_bytes(h_bytes),
            state: 0,
            buf: [0u8; 16],
            buf_len: 0,
            aad_bytes: 0,
            ct_bytes: 0,
        }
    }

    const fn absorb_block(&mut self, block: [u8; 16]) {
        self.state = gf128_mul(self.state ^ u128::from_be_bytes(block), self.h);
    }

    fn update_aad(&mut self, data: &[u8]) {
        self.aad_bytes = self.aad_bytes.wrapping_add(data.len() as u64);
        self.update(data);
    }

    fn update_ciphertext(&mut self, data: &[u8]) {
        self.ct_bytes = self.ct_bytes.wrapping_add(data.len() as u64);
        self.update(data);
    }

    fn update(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let take = 16usize.saturating_sub(self.buf_len).min(data.len());
            if let (Some(dst), Some(src)) = (self.buf.get_mut(self.buf_len..), data.get(..take)) {
                let mut copied = 0usize;
                for (d, &s) in dst.iter_mut().zip(src.iter()) {
                    *d = s;
                    copied += 1;
                }
                self.buf_len = self.buf_len.saturating_add(copied);
            }
            data = data.get(take..).unwrap_or(&[]);
            if self.buf_len < 16 {
                return;
            }
            self.absorb_block(self.buf);
            self.buf = [0u8; 16];
            self.buf_len = 0;
        }
        let mut chunks = data.chunks_exact(16);
        for chunk in &mut chunks {
            if let Ok(block) = <[u8; 16]>::try_from(chunk) {
                self.absorb_block(block);
            }
        }
        let rem = chunks.remainder();
        let mut copied = 0usize;
        for (d, &s) in self.buf.iter_mut().zip(rem.iter()) {
            *d = s;
            copied += 1;
        }
        self.buf_len = copied;
    }

    const fn flush_padded(&mut self) {
        if self.buf_len > 0 {
            // Remaining bytes of `self.buf` are always zeroed after reset.
            self.absorb_block(self.buf);
            self.buf = [0u8; 16];
            self.buf_len = 0;
        }
    }

    const fn finish_aad(&mut self) {
        self.flush_padded();
    }

    const fn finalize(mut self) -> [u8; 16] {
        self.flush_padded();
        let a = self.aad_bytes.wrapping_mul(8).to_be_bytes();
        let c = self.ct_bytes.wrapping_mul(8).to_be_bytes();
        let len_block = [
            a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], c[0], c[1], c[2], c[3], c[4], c[5],
            c[6], c[7],
        ];
        self.absorb_block(len_block);
        self.state.to_be_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fips_197_aes128_test_vector() {
        let key: [u8; 16] = [
            0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6, 0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF,
            0x4F, 0x3C,
        ];
        let pt: [u8; 16] = [
            0x32, 0x43, 0xF6, 0xA8, 0x88, 0x5A, 0x30, 0x8D, 0x31, 0x31, 0x98, 0xA2, 0xE0, 0x37,
            0x07, 0x34,
        ];
        let expected_ct: [u8; 16] = [
            0x39, 0x25, 0x84, 0x1D, 0x02, 0xDC, 0x09, 0xFB, 0xDC, 0x11, 0x85, 0x97, 0x19, 0x6A,
            0x0B, 0x32,
        ];
        assert_eq!(aes128_encrypt_block(&key, pt), expected_ct);
    }

    #[test]
    fn nist_sp_800_38d_test_case_1() {
        let key = [0u8; 16];
        let iv = [0u8; 12];
        let expected_tag: [u8; 16] = [
            0x58, 0xE2, 0xFC, 0xCE, 0xFA, 0x7E, 0x30, 0x61, 0x36, 0x7F, 0x1D, 0x57, 0xA4, 0xE7,
            0x45, 0x5A,
        ];
        let mut buf: [u8; 0] = [];
        let tag = aes128_gcm_encrypt_in_place(&key, &iv, &[], &mut buf);
        assert_eq!(tag, expected_tag);
        assert_eq!(aes128_gcm_auth_tag(&key, &iv, &[]), expected_tag);
        assert_eq!(
            aes128_gcm_decrypt_in_place(&key, &iv, &[], &mut buf, &tag),
            Ok(())
        );
    }

    #[test]
    fn nist_sp_800_38d_test_case_2() {
        let key = [0u8; 16];
        let iv = [0u8; 12];
        let mut buf = [0u8; 16];
        let expected_ct: [u8; 16] = [
            0x03, 0x88, 0xDA, 0xCE, 0x60, 0xB6, 0xA3, 0x92, 0xF3, 0x28, 0xC2, 0xB9, 0x71, 0xB2,
            0xFE, 0x78,
        ];
        let expected_tag: [u8; 16] = [
            0xAB, 0x6E, 0x47, 0xD4, 0x2C, 0xEC, 0x13, 0xBD, 0xF5, 0x3A, 0x67, 0xB2, 0x12, 0x57,
            0xBD, 0xDF,
        ];

        let tag = aes128_gcm_encrypt_in_place(&key, &iv, &[], &mut buf);
        assert_eq!(buf, expected_ct);
        assert_eq!(tag, expected_tag);

        aes128_gcm_decrypt_in_place(&key, &iv, &[], &mut buf, &tag).expect("decrypt TC2");
        assert_eq!(buf, [0u8; 16]);
    }

    #[test]
    fn nist_sp_800_38d_test_case_3() {
        let key: [u8; 16] = [
            0xFE, 0xFF, 0xE9, 0x92, 0x86, 0x65, 0x73, 0x1C, 0x6D, 0x6A, 0x8F, 0x94, 0x67, 0x30,
            0x83, 0x08,
        ];
        let iv: [u8; 12] = [
            0xCA, 0xFE, 0xBA, 0xBE, 0xFA, 0xCE, 0xDB, 0xAD, 0xDE, 0xCA, 0xF8, 0x88,
        ];
        let pt: [u8; 64] = [
            0xD9, 0x31, 0x32, 0x25, 0xF8, 0x84, 0x06, 0xE5, 0xA5, 0x59, 0x09, 0xC5, 0xAF, 0xF5,
            0x26, 0x9A, 0x86, 0xA7, 0xA9, 0x53, 0x15, 0x34, 0xF7, 0xDA, 0x2E, 0x4C, 0x30, 0x3D,
            0x8A, 0x31, 0x8A, 0x72, 0x1C, 0x3C, 0x0C, 0x95, 0x95, 0x68, 0x09, 0x53, 0x2F, 0xCF,
            0x0E, 0x24, 0x49, 0xA6, 0xB5, 0x25, 0xB1, 0x6A, 0xED, 0xF5, 0xAA, 0x0D, 0xE6, 0x57,
            0xBA, 0x63, 0x7B, 0x39, 0x1A, 0xAF, 0xD2, 0x55,
        ];
        let expected_ct: [u8; 64] = [
            0x42, 0x83, 0x1E, 0xC2, 0x21, 0x77, 0x74, 0x24, 0x4B, 0x72, 0x21, 0xB7, 0x84, 0xD0,
            0xD4, 0x9C, 0xE3, 0xAA, 0x21, 0x2F, 0x2C, 0x02, 0xA4, 0xE0, 0x35, 0xC1, 0x7E, 0x23,
            0x29, 0xAC, 0xA1, 0x2E, 0x21, 0xD5, 0x14, 0xB2, 0x54, 0x66, 0x93, 0x1C, 0x7D, 0x8F,
            0x6A, 0x5A, 0xAC, 0x84, 0xAA, 0x05, 0x1B, 0xA3, 0x0B, 0x39, 0x6A, 0x0A, 0xAC, 0x97,
            0x3D, 0x58, 0xE0, 0x91, 0x47, 0x3F, 0x59, 0x85,
        ];
        let expected_tag: [u8; 16] = [
            0x4D, 0x5C, 0x2A, 0xF3, 0x27, 0xCD, 0x64, 0xA6, 0x2C, 0xF3, 0x5A, 0xBD, 0x2B, 0xA6,
            0xFA, 0xB4,
        ];

        let mut buf = pt;
        let tag = aes128_gcm_encrypt_in_place(&key, &iv, &[], &mut buf);
        assert_eq!(buf, expected_ct);
        assert_eq!(tag, expected_tag);

        aes128_gcm_decrypt_in_place(&key, &iv, &[], &mut buf, &tag).expect("decrypt TC3");
        assert_eq!(buf, pt);
    }

    #[test]
    fn nist_sp_800_38d_test_case_4() {
        let key: [u8; 16] = [
            0xFE, 0xFF, 0xE9, 0x92, 0x86, 0x65, 0x73, 0x1C, 0x6D, 0x6A, 0x8F, 0x94, 0x67, 0x30,
            0x83, 0x08,
        ];
        let iv: [u8; 12] = [
            0xCA, 0xFE, 0xBA, 0xBE, 0xFA, 0xCE, 0xDB, 0xAD, 0xDE, 0xCA, 0xF8, 0x88,
        ];
        let pt: [u8; 60] = [
            0xD9, 0x31, 0x32, 0x25, 0xF8, 0x84, 0x06, 0xE5, 0xA5, 0x59, 0x09, 0xC5, 0xAF, 0xF5,
            0x26, 0x9A, 0x86, 0xA7, 0xA9, 0x53, 0x15, 0x34, 0xF7, 0xDA, 0x2E, 0x4C, 0x30, 0x3D,
            0x8A, 0x31, 0x8A, 0x72, 0x1C, 0x3C, 0x0C, 0x95, 0x95, 0x68, 0x09, 0x53, 0x2F, 0xCF,
            0x0E, 0x24, 0x49, 0xA6, 0xB5, 0x25, 0xB1, 0x6A, 0xED, 0xF5, 0xAA, 0x0D, 0xE6, 0x57,
            0xBA, 0x63, 0x7B, 0x39,
        ];
        let aad: [u8; 20] = [
            0xFE, 0xED, 0xFA, 0xCE, 0xDE, 0xAD, 0xBE, 0xEF, 0xFE, 0xED, 0xFA, 0xCE, 0xDE, 0xAD,
            0xBE, 0xEF, 0xAB, 0xAD, 0xDA, 0xD2,
        ];
        let expected_ct: [u8; 60] = [
            0x42, 0x83, 0x1E, 0xC2, 0x21, 0x77, 0x74, 0x24, 0x4B, 0x72, 0x21, 0xB7, 0x84, 0xD0,
            0xD4, 0x9C, 0xE3, 0xAA, 0x21, 0x2F, 0x2C, 0x02, 0xA4, 0xE0, 0x35, 0xC1, 0x7E, 0x23,
            0x29, 0xAC, 0xA1, 0x2E, 0x21, 0xD5, 0x14, 0xB2, 0x54, 0x66, 0x93, 0x1C, 0x7D, 0x8F,
            0x6A, 0x5A, 0xAC, 0x84, 0xAA, 0x05, 0x1B, 0xA3, 0x0B, 0x39, 0x6A, 0x0A, 0xAC, 0x97,
            0x3D, 0x58, 0xE0, 0x91,
        ];
        let expected_tag: [u8; 16] = [
            0x5B, 0xC9, 0x4F, 0xBC, 0x32, 0x21, 0xA5, 0xDB, 0x94, 0xFA, 0xE9, 0x5A, 0xE7, 0x12,
            0x1A, 0x47,
        ];

        let mut buf = pt;
        let tag = aes128_gcm_encrypt_in_place(&key, &iv, &aad, &mut buf);
        assert_eq!(buf, expected_ct);
        assert_eq!(tag, expected_tag);

        aes128_gcm_decrypt_in_place(&key, &iv, &aad, &mut buf, &tag).expect("decrypt TC4");
        assert_eq!(buf, pt);
    }

    #[test]
    fn decrypt_leaves_buffer_untouched_on_tag_mismatch() {
        let key = [0x42u8; 16];
        let iv = [0x11u8; 12];
        let aad = b"CCSDS-TC-HDR";
        let mut ct = *b"SAFE_MODE_COMMAND_PAYLOAD_0001!!";
        let mut tag = aes128_gcm_encrypt_in_place(&key, &iv, aad, &mut ct);
        let original_ct = ct;
        tag[15] ^= 0x01;

        assert_eq!(
            aes128_gcm_decrypt_in_place(&key, &iv, aad, &mut ct, &tag),
            Err(SdlsError::AuthenticationFailed)
        );
        assert_eq!(ct, original_ct);
    }

    #[test]
    fn sdls_authenticated_encryption_tc_round_trip() {
        let key = [0xA5u8; SDLS_KEY_LEN];
        let salt = [0x53, 0x44, 0x4C, 0x53];
        let mut tx = SdlsSecurityAssociation::new(
            0x0101,
            SdlsServiceType::AuthenticatedEncryption,
            key,
            salt,
        );
        let mut rx = SdlsSecurityAssociation::new(
            0x0101,
            SdlsServiceType::AuthenticatedEncryption,
            key,
            salt,
        );

        // 5-byte CCSDS TC Transfer Frame primary header as AAD.
        let tc_header = [0x20, 0x42, 0x04, 0x1F, 0x00];
        let payload = b"TC[8,1] FUNC_EO_OPTICAL_CAPTURE";
        let mut secured = [0u8; 128];
        let secured_len = tx
            .apply_security(&tc_header, payload, &mut secured)
            .expect("apply AEAD");
        assert_eq!(secured_len, payload.len() + SDLS_OVERHEAD_LEN);
        assert_eq!(tx.tx_seq(), 1);
        assert_eq!(tx.spi(), 0x0101);
        assert_eq!(tx.service_type(), SdlsServiceType::AuthenticatedEncryption);

        let body = &secured[SDLS_HEADER_LEN..SDLS_HEADER_LEN + payload.len()];
        assert_ne!(body, payload);

        let mut recovered = [0u8; 128];
        let recovered_len = rx
            .process_security(&tc_header, &secured[..secured_len], &mut recovered)
            .expect("process AEAD");
        assert_eq!(&recovered[..recovered_len], payload);
        assert_eq!(rx.rx_highest_seq(), 0);
    }

    #[test]
    fn sdls_authentication_only_tm_round_trip() {
        let key = [0x3Cu8; SDLS_KEY_LEN];
        let salt = [0xDE, 0xAD, 0xBE, 0xEF];
        let mut tx =
            SdlsSecurityAssociation::new(0x0202, SdlsServiceType::AuthenticationOnly, key, salt);
        let mut rx =
            SdlsSecurityAssociation::new(0x0202, SdlsServiceType::AuthenticationOnly, key, salt);

        // 6-byte CCSDS TM Transfer Frame primary header as AAD.
        let tm_header = [0x01, 0x23, 0x10, 0x11, 0x00, 0x00];
        let payload = b"TM[3,25] OBC_HK_NOMINAL";
        let mut secured = [0u8; 128];
        let secured_len = tx
            .apply_security(&tm_header, payload, &mut secured)
            .expect("apply AuthOnly");
        assert_eq!(secured_len, payload.len() + SDLS_OVERHEAD_LEN);

        let body = &secured[SDLS_HEADER_LEN..SDLS_HEADER_LEN + payload.len()];
        assert_eq!(body, payload);

        let mut recovered = [0u8; 128];
        let recovered_len = rx
            .process_security(&tm_header, &secured[..secured_len], &mut recovered)
            .expect("process AuthOnly");
        assert_eq!(&recovered[..recovered_len], payload);
    }

    #[test]
    fn sdls_rejects_tampering_wrong_spi_and_replays() {
        let key = [0x77u8; SDLS_KEY_LEN];
        let salt = [0x01, 0x02, 0x03, 0x04];
        let mut tx = SdlsSecurityAssociation::new(
            0x0042,
            SdlsServiceType::AuthenticatedEncryption,
            key,
            salt,
        );
        let mut rx = SdlsSecurityAssociation::new(
            0x0042,
            SdlsServiceType::AuthenticatedEncryption,
            key,
            salt,
        );
        let mut wrong_spi_rx = SdlsSecurityAssociation::new(
            0x0099,
            SdlsServiceType::AuthenticatedEncryption,
            key,
            salt,
        );

        let aad = [0x20, 0x01, 0x02, 0x03, 0x04];
        let payload = b"PAYLOAD_1234567890";
        let mut secured = [0u8; 128];
        let len = tx
            .apply_security(&aad, payload, &mut secured)
            .expect("apply");
        let mut out = [0u8; 128];

        // Wrong SPI.
        assert_eq!(
            wrong_spi_rx.process_security(&aad, &secured[..len], &mut out),
            Err(SdlsError::UnknownSpi {
                expected: 0x0099,
                actual: 0x0042
            })
        );

        // Tampered ciphertext (must not advance RX replay window).
        let mut bad_ct = secured;
        bad_ct[SDLS_HEADER_LEN] ^= 0x01;
        assert_eq!(
            rx.process_security(&aad, &bad_ct[..len], &mut out),
            Err(SdlsError::AuthenticationFailed)
        );

        // Tampered AAD.
        let mut bad_aad = aad;
        bad_aad[2] ^= 0x80;
        assert_eq!(
            rx.process_security(&bad_aad, &secured[..len], &mut out),
            Err(SdlsError::AuthenticationFailed)
        );

        // Tampered tag.
        let mut bad_tag = secured;
        bad_tag[len - 1] ^= 0x40;
        assert_eq!(
            rx.process_security(&aad, &bad_tag[..len], &mut out),
            Err(SdlsError::AuthenticationFailed)
        );

        // Original frame still succeeds because failed checks did not mutate replay window.
        let n = rx
            .process_security(&aad, &secured[..len], &mut out)
            .expect("valid original");
        assert_eq!(&out[..n], payload);

        // Duplicate replay rejected.
        assert_eq!(
            rx.process_security(&aad, &secured[..len], &mut out),
            Err(SdlsError::ReplayRejected {
                seq: 0,
                highest_seq: 0
            })
        );
    }

    #[test]
    fn sdls_replay_window_out_of_order_and_too_old() {
        let key = [0x99u8; SDLS_KEY_LEN];
        let salt = [0xAA, 0xBB, 0xCC, 0xDD];
        let mut tx = SdlsSecurityAssociation::new(
            0x0007,
            SdlsServiceType::AuthenticatedEncryption,
            key,
            salt,
        );
        let mut rx = SdlsSecurityAssociation::new(
            0x0007,
            SdlsServiceType::AuthenticatedEncryption,
            key,
            salt,
        );
        let aad = [0x20, 0x00, 0x00, 0x00, 0x01];
        let payload = b"FRAME";

        // Generate 70 frames (seq 0..=69).
        let mut frames = [[0u8; 64]; 70];
        let mut lens = [0usize; 70];
        for (i, (frame, len)) in frames.iter_mut().zip(lens.iter_mut()).enumerate() {
            *len = tx
                .apply_security(&aad, payload, frame)
                .expect("apply frame");
            let hdr = SdlsSecurityHeader::parse(&frame[..*len]).expect("parse hdr");
            assert_eq!(hdr.sequence_number(), i as u64);
        }

        let mut out = [0u8; 64];

        // Accept seq 65 first (advances highest to 65).
        rx.process_security(&aad, &frames[65][..lens[65]], &mut out)
            .expect("accept 65");
        assert_eq!(rx.rx_highest_seq(), 65);

        // Out-of-order within window: seq 2 (delta = 63) accepted once, then rejected.
        rx.process_security(&aad, &frames[2][..lens[2]], &mut out)
            .expect("accept 2 out of order");
        assert_eq!(
            rx.process_security(&aad, &frames[2][..lens[2]], &mut out),
            Err(SdlsError::ReplayRejected {
                seq: 2,
                highest_seq: 65
            })
        );

        // Out-of-order mid-window: seq 40 accepted once, then rejected.
        rx.process_security(&aad, &frames[40][..lens[40]], &mut out)
            .expect("accept 40 out of order");
        assert_eq!(
            rx.process_security(&aad, &frames[40][..lens[40]], &mut out),
            Err(SdlsError::ReplayRejected {
                seq: 40,
                highest_seq: 65
            })
        );

        // Too old (delta = 64 and delta = 65 behind 65): rejected.
        assert_eq!(
            rx.process_security(&aad, &frames[1][..lens[1]], &mut out),
            Err(SdlsError::ReplayRejected {
                seq: 1,
                highest_seq: 65
            })
        );
        assert_eq!(
            rx.process_security(&aad, &frames[0][..lens[0]], &mut out),
            Err(SdlsError::ReplayRejected {
                seq: 0,
                highest_seq: 65
            })
        );

        // Advance to seq 69; seq 5 (delta = 64) now falls outside window.
        rx.process_security(&aad, &frames[69][..lens[69]], &mut out)
            .expect("accept 69");
        assert_eq!(
            rx.process_security(&aad, &frames[5][..lens[5]], &mut out),
            Err(SdlsError::ReplayRejected {
                seq: 5,
                highest_seq: 69
            })
        );
    }

    #[test]
    fn sdls_short_buffer_and_exhaustion_errors() {
        let key = [0x12u8; SDLS_KEY_LEN];
        let salt = [0x00, 0x00, 0x00, 0x01];
        let mut sa = SdlsSecurityAssociation::new(
            0x0001,
            SdlsServiceType::AuthenticatedEncryption,
            key,
            salt,
        );

        let mut small_hdr = [0u8; SDLS_HEADER_LEN - 1];
        assert_eq!(
            SdlsSecurityHeader::parse(&small_hdr),
            Err(SdlsError::BufferTooShort {
                actual: SDLS_HEADER_LEN - 1,
                minimum: SDLS_HEADER_LEN
            })
        );
        let hdr = SdlsSecurityHeader {
            spi: 0x1234,
            iv: [0xAB; SDLS_IV_LEN],
        };
        assert_eq!(
            hdr.encode(&mut small_hdr),
            Err(SdlsError::OutputTooSmall {
                required: SDLS_HEADER_LEN,
                actual: SDLS_HEADER_LEN - 1
            })
        );

        let mut hdr_buf = [0u8; SDLS_HEADER_LEN];
        assert_eq!(hdr.encode(&mut hdr_buf), Ok(SDLS_HEADER_LEN));
        assert_eq!(SdlsSecurityHeader::parse(&hdr_buf), Ok(hdr));

        let mut small_secured = [0u8; SDLS_OVERHEAD_LEN - 1];
        assert_eq!(
            sa.apply_security(&[], b"hi", &mut small_secured),
            Err(SdlsError::OutputTooSmall {
                required: 2 + SDLS_OVERHEAD_LEN,
                actual: SDLS_OVERHEAD_LEN - 1
            })
        );
        let mut out = [0u8; 64];
        assert_eq!(
            sa.process_security(&[], &small_secured, &mut out),
            Err(SdlsError::BufferTooShort {
                actual: SDLS_OVERHEAD_LEN - 1,
                minimum: SDLS_OVERHEAD_LEN
            })
        );

        let mut valid = [0u8; 64];
        let len = sa
            .apply_security(&[], b"HELLO", &mut valid)
            .expect("encode HELLO");
        let mut tiny_out = [0u8; 4];
        assert_eq!(
            sa.process_security(&[], &valid[..len], &mut tiny_out),
            Err(SdlsError::OutputTooSmall {
                required: 5,
                actual: 4
            })
        );

        // Sequence exhaustion check.
        sa.tx_seq = u64::MAX;
        assert_eq!(
            sa.apply_security(&[], b"hi", &mut valid),
            Err(SdlsError::SequenceExhausted)
        );
    }

    #[test]
    fn sdls_debug_redacts_key() {
        use core::fmt::Write as _;

        // No `alloc` in no_std test without std; verify formatting through core::fmt::Write.
        struct Spy {
            buf: [u8; 256],
            len: usize,
        }
        impl fmt::Write for Spy {
            fn write_str(&mut self, s: &str) -> fmt::Result {
                let bytes = s.as_bytes();
                let dst = self
                    .buf
                    .get_mut(self.len..self.len + bytes.len())
                    .ok_or(fmt::Error)?;
                dst.copy_from_slice(bytes);
                self.len += bytes.len();
                Ok(())
            }
        }

        let sa = SdlsSecurityAssociation::new(
            0x0001,
            SdlsServiceType::AuthenticationOnly,
            [0xEE; SDLS_KEY_LEN],
            [1, 2, 3, 4],
        );
        let mut spy = Spy {
            buf: [0u8; 256],
            len: 0,
        };
        let _ = write!(&mut spy, "{sa:?}");
        let formatted = core::str::from_utf8(&spy.buf[..spy.len]).expect("utf8");
        assert!(formatted.contains("[REDACTED]"));
        assert!(!formatted.contains("238")); // 0xEE decimal
    }
}
