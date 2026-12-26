//! `#![no_std]` CCSDS uplink & COP-1 feedback framing:
//!
//! * **CCSDS 232.0-B-4** TC Transfer Frame (5-byte primary header, 1-byte segment header,
//!   optional 2-byte CRC-16-CCITT FECF).
//! * **CCSDS 231.0-B-4** Communications Link Transmission Unit (CLTU) and SEC-DED BCH(63,56)
//!   forward error correction (`g(x) = x^7 + x^6 + x^2 + 1`).
//! * **CCSDS 232.1-B-2** COP-1 Communications Link Control Word (4-byte CLCW / OCF).

use core::fmt;

use crate::crc::crc16_ccitt;

/// Size of the CCSDS 232.0-B-4 TC Transfer Frame primary header in octets.
pub const TC_PRIMARY_HEADER_LEN: usize = 5;

/// Size of the optional Frame Error Control Field (CRC-16-CCITT) in octets.
pub const TC_FECF_LEN: usize = 2;

/// Maximum total length of a CCSDS 232.0-B-4 TC Transfer Frame in octets.
pub const MAX_TC_FRAME_LEN: usize = 1024;

/// CCSDS 231.0-B-4 CLTU 2-byte Start Sequence (`0xEB90`).
pub const CLTU_START_SEQ: [u8; 2] = [0xEB, 0x90];

/// CCSDS 231.0-B-4 CLTU 8-byte Tail Sequence.
pub const CLTU_TAIL_SEQ: [u8; 8] = [0xC5, 0xC5, 0xC5, 0xC5, 0xC5, 0xC5, 0xC5, 0x79];

/// CCSDS 231.0-B-4 fill octet used to pad a trailing partial BCH(63,56) codeblock.
pub const CLTU_FILL_BYTE: u8 = 0x55;

/// Number of information octets in a BCH(63,56) codeblock.
pub const BCH_DATA_LEN: usize = 7;

/// Total size of a BCH(63,56) codeblock (7 data octets + 7 parity bits + 1 filler bit).
pub const BCH_CODEBLOCK_LEN: usize = 8;

/// Unshifted low 7 bits of the CCSDS 231.0-B-4 BCH(63,56) generator polynomial
/// `g(x) = x^7 + x^6 + x^2 + 1` (`0b100_0101`).
const BCH_POLY_LOW7: u8 = 0x45;

/// Sentinel value in [`BCH_SYNDROME_TO_BIT`] indicating no unique single-bit match.
const BCH_NO_MATCH: u8 = 0xFF;

/// Errors returned while parsing, validating, or encoding CCSDS uplink/COP-1 structures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkError {
    /// Caller-supplied output buffer is too small for the encoded output.
    BufferTooShort {
        /// Bytes required.
        needed: usize,
        /// Bytes available.
        got: usize,
    },
    /// Input slice is shorter than the minimum valid length.
    FrameTooShort {
        /// Bytes provided.
        actual: usize,
        /// Minimum bytes required.
        minimum: usize,
    },
    /// Frame exceeds the protocol maximum length.
    FrameTooLong {
        /// Actual or requested frame length in bytes.
        actual: usize,
        /// Maximum allowed length in bytes.
        maximum: usize,
    },
    /// Header length field disagrees with the provided slice length.
    LengthMismatch {
        /// Total length implied by the header (`frame_length + 1`).
        expected: usize,
        /// Actual slice length.
        actual: usize,
    },
    /// Unsupported TC Transfer Frame version number (expected `0`).
    UnsupportedVersion {
        /// Version number found in the header.
        version: u8,
    },
    /// Virtual Channel ID out of 6-bit range (`0..=63`).
    InvalidVirtualChannel {
        /// Out-of-range VCID value.
        vcid: u8,
    },
    /// Spacecraft ID out of 10-bit range (`0..=0x03FF`).
    InvalidSpacecraftId {
        /// Out-of-range SCID value.
        scid: u16,
    },
    /// MAP ID out of 6-bit range (`0..=63`).
    InvalidMapId {
        /// Out-of-range MAP ID value.
        map_id: u8,
    },
    /// Sequence Flags out of 2-bit range (`0..=3`).
    InvalidSequenceFlags {
        /// Out-of-range sequence flags value.
        flags: u8,
    },
    /// Frame Error Control Field CRC-16-CCITT residue check failed (expected `0x0000`).
    FecfMismatch {
        /// Computed syndrome residue over the full frame including FECF.
        computed: u16,
    },
    /// CLTU does not begin with [`CLTU_START_SEQ`].
    InvalidStartSequence,
    /// CLTU ended before [`CLTU_TAIL_SEQ`] was encountered.
    MissingTailSequence,
    /// CLTU length after the start sequence is not a multiple of [`BCH_CODEBLOCK_LEN`].
    InvalidCltuLength {
        /// Total CLTU slice length in bytes.
        actual: usize,
    },
    /// BCH(63,56) codeblock contains an uncorrectable error (e.g., 2-bit error).
    BchUncorrectable,
    /// CLCW Control Word Type bit is non-zero (expected `0`).
    InvalidControlWordType {
        /// Value of the Control Word Type bit.
        value: u8,
    },
    /// CLCW Version Number is non-zero (expected `0`).
    InvalidClcwVersion {
        /// Value of the 2-bit CLCW version field.
        version: u8,
    },
    /// CLCW field value exceeds its bit width.
    InvalidClcwField {
        /// Name of the out-of-range field.
        field: &'static str,
        /// Out-of-range value supplied.
        value: u8,
    },
}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooShort { needed, got } => {
                write!(f, "buffer too short: needed {needed} byte(s), got {got}")
            }
            Self::FrameTooShort { actual, minimum } => {
                write!(
                    f,
                    "frame of {actual} byte(s) is shorter than minimum {minimum}"
                )
            }
            Self::FrameTooLong { actual, maximum } => {
                write!(f, "frame of {actual} byte(s) exceeds maximum {maximum}")
            }
            Self::LengthMismatch { expected, actual } => {
                write!(
                    f,
                    "TC frame length mismatch: header declares {expected} byte(s), got {actual}"
                )
            }
            Self::UnsupportedVersion { version } => {
                write!(f, "unsupported TC frame version {version} (expected 0)")
            }
            Self::InvalidVirtualChannel { vcid } => {
                write!(f, "invalid virtual channel id {vcid} (expected 0..=63)")
            }
            Self::InvalidSpacecraftId { scid } => {
                write!(
                    f,
                    "invalid spacecraft id 0x{scid:04X} (expected 0..=0x03FF)"
                )
            }
            Self::InvalidMapId { map_id } => {
                write!(f, "invalid MAP id {map_id} (expected 0..=63)")
            }
            Self::InvalidSequenceFlags { flags } => {
                write!(f, "invalid sequence flags {flags} (expected 0..=3)")
            }
            Self::FecfMismatch { computed } => {
                write!(
                    f,
                    "TC FECF CRC-16-CCITT mismatch: residue 0x{computed:04X} (expected 0x0000)"
                )
            }
            Self::InvalidStartSequence => {
                write!(f, "CLTU does not begin with start sequence 0xEB90")
            }
            Self::MissingTailSequence => {
                write!(f, "CLTU is missing the 8-byte tail sequence")
            }
            Self::InvalidCltuLength { actual } => {
                write!(
                    f,
                    "CLTU length {actual} is not 2 + 8*N bytes after start sequence"
                )
            }
            Self::BchUncorrectable => {
                write!(f, "BCH(63,56) codeblock has an uncorrectable error")
            }
            Self::InvalidControlWordType { value } => {
                write!(f, "invalid CLCW control word type {value} (expected 0)")
            }
            Self::InvalidClcwVersion { version } => {
                write!(f, "invalid CLCW version {version} (expected 0)")
            }
            Self::InvalidClcwField { field, value } => {
                write!(f, "CLCW field '{field}' value {value} exceeds bit width")
            }
        }
    }
}

impl core::error::Error for LinkError {}

/// CCSDS 232.0-B-4 TC Transfer Frame 5-byte primary header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcFrameHeader {
    /// Transfer Frame Version Number (2 bits, must be `0`).
    pub version: u8,
    /// Bypass Flag (`false` = Type-A acceptance checked, `true` = Type-B bypass).
    pub bypass_flag: bool,
    /// Control Command Flag (`false` = data, `true` = control command).
    pub control_command_flag: bool,
    /// Spacecraft Identifier (10 bits, `0..=0x03FF`).
    pub spacecraft_id: u16,
    /// Virtual Channel Identifier (6 bits, `0..=63`).
    pub virtual_channel_id: u8,
    /// Wire Frame Length field (`total_frame_bytes - 1`, 10 bits, `0..=1023`).
    pub frame_length: u16,
    /// Frame Sequence Number `N(S)` (8 bits).
    pub frame_sequence_number: u8,
}

impl TcFrameHeader {
    /// Parses a 5-byte CCSDS 232.0-B-4 TC Transfer Frame primary header from `bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`LinkError::FrameTooShort`] if fewer than [`TC_PRIMARY_HEADER_LEN`] bytes
    /// are provided, or [`LinkError::UnsupportedVersion`] if `version != 0`.
    pub fn parse(bytes: &[u8]) -> Result<Self, LinkError> {
        if bytes.len() < TC_PRIMARY_HEADER_LEN {
            return Err(LinkError::FrameTooShort {
                actual: bytes.len(),
                minimum: TC_PRIMARY_HEADER_LEN,
            });
        }

        let version = (bytes[0] >> 6) & 0x03;
        if version != 0 {
            return Err(LinkError::UnsupportedVersion { version });
        }

        let bypass_flag = (bytes[0] & 0x20) != 0;
        let control_command_flag = (bytes[0] & 0x10) != 0;
        let spacecraft_id = (u16::from(bytes[0] & 0x03) << 8) | u16::from(bytes[1]);
        let virtual_channel_id = (bytes[2] >> 2) & 0x3F;
        let frame_length = (u16::from(bytes[2] & 0x03) << 8) | u16::from(bytes[3]);
        let frame_sequence_number = bytes[4];

        Ok(Self {
            version,
            bypass_flag,
            control_command_flag,
            spacecraft_id,
            virtual_channel_id,
            frame_length,
            frame_sequence_number,
        })
    }

    /// Encodes this primary header into `out`, clearing reserved spare bits 4..6 to `0`.
    ///
    /// # Errors
    ///
    /// Returns an error if `version != 0`, `spacecraft_id > 0x03FF`,
    /// `virtual_channel_id > 63`, or `frame_length > MAX_TC_FRAME_LEN - 1`.
    pub fn encode(&self, out: &mut [u8; TC_PRIMARY_HEADER_LEN]) -> Result<(), LinkError> {
        if self.version != 0 {
            return Err(LinkError::UnsupportedVersion {
                version: self.version,
            });
        }
        if self.spacecraft_id > 0x03FF {
            return Err(LinkError::InvalidSpacecraftId {
                scid: self.spacecraft_id,
            });
        }
        if self.virtual_channel_id > 63 {
            return Err(LinkError::InvalidVirtualChannel {
                vcid: self.virtual_channel_id,
            });
        }
        if self.frame_length > (MAX_TC_FRAME_LEN - 1) as u16 {
            return Err(LinkError::FrameTooLong {
                actual: usize::from(self.frame_length) + 1,
                maximum: MAX_TC_FRAME_LEN,
            });
        }

        out[0] = (self.version << 6)
            | (u8::from(self.bypass_flag) << 5)
            | (u8::from(self.control_command_flag) << 4)
            | ((self.spacecraft_id >> 8) as u8 & 0x03);
        out[1] = (self.spacecraft_id & 0xFF) as u8;
        out[2] = (self.virtual_channel_id << 2) | ((self.frame_length >> 8) as u8 & 0x03);
        out[3] = (self.frame_length & 0xFF) as u8;
        out[4] = self.frame_sequence_number;

        Ok(())
    }
}

/// CCSDS 232.0-B-4 1-byte TC Segment Header preceding segmented frame data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcSegmentHeader {
    /// 2-bit Sequence Flags (`0b00` cont., `0b01` first, `0b10` last, `0b11` unsegmented).
    pub sequence_flags: u8,
    /// 6-bit Multiplexer Access Point identifier (`0..=63`).
    pub map_id: u8,
}

impl TcSegmentHeader {
    /// Parses a 1-byte TC Segment Header.
    #[must_use]
    pub const fn parse(byte: u8) -> Self {
        Self {
            sequence_flags: byte >> 6,
            map_id: byte & 0x3F,
        }
    }

    /// Encodes this segment header into a single octet.
    ///
    /// # Errors
    ///
    /// Returns [`LinkError::InvalidSequenceFlags`] if `sequence_flags > 3` or
    /// [`LinkError::InvalidMapId`] if `map_id > 63`.
    pub fn encode(&self) -> Result<u8, LinkError> {
        if self.sequence_flags > 3 {
            return Err(LinkError::InvalidSequenceFlags {
                flags: self.sequence_flags,
            });
        }
        if self.map_id > 63 {
            return Err(LinkError::InvalidMapId {
                map_id: self.map_id,
            });
        }
        Ok((self.sequence_flags << 6) | self.map_id)
    }
}

/// Borrowed view of a validated CCSDS 232.0-B-4 TC Transfer Frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcTransferFrame<'a> {
    /// Parsed 5-byte primary header.
    pub header: TcFrameHeader,
    /// Frame Data Field slice (excludes primary header and optional FECF).
    pub data: &'a [u8],
    /// Parsed 2-byte big-endian Frame Error Control Field when present.
    pub fecf: Option<u16>,
}

impl<'a> TcTransferFrame<'a> {
    /// Parses and validates a TC Transfer Frame from `bytes`.
    ///
    /// When `has_fecf` is `true`, the trailing 2 octets are verified with
    /// [`crate::crc::crc16_ccitt`] (syndrome residue must equal `0x0000`).
    ///
    /// # Errors
    ///
    /// Returns an error if the slice is too short (including empty data field), exceeds
    /// [`MAX_TC_FRAME_LEN`], has an invalid header, disagrees with `header.frame_length`,
    /// or fails the FECF CRC-16-CCITT check.
    pub fn parse(bytes: &'a [u8], has_fecf: bool) -> Result<Self, LinkError> {
        let fecf_len = usize::from(has_fecf) * TC_FECF_LEN;
        let minimum = TC_PRIMARY_HEADER_LEN + 1 + fecf_len;
        if bytes.len() < minimum {
            return Err(LinkError::FrameTooShort {
                actual: bytes.len(),
                minimum,
            });
        }
        if bytes.len() > MAX_TC_FRAME_LEN {
            return Err(LinkError::FrameTooLong {
                actual: bytes.len(),
                maximum: MAX_TC_FRAME_LEN,
            });
        }

        let header = TcFrameHeader::parse(bytes)?;
        let expected = usize::from(header.frame_length) + 1;
        if expected != bytes.len() {
            return Err(LinkError::LengthMismatch {
                expected,
                actual: bytes.len(),
            });
        }

        if has_fecf {
            let computed = crc16_ccitt(bytes);
            if computed != 0 {
                return Err(LinkError::FecfMismatch { computed });
            }
            let Some((_, after_hdr)) = bytes.split_at_checked(TC_PRIMARY_HEADER_LEN) else {
                return Err(LinkError::FrameTooShort {
                    actual: bytes.len(),
                    minimum,
                });
            };
            let Some(data_len) = after_hdr.len().checked_sub(TC_FECF_LEN) else {
                return Err(LinkError::FrameTooShort {
                    actual: bytes.len(),
                    minimum,
                });
            };
            let Some((data, fecf_bytes)) = after_hdr.split_at_checked(data_len) else {
                return Err(LinkError::FrameTooShort {
                    actual: bytes.len(),
                    minimum,
                });
            };
            let Ok(fecf_arr) = <&[u8; TC_FECF_LEN]>::try_from(fecf_bytes) else {
                return Err(LinkError::FrameTooShort {
                    actual: bytes.len(),
                    minimum,
                });
            };
            let fecf = u16::from_be_bytes(*fecf_arr);
            Ok(Self {
                header,
                data,
                fecf: Some(fecf),
            })
        } else {
            let Some((_, data)) = bytes.split_at_checked(TC_PRIMARY_HEADER_LEN) else {
                return Err(LinkError::FrameTooShort {
                    actual: bytes.len(),
                    minimum,
                });
            };
            Ok(Self {
                header,
                data,
                fecf: None,
            })
        }
    }
}

/// Encodes a CCSDS 232.0-B-4 TC Transfer Frame into `out`, returning the total frame length.
///
/// The wire `frame_length` field written into the 5-byte primary header is computed directly
/// from `data.len()` and `include_fecf` as `total_frame_bytes - 1`; the input
/// `header.frame_length` value is ignored so callers cannot accidentally emit a mismatch.
///
/// # Errors
///
/// Returns an error if `data` is empty, the total frame exceeds [`MAX_TC_FRAME_LEN`], `out` is
/// too short, or any other header field fails validation.
pub fn encode_tc_frame(
    header: &TcFrameHeader,
    data: &[u8],
    include_fecf: bool,
    out: &mut [u8],
) -> Result<usize, LinkError> {
    let fecf_len = usize::from(include_fecf) * TC_FECF_LEN;
    let total_len = TC_PRIMARY_HEADER_LEN
        .checked_add(data.len())
        .and_then(|n| n.checked_add(fecf_len))
        .ok_or(LinkError::FrameTooLong {
            actual: usize::MAX,
            maximum: MAX_TC_FRAME_LEN,
        })?;

    if data.is_empty() {
        return Err(LinkError::FrameTooShort {
            actual: total_len,
            minimum: TC_PRIMARY_HEADER_LEN + 1 + fecf_len,
        });
    }
    if total_len > MAX_TC_FRAME_LEN {
        return Err(LinkError::FrameTooLong {
            actual: total_len,
            maximum: MAX_TC_FRAME_LEN,
        });
    }
    if out.len() < total_len {
        return Err(LinkError::BufferTooShort {
            needed: total_len,
            got: out.len(),
        });
    }

    let wire_header = TcFrameHeader {
        frame_length: (total_len - 1) as u16,
        ..*header
    };
    let mut hdr_bytes = [0u8; TC_PRIMARY_HEADER_LEN];
    wire_header.encode(&mut hdr_bytes)?;
    let crc_end = TC_PRIMARY_HEADER_LEN + data.len();
    let Some((frame_body, tail)) = out.split_at_mut_checked(crc_end) else {
        return Err(LinkError::BufferTooShort {
            needed: total_len,
            got: out.len(),
        });
    };
    let Some((hdr_dst, data_dst)) = frame_body.split_at_mut_checked(TC_PRIMARY_HEADER_LEN) else {
        return Err(LinkError::BufferTooShort {
            needed: total_len,
            got: out.len(),
        });
    };
    hdr_dst.copy_from_slice(&hdr_bytes);
    if let Some(dst) = data_dst.get_mut(..data.len()) {
        dst.copy_from_slice(data);
    } else {
        return Err(LinkError::BufferTooShort {
            needed: total_len,
            got: out.len(),
        });
    }

    if include_fecf {
        let crc = crc16_ccitt(frame_body);
        let fecf_bytes = crc.to_be_bytes();
        let Some(fecf_dst) = tail.get_mut(..TC_FECF_LEN) else {
            return Err(LinkError::BufferTooShort {
                needed: total_len,
                got: out.len(),
            });
        };
        fecf_dst.copy_from_slice(&fecf_bytes);
    }

    Ok(total_len)
}

/// Computes the uncomplemented 7-bit LFSR remainder for BCH(63,56) over `data`.
const fn bch63_56_remainder(data: [u8; BCH_DATA_LEN]) -> u8 {
    let mut reg: u8 = 0;
    let mut byte_idx = 0usize;
    while byte_idx < BCH_DATA_LEN {
        let byte = data[byte_idx];
        let mut shift = 8usize;
        while shift > 0 {
            shift -= 1;
            let bit = (byte >> shift) & 1;
            let feedback = ((reg >> 6) & 1) ^ bit;
            reg = (reg << 1) & 0x7F;
            if feedback != 0 {
                reg ^= BCH_POLY_LOW7;
            }
        }
        byte_idx += 1;
    }
    reg
}

/// Builds the compile-time 128-entry syndrome-to-bit-position lookup table for BCH(63,56).
///
/// Bit positions `0..56` correspond to information bits MSB-first (`data[0]` bit 7 is `0`).
/// Bit positions `56..63` correspond to the 7 parity bits MSB-first (`byte[7]` bit 7 is `56`).
const fn build_bch_syndrome_table() -> [u8; 128] {
    let mut table = [BCH_NO_MATCH; 128];

    // Single-bit errors in the 56 information bits.
    let mut pos = 0usize;
    while pos < 56 {
        let mut data = [0u8; BCH_DATA_LEN];
        let byte_idx = pos / 8;
        let bit_shift = 7 - (pos % 8);
        data[byte_idx] = 1u8 << bit_shift;
        let syn = bch63_56_remainder(data);
        table[syn as usize] = pos as u8;
        pos += 1;
    }

    // Single-bit errors in the 7 parity bits (bit 56 is MSB parity bit = 1 << 6).
    let mut p = 0usize;
    while p < 7 {
        let syn = 1u8 << (6 - p);
        table[syn as usize] = (56 + p) as u8;
        p += 1;
    }

    table
}

/// Lookup table mapping a 7-bit non-zero syndrome to the unique single-bit error index
/// (`0..63`), or [`BCH_NO_MATCH`] if uncorrectable.
const BCH_SYNDROME_TO_BIT: [u8; 128] = build_bch_syndrome_table();

/// Computes the CCSDS 231.0-B-4 BCH(63,56) check byte for a 7-byte information block.
///
/// Uses generator polynomial `g(x) = x^7 + x^6 + x^2 + 1`, complements the 7 parity bits,
/// places them in bits `7..=1`, and sets the trailing filler bit (bit `0`) to `0`.
#[must_use]
pub fn bch63_56_parity(data: &[u8; BCH_DATA_LEN]) -> u8 {
    let rem = bch63_56_remainder(*data);
    ((!rem) & 0x7F) << 1
}

/// Validates and SEC-DED decodes an 8-byte BCH(63,56) codeblock in place.
///
/// Returns `Ok(false)` when the 63 codeword bits have zero syndrome, `Ok(true)` when a
/// single-bit error in bit position `0..63` was located and corrected in place, or
/// [`LinkError::BchUncorrectable`] when the syndrome indicates an uncorrectable error
/// (including all double-bit errors).
///
/// Per CCSDS 231.0-B-4 §3.2.2, bit 63 (the LSB filler bit of `codeblock[7]`) is not part
/// of the BCH codeword and is ignored.
///
/// # Errors
///
/// Returns [`LinkError::BchUncorrectable`] if the syndrome is non-zero and does not match
/// any unique single-bit error position.
pub fn bch63_56_decode(codeblock: &mut [u8; BCH_CODEBLOCK_LEN]) -> Result<bool, LinkError> {
    let data = [
        codeblock[0],
        codeblock[1],
        codeblock[2],
        codeblock[3],
        codeblock[4],
        codeblock[5],
        codeblock[6],
    ];
    let expected_rem = bch63_56_remainder(data);
    let received_rem = (!(codeblock[7] >> 1)) & 0x7F;
    let syndrome = expected_rem ^ received_rem;

    if syndrome == 0 {
        return Ok(false);
    }

    let err_pos = BCH_SYNDROME_TO_BIT[syndrome as usize];
    if err_pos == BCH_NO_MATCH {
        return Err(LinkError::BchUncorrectable);
    }

    let byte_idx = usize::from(err_pos) / 8;
    let bit_shift = 7 - (usize::from(err_pos) % 8);
    let Some(byte) = codeblock.get_mut(byte_idx) else {
        return Err(LinkError::BchUncorrectable);
    };
    *byte ^= 1u8 << bit_shift;
    Ok(true)
}

/// Encodes a TC Transfer Frame slice into a CCSDS 231.0-B-4 CLTU in `out`.
///
/// Prepends [`CLTU_START_SEQ`], encodes `tc_frame` into 8-byte BCH(63,56) codeblocks
/// (padding the final partial block with [`CLTU_FILL_BYTE`] `0x55`), and appends
/// [`CLTU_TAIL_SEQ`]. Returns the total number of bytes written to `out`.
///
/// # Errors
///
/// Returns [`LinkError::BufferTooShort`] if `out` cannot hold the resulting CLTU.
pub fn encode_cltu(tc_frame: &[u8], out: &mut [u8]) -> Result<usize, LinkError> {
    let num_blocks = tc_frame.len().div_ceil(BCH_DATA_LEN);
    let needed = CLTU_START_SEQ
        .len()
        .saturating_add(num_blocks.saturating_mul(BCH_CODEBLOCK_LEN))
        .saturating_add(CLTU_TAIL_SEQ.len());
    if out.len() < needed {
        return Err(LinkError::BufferTooShort {
            needed,
            got: out.len(),
        });
    }

    let Some((start_dst, mut rest)) = out.split_at_mut_checked(CLTU_START_SEQ.len()) else {
        return Err(LinkError::BufferTooShort {
            needed,
            got: out.len(),
        });
    };
    start_dst.copy_from_slice(&CLTU_START_SEQ);

    let mut pos = CLTU_START_SEQ.len();
    let mut chunks = tc_frame.chunks_exact(BCH_DATA_LEN);
    for chunk in &mut chunks {
        let Ok(data) = <&[u8; BCH_DATA_LEN]>::try_from(chunk) else {
            return Err(LinkError::BufferTooShort {
                needed,
                got: out.len(),
            });
        };
        let Some((block_dst, next)) = rest.split_at_mut_checked(BCH_CODEBLOCK_LEN) else {
            return Err(LinkError::BufferTooShort {
                needed,
                got: out.len(),
            });
        };
        let Ok(block_arr) = <&mut [u8; BCH_CODEBLOCK_LEN]>::try_from(block_dst) else {
            return Err(LinkError::BufferTooShort {
                needed,
                got: out.len(),
            });
        };
        block_arr[0] = data[0];
        block_arr[1] = data[1];
        block_arr[2] = data[2];
        block_arr[3] = data[3];
        block_arr[4] = data[4];
        block_arr[5] = data[5];
        block_arr[6] = data[6];
        block_arr[7] = bch63_56_parity(data);
        pos += BCH_CODEBLOCK_LEN;
        rest = next;
    }

    let rem = chunks.remainder();
    if !rem.is_empty() {
        let mut data = [CLTU_FILL_BYTE; BCH_DATA_LEN];
        for (dst, &src) in data.iter_mut().zip(rem.iter()) {
            *dst = src;
        }
        let Some((block_dst, next)) = rest.split_at_mut_checked(BCH_CODEBLOCK_LEN) else {
            return Err(LinkError::BufferTooShort {
                needed,
                got: out.len(),
            });
        };
        let Ok(block_arr) = <&mut [u8; BCH_CODEBLOCK_LEN]>::try_from(block_dst) else {
            return Err(LinkError::BufferTooShort {
                needed,
                got: out.len(),
            });
        };
        block_arr[0] = data[0];
        block_arr[1] = data[1];
        block_arr[2] = data[2];
        block_arr[3] = data[3];
        block_arr[4] = data[4];
        block_arr[5] = data[5];
        block_arr[6] = data[6];
        block_arr[7] = bch63_56_parity(&data);
        pos += BCH_CODEBLOCK_LEN;
        rest = next;
    }

    let Some(tail_dst) = rest.get_mut(..CLTU_TAIL_SEQ.len()) else {
        return Err(LinkError::BufferTooShort {
            needed,
            got: out.len(),
        });
    };
    tail_dst.copy_from_slice(&CLTU_TAIL_SEQ);
    pos += CLTU_TAIL_SEQ.len();

    Ok(pos)
}

/// Decodes a CCSDS 231.0-B-4 CLTU from `cltu` into `out`.
///
/// Verifies [`CLTU_START_SEQ`], validates alignment to [`BCH_CODEBLOCK_LEN`], SEC-DED decodes
/// each 8-byte BCH(63,56) codeblock until [`CLTU_TAIL_SEQ`] is matched, and returns
/// `(bytes_written, corrected_codeblocks)`.
///
/// Any trailing [`CLTU_FILL_BYTE`] padding from the final BCH codeblock remains in
/// `out[..bytes_written]`; callers typically slice to the TC Transfer Frame length declared
/// by [`TcFrameHeader::frame_length`].
///
/// # Errors
///
/// Returns an error if the start sequence is missing/invalid, the body length is not a
/// multiple of [`BCH_CODEBLOCK_LEN`], [`CLTU_TAIL_SEQ`] is missing, any codeblock has an
/// uncorrectable BCH error, or `out` is too small.
pub fn decode_cltu(cltu: &[u8], out: &mut [u8]) -> Result<(usize, usize), LinkError> {
    if cltu.len() < CLTU_START_SEQ.len() {
        return Err(LinkError::FrameTooShort {
            actual: cltu.len(),
            minimum: CLTU_START_SEQ.len() + CLTU_TAIL_SEQ.len(),
        });
    }
    if cltu[..CLTU_START_SEQ.len()] != CLTU_START_SEQ {
        return Err(LinkError::InvalidStartSequence);
    }

    let body = &cltu[CLTU_START_SEQ.len()..];
    if body.len() % BCH_CODEBLOCK_LEN != 0 {
        return Err(LinkError::InvalidCltuLength { actual: cltu.len() });
    }
    if body.len() < CLTU_TAIL_SEQ.len() {
        return Err(LinkError::MissingTailSequence);
    }

    let mut offset = 0usize;
    let mut written = 0usize;
    let mut corrected = 0usize;

    while offset + BCH_CODEBLOCK_LEN <= body.len() {
        let slice = &body[offset..offset + BCH_CODEBLOCK_LEN];
        if slice == CLTU_TAIL_SEQ {
            return Ok((written, corrected));
        }

        let mut block = [
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ];
        if bch63_56_decode(&mut block)? {
            corrected += 1;
        }

        if written + BCH_DATA_LEN > out.len() {
            return Err(LinkError::BufferTooShort {
                needed: written + BCH_DATA_LEN,
                got: out.len(),
            });
        }
        out[written..written + BCH_DATA_LEN].copy_from_slice(&block[..BCH_DATA_LEN]);
        written += BCH_DATA_LEN;
        offset += BCH_CODEBLOCK_LEN;
    }

    Err(LinkError::MissingTailSequence)
}

/// CCSDS 232.1-B-2 COP-1 Communications Link Control Word (4-byte Operational Control Field).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct Clcw {
    /// Control Word Type (bit 0, must be `0` for CLCW).
    pub control_word_type: u8,
    /// CLCW Version Number (bits 1..=2, must be `0`).
    pub clcw_version: u8,
    /// Status Field (bits 3..=5, 3 bits).
    pub status_field: u8,
    /// COP in Effect (bits 6..=7, 2 bits; `0b01` = COP-1).
    pub cop_in_effect: u8,
    /// Virtual Channel Identification (bits 8..=13, 6 bits).
    pub virtual_channel_id: u8,
    /// Reserved Spare (bits 14..=15, 2 bits).
    pub rsvd_spare: u8,
    /// No RF Available flag (bit 16).
    pub no_rf_available: bool,
    /// No Bit Lock flag (bit 17).
    pub no_bit_lock: bool,
    /// Lockout flag (bit 18).
    pub lockout: bool,
    /// Wait flag (bit 19).
    pub wait: bool,
    /// Retransmit flag (bit 20).
    pub retransmit: bool,
    /// FARM-B Counter (bits 21..=22, 2 bits).
    pub farm_b_counter: u8,
    /// Report Value `N(R)` (bits 24..=31, 8 bits).
    pub report_value: u8,
}

impl Clcw {
    /// Parses a 4-byte CCSDS 232.1-B-2 CLCW from `bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`LinkError::InvalidControlWordType`] if bit 0 is non-zero or
    /// [`LinkError::InvalidClcwVersion`] if the 2-bit version field is non-zero.
    pub fn parse(bytes: [u8; 4]) -> Result<Self, LinkError> {
        let control_word_type = (bytes[0] >> 7) & 0x01;
        if control_word_type != 0 {
            return Err(LinkError::InvalidControlWordType {
                value: control_word_type,
            });
        }
        let clcw_version = (bytes[0] >> 5) & 0x03;
        if clcw_version != 0 {
            return Err(LinkError::InvalidClcwVersion {
                version: clcw_version,
            });
        }

        Ok(Self {
            control_word_type,
            clcw_version,
            status_field: (bytes[0] >> 2) & 0x07,
            cop_in_effect: bytes[0] & 0x03,
            virtual_channel_id: (bytes[1] >> 2) & 0x3F,
            rsvd_spare: bytes[1] & 0x03,
            no_rf_available: (bytes[2] & 0x80) != 0,
            no_bit_lock: (bytes[2] & 0x40) != 0,
            lockout: (bytes[2] & 0x20) != 0,
            wait: (bytes[2] & 0x10) != 0,
            retransmit: (bytes[2] & 0x08) != 0,
            farm_b_counter: (bytes[2] >> 1) & 0x03,
            report_value: bytes[3],
        })
    }

    /// Encodes this CLCW into its 4-byte wire representation (setting reserved bit 23 to `0`).
    ///
    /// # Errors
    ///
    /// Returns an error if `control_word_type != 0`, `clcw_version != 0`,
    /// `virtual_channel_id > 63`, or any other sub-byte field exceeds its bit width.
    pub fn encode(&self) -> Result<[u8; 4], LinkError> {
        if self.control_word_type != 0 {
            return Err(LinkError::InvalidControlWordType {
                value: self.control_word_type,
            });
        }
        if self.clcw_version != 0 {
            return Err(LinkError::InvalidClcwVersion {
                version: self.clcw_version,
            });
        }
        if self.status_field > 0x07 {
            return Err(LinkError::InvalidClcwField {
                field: "status_field",
                value: self.status_field,
            });
        }
        if self.cop_in_effect > 0x03 {
            return Err(LinkError::InvalidClcwField {
                field: "cop_in_effect",
                value: self.cop_in_effect,
            });
        }
        if self.virtual_channel_id > 63 {
            return Err(LinkError::InvalidVirtualChannel {
                vcid: self.virtual_channel_id,
            });
        }
        if self.rsvd_spare > 0x03 {
            return Err(LinkError::InvalidClcwField {
                field: "rsvd_spare",
                value: self.rsvd_spare,
            });
        }
        if self.farm_b_counter > 0x03 {
            return Err(LinkError::InvalidClcwField {
                field: "farm_b_counter",
                value: self.farm_b_counter,
            });
        }

        let b0 = (self.control_word_type << 7)
            | (self.clcw_version << 5)
            | (self.status_field << 2)
            | self.cop_in_effect;
        let b1 = (self.virtual_channel_id << 2) | self.rsvd_spare;
        let b2 = (u8::from(self.no_rf_available) << 7)
            | (u8::from(self.no_bit_lock) << 6)
            | (u8::from(self.lockout) << 5)
            | (u8::from(self.wait) << 4)
            | (u8::from(self.retransmit) << 3)
            | (self.farm_b_counter << 1);
        let b3 = self.report_value;

        Ok([b0, b1, b2, b3])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{AckFlags, PusPacket, TcParams, encode_tc};
    use crate::services::{PusService, TestMessage};

    #[test]
    fn tc_frame_header_round_trip_and_validation() {
        let hdr = TcFrameHeader {
            version: 0,
            bypass_flag: true,
            control_command_flag: false,
            spacecraft_id: 0x02AB,
            virtual_channel_id: 42,
            frame_length: 1023,
            frame_sequence_number: 0x7E,
        };
        let mut raw = [0u8; TC_PRIMARY_HEADER_LEN];
        hdr.encode(&mut raw).expect("encodes TC header");
        // Byte 0: ver=00, bypass=1, ctrl=0, rsvd=00, scid[9..8]=10 -> 0x22
        assert_eq!(raw, [0x22, 0xAB, (42 << 2) | 0x03, 0xFF, 0x7E]);
        assert_eq!(TcFrameHeader::parse(&raw).expect("parses header"), hdr);

        // Invalid version on encode & parse
        let mut bad_ver = hdr;
        bad_ver.version = 1;
        assert_eq!(
            bad_ver.encode(&mut raw),
            Err(LinkError::UnsupportedVersion { version: 1 })
        );
        assert_eq!(
            TcFrameHeader::parse(&[0x40, 0, 0, 5, 0]),
            Err(LinkError::UnsupportedVersion { version: 1 })
        );

        // Invalid SCID, VCID, frame_length
        let mut bad = hdr;
        bad.spacecraft_id = 0x0400;
        assert_eq!(
            bad.encode(&mut raw),
            Err(LinkError::InvalidSpacecraftId { scid: 0x0400 })
        );
        bad = hdr;
        bad.virtual_channel_id = 64;
        assert_eq!(
            bad.encode(&mut raw),
            Err(LinkError::InvalidVirtualChannel { vcid: 64 })
        );
        bad = hdr;
        bad.frame_length = 1024;
        assert_eq!(
            bad.encode(&mut raw),
            Err(LinkError::FrameTooLong {
                actual: 1025,
                maximum: MAX_TC_FRAME_LEN,
            })
        );
    }

    #[test]
    fn tc_segment_header_round_trip_and_bounds() {
        let seg = TcSegmentHeader {
            sequence_flags: 0b11,
            map_id: 37,
        };
        let encoded = seg.encode().expect("encodes segment header");
        assert_eq!(encoded, 0b11_100101);
        assert_eq!(TcSegmentHeader::parse(encoded), seg);

        assert_eq!(
            TcSegmentHeader {
                sequence_flags: 4,
                map_id: 0
            }
            .encode(),
            Err(LinkError::InvalidSequenceFlags { flags: 4 })
        );
        assert_eq!(
            TcSegmentHeader {
                sequence_flags: 0,
                map_id: 64
            }
            .encode(),
            Err(LinkError::InvalidMapId { map_id: 64 })
        );
    }

    #[test]
    fn tc_frame_with_fecf_round_trip_and_corruption_detection() {
        let hdr = TcFrameHeader {
            version: 0,
            bypass_flag: false,
            control_command_flag: false,
            spacecraft_id: 0x0123,
            virtual_channel_id: 5,
            frame_length: 0, // recomputed by encode_tc_frame
            frame_sequence_number: 19,
        };
        let payload = [0xC1, 0xDE, 0xAD, 0xBE, 0xEF];
        let mut buf = [0u8; 32];
        let len = encode_tc_frame(&hdr, &payload, true, &mut buf).expect("encodes TC frame");
        assert_eq!(len, TC_PRIMARY_HEADER_LEN + payload.len() + TC_FECF_LEN);

        let frame = TcTransferFrame::parse(&buf[..len], true).expect("parses valid TC frame");
        assert_eq!(frame.header.spacecraft_id, 0x0123);
        assert_eq!(frame.header.virtual_channel_id, 5);
        assert_eq!(frame.header.frame_sequence_number, 19);
        assert_eq!(frame.header.frame_length, (len - 1) as u16);
        assert_eq!(frame.data, &payload);
        assert!(frame.fecf.is_some());

        // Corrupt a payload byte -> FECF mismatch
        let mut corrupt = buf;
        corrupt[TC_PRIMARY_HEADER_LEN + 2] ^= 0x01;
        assert!(matches!(
            TcTransferFrame::parse(&corrupt[..len], true),
            Err(LinkError::FecfMismatch { .. })
        ));

        // Corrupt the FECF byte -> FECF mismatch
        let mut corrupt_fecf = buf;
        corrupt_fecf[len - 1] ^= 0x80;
        assert!(matches!(
            TcTransferFrame::parse(&corrupt_fecf[..len], true),
            Err(LinkError::FecfMismatch { .. })
        ));

        // Length mismatch
        assert!(matches!(
            TcTransferFrame::parse(&buf[..len - 1], true),
            Err(LinkError::LengthMismatch { .. })
        ));

        // Without FECF
        let no_fecf_len = encode_tc_frame(&hdr, &payload, false, &mut buf).expect("no FECF");
        assert_eq!(no_fecf_len, TC_PRIMARY_HEADER_LEN + payload.len());
        let no_fecf = TcTransferFrame::parse(&buf[..no_fecf_len], false).expect("parses no FECF");
        assert_eq!(no_fecf.data, &payload);
        assert_eq!(no_fecf.fecf, None);

        // Empty payload rejected
        assert!(matches!(
            encode_tc_frame(&hdr, &[], true, &mut buf),
            Err(LinkError::FrameTooShort { .. })
        ));

        // Oversized payload rejected
        let big = [0u8; MAX_TC_FRAME_LEN];
        let mut big_out = [0u8; MAX_TC_FRAME_LEN + 16];
        assert!(matches!(
            encode_tc_frame(&hdr, &big, false, &mut big_out),
            Err(LinkError::FrameTooLong { .. })
        ));
    }

    #[test]
    fn bch63_56_known_vectors_and_tail_sequence_uncorrectable() {
        // All-zero info block has remainder 0 -> complemented 0x7F shifted left -> 0xFE.
        assert_eq!(bch63_56_parity(&[0x00; 7]), 0xFE);

        // Verify parity against independent bit-by-bit polynomial division with 0xC5 (x^7+x^6+x^2+1).
        let vectors: [[u8; 7]; 4] = [
            [0x00; 7],
            [0xFF; 7],
            [0x55; 7],
            [0x18, 0x01, 0xC0, 0x00, 0x00, 0x09, 0x20],
        ];
        for v in vectors {
            let mut bits = 0u64;
            for b in v {
                bits = (bits << 8) | u64::from(b);
            }
            let mut dividend = bits << 7; // 63 bits (bits 62..=0)
            let generator: u64 = 0xC5; // x^7 + x^6 + x^2 + 1
            for bit_pos in (7..=62).rev() {
                if (dividend & (1u64 << bit_pos)) != 0 {
                    dividend ^= generator << (bit_pos - 7);
                }
            }
            let expected = ((!dividend as u8) & 0x7F) << 1;
            assert_eq!(bch63_56_parity(&v), expected);
            assert_eq!(expected & 0x01, 0);
        }

        // Tail sequence must not decode as a valid or single-bit-correctable BCH codeblock.
        let mut tail = CLTU_TAIL_SEQ;
        assert_eq!(bch63_56_decode(&mut tail), Err(LinkError::BchUncorrectable));
    }

    #[test]
    fn bch63_56_syndrome_table_is_complete_and_odd_weight() {
        let mut seen_positions = [false; 63];
        let mut count = 0usize;
        for (syn, &pos) in BCH_SYNDROME_TO_BIT.iter().enumerate() {
            if pos != BCH_NO_MATCH {
                assert_ne!(syn, 0, "zero syndrome must not map to an error position");
                assert_eq!(
                    syn.count_ones() % 2,
                    1,
                    "single-bit syndrome 0x{syn:02X} must have odd Hamming weight"
                );
                assert!(!seen_positions[usize::from(pos)]);
                seen_positions[usize::from(pos)] = true;
                count += 1;
            }
        }
        assert_eq!(count, 63);
    }

    #[test]
    fn bch63_56_corrects_every_single_bit_and_rejects_every_double_bit_error() {
        let data = [0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0x42];
        let orig = [
            data[0],
            data[1],
            data[2],
            data[3],
            data[4],
            data[5],
            data[6],
            bch63_56_parity(&data),
        ];

        // Clean codeword returns Ok(false).
        let mut clean = orig;
        assert_eq!(bch63_56_decode(&mut clean), Ok(false));
        assert_eq!(clean, orig);

        // Single-bit error at every codeword position 0..63 is corrected to orig.
        for bit_pos in 0..63usize {
            let mut block = orig;
            block[bit_pos / 8] ^= 1u8 << (7 - (bit_pos % 8));
            assert_eq!(
                bch63_56_decode(&mut block),
                Ok(true),
                "expected correction at bit {bit_pos}"
            );
            assert_eq!(block, orig, "failed to restore codeword for bit {bit_pos}");
        }

        // Flipping only filler bit 63 is ignored by BCH(63,56).
        let mut filler_flipped = orig;
        filler_flipped[7] ^= 0x01;
        assert_eq!(bch63_56_decode(&mut filler_flipped), Ok(false));

        // Every double-bit error pair (i, j) in 0..63 is detected as uncorrectable.
        for i in 0..63usize {
            for j in (i + 1)..63usize {
                let mut block = orig;
                block[i / 8] ^= 1u8 << (7 - (i % 8));
                block[j / 8] ^= 1u8 << (7 - (j % 8));
                assert_eq!(
                    bch63_56_decode(&mut block),
                    Err(LinkError::BchUncorrectable),
                    "double-bit error ({i}, {j}) must be rejected"
                );
            }
        }
    }

    #[test]
    fn cltu_round_trip_wraps_ecss_pus_tc_17_1_with_bit_error_correction() {
        // 1. Build a real ECSS PUS-C TC[17,1] "Are you alive?" packet.
        let mut pus_buf = [0u8; 32];
        let pus_len = encode_tc(
            &TcParams {
                apid: 0x010,
                sequence_count: 1,
                ack: AckFlags::ACCEPT_AND_COMPLETE,
                service: 17,
                subtype: 1,
                source_id: 0x0042,
            },
            &[],
            &mut pus_buf,
        )
        .expect("encodes TC[17,1]");

        // 2. Wrap segment header + PUS packet in a CCSDS TC Transfer Frame with FECF.
        let seg_byte = TcSegmentHeader {
            sequence_flags: 0b11,
            map_id: 0,
        }
        .encode()
        .expect("segment header");
        let mut frame_data = [0u8; 33];
        frame_data[0] = seg_byte;
        frame_data[1..=pus_len].copy_from_slice(&pus_buf[..pus_len]);

        let tc_hdr = TcFrameHeader {
            version: 0,
            bypass_flag: false,
            control_command_flag: false,
            spacecraft_id: 0x024A,
            virtual_channel_id: 1,
            frame_length: 0,
            frame_sequence_number: 7,
        };
        let mut tc_frame_buf = [0u8; 64];
        let tc_frame_len =
            encode_tc_frame(&tc_hdr, &frame_data[..=pus_len], true, &mut tc_frame_buf)
                .expect("encodes TC frame");

        // 3. Encode TC frame into a CLTU.
        let mut cltu_buf = [0u8; 128];
        let cltu_len = encode_cltu(&tc_frame_buf[..tc_frame_len], &mut cltu_buf).expect("CLTU");
        assert_eq!(&cltu_buf[..2], &CLTU_START_SEQ);
        assert_eq!(&cltu_buf[cltu_len - 8..cltu_len], &CLTU_TAIL_SEQ);

        // 4. Inject one single-bit error into every payload BCH codeblock.
        let body_len = cltu_len - CLTU_START_SEQ.len() - CLTU_TAIL_SEQ.len();
        let num_blocks = body_len / BCH_CODEBLOCK_LEN;
        assert!(num_blocks >= 3);
        for b in 0..num_blocks {
            let byte_offset = CLTU_START_SEQ.len() + b * BCH_CODEBLOCK_LEN + (b % 7);
            cltu_buf[byte_offset] ^= 1u8 << (b % 8);
        }

        // 5. Decode CLTU, confirming all injected errors were corrected.
        let mut decoded = [0u8; 128];
        let (written, corrected) =
            decode_cltu(&cltu_buf[..cltu_len], &mut decoded).expect("decode");
        assert_eq!(corrected, num_blocks);
        assert_eq!(written, num_blocks * BCH_DATA_LEN);
        assert!(written >= tc_frame_len);
        // Any padding after tc_frame_len must be CLTU_FILL_BYTE.
        for &pad in &decoded[tc_frame_len..written] {
            assert_eq!(pad, CLTU_FILL_BYTE);
        }

        // 6. Parse TC frame using header length, verify FECF, segment header, and PUS TC[17,1].
        let parsed_hdr = TcFrameHeader::parse(&decoded[..written]).expect("header");
        let declared_len = usize::from(parsed_hdr.frame_length) + 1;
        assert_eq!(declared_len, tc_frame_len);
        let parsed_frame =
            TcTransferFrame::parse(&decoded[..declared_len], true).expect("TC frame");
        let parsed_seg = TcSegmentHeader::parse(parsed_frame.data[0]);
        assert_eq!(parsed_seg.sequence_flags, 0b11);
        assert_eq!(parsed_seg.map_id, 0);
        let parsed_pus = PusPacket::parse(&parsed_frame.data[1..]).expect("PUS packet");
        assert_eq!(
            parsed_pus.decode_service().expect("ST[17]"),
            PusService::Test(TestMessage::AreYouAliveCommand)
        );
    }

    #[test]
    fn cltu_rejects_malformed_inputs() {
        let mut out = [0u8; 64];
        assert!(matches!(
            decode_cltu(&[0xEB], &mut out),
            Err(LinkError::FrameTooShort { .. })
        ));
        assert_eq!(
            decode_cltu(&[0xAA, 0xBB, 0, 0, 0, 0, 0, 0, 0, 0], &mut out),
            Err(LinkError::InvalidStartSequence)
        );
        assert!(matches!(
            decode_cltu(&[0xEB, 0x90, 0x01, 0x02, 0x03], &mut out),
            Err(LinkError::InvalidCltuLength { actual: 5 })
        ));
        assert_eq!(
            decode_cltu(&[0xEB, 0x90], &mut out),
            Err(LinkError::MissingTailSequence)
        );

        let mut no_tail = [0u8; 10];
        no_tail[..2].copy_from_slice(&CLTU_START_SEQ);
        no_tail[9] = bch63_56_parity(&[0; 7]);
        assert_eq!(
            decode_cltu(&no_tail, &mut out),
            Err(LinkError::MissingTailSequence)
        );
    }

    #[test]
    fn clcw_bit_exact_round_trip_and_validation() {
        let clcw = Clcw {
            control_word_type: 0,
            clcw_version: 0,
            status_field: 0b101,
            cop_in_effect: 0b01,
            virtual_channel_id: 0b10_1101,
            rsvd_spare: 0b10,
            no_rf_available: true,
            no_bit_lock: false,
            lockout: true,
            wait: false,
            retransmit: true,
            farm_b_counter: 0b11,
            report_value: 0xA7,
        };
        let wire = clcw.encode().expect("encodes CLCW");
        assert_eq!(wire, [0b0001_0101, 0b1011_0110, 0b1010_1110, 0xA7,]);
        assert_eq!(Clcw::parse(wire).expect("parses CLCW"), clcw);

        // Control word type = 1 rejected
        assert_eq!(
            Clcw::parse([0x80, 0, 0, 0]),
            Err(LinkError::InvalidControlWordType { value: 1 })
        );
        // Version != 0 rejected
        assert_eq!(
            Clcw::parse([0x20, 0, 0, 0]),
            Err(LinkError::InvalidClcwVersion { version: 1 })
        );
        // Reserved bit 23 ignored on parse, cleared on encode
        let parsed_rsvd = Clcw::parse([0, 0, 0x01, 0x55]).expect("ignores bit 23");
        assert_eq!(
            parsed_rsvd.encode().expect("clears bit 23"),
            [0, 0, 0, 0x55]
        );

        // Out-of-range fields rejected on encode
        let mut bad = clcw;
        bad.status_field = 8;
        assert!(matches!(
            bad.encode(),
            Err(LinkError::InvalidClcwField {
                field: "status_field",
                value: 8
            })
        ));
        bad = clcw;
        bad.virtual_channel_id = 64;
        assert_eq!(
            bad.encode(),
            Err(LinkError::InvalidVirtualChannel { vcid: 64 })
        );
        bad = clcw;
        bad.cop_in_effect = 4;
        assert!(matches!(
            bad.encode(),
            Err(LinkError::InvalidClcwField {
                field: "cop_in_effect",
                value: 4
            })
        ));
        bad = clcw;
        bad.farm_b_counter = 4;
        assert!(matches!(
            bad.encode(),
            Err(LinkError::InvalidClcwField {
                field: "farm_b_counter",
                value: 4
            })
        ));
    }

    #[test]
    fn adversarial_inputs_never_panic() {
        // Deterministic xorshift64 PRNG so test is no_std and fully reproducible.
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next_u8 = || -> u8 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state & 0xFF) as u8
        };

        let mut buf = [0u8; 1050];
        let mut out = [0u8; 1050];
        for len in 0..=buf.len() {
            for b in &mut buf[..len] {
                *b = next_u8();
            }
            let slice = &buf[..len];
            let _ = TcFrameHeader::parse(slice);
            if len >= 1 {
                let _ = TcSegmentHeader::parse(slice[0]);
            }
            let _ = TcTransferFrame::parse(slice, (len & 1) == 0);
            let _ = TcTransferFrame::parse(slice, (len & 1) != 0);
            let _ = decode_cltu(slice, &mut out);
            let _ = decode_cltu(slice, &mut out[..len.min(16)]);
            if len >= 4 {
                let _ = Clcw::parse([slice[0], slice[1], slice[2], slice[3]]);
            }
            if len >= 8 {
                let mut blk = [
                    slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
                ];
                let _ = bch63_56_decode(&mut blk);
            }
        }

        // Structured stress pass: valid CLTU start/tail framing around random codeblocks and
        // valid TC frame version/length around random payloads (exercises inner CRC/BCH loops).
        for blocks in 0..=16usize {
            let cltu_len = CLTU_START_SEQ.len() + blocks * BCH_CODEBLOCK_LEN + CLTU_TAIL_SEQ.len();
            buf[..2].copy_from_slice(&CLTU_START_SEQ);
            for b in &mut buf[2..cltu_len - CLTU_TAIL_SEQ.len()] {
                *b = next_u8();
            }
            buf[cltu_len - CLTU_TAIL_SEQ.len()..cltu_len].copy_from_slice(&CLTU_TAIL_SEQ);
            let _ = decode_cltu(&buf[..cltu_len], &mut out);
            let _ = decode_cltu(&buf[..cltu_len], &mut out[..blocks.saturating_mul(3)]);
        }

        for len in (TC_PRIMARY_HEADER_LEN + 1)..=MAX_TC_FRAME_LEN {
            for b in &mut buf[..len] {
                *b = next_u8();
            }
            let wire_len = (len - 1) as u16;
            buf[0] &= 0x3F; // version 0
            buf[2] = (buf[2] & 0xFC) | ((wire_len >> 8) as u8 & 0x03);
            buf[3] = (wire_len & 0xFF) as u8;
            let _ = TcTransferFrame::parse(&buf[..len], false);
            let _ = TcTransferFrame::parse(&buf[..len], true);
        }
    }
}
