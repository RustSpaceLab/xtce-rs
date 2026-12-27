//! `#![no_std]` implementation of **CCSDS 727.0-B-5** CFDP (CCSDS File Delivery Protocol)
//! Class 1 (unacknowledged), Class 2 (acknowledged), and core Protocol Data Unit (PDU) codecs.
//!
//! # Guarantees
//!
//! * **`#![no_std]` and zero heap allocations.** Every parser, encoder, checksum helper,
//!   [`CfdpReceiver`], [`CfdpClass2Receiver`], and [`CfdpClass2Sender`] operates purely on
//!   caller-supplied slices or fixed-size stack arrays.
//! * **No `unsafe`, no panics.** All length and bounds checks return [`CfdpError`] cleanly.
//! * **32-bit standard file sizes (`large_file_flag = false`).** PDUs with `large_file_flag`
//!   set are rejected cleanly rather than mis-parsed.
//! * **Exact CCSDS 727.0-B-5 §4.1.2 modular checksum.** [`cfdp_checksum`] accounts for
//!   arbitrary byte offsets (`offset % 4`) so summing chunks in any order equals hashing the
//!   complete file from offset `0`.

use core::fmt;

/// CFDP protocol version number for CCSDS 727.0-B-5 (3-bit header field = `0b001`).
pub const CFDP_VERSION: u8 = 1;

/// Fixed prefix length of the CFDP PDU header in octets (before variable entity/sequence IDs).
pub const CFDP_FIXED_HEADER_LEN: usize = 4;

/// Minimum encoded CFDP PDU header length (`4 + 2*1 + 1 = 7` octets).
pub const CFDP_MIN_HEADER_LEN: usize = 7;

/// Maximum encoded CFDP PDU header length (`4 + 2*8 + 8 = 28` octets).
pub const CFDP_MAX_HEADER_LEN: usize = 28;

/// Errors returned while parsing, encoding, or reassembling CCSDS 727.0-B-5 CFDP PDUs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CfdpError {
    /// Caller-supplied output buffer is too small for the encoded output.
    BufferTooShort {
        /// Bytes required.
        needed: usize,
        /// Bytes available.
        got: usize,
    },
    /// Input slice is shorter than the minimum required length for this header or PDU.
    TruncatedPdu {
        /// Bytes provided.
        actual: usize,
        /// Minimum bytes required.
        minimum: usize,
    },
    /// Unsupported CFDP header version (expected `1` per CCSDS 727.0-B-5 §5.1).
    UnsupportedVersion {
        /// Version number found in the 3-bit header field.
        version: u8,
    },
    /// Entity ID byte length is outside the valid range `1..=8`.
    InvalidEntityIdLength {
        /// Invalid byte length.
        len: u8,
    },
    /// Transaction sequence number byte length is outside the valid range `1..=8`.
    InvalidSeqNumLength {
        /// Invalid byte length.
        len: u8,
    },
    /// Invalid or mismatched CFDP PDU type bit.
    InvalidPduType,
    /// Unknown or unexpected CFDP file directive code.
    UnknownDirective {
        /// Directive code byte found in the PDU.
        code: u8,
    },
    /// File size is unsupported (for example, `large_file_flag = true` or data field overflow).
    InvalidFileSize {
        /// File size or field length value that could not be represented.
        size: u32,
    },
    /// File Data PDU segment exceeds the expected file bounds or overflows `usize`.
    OffsetOutOfBounds {
        /// Starting byte offset of the segment.
        offset: usize,
        /// Length of the segment payload in bytes.
        len: usize,
        /// Expected file length limit in bytes.
        max: usize,
    },
    /// Metadata file size exceeds [`CfdpReceiver`]'s fixed capacity.
    FileTooLarge {
        /// Requested file size in bytes.
        size: usize,
        /// Receiver capacity in bytes.
        max: usize,
    },
    /// Computed CCSDS modular checksum disagrees with the EOF PDU checksum.
    ChecksumMismatch {
        /// Checksum advertised in the EOF PDU.
        expected: u32,
        /// Checksum computed over the received file bytes.
        actual: u32,
    },
    /// File size in EOF PDU disagrees with Metadata PDU file size.
    FileSizeMismatch {
        /// File size declared in the Metadata PDU.
        expected: usize,
        /// File size declared in the EOF PDU.
        actual: usize,
    },
    /// File Data or EOF arrived before a Metadata PDU established the transaction.
    MissingMetadata,
    /// Source or destination filename exceeds the 255-octet LV length limit.
    InvalidFilenameLength {
        /// Filename length in bytes.
        len: usize,
    },
    /// NAK segment request byte count is not a multiple of 8 bytes or exceeds bounds.
    InvalidSegmentCount {
        /// Invalid raw segment byte length or segment count.
        count: usize,
    },
    /// ACK PDU directive code is neither EOF (`0x04`) nor Finished (`0x05`).
    InvalidAckDirective {
        /// Acknowledged directive code found in the ACK PDU.
        code: u8,
    },
}

impl fmt::Display for CfdpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooShort { needed, got } => {
                write!(f, "buffer too short: needed {needed} byte(s), got {got}")
            }
            Self::TruncatedPdu { actual, minimum } => {
                write!(
                    f,
                    "truncated CFDP PDU: got {actual} byte(s), minimum {minimum}"
                )
            }
            Self::UnsupportedVersion { version } => {
                write!(
                    f,
                    "unsupported CFDP version {version} (expected {CFDP_VERSION})"
                )
            }
            Self::InvalidEntityIdLength { len } => {
                write!(f, "invalid CFDP entity ID length {len} (expected 1..=8)")
            }
            Self::InvalidSeqNumLength { len } => {
                write!(
                    f,
                    "invalid CFDP transaction sequence number length {len} (expected 1..=8)"
                )
            }
            Self::InvalidPduType => write!(f, "invalid CFDP PDU type"),
            Self::UnknownDirective { code } => {
                write!(f, "unknown CFDP file directive code 0x{code:02X}")
            }
            Self::InvalidFileSize { size } => {
                write!(f, "invalid or unsupported CFDP file size {size}")
            }
            Self::OffsetOutOfBounds { offset, len, max } => {
                write!(
                    f,
                    "CFDP segment [{offset}..+{len}] exceeds expected file size {max}"
                )
            }
            Self::FileTooLarge { size, max } => {
                write!(
                    f,
                    "CFDP file size {size} byte(s) exceeds receiver capacity {max}"
                )
            }
            Self::ChecksumMismatch { expected, actual } => {
                write!(
                    f,
                    "CFDP checksum mismatch: expected 0x{expected:08X}, computed 0x{actual:08X}"
                )
            }
            Self::FileSizeMismatch { expected, actual } => {
                write!(
                    f,
                    "CFDP file size mismatch: metadata declared {expected} byte(s), EOF declared {actual}"
                )
            }
            Self::MissingMetadata => {
                write!(f, "CFDP transaction missing Metadata PDU")
            }
            Self::InvalidFilenameLength { len } => {
                write!(f, "invalid CFDP filename length {len} (maximum 255)")
            }
            Self::InvalidSegmentCount { count } => {
                write!(f, "invalid CFDP NAK segment field length/count {count}")
            }
            Self::InvalidAckDirective { code } => {
                write!(
                    f,
                    "invalid CFDP ACK directive code 0x{code:02X} (expected EOF 0x04 or Finished 0x05)"
                )
            }
        }
    }
}

impl core::error::Error for CfdpError {}

/// CFDP PDU direction flag (CCSDS 727.0-B-5 §5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CfdpDirection {
    /// Directed toward the file receiver (`0`).
    TowardReceiver = 0,
    /// Directed toward the file sender (`1`).
    TowardSender = 1,
}

/// CFDP transmission mode flag (CCSDS 727.0-B-5 §5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CfdpMode {
    /// Class 2 acknowledged mode (`0`).
    Acknowledged = 0,
    /// Class 1 unacknowledged mode (`1`).
    Unacknowledged = 1,
}

/// CFDP PDU type flag (CCSDS 727.0-B-5 §5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CfdpPduType {
    /// File Directive PDU (`0`).
    FileDirective = 0,
    /// File Data PDU (`1`).
    FileData = 1,
}

/// CFDP File Directive codes (CCSDS 727.0-B-5 §5.2, Table 5-4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CfdpDirective {
    /// End of File (`0x04`).
    Eof = 0x04,
    /// Finished (`0x05`).
    Finished = 0x05,
    /// Positive Acknowledgement (`0x06`).
    Ack = 0x06,
    /// Metadata (`0x07`).
    Metadata = 0x07,
    /// Negative Acknowledgement (`0x08`).
    Nak = 0x08,
    /// Keep Alive (`0x0C`).
    KeepAlive = 0x0C,
}

impl CfdpDirective {
    /// Converts a wire directive code byte into a [`CfdpDirective`].
    ///
    /// # Errors
    ///
    /// Returns [`CfdpError::UnknownDirective`] if `code` is not a recognized directive.
    pub const fn try_from_u8(code: u8) -> Result<Self, CfdpError> {
        match code {
            0x04 => Ok(Self::Eof),
            0x05 => Ok(Self::Finished),
            0x06 => Ok(Self::Ack),
            0x07 => Ok(Self::Metadata),
            0x08 => Ok(Self::Nak),
            0x0C => Ok(Self::KeepAlive),
            _ => Err(CfdpError::UnknownDirective { code }),
        }
    }
}

/// CFDP transaction condition codes (CCSDS 727.0-B-5 §5.2, Table 5-5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CfdpConditionCode {
    /// No error (`0`).
    NoError = 0,
    /// Positive ACK limit reached (`1`).
    PositiveAckLimitReached = 1,
    /// Keep-alive limit reached (`2`).
    KeepAliveLimitReached = 2,
    /// Invalid transmission mode (`3`).
    InvalidTransmissionMode = 3,
    /// Filestore rejection (`4`).
    FilestoreRejection = 4,
    /// File checksum failure (`5`).
    FileChecksumFailure = 5,
    /// File size error (`6`).
    FileSizeError = 6,
    /// NAK limit reached (`7`).
    NakLimitReached = 7,
    /// Inactivity detected (`8`).
    InactivityDetected = 8,
    /// Invalid file structure (`9`).
    InvalidFileStructure = 9,
    /// Check limit reached (`10`).
    CheckLimitReached = 10,
    /// Unsupported checksum type (`11`).
    UnsupportedChecksumType = 11,
    /// Suspend request received (`14`).
    SuspendRequestReceived = 14,
    /// Cancel request received (`15`).
    CancelRequestReceived = 15,
}

impl CfdpConditionCode {
    /// Converts a 4-bit condition code into a [`CfdpConditionCode`], if defined.
    #[must_use]
    pub const fn from_u8(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::NoError),
            1 => Some(Self::PositiveAckLimitReached),
            2 => Some(Self::KeepAliveLimitReached),
            3 => Some(Self::InvalidTransmissionMode),
            4 => Some(Self::FilestoreRejection),
            5 => Some(Self::FileChecksumFailure),
            6 => Some(Self::FileSizeError),
            7 => Some(Self::NakLimitReached),
            8 => Some(Self::InactivityDetected),
            9 => Some(Self::InvalidFileStructure),
            10 => Some(Self::CheckLimitReached),
            11 => Some(Self::UnsupportedChecksumType),
            14 => Some(Self::SuspendRequestReceived),
            15 => Some(Self::CancelRequestReceived),
            _ => None,
        }
    }
}

/// CFDP PDU Header (CCSDS 727.0-B-5 §5.1, Table 5-1).
///
/// Consists of a 4-octet fixed prefix followed by variable-length big-endian
/// `source_entity_id` (`entity_id_len` octets), `transaction_seq_num` (`seq_num_len` octets),
/// and `destination_entity_id` (`entity_id_len` octets).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct CfdpHeader {
    /// 3-bit CFDP version (`1` for CCSDS 727.0-B-5).
    pub version: u8,
    /// PDU type (`FileDirective` or `FileData`).
    pub pdu_type: CfdpPduType,
    /// Direction (`TowardReceiver` or `TowardSender`).
    pub direction: CfdpDirection,
    /// Transmission mode (`Acknowledged` or `Unacknowledged`).
    pub mode: CfdpMode,
    /// Whether a 16-bit CRC trailer follows the PDU data field.
    pub crc_flag: bool,
    /// Whether file size/offset fields are 64-bit (`true`) or 32-bit (`false`).
    pub large_file_flag: bool,
    /// Length of the PDU data field in octets (excluding header and optional CRC).
    pub data_field_len: u16,
    /// Whether record boundaries are respected (`true`) or not (`false`).
    pub segmentation_control: bool,
    /// Byte length of each entity ID field (`1..=8`; wire encodes `len - 1`).
    pub entity_id_len: u8,
    /// Byte length of the transaction sequence number (`1..=8`; wire encodes `len - 1`).
    pub seq_num_len: u8,
    /// Source entity identifier (low `entity_id_len` bytes transmitted big-endian).
    pub source_entity_id: u64,
    /// Transaction sequence number (low `seq_num_len` bytes transmitted big-endian).
    pub transaction_seq_num: u64,
    /// Destination entity identifier (low `entity_id_len` bytes transmitted big-endian).
    pub destination_entity_id: u64,
}

impl CfdpHeader {
    /// Returns the total encoded byte length of this header (`4 + 2*entity_id_len + seq_num_len`).
    #[must_use]
    pub const fn wire_len(&self) -> usize {
        CFDP_FIXED_HEADER_LEN + 2 * (self.entity_id_len as usize) + (self.seq_num_len as usize)
    }

    /// Parses a CCSDS 727.0-B-5 CFDP PDU header from the beginning of `bytes`.
    ///
    /// Returns `(header, header_byte_len)`.
    ///
    /// # Errors
    ///
    /// Returns [`CfdpError::TruncatedPdu`] if `bytes` is shorter than the fixed prefix or the
    /// full variable-length header, or [`CfdpError::UnsupportedVersion`] if `version != 1`.
    pub fn parse(bytes: &[u8]) -> Result<(Self, usize), CfdpError> {
        if bytes.len() < CFDP_FIXED_HEADER_LEN {
            return Err(CfdpError::TruncatedPdu {
                actual: bytes.len(),
                minimum: CFDP_FIXED_HEADER_LEN,
            });
        }

        let b0 = bytes[0];
        let version = (b0 >> 5) & 0x07;
        if version != CFDP_VERSION {
            return Err(CfdpError::UnsupportedVersion { version });
        }

        let pdu_type = if (b0 & 0x10) != 0 {
            CfdpPduType::FileData
        } else {
            CfdpPduType::FileDirective
        };
        let direction = if (b0 & 0x08) != 0 {
            CfdpDirection::TowardSender
        } else {
            CfdpDirection::TowardReceiver
        };
        let mode = if (b0 & 0x04) != 0 {
            CfdpMode::Unacknowledged
        } else {
            CfdpMode::Acknowledged
        };
        let crc_flag = (b0 & 0x02) != 0;
        let large_file_flag = (b0 & 0x01) != 0;

        let data_field_len = u16::from_be_bytes([bytes[1], bytes[2]]);

        let b3 = bytes[3];
        let segmentation_control = (b3 & 0x80) != 0;
        let entity_id_len = ((b3 >> 4) & 0x07) + 1;
        let seq_num_len = (b3 & 0x07) + 1;

        let eid = usize::from(entity_id_len);
        let sn = usize::from(seq_num_len);
        let header_len = CFDP_FIXED_HEADER_LEN + 2 * eid + sn;
        if bytes.len() < header_len {
            return Err(CfdpError::TruncatedPdu {
                actual: bytes.len(),
                minimum: header_len,
            });
        }

        let src_start = CFDP_FIXED_HEADER_LEN;
        let seq_start = src_start + eid;
        let dst_start = seq_start + sn;

        let source_entity_id = read_be_u64(&bytes[src_start..seq_start]);
        let transaction_seq_num = read_be_u64(&bytes[seq_start..dst_start]);
        let destination_entity_id = read_be_u64(&bytes[dst_start..header_len]);

        Ok((
            Self {
                version,
                pdu_type,
                direction,
                mode,
                crc_flag,
                large_file_flag,
                data_field_len,
                segmentation_control,
                entity_id_len,
                seq_num_len,
                source_entity_id,
                transaction_seq_num,
                destination_entity_id,
            },
            header_len,
        ))
    }

    /// Encodes this header with the supplied `data_field_len` into `out`.
    ///
    /// Returns the number of header bytes written (`4 + 2*entity_id_len + seq_num_len`).
    ///
    /// # Errors
    ///
    /// Returns [`CfdpError::UnsupportedVersion`] if `self.version != 1`,
    /// [`CfdpError::InvalidEntityIdLength`] if `entity_id_len` is not in `1..=8`,
    /// [`CfdpError::InvalidSeqNumLength`] if `seq_num_len` is not in `1..=8`, or
    /// [`CfdpError::BufferTooShort`] if `out` cannot hold the encoded header.
    pub fn encode(&self, data_field_len: u16, out: &mut [u8]) -> Result<usize, CfdpError> {
        if self.version != CFDP_VERSION {
            return Err(CfdpError::UnsupportedVersion {
                version: self.version,
            });
        }
        if !(1..=8).contains(&self.entity_id_len) {
            return Err(CfdpError::InvalidEntityIdLength {
                len: self.entity_id_len,
            });
        }
        if !(1..=8).contains(&self.seq_num_len) {
            return Err(CfdpError::InvalidSeqNumLength {
                len: self.seq_num_len,
            });
        }

        let eid = usize::from(self.entity_id_len);
        let sn = usize::from(self.seq_num_len);
        let header_len = CFDP_FIXED_HEADER_LEN + 2 * eid + sn;
        if out.len() < header_len {
            return Err(CfdpError::BufferTooShort {
                needed: header_len,
                got: out.len(),
            });
        }

        let len_bytes = data_field_len.to_be_bytes();
        out[0] = ((self.version & 0x07) << 5)
            | (u8::from(self.pdu_type as u8 != 0) << 4)
            | (u8::from(self.direction as u8 != 0) << 3)
            | (u8::from(self.mode as u8 != 0) << 2)
            | (u8::from(self.crc_flag) << 1)
            | u8::from(self.large_file_flag);
        out[1] = len_bytes[0];
        out[2] = len_bytes[1];
        // Bit 3 (segment metadata flag) is always 0 for standard PDUs.
        out[3] = (u8::from(self.segmentation_control) << 7)
            | (((self.entity_id_len - 1) & 0x07) << 4)
            | ((self.seq_num_len - 1) & 0x07);

        let src_start = CFDP_FIXED_HEADER_LEN;
        let seq_start = src_start + eid;
        let dst_start = seq_start + sn;

        write_be_u64(self.source_entity_id, &mut out[src_start..seq_start]);
        write_be_u64(self.transaction_seq_num, &mut out[seq_start..dst_start]);
        write_be_u64(self.destination_entity_id, &mut out[dst_start..header_len]);

        Ok(header_len)
    }
}

/// Computes the CCSDS 727.0-B-5 §4.1.2 32-bit modular big-endian file checksum.
///
/// The file is treated as a sequence of 4-octet big-endian unsigned words aligned to file
/// offset `0` (with trailing zero padding on a final partial word) summed modulo `2^32`.
/// Because `offset` selects the starting byte lane (`offset % 4`), summing chunk checksums
/// in any order produces the exact same value as calling `cfdp_checksum(0, whole_file)`.
#[must_use]
pub fn cfdp_checksum(offset: u32, data: &[u8]) -> u32 {
    let mut sum = 0u32;
    let rem = (offset & 3) as usize;
    let mut idx = 0usize;

    if rem != 0 {
        let prefix = (4 - rem).min(data.len());
        let mut shift = (3 - (offset & 3)) * 8;
        for &byte in &data[..prefix] {
            sum = sum.wrapping_add(u32::from(byte) << shift);
            shift = shift.wrapping_sub(8);
        }
        idx = prefix;
    }

    let rest = &data[idx..];
    let chunks = rest.chunks_exact(4);
    let tail = chunks.remainder();
    for chunk in chunks {
        if let Ok(word_bytes) = <[u8; 4]>::try_from(chunk) {
            sum = sum.wrapping_add(u32::from_be_bytes(word_bytes));
        }
    }

    let mut tail_shift = 24u32;
    for &byte in tail {
        sum = sum.wrapping_add(u32::from(byte) << tail_shift);
        tail_shift = tail_shift.wrapping_sub(8);
    }

    sum
}

/// CFDP Metadata File Directive PDU (directive code `0x07`, CCSDS 727.0-B-5 §5.2.5).
///
/// Supports 32-bit file sizes (`large_file_flag = false`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetadataPdu<'a> {
    /// Whether transaction closure is requested in unacknowledged mode.
    pub closure_requested: bool,
    /// 4-bit checksum type identifier (`0` = CCSDS modular checksum).
    pub checksum_type: u8,
    /// Total file size in octets (32-bit).
    pub file_size: u32,
    /// Source filename bytes (0..=255 octets).
    pub source_filename: &'a [u8],
    /// Destination filename bytes (0..=255 octets).
    pub destination_filename: &'a [u8],
}

impl<'a> MetadataPdu<'a> {
    /// Minimum data field length of a Metadata PDU (`directive + flags + size + 2 LV lengths`).
    pub const MIN_DATA_FIELD_LEN: usize = 8;

    /// Parses a Metadata PDU data field (starting at directive byte `0x07`).
    ///
    /// Any trailing optional TLV options after the destination filename are ignored.
    ///
    /// # Errors
    ///
    /// Returns [`CfdpError::TruncatedPdu`] if the slice ends before the required fields or
    /// filenames complete, or [`CfdpError::UnknownDirective`] if byte `0` is not `0x07`.
    pub fn parse(data_field: &'a [u8]) -> Result<Self, CfdpError> {
        if data_field.len() < Self::MIN_DATA_FIELD_LEN {
            return Err(CfdpError::TruncatedPdu {
                actual: data_field.len(),
                minimum: Self::MIN_DATA_FIELD_LEN,
            });
        }
        if data_field[0] != CfdpDirective::Metadata as u8 {
            return Err(CfdpError::UnknownDirective {
                code: data_field[0],
            });
        }

        let flags = data_field[1];
        let closure_requested = (flags & 0x40) != 0;
        let checksum_type = flags & 0x0F;
        let file_size =
            u32::from_be_bytes([data_field[2], data_field[3], data_field[4], data_field[5]]);

        let src_len = usize::from(data_field[6]);
        let src_start = 7usize;
        let src_end = src_start.saturating_add(src_len);
        let dst_len_idx = src_end;
        if data_field.len() <= dst_len_idx {
            return Err(CfdpError::TruncatedPdu {
                actual: data_field.len(),
                minimum: dst_len_idx.saturating_add(1),
            });
        }
        let source_filename = &data_field[src_start..src_end];

        let dst_len = usize::from(data_field[dst_len_idx]);
        let dst_start = dst_len_idx.saturating_add(1);
        let dst_end = dst_start.saturating_add(dst_len);
        if data_field.len() < dst_end {
            return Err(CfdpError::TruncatedPdu {
                actual: data_field.len(),
                minimum: dst_end,
            });
        }
        let destination_filename = &data_field[dst_start..dst_end];

        Ok(Self {
            closure_requested,
            checksum_type,
            file_size,
            source_filename,
            destination_filename,
        })
    }

    /// Encodes the Metadata PDU data field into `out`.
    ///
    /// # Errors
    ///
    /// Returns [`CfdpError::InvalidFilenameLength`] if either filename exceeds 255 bytes, or
    /// [`CfdpError::BufferTooShort`] if `out` cannot hold the encoded data field.
    pub fn encode_data_field(&self, out: &mut [u8]) -> Result<usize, CfdpError> {
        let src_len_u8 = u8::try_from(self.source_filename.len()).map_err(|_| {
            CfdpError::InvalidFilenameLength {
                len: self.source_filename.len(),
            }
        })?;
        let dst_len_u8 = u8::try_from(self.destination_filename.len()).map_err(|_| {
            CfdpError::InvalidFilenameLength {
                len: self.destination_filename.len(),
            }
        })?;

        let needed = 8 + self.source_filename.len() + self.destination_filename.len();
        if out.len() < needed {
            return Err(CfdpError::BufferTooShort {
                needed,
                got: out.len(),
            });
        }

        let size_bytes = self.file_size.to_be_bytes();
        out[0] = CfdpDirective::Metadata as u8;
        out[1] = (u8::from(self.closure_requested) << 6) | (self.checksum_type & 0x0F);
        out[2..6].copy_from_slice(&size_bytes);
        out[6] = src_len_u8;

        let src_end = 7 + self.source_filename.len();
        out[7..src_end].copy_from_slice(self.source_filename);
        out[src_end] = dst_len_u8;

        let dst_start = src_end + 1;
        out[dst_start..needed].copy_from_slice(self.destination_filename);

        Ok(needed)
    }

    /// Encodes a full CFDP Metadata PDU (header + data field) into `out`.
    ///
    /// # Errors
    ///
    /// Rejects `header.large_file_flag == true` with [`CfdpError::InvalidFileSize`], and
    /// propagates header or data-field encoding errors.
    pub fn encode_pdu(&self, header: &CfdpHeader, out: &mut [u8]) -> Result<usize, CfdpError> {
        encode_pdu_with_header(header, CfdpPduType::FileDirective, out, |body| {
            self.encode_data_field(body)
        })
    }
}

/// CFDP File Data PDU (CCSDS 727.0-B-5 §5.3, Table 5-14).
///
/// Supports 32-bit offsets (`large_file_flag = false`) without segment metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileDataPdu<'a> {
    /// Byte offset of `data` within the file (32-bit).
    pub offset: u32,
    /// Raw file payload bytes carried in this segment.
    pub data: &'a [u8],
}

impl<'a> FileDataPdu<'a> {
    /// Minimum data field length of a File Data PDU (4-byte offset).
    pub const MIN_DATA_FIELD_LEN: usize = 4;

    /// Parses a File Data PDU data field (4-byte big-endian offset followed by payload bytes).
    ///
    /// # Errors
    ///
    /// Returns [`CfdpError::TruncatedPdu`] if `data_field` has fewer than 4 bytes.
    pub fn parse(data_field: &'a [u8]) -> Result<Self, CfdpError> {
        if data_field.len() < Self::MIN_DATA_FIELD_LEN {
            return Err(CfdpError::TruncatedPdu {
                actual: data_field.len(),
                minimum: Self::MIN_DATA_FIELD_LEN,
            });
        }
        let offset =
            u32::from_be_bytes([data_field[0], data_field[1], data_field[2], data_field[3]]);
        Ok(Self {
            offset,
            data: &data_field[4..],
        })
    }

    /// Encodes the File Data PDU data field into `out`.
    ///
    /// # Errors
    ///
    /// Returns [`CfdpError::BufferTooShort`] if `out` cannot hold `4 + data.len()` bytes.
    pub fn encode_data_field(&self, out: &mut [u8]) -> Result<usize, CfdpError> {
        let needed = 4usize
            .checked_add(self.data.len())
            .ok_or(CfdpError::InvalidFileSize { size: u32::MAX })?;
        if out.len() < needed {
            return Err(CfdpError::BufferTooShort {
                needed,
                got: out.len(),
            });
        }
        out[0..4].copy_from_slice(&self.offset.to_be_bytes());
        out[4..needed].copy_from_slice(self.data);
        Ok(needed)
    }

    /// Encodes a full CFDP File Data PDU (header + data field) into `out`.
    ///
    /// # Errors
    ///
    /// Rejects `header.large_file_flag == true` with [`CfdpError::InvalidFileSize`], and
    /// propagates header or data-field encoding errors.
    pub fn encode_pdu(&self, header: &CfdpHeader, out: &mut [u8]) -> Result<usize, CfdpError> {
        encode_pdu_with_header(header, CfdpPduType::FileData, out, |body| {
            self.encode_data_field(body)
        })
    }
}

/// CFDP End of File (EOF) File Directive PDU (directive code `0x04`, CCSDS 727.0-B-5 §5.2.2).
///
/// Supports 32-bit file sizes (`large_file_flag = false`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EofPdu {
    /// 4-bit condition code (`0` = No Error; see [`CfdpConditionCode`]).
    pub condition_code: u8,
    /// 32-bit CCSDS modular file checksum.
    pub checksum: u32,
    /// Total file size in octets (32-bit).
    pub file_size: u32,
}

impl EofPdu {
    /// Exact core data field length of an EOF PDU (without optional fault location TLV).
    pub const DATA_FIELD_LEN: usize = 10;

    /// Parses an EOF PDU data field (starting at directive byte `0x04`).
    ///
    /// Optional trailing fault-location TLVs (permitted when `condition_code != 0`) are ignored.
    ///
    /// # Errors
    ///
    /// Returns [`CfdpError::TruncatedPdu`] if fewer than 10 bytes are provided, or
    /// [`CfdpError::UnknownDirective`] if byte `0` is not `0x04`.
    pub fn parse(data_field: &[u8]) -> Result<Self, CfdpError> {
        if data_field.len() < Self::DATA_FIELD_LEN {
            return Err(CfdpError::TruncatedPdu {
                actual: data_field.len(),
                minimum: Self::DATA_FIELD_LEN,
            });
        }
        if data_field[0] != CfdpDirective::Eof as u8 {
            return Err(CfdpError::UnknownDirective {
                code: data_field[0],
            });
        }
        let condition_code = (data_field[1] >> 4) & 0x0F;
        let checksum =
            u32::from_be_bytes([data_field[2], data_field[3], data_field[4], data_field[5]]);
        let file_size =
            u32::from_be_bytes([data_field[6], data_field[7], data_field[8], data_field[9]]);
        Ok(Self {
            condition_code,
            checksum,
            file_size,
        })
    }

    /// Encodes the EOF PDU data field (10 bytes) into `out`.
    ///
    /// # Errors
    ///
    /// Returns [`CfdpError::BufferTooShort`] if `out.len() < 10`.
    pub fn encode_data_field(&self, out: &mut [u8]) -> Result<usize, CfdpError> {
        if out.len() < Self::DATA_FIELD_LEN {
            return Err(CfdpError::BufferTooShort {
                needed: Self::DATA_FIELD_LEN,
                got: out.len(),
            });
        }
        out[0] = CfdpDirective::Eof as u8;
        out[1] = (self.condition_code & 0x0F) << 4;
        out[2..6].copy_from_slice(&self.checksum.to_be_bytes());
        out[6..10].copy_from_slice(&self.file_size.to_be_bytes());
        Ok(Self::DATA_FIELD_LEN)
    }

    /// Encodes a full CFDP EOF PDU (header + data field) into `out`.
    ///
    /// # Errors
    ///
    /// Rejects `header.large_file_flag == true` with [`CfdpError::InvalidFileSize`], and
    /// propagates header or data-field encoding errors.
    pub fn encode_pdu(&self, header: &CfdpHeader, out: &mut [u8]) -> Result<usize, CfdpError> {
        encode_pdu_with_header(header, CfdpPduType::FileDirective, out, |body| {
            self.encode_data_field(body)
        })
    }
}

/// CFDP Finished File Directive PDU (directive code `0x05`, CCSDS 727.0-B-5 §5.2.3).
///
/// Byte 1 bit layout (MSB-first per CCSDS):
/// - bits 7..4: `condition_code` (4 bits)
/// - bit 3: spare (`0`)
/// - bit 2: `delivery_code` (`false` = data complete, `true` = data incomplete)
/// - bits 1..0: `file_status` (2 bits)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FinishedPdu {
    /// 4-bit condition code (`0` = No Error; see [`CfdpConditionCode`]).
    pub condition_code: u8,
    /// Delivery code (`false` = data complete, `true` = data incomplete).
    pub delivery_code: bool,
    /// 2-bit file status (`0` = discarded deliberately, `1` = filestore rejection,
    /// `2` = retained, `3` = unreported).
    pub file_status: u8,
}

impl FinishedPdu {
    /// Minimum data field length of a Finished PDU (without optional TLVs).
    pub const MIN_DATA_FIELD_LEN: usize = 2;

    /// Parses a Finished PDU data field (starting at directive byte `0x05`).
    ///
    /// Optional trailing filestore-response or fault-location TLVs are ignored.
    ///
    /// # Errors
    ///
    /// Returns [`CfdpError::TruncatedPdu`] if fewer than 2 bytes are provided, or
    /// [`CfdpError::UnknownDirective`] if byte `0` is not `0x05`.
    pub fn parse(data_field: &[u8]) -> Result<Self, CfdpError> {
        if data_field.len() < Self::MIN_DATA_FIELD_LEN {
            return Err(CfdpError::TruncatedPdu {
                actual: data_field.len(),
                minimum: Self::MIN_DATA_FIELD_LEN,
            });
        }
        if data_field[0] != CfdpDirective::Finished as u8 {
            return Err(CfdpError::UnknownDirective {
                code: data_field[0],
            });
        }
        let b1 = data_field[1];
        Ok(Self {
            condition_code: (b1 >> 4) & 0x0F,
            delivery_code: (b1 & 0x04) != 0,
            file_status: b1 & 0x03,
        })
    }

    /// Encodes the Finished PDU data field (2 bytes) into `out`.
    ///
    /// # Errors
    ///
    /// Returns [`CfdpError::BufferTooShort`] if `out.len() < 2`.
    pub fn encode_data_field(&self, out: &mut [u8]) -> Result<usize, CfdpError> {
        if out.len() < Self::MIN_DATA_FIELD_LEN {
            return Err(CfdpError::BufferTooShort {
                needed: Self::MIN_DATA_FIELD_LEN,
                got: out.len(),
            });
        }
        out[0] = CfdpDirective::Finished as u8;
        out[1] = ((self.condition_code & 0x0F) << 4)
            | (u8::from(self.delivery_code) << 2)
            | (self.file_status & 0x03);
        Ok(Self::MIN_DATA_FIELD_LEN)
    }

    /// Encodes a full CFDP Finished PDU (header + data field) into `out`.
    ///
    /// # Errors
    ///
    /// Rejects `header.large_file_flag == true` with [`CfdpError::InvalidFileSize`], and
    /// propagates header or data-field encoding errors.
    pub fn encode_pdu(&self, header: &CfdpHeader, out: &mut [u8]) -> Result<usize, CfdpError> {
        encode_pdu_with_header(header, CfdpPduType::FileDirective, out, |body| {
            self.encode_data_field(body)
        })
    }
}

/// CFDP ACK File Directive PDU (directive code `0x06`, CCSDS 727.0-B-5 §5.2.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AckPdu {
    /// Acknowledged directive code (must be `0x04` for EOF or `0x05` for Finished).
    pub directive_code: u8,
    /// 4-bit directive subtype code (`0x00` for EOF, `0x01` for Finished).
    pub directive_subtype: u8,
    /// 4-bit condition code (`0` = No Error; see [`CfdpConditionCode`]).
    pub condition_code: u8,
    /// 2-bit transaction status (`0` = undefined, `1` = active, `2` = terminated, `3` = unrecognized).
    pub transaction_status: u8,
}

impl AckPdu {
    /// Exact data field length of an ACK PDU.
    pub const DATA_FIELD_LEN: usize = 3;

    /// Parses an ACK PDU data field (starting at directive byte `0x06`).
    ///
    /// # Errors
    ///
    /// Returns [`CfdpError::TruncatedPdu`] if fewer than 3 bytes are provided,
    /// [`CfdpError::UnknownDirective`] if byte `0` is not `0x06`, or
    /// [`CfdpError::InvalidAckDirective`] if the acknowledged directive is neither EOF (`0x04`)
    /// nor Finished (`0x05`).
    pub fn parse(data_field: &[u8]) -> Result<Self, CfdpError> {
        if data_field.len() < Self::DATA_FIELD_LEN {
            return Err(CfdpError::TruncatedPdu {
                actual: data_field.len(),
                minimum: Self::DATA_FIELD_LEN,
            });
        }
        if data_field[0] != CfdpDirective::Ack as u8 {
            return Err(CfdpError::UnknownDirective {
                code: data_field[0],
            });
        }
        let directive_code = (data_field[1] >> 4) & 0x0F;
        if directive_code != CfdpDirective::Eof as u8
            && directive_code != CfdpDirective::Finished as u8
        {
            return Err(CfdpError::InvalidAckDirective {
                code: directive_code,
            });
        }
        let directive_subtype = data_field[1] & 0x0F;
        let condition_code = (data_field[2] >> 4) & 0x0F;
        let transaction_status = data_field[2] & 0x03;
        Ok(Self {
            directive_code,
            directive_subtype,
            condition_code,
            transaction_status,
        })
    }

    /// Encodes the ACK PDU data field (3 bytes) into `out`.
    ///
    /// # Errors
    ///
    /// Returns [`CfdpError::InvalidAckDirective`] if `directive_code` is neither EOF (`0x04`)
    /// nor Finished (`0x05`), or [`CfdpError::BufferTooShort`] if `out.len() < 3`.
    pub fn encode_data_field(&self, out: &mut [u8]) -> Result<usize, CfdpError> {
        if self.directive_code != CfdpDirective::Eof as u8
            && self.directive_code != CfdpDirective::Finished as u8
        {
            return Err(CfdpError::InvalidAckDirective {
                code: self.directive_code,
            });
        }
        if out.len() < Self::DATA_FIELD_LEN {
            return Err(CfdpError::BufferTooShort {
                needed: Self::DATA_FIELD_LEN,
                got: out.len(),
            });
        }
        out[0] = CfdpDirective::Ack as u8;
        out[1] = ((self.directive_code & 0x0F) << 4) | (self.directive_subtype & 0x0F);
        out[2] = ((self.condition_code & 0x0F) << 4) | (self.transaction_status & 0x03);
        Ok(Self::DATA_FIELD_LEN)
    }

    /// Encodes a full CFDP ACK PDU (header + data field) into `out`.
    ///
    /// # Errors
    ///
    /// Rejects `header.large_file_flag == true` with [`CfdpError::InvalidFileSize`], and
    /// propagates header or data-field encoding errors.
    pub fn encode_pdu(&self, header: &CfdpHeader, out: &mut [u8]) -> Result<usize, CfdpError> {
        encode_pdu_with_header(header, CfdpPduType::FileDirective, out, |body| {
            self.encode_data_field(body)
        })
    }
}

/// CFDP Negative Acknowledgement (NAK) File Directive PDU (directive code `0x08`,
/// CCSDS 727.0-B-5 §5.2.6).
///
/// Zero-allocation representation storing the raw big-endian `(start_offset: u32, end_offset: u32)`
/// segment request bytes. Supports 32-bit offsets (`large_file_flag = false`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NakPdu<'a> {
    /// Start of NAK scope (32-bit file offset).
    pub start_of_scope: u32,
    /// End of NAK scope (32-bit file offset).
    pub end_of_scope: u32,
    /// Raw encoded segment request entries (multiple of 8 bytes: pairs of big-endian `u32`).
    pub raw_segments: &'a [u8],
}

impl<'a> NakPdu<'a> {
    /// Minimum data field length of a NAK PDU (`directive + start_of_scope + end_of_scope`).
    pub const MIN_DATA_FIELD_LEN: usize = 9;

    /// Byte size of one `(start_offset, end_offset)` segment request entry.
    pub const SEGMENT_ENTRY_LEN: usize = 8;

    /// Parses a NAK PDU data field (starting at directive byte `0x08`).
    ///
    /// # Errors
    ///
    /// Returns [`CfdpError::TruncatedPdu`] if fewer than 9 bytes are provided,
    /// [`CfdpError::UnknownDirective`] if byte `0` is not `0x08`, or
    /// [`CfdpError::InvalidSegmentCount`] if the trailing segment byte length is not a
    /// multiple of 8.
    pub fn parse(data_field: &'a [u8]) -> Result<Self, CfdpError> {
        if data_field.len() < Self::MIN_DATA_FIELD_LEN {
            return Err(CfdpError::TruncatedPdu {
                actual: data_field.len(),
                minimum: Self::MIN_DATA_FIELD_LEN,
            });
        }
        if data_field[0] != CfdpDirective::Nak as u8 {
            return Err(CfdpError::UnknownDirective {
                code: data_field[0],
            });
        }
        let start_of_scope =
            u32::from_be_bytes([data_field[1], data_field[2], data_field[3], data_field[4]]);
        let end_of_scope =
            u32::from_be_bytes([data_field[5], data_field[6], data_field[7], data_field[8]]);
        let raw_segments = &data_field[9..];
        if (raw_segments.len() % Self::SEGMENT_ENTRY_LEN) != 0 {
            return Err(CfdpError::InvalidSegmentCount {
                count: raw_segments.len(),
            });
        }
        Ok(Self {
            start_of_scope,
            end_of_scope,
            raw_segments,
        })
    }

    /// Returns the number of `(start_offset, end_offset)` segment requests in `raw_segments`.
    #[must_use]
    pub const fn segment_count(&self) -> usize {
        self.raw_segments.len() / Self::SEGMENT_ENTRY_LEN
    }

    /// Reads the segment request at `index`, returning `Some((start_offset, end_offset))`.
    #[must_use]
    pub fn segment(&self, index: usize) -> Option<(u32, u32)> {
        let start = index.checked_mul(Self::SEGMENT_ENTRY_LEN)?;
        let end = start.checked_add(Self::SEGMENT_ENTRY_LEN)?;
        let slice = self.raw_segments.get(start..end)?;
        let s = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]);
        let e = u32::from_be_bytes([slice[4], slice[5], slice[6], slice[7]]);
        Some((s, e))
    }

    /// Encodes a NAK PDU data field directly from a slice of `(start_offset, end_offset)` pairs.
    ///
    /// # Errors
    ///
    /// Returns [`CfdpError::InvalidSegmentCount`] if `segments.len() * 8` overflows `usize`, or
    /// [`CfdpError::BufferTooShort`] if `out` cannot hold the encoded data field.
    pub fn encode_with_segments(
        start_of_scope: u32,
        end_of_scope: u32,
        segments: &[(u32, u32)],
        out: &mut [u8],
    ) -> Result<usize, CfdpError> {
        let seg_bytes = segments.len().checked_mul(Self::SEGMENT_ENTRY_LEN).ok_or(
            CfdpError::InvalidSegmentCount {
                count: segments.len(),
            },
        )?;
        let needed = Self::MIN_DATA_FIELD_LEN.checked_add(seg_bytes).ok_or(
            CfdpError::InvalidSegmentCount {
                count: segments.len(),
            },
        )?;
        if out.len() < needed {
            return Err(CfdpError::BufferTooShort {
                needed,
                got: out.len(),
            });
        }
        let Some((header, mut rest)) = out.split_at_mut_checked(Self::MIN_DATA_FIELD_LEN) else {
            return Err(CfdpError::BufferTooShort {
                needed,
                got: out.len(),
            });
        };
        let [s0, s1, s2, s3] = start_of_scope.to_be_bytes();
        let [e0, e1, e2, e3] = end_of_scope.to_be_bytes();
        header.copy_from_slice(&[CfdpDirective::Nak as u8, s0, s1, s2, s3, e0, e1, e2, e3]);
        for &(start, end) in segments {
            let Some((entry, next)) = rest.split_at_mut_checked(Self::SEGMENT_ENTRY_LEN) else {
                return Err(CfdpError::BufferTooShort {
                    needed,
                    got: out.len(),
                });
            };
            let [a0, a1, a2, a3] = start.to_be_bytes();
            let [b0, b1, b2, b3] = end.to_be_bytes();
            entry.copy_from_slice(&[a0, a1, a2, a3, b0, b1, b2, b3]);
            rest = next;
        }
        Ok(needed)
    }

    /// Encodes this NAK PDU's data field from its `raw_segments` slice into `out`.
    ///
    /// # Errors
    ///
    /// Returns [`CfdpError::InvalidSegmentCount`] if `raw_segments.len()` is not a multiple of 8,
    /// or [`CfdpError::BufferTooShort`] if `out` cannot hold the encoded data field.
    pub fn encode_data_field(&self, out: &mut [u8]) -> Result<usize, CfdpError> {
        if (self.raw_segments.len() % Self::SEGMENT_ENTRY_LEN) != 0 {
            return Err(CfdpError::InvalidSegmentCount {
                count: self.raw_segments.len(),
            });
        }
        let needed = Self::MIN_DATA_FIELD_LEN
            .checked_add(self.raw_segments.len())
            .ok_or(CfdpError::InvalidSegmentCount {
                count: self.raw_segments.len(),
            })?;
        if out.len() < needed {
            return Err(CfdpError::BufferTooShort {
                needed,
                got: out.len(),
            });
        }
        out[0] = CfdpDirective::Nak as u8;
        out[1..5].copy_from_slice(&self.start_of_scope.to_be_bytes());
        out[5..9].copy_from_slice(&self.end_of_scope.to_be_bytes());
        out[9..needed].copy_from_slice(self.raw_segments);
        Ok(needed)
    }

    /// Encodes a full CFDP NAK PDU (header + data field) into `out`.
    ///
    /// # Errors
    ///
    /// Rejects `header.large_file_flag == true` with [`CfdpError::InvalidFileSize`], and
    /// propagates header or data-field encoding errors.
    pub fn encode_pdu(&self, header: &CfdpHeader, out: &mut [u8]) -> Result<usize, CfdpError> {
        encode_pdu_with_header(header, CfdpPduType::FileDirective, out, |body| {
            self.encode_data_field(body)
        })
    }
}

/// Fixed-capacity, zero-allocation CFDP Class 1 file receiver.
///
/// Reassembles in-order or out-of-order [`FileDataPdu`] segments inside a compile-time fixed
/// `[u8; MAX_FILE_BYTES]` buffer and validates file size and modular checksum on [`EofPdu`].
#[derive(Clone, Debug)]
pub struct CfdpReceiver<const MAX_FILE_BYTES: usize> {
    buffer: [u8; MAX_FILE_BYTES],
    /// Whether a [`MetadataPdu`] has been ingested for the current transaction.
    pub has_metadata: bool,
    /// Expected total file size in bytes declared by the [`MetadataPdu`].
    pub expected_size: usize,
    /// Cumulative number of payload bytes written via [`Self::ingest_file_data`].
    pub bytes_received: usize,
    /// Number of [`FileDataPdu`] segments ingested for the current transaction.
    pub file_data_pdus: usize,
    /// Whether a valid [`EofPdu`] has finalized the current transaction.
    pub eof_received: bool,
}

impl<const MAX_FILE_BYTES: usize> Default for CfdpReceiver<MAX_FILE_BYTES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_FILE_BYTES: usize> CfdpReceiver<MAX_FILE_BYTES> {
    /// Creates a new empty CFDP receiver with a zeroed fixed buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buffer: [0u8; MAX_FILE_BYTES],
            has_metadata: false,
            expected_size: 0,
            bytes_received: 0,
            file_data_pdus: 0,
            eof_received: false,
        }
    }

    /// Resets the receiver state for a new transaction and zeroes previously used buffer bytes.
    pub fn reset(&mut self) {
        self.buffer[..self.expected_size].fill(0);
        self.has_metadata = false;
        self.expected_size = 0;
        self.bytes_received = 0;
        self.file_data_pdus = 0;
        self.eof_received = false;
    }

    /// Starts a transaction using the file size declared in `meta`.
    ///
    /// # Errors
    ///
    /// Returns [`CfdpError::FileTooLarge`] if `meta.file_size` exceeds `MAX_FILE_BYTES`.
    pub fn ingest_metadata(&mut self, meta: &MetadataPdu<'_>) -> Result<(), CfdpError> {
        let size = usize::try_from(meta.file_size).map_err(|_| CfdpError::FileTooLarge {
            size: usize::MAX,
            max: MAX_FILE_BYTES,
        })?;
        if size > MAX_FILE_BYTES {
            return Err(CfdpError::FileTooLarge {
                size,
                max: MAX_FILE_BYTES,
            });
        }
        let clear_len = self.expected_size.max(size);
        self.buffer[..clear_len].fill(0);
        self.has_metadata = true;
        self.expected_size = size;
        self.bytes_received = 0;
        self.file_data_pdus = 0;
        self.eof_received = false;
        Ok(())
    }

    /// Copies a [`FileDataPdu`] segment into its target offset within the receive buffer.
    ///
    /// Segments may arrive in any order.
    ///
    /// # Errors
    ///
    /// Returns [`CfdpError::MissingMetadata`] if no metadata has been ingested yet, or
    /// [`CfdpError::OffsetOutOfBounds`] if `fd.offset + fd.data.len()` overflows or exceeds
    /// `self.expected_size`.
    pub fn ingest_file_data(&mut self, fd: &FileDataPdu<'_>) -> Result<(), CfdpError> {
        if !self.has_metadata {
            return Err(CfdpError::MissingMetadata);
        }
        let offset = usize::try_from(fd.offset).map_err(|_| CfdpError::OffsetOutOfBounds {
            offset: usize::MAX,
            len: fd.data.len(),
            max: self.expected_size,
        })?;
        let end = offset
            .checked_add(fd.data.len())
            .ok_or(CfdpError::OffsetOutOfBounds {
                offset,
                len: fd.data.len(),
                max: self.expected_size,
            })?;
        if end > self.expected_size {
            return Err(CfdpError::OffsetOutOfBounds {
                offset,
                len: fd.data.len(),
                max: self.expected_size,
            });
        }
        self.buffer[offset..end].copy_from_slice(fd.data);
        self.bytes_received = self.bytes_received.saturating_add(fd.data.len());
        self.file_data_pdus = self.file_data_pdus.saturating_add(1);
        Ok(())
    }

    /// Verifies the transaction upon receiving an [`EofPdu`].
    ///
    /// Checks that metadata was received, `eof.file_size` matches `self.expected_size`, and
    /// the computed CCSDS modular checksum matches `eof.checksum`.
    ///
    /// # Errors
    ///
    /// Returns [`CfdpError::MissingMetadata`], [`CfdpError::FileSizeMismatch`], or
    /// [`CfdpError::ChecksumMismatch`] if validation fails.
    pub fn finalize_eof(&mut self, eof: &EofPdu) -> Result<(&[u8], u32), CfdpError> {
        if !self.has_metadata {
            return Err(CfdpError::MissingMetadata);
        }
        let eof_size = usize::try_from(eof.file_size).map_err(|_| CfdpError::FileSizeMismatch {
            expected: self.expected_size,
            actual: usize::MAX,
        })?;
        if eof_size != self.expected_size {
            return Err(CfdpError::FileSizeMismatch {
                expected: self.expected_size,
                actual: eof_size,
            });
        }
        let actual = cfdp_checksum(0, &self.buffer[..self.expected_size]);
        if actual != eof.checksum {
            return Err(CfdpError::ChecksumMismatch {
                expected: eof.checksum,
                actual,
            });
        }
        self.eof_received = true;
        Ok((&self.buffer[..self.expected_size], actual))
    }

    /// Returns the active slice of the receive buffer (`&buffer[..expected_size]`).
    #[must_use]
    pub fn file_bytes(&self) -> &[u8] {
        &self.buffer[..self.expected_size]
    }

    /// Computes the CCSDS modular checksum over the current active buffer slice.
    #[must_use]
    pub fn computed_checksum(&self) -> u32 {
        cfdp_checksum(0, &self.buffer[..self.expected_size])
    }
}

/// State machine phase for a CCSDS 727.0-B-5 CFDP Class 2 (acknowledged) receiver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CfdpClass2Phase {
    /// Initial state before a [`MetadataPdu`] establishes the transaction.
    AwaitingMetadata,
    /// Metadata received; collecting [`FileDataPdu`] segments before [`EofPdu`].
    ReceivingData,
    /// [`EofPdu`] received with missing byte ranges still awaiting retransmission.
    AwaitingNakRetransmit,
    /// All bytes verified against the EOF checksum; [`FinishedPdu`] emitted, awaiting `ACK(Finished)`.
    AwaitingFinishedAck,
    /// `ACK(Finished)` received; transaction closed successfully.
    Complete,
    /// Validation failed (such as checksum mismatch); transaction terminated in error.
    Failed,
}

/// Fixed-capacity, zero-allocation CFDP Class 2 (acknowledged) file receiver.
///
/// Tracks received contiguous byte intervals in a fixed-size sorted array
/// (`[(u32, u32); MAX_SEGMENTS]`), coalescing overlapping and adjacent segments without heap
/// allocation or unchecked indexing. Generates missing-range lists for [`NakPdu`], emits
/// [`AckPdu`] for EOF, validates the CCSDS modular checksum once complete, emits [`FinishedPdu`],
/// and transitions to [`CfdpClass2Phase::Complete`] upon receiving `ACK(Finished)`.
#[derive(Clone, Debug)]
pub struct CfdpClass2Receiver<const MAX_FILE_BYTES: usize, const MAX_SEGMENTS: usize> {
    buffer: [u8; MAX_FILE_BYTES],
    segments: [(u32, u32); MAX_SEGMENTS],
    segment_count: usize,
    expected_size: u32,
    expected_checksum: u32,
    eof_received: bool,
    phase: CfdpClass2Phase,
}

impl<const MAX_FILE_BYTES: usize, const MAX_SEGMENTS: usize> Default
    for CfdpClass2Receiver<MAX_FILE_BYTES, MAX_SEGMENTS>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_FILE_BYTES: usize, const MAX_SEGMENTS: usize>
    CfdpClass2Receiver<MAX_FILE_BYTES, MAX_SEGMENTS>
{
    /// Creates a new empty CFDP Class 2 receiver in [`CfdpClass2Phase::AwaitingMetadata`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buffer: [0u8; MAX_FILE_BYTES],
            segments: [(0, 0); MAX_SEGMENTS],
            segment_count: 0,
            expected_size: 0,
            expected_checksum: 0,
            eof_received: false,
            phase: CfdpClass2Phase::AwaitingMetadata,
        }
    }

    /// Returns the current Class 2 receiver state machine phase.
    #[must_use]
    pub const fn phase(&self) -> CfdpClass2Phase {
        self.phase
    }

    /// Returns the expected file size in octets declared by the transaction metadata.
    #[must_use]
    pub const fn expected_size(&self) -> u32 {
        self.expected_size
    }

    /// Returns `true` once `ACK(Finished)` has completed the transaction.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        matches!(self.phase, CfdpClass2Phase::Complete)
    }

    /// Returns the active received file slice (`0..expected_size`).
    #[must_use]
    pub fn file_bytes(&self) -> &[u8] {
        let len = usize::try_from(self.expected_size).unwrap_or(MAX_FILE_BYTES);
        self.buffer.get(..len).unwrap_or(&[])
    }

    /// Returns the number of disjoint coalesced byte intervals currently tracked.
    #[must_use]
    pub const fn segment_count(&self) -> usize {
        self.segment_count
    }

    /// Starts a Class 2 transaction using the file size declared in `meta`.
    ///
    /// # Errors
    ///
    /// Returns [`CfdpError::FileTooLarge`] if `meta.file_size` exceeds `MAX_FILE_BYTES`.
    pub fn ingest_metadata(&mut self, meta: &MetadataPdu<'_>) -> Result<(), CfdpError> {
        let size = usize::try_from(meta.file_size).map_err(|_| CfdpError::FileTooLarge {
            size: usize::MAX,
            max: MAX_FILE_BYTES,
        })?;
        if size > MAX_FILE_BYTES {
            return Err(CfdpError::FileTooLarge {
                size,
                max: MAX_FILE_BYTES,
            });
        }
        let prev_size = usize::try_from(self.expected_size).unwrap_or(MAX_FILE_BYTES);
        let clear_len = prev_size.max(size).min(MAX_FILE_BYTES);
        if let Some(buf) = self.buffer.get_mut(..clear_len) {
            buf.fill(0);
        }
        self.segments = [(0, 0); MAX_SEGMENTS];
        self.segment_count = 0;
        self.expected_size = meta.file_size;
        self.expected_checksum = 0;
        self.eof_received = false;
        self.phase = CfdpClass2Phase::ReceivingData;
        Ok(())
    }

    /// Ingests a [`FileDataPdu`] segment, copying bytes safely and coalescing its interval.
    ///
    /// Duplicate and overlapping segments are handled idempotently. Zero-length payloads are
    /// accepted as no-ops once bounds are validated.
    ///
    /// # Errors
    ///
    /// Returns [`CfdpError::MissingMetadata`] if no metadata has been ingested yet,
    /// [`CfdpError::OffsetOutOfBounds`] if the segment overflows or exceeds `expected_size`, or
    /// [`CfdpError::InvalidSegmentCount`] if inserting a disjoint interval exceeds `MAX_SEGMENTS`.
    pub fn ingest_file_data(&mut self, fd: &FileDataPdu<'_>) -> Result<(), CfdpError> {
        if self.phase == CfdpClass2Phase::AwaitingMetadata {
            return Err(CfdpError::MissingMetadata);
        }
        let max_usize = usize::try_from(self.expected_size).unwrap_or(MAX_FILE_BYTES);
        let offset = usize::try_from(fd.offset).map_err(|_| CfdpError::OffsetOutOfBounds {
            offset: usize::MAX,
            len: fd.data.len(),
            max: max_usize,
        })?;
        let end_usize = offset
            .checked_add(fd.data.len())
            .ok_or(CfdpError::OffsetOutOfBounds {
                offset,
                len: fd.data.len(),
                max: max_usize,
            })?;
        if end_usize > max_usize || end_usize > self.buffer.len() {
            return Err(CfdpError::OffsetOutOfBounds {
                offset,
                len: fd.data.len(),
                max: max_usize,
            });
        }
        let data_len_u32 =
            u32::try_from(fd.data.len()).map_err(|_| CfdpError::OffsetOutOfBounds {
                offset,
                len: fd.data.len(),
                max: max_usize,
            })?;
        let end_u32 = fd
            .offset
            .checked_add(data_len_u32)
            .ok_or(CfdpError::OffsetOutOfBounds {
                offset,
                len: fd.data.len(),
                max: max_usize,
            })?;
        if matches!(
            self.phase,
            CfdpClass2Phase::AwaitingFinishedAck
                | CfdpClass2Phase::Complete
                | CfdpClass2Phase::Failed
        ) {
            return Ok(());
        }
        if fd.data.is_empty() {
            return Ok(());
        }
        self.record_segment(fd.offset, end_u32)?;
        let dst = self
            .buffer
            .get_mut(offset..end_usize)
            .ok_or(CfdpError::OffsetOutOfBounds {
                offset,
                len: fd.data.len(),
                max: max_usize,
            })?;
        if dst.len() != fd.data.len() {
            return Err(CfdpError::OffsetOutOfBounds {
                offset,
                len: fd.data.len(),
                max: max_usize,
            });
        }
        dst.copy_from_slice(fd.data);
        Ok(())
    }

    /// Processes an [`EofPdu`], records its size/checksum, and returns an `ACK(EOF)` PDU.
    ///
    /// Transitions to [`CfdpClass2Phase::AwaitingNakRetransmit`] when missing byte ranges
    /// remain; otherwise preserves the current phase (allowing [`Self::try_complete`] to verify
    /// the checksum and emit [`FinishedPdu`]).
    ///
    /// # Errors
    ///
    /// Returns [`CfdpError::MissingMetadata`] if no metadata has been ingested yet, or
    /// [`CfdpError::FileSizeMismatch`] if `eof.file_size` disagrees with `expected_size`.
    pub fn ingest_eof(&mut self, eof: &EofPdu) -> Result<AckPdu, CfdpError> {
        if self.phase == CfdpClass2Phase::AwaitingMetadata {
            return Err(CfdpError::MissingMetadata);
        }
        if eof.file_size != self.expected_size {
            return Err(CfdpError::FileSizeMismatch {
                expected: usize::try_from(self.expected_size).unwrap_or(MAX_FILE_BYTES),
                actual: usize::try_from(eof.file_size).unwrap_or(usize::MAX),
            });
        }
        self.expected_checksum = eof.checksum;
        self.eof_received = true;
        if self.has_missing_segments()
            && matches!(
                self.phase,
                CfdpClass2Phase::ReceivingData | CfdpClass2Phase::AwaitingNakRetransmit
            )
        {
            self.phase = CfdpClass2Phase::AwaitingNakRetransmit;
        }
        let transaction_status = if self.phase == CfdpClass2Phase::Complete {
            2
        } else {
            1
        };
        Ok(AckPdu {
            directive_code: CfdpDirective::Eof as u8,
            directive_subtype: 0,
            condition_code: eof.condition_code & 0x0F,
            transaction_status,
        })
    }

    /// Writes missing `[start, end)` byte gaps within `0..expected_size` into `out`.
    ///
    /// Returns the number of gap entries written, suitable for passing directly to
    /// [`NakPdu::encode_with_segments`].
    pub fn collect_missing_segments(&self, out: &mut [(u32, u32)]) -> usize {
        if self.phase == CfdpClass2Phase::AwaitingMetadata
            || self.expected_size == 0
            || out.is_empty()
        {
            return 0;
        }
        let mut written = 0usize;
        let mut cursor = 0u32;
        for i in 0..self.segment_count {
            let Some(&(seg_start, seg_end)) = self.segments.get(i) else {
                break;
            };
            if seg_start > cursor {
                let Some(slot) = out.get_mut(written) else {
                    return written;
                };
                *slot = (cursor, seg_start);
                written = written.saturating_add(1);
            }
            if seg_end > cursor {
                cursor = seg_end;
            }
        }
        if cursor < self.expected_size {
            if let Some(slot) = out.get_mut(written) {
                *slot = (cursor, self.expected_size);
                written = written.saturating_add(1);
            }
        }
        written
    }

    /// Verifies the completed file once EOF and all byte segments have been received.
    ///
    /// Returns `Ok(None)` if EOF has not arrived yet or gaps remain. Once complete, checks the
    /// CCSDS modular checksum against the EOF checksum; on match, transitions to
    /// [`CfdpClass2Phase::AwaitingFinishedAck`] (unless already [`CfdpClass2Phase::Complete`])
    /// and returns `Ok(Some(FinishedPdu))`.
    ///
    /// # Errors
    ///
    /// Returns [`CfdpError::MissingMetadata`] if no metadata has been ingested yet, or
    /// [`CfdpError::ChecksumMismatch`] (setting phase to [`CfdpClass2Phase::Failed`]) if the
    /// computed checksum differs from the EOF checksum.
    pub fn try_complete(&mut self) -> Result<Option<FinishedPdu>, CfdpError> {
        if self.phase == CfdpClass2Phase::AwaitingMetadata {
            return Err(CfdpError::MissingMetadata);
        }
        if !self.eof_received || self.has_missing_segments() {
            return Ok(None);
        }
        let actual = cfdp_checksum(0, self.file_bytes());
        if actual != self.expected_checksum {
            self.phase = CfdpClass2Phase::Failed;
            return Err(CfdpError::ChecksumMismatch {
                expected: self.expected_checksum,
                actual,
            });
        }
        if self.phase != CfdpClass2Phase::Complete {
            self.phase = CfdpClass2Phase::AwaitingFinishedAck;
        }
        Ok(Some(FinishedPdu {
            condition_code: CfdpConditionCode::NoError as u8,
            delivery_code: false,
            file_status: 2,
        }))
    }

    /// Processes an `ACK(Finished)` PDU, completing the receiver transaction.
    ///
    /// # Errors
    ///
    /// Returns [`CfdpError::InvalidAckDirective`] if `ack.directive_code` is not
    /// [`CfdpDirective::Finished`], or [`CfdpError::MissingMetadata`] if no metadata has been
    /// ingested yet.
    pub fn ingest_finished_ack(&mut self, ack: &AckPdu) -> Result<(), CfdpError> {
        if ack.directive_code != CfdpDirective::Finished as u8 {
            return Err(CfdpError::InvalidAckDirective {
                code: ack.directive_code,
            });
        }
        if self.phase == CfdpClass2Phase::AwaitingMetadata {
            return Err(CfdpError::MissingMetadata);
        }
        if matches!(
            self.phase,
            CfdpClass2Phase::AwaitingFinishedAck | CfdpClass2Phase::Complete
        ) {
            self.phase = CfdpClass2Phase::Complete;
        }
        Ok(())
    }

    fn has_missing_segments(&self) -> bool {
        if self.expected_size == 0 {
            return false;
        }
        if self.segment_count != 1 {
            return true;
        }
        !matches!(self.segments.first(), Some(&(0, end)) if end == self.expected_size)
    }

    fn record_segment(&mut self, start: u32, end: u32) -> Result<(), CfdpError> {
        if start >= end {
            return Ok(());
        }

        let mut insert_idx = 0usize;
        while insert_idx < self.segment_count {
            let Some(&(_, seg_end)) = self.segments.get(insert_idx) else {
                break;
            };
            if seg_end >= start {
                break;
            }
            insert_idx = insert_idx.saturating_add(1);
        }

        let mut merged_start = start;
        let mut merged_end = end;
        let mut merge_end_idx = insert_idx;
        while merge_end_idx < self.segment_count {
            let Some(&(seg_start, seg_end)) = self.segments.get(merge_end_idx) else {
                break;
            };
            if seg_start > merged_end {
                break;
            }
            merged_start = merged_start.min(seg_start);
            merged_end = merged_end.max(seg_end);
            merge_end_idx = merge_end_idx.saturating_add(1);
        }

        if merge_end_idx > insert_idx {
            if let Some(slot) = self.segments.get_mut(insert_idx) {
                *slot = (merged_start, merged_end);
            }
            let remove_count = merge_end_idx.saturating_sub(insert_idx).saturating_sub(1);
            if remove_count > 0 {
                let mut k = merge_end_idx;
                while k < self.segment_count {
                    let Some(&val) = self.segments.get(k) else {
                        break;
                    };
                    if let Some(dst) = self.segments.get_mut(k.saturating_sub(remove_count)) {
                        *dst = val;
                    }
                    k = k.saturating_add(1);
                }
                self.segment_count = self.segment_count.saturating_sub(remove_count);
            }
            return Ok(());
        }

        if self.segment_count >= MAX_SEGMENTS {
            return Err(CfdpError::InvalidSegmentCount {
                count: self.segment_count.saturating_add(1),
            });
        }

        let mut k = self.segment_count;
        while k > insert_idx {
            let Some(&prev) = self.segments.get(k.saturating_sub(1)) else {
                break;
            };
            if let Some(dst) = self.segments.get_mut(k) {
                *dst = prev;
            }
            k = k.saturating_sub(1);
        }
        if let Some(slot) = self.segments.get_mut(insert_idx) {
            *slot = (start, end);
        }
        self.segment_count = self.segment_count.saturating_add(1);
        Ok(())
    }
}

/// Zero-allocation CFDP Class 2 (acknowledged) file sender state tracker and NAK retransmitter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CfdpClass2Sender {
    eof_acked: bool,
    finished_received: bool,
    complete: bool,
}

impl Default for CfdpClass2Sender {
    fn default() -> Self {
        Self::new()
    }
}

impl CfdpClass2Sender {
    /// Creates a new CFDP Class 2 sender tracker.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            eof_acked: false,
            finished_received: false,
            complete: false,
        }
    }

    /// Returns `true` once `ACK(EOF)` has been received.
    #[must_use]
    pub const fn eof_acked(&self) -> bool {
        self.eof_acked
    }

    /// Returns `true` once a [`FinishedPdu`] has been received.
    #[must_use]
    pub const fn finished_received(&self) -> bool {
        self.finished_received
    }

    /// Returns `true` once the Class 2 transaction is complete on the sender side.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.complete
    }

    /// Records receipt of an `ACK(EOF)` PDU.
    ///
    /// # Errors
    ///
    /// Returns [`CfdpError::InvalidAckDirective`] if `ack.directive_code` is not
    /// [`CfdpDirective::Eof`].
    pub fn ingest_eof_ack(&mut self, ack: &AckPdu) -> Result<(), CfdpError> {
        if ack.directive_code != CfdpDirective::Eof as u8 {
            return Err(CfdpError::InvalidAckDirective {
                code: ack.directive_code,
            });
        }
        self.eof_acked = true;
        Ok(())
    }

    /// Records receipt of a [`FinishedPdu`] and returns the corresponding `ACK(Finished)` PDU.
    ///
    /// # Errors
    ///
    /// Currently infallible; returns `Result` to allow symmetric error handling in sender loops.
    pub fn ingest_finished(&mut self, finished: &FinishedPdu) -> Result<AckPdu, CfdpError> {
        self.finished_received = true;
        self.complete = true;
        Ok(AckPdu {
            directive_code: CfdpDirective::Finished as u8,
            directive_subtype: 1,
            condition_code: finished.condition_code & 0x0F,
            transaction_status: 2,
        })
    }

    /// Encodes one [`FileDataPdu`] chunk covering `[start, next_offset)` of a NAK gap.
    ///
    /// Returns `(wire_len, next_offset)` so callers can loop until `next_offset >= end`.
    ///
    /// # Errors
    ///
    /// Returns [`CfdpError::InvalidFileSize`] if `max_chunk == 0` or `next_offset` overflows `u32`,
    /// [`CfdpError::OffsetOutOfBounds`] if `start..end` exceeds `file_data.len()` or `start > end`,
    /// or propagates PDU encoding errors from [`FileDataPdu::encode_pdu`].
    pub fn retransmit_gap(
        file_data: &[u8],
        start: u32,
        end: u32,
        max_chunk: usize,
        hdr: &CfdpHeader,
        out: &mut [u8],
    ) -> Result<(usize, u32), CfdpError> {
        if max_chunk == 0 {
            return Err(CfdpError::InvalidFileSize { size: 0 });
        }
        let start_usize = usize::try_from(start).map_err(|_| CfdpError::OffsetOutOfBounds {
            offset: usize::MAX,
            len: 0,
            max: file_data.len(),
        })?;
        let end_usize = usize::try_from(end).map_err(|_| CfdpError::OffsetOutOfBounds {
            offset: start_usize,
            len: usize::MAX,
            max: file_data.len(),
        })?;
        if start > end || end_usize > file_data.len() {
            return Err(CfdpError::OffsetOutOfBounds {
                offset: start_usize,
                len: end_usize.saturating_sub(start_usize),
                max: file_data.len(),
            });
        }
        if start == end {
            return Ok((0, start));
        }
        let chunk_end = start_usize.saturating_add(max_chunk).min(end_usize);
        let chunk = file_data
            .get(start_usize..chunk_end)
            .ok_or(CfdpError::OffsetOutOfBounds {
                offset: start_usize,
                len: chunk_end.saturating_sub(start_usize),
                max: file_data.len(),
            })?;
        let next_offset =
            u32::try_from(chunk_end).map_err(|_| CfdpError::InvalidFileSize { size: u32::MAX })?;
        let fd = FileDataPdu {
            offset: start,
            data: chunk,
        };
        let wire_len = fd.encode_pdu(hdr, out)?;
        Ok((wire_len, next_offset))
    }
}

fn read_be_u64(bytes: &[u8]) -> u64 {
    let mut val = 0u64;
    for &b in bytes {
        val = (val << 8) | u64::from(b);
    }
    val
}

fn write_be_u64(val: u64, out: &mut [u8]) {
    let be = val.to_be_bytes();
    let start = be.len().saturating_sub(out.len());
    out.copy_from_slice(&be[start..]);
}

fn encode_pdu_with_header<F>(
    header: &CfdpHeader,
    pdu_type: CfdpPduType,
    out: &mut [u8],
    encode_body: F,
) -> Result<usize, CfdpError>
where
    F: FnOnce(&mut [u8]) -> Result<usize, CfdpError>,
{
    if header.version != CFDP_VERSION {
        return Err(CfdpError::UnsupportedVersion {
            version: header.version,
        });
    }
    if header.large_file_flag {
        return Err(CfdpError::InvalidFileSize { size: u32::MAX });
    }
    if !(1..=8).contains(&header.entity_id_len) {
        return Err(CfdpError::InvalidEntityIdLength {
            len: header.entity_id_len,
        });
    }
    if !(1..=8).contains(&header.seq_num_len) {
        return Err(CfdpError::InvalidSeqNumLength {
            len: header.seq_num_len,
        });
    }
    let header_len = header.wire_len();
    if out.len() < header_len {
        return Err(CfdpError::BufferTooShort {
            needed: header_len,
            got: out.len(),
        });
    }
    let body_len = encode_body(&mut out[header_len..]).map_err(|err| match err {
        CfdpError::BufferTooShort { needed, .. } => CfdpError::BufferTooShort {
            needed: header_len.saturating_add(needed),
            got: out.len(),
        },
        other => other,
    })?;
    let data_field_len = u16::try_from(body_len).map_err(|_| CfdpError::InvalidFileSize {
        size: u32::try_from(body_len).unwrap_or(u32::MAX),
    })?;
    let mut hdr = *header;
    hdr.pdu_type = pdu_type;
    let written_hdr = hdr.encode(data_field_len, out)?;
    Ok(written_hdr.saturating_add(body_len))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_header() -> CfdpHeader {
        CfdpHeader {
            version: CFDP_VERSION,
            pdu_type: CfdpPduType::FileDirective,
            direction: CfdpDirection::TowardReceiver,
            mode: CfdpMode::Unacknowledged,
            crc_flag: false,
            large_file_flag: false,
            data_field_len: 0,
            segmentation_control: false,
            entity_id_len: 2,
            seq_num_len: 4,
            source_entity_id: 0x0102,
            transaction_seq_num: 0xDEAD_BEEF,
            destination_entity_id: 0x0A0B,
        }
    }

    #[test]
    fn checksum_matches_whole_file_across_arbitrary_chunking_and_order() {
        let mut payload = [0u8; 257];
        let mut state = 0x1234_5678u32;
        for byte in &mut payload {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *byte = (state >> 24) as u8;
        }

        let expected = cfdp_checksum(0, &payload);

        // Reference word-by-word calculation directly from CCSDS 727.0-B-5 §4.1.2.
        let mut ref_sum = 0u32;
        let mut i = 0usize;
        while i < payload.len() {
            let b0 = payload.get(i).copied().unwrap_or(0);
            let b1 = payload.get(i + 1).copied().unwrap_or(0);
            let b2 = payload.get(i + 2).copied().unwrap_or(0);
            let b3 = payload.get(i + 3).copied().unwrap_or(0);
            ref_sum = ref_sum.wrapping_add(u32::from_be_bytes([b0, b1, b2, b3]));
            i += 4;
        }
        assert_eq!(expected, ref_sum);

        for chunk_size in [1usize, 3, 5, 7, 13, 64] {
            let mut sum = 0u32;
            let mut offset = 0usize;
            while offset < payload.len() {
                let end = (offset + chunk_size).min(payload.len());
                sum = sum.wrapping_add(cfdp_checksum(offset as u32, &payload[offset..end]));
                offset = end;
            }
            assert_eq!(sum, expected, "chunk_size={chunk_size}");
        }

        // Non-aligned out-of-order chunks.
        let ranges = [(137, 257), (3, 19), (0, 3), (71, 137), (19, 71)];
        let mut out_of_order_sum = 0u32;
        for (start, end) in ranges {
            out_of_order_sum =
                out_of_order_sum.wrapping_add(cfdp_checksum(start as u32, &payload[start..end]));
        }
        assert_eq!(out_of_order_sum, expected);
    }

    #[test]
    fn header_round_trips_for_1_2_4_8_byte_ids_and_seq_nums() {
        let mut buf = [0u8; CFDP_MAX_HEADER_LEN];
        for id_len in [1u8, 2, 4, 8] {
            for seq_len in [1u8, 2, 4, 8] {
                let id_mask = if id_len == 8 {
                    u64::MAX
                } else {
                    (1u64 << (id_len * 8)) - 1
                };
                let seq_mask = if seq_len == 8 {
                    u64::MAX
                } else {
                    (1u64 << (seq_len * 8)) - 1
                };
                let hdr = CfdpHeader {
                    version: CFDP_VERSION,
                    pdu_type: CfdpPduType::FileData,
                    direction: CfdpDirection::TowardSender,
                    mode: CfdpMode::Acknowledged,
                    crc_flag: true,
                    large_file_flag: false,
                    data_field_len: 0x0345,
                    segmentation_control: true,
                    entity_id_len: id_len,
                    seq_num_len: seq_len,
                    source_entity_id: 0x0123_4567_89AB_CDEF & id_mask,
                    transaction_seq_num: 0xFEDC_BA98_7654_3210 & seq_mask,
                    destination_entity_id: 0x0F1E_2D3C_4B5A_6978 & id_mask,
                };

                let written = hdr.encode(hdr.data_field_len, &mut buf).unwrap();
                assert_eq!(written, 4 + 2 * usize::from(id_len) + usize::from(seq_len));

                let (decoded, consumed) = CfdpHeader::parse(&buf[..written]).unwrap();
                assert_eq!(consumed, written);
                assert_eq!(decoded, hdr);
            }
        }
    }

    #[test]
    fn receiver_reassembles_in_order_and_out_of_order_and_validates_eof() {
        let mut file_data = [0u8; 1024];
        for (idx, b) in file_data.iter_mut().enumerate() {
            *b = ((idx.wrapping_mul(37)) ^ 0xA5) as u8;
        }
        let checksum = cfdp_checksum(0, &file_data);
        let hdr = sample_header();

        let meta = MetadataPdu {
            closure_requested: true,
            checksum_type: 0,
            file_size: file_data.len() as u32,
            source_filename: b"/obc/telemetry.bin",
            destination_filename: b"/gnd/telemetry.bin",
        };
        let mut meta_buf = [0u8; 128];
        let meta_len = meta.encode_pdu(&hdr, &mut meta_buf).unwrap();
        let (parsed_hdr, off) = CfdpHeader::parse(&meta_buf[..meta_len]).unwrap();
        assert_eq!(parsed_hdr.pdu_type, CfdpPduType::FileDirective);
        let parsed_meta =
            MetadataPdu::parse(&meta_buf[off..off + usize::from(parsed_hdr.data_field_len)])
                .unwrap();
        assert_eq!(parsed_meta, meta);

        let mut pdu_buf = [0u8; 1200];

        let eof = EofPdu {
            condition_code: CfdpConditionCode::NoError as u8,
            checksum,
            file_size: file_data.len() as u32,
        };
        let eof_len = eof.encode_pdu(&hdr, &mut pdu_buf).unwrap();
        let (eof_hdr, eof_off) = CfdpHeader::parse(&pdu_buf[..eof_len]).unwrap();
        let parsed_eof =
            EofPdu::parse(&pdu_buf[eof_off..eof_off + usize::from(eof_hdr.data_field_len)])
                .unwrap();
        assert_eq!(parsed_eof, eof);

        // In-order pass
        let mut rx = CfdpReceiver::<4096>::new();
        rx.ingest_metadata(&parsed_meta).unwrap();
        let mut cursor = 0usize;
        while cursor < file_data.len() {
            let end = (cursor + 123).min(file_data.len());
            let fd = FileDataPdu {
                offset: cursor as u32,
                data: &file_data[cursor..end],
            };
            let fd_len = fd.encode_pdu(&hdr, &mut pdu_buf).unwrap();
            let (fd_hdr, fd_off) = CfdpHeader::parse(&pdu_buf[..fd_len]).unwrap();
            assert_eq!(fd_hdr.pdu_type, CfdpPduType::FileData);
            let parsed_fd =
                FileDataPdu::parse(&pdu_buf[fd_off..fd_off + usize::from(fd_hdr.data_field_len)])
                    .unwrap();
            rx.ingest_file_data(&parsed_fd).unwrap();
            cursor = end;
        }
        let (out, got_csum) = rx.finalize_eof(&parsed_eof).unwrap();
        assert_eq!(out, &file_data[..]);
        assert_eq!(got_csum, checksum);
        assert!(rx.eof_received);

        // Out-of-order pass
        rx.reset();
        rx.ingest_metadata(&parsed_meta).unwrap();
        let segments = [(512, 1024), (17, 211), (0, 17), (333, 512), (211, 333)];
        for (start, end) in segments {
            let fd = FileDataPdu {
                offset: start as u32,
                data: &file_data[start..end],
            };
            rx.ingest_file_data(&fd).unwrap();
        }
        assert_eq!(rx.file_bytes(), &file_data[..]);
        assert_eq!(rx.computed_checksum(), checksum);
        let (out, got_csum) = rx.finalize_eof(&parsed_eof).unwrap();
        assert_eq!(out, &file_data[..]);
        assert_eq!(got_csum, checksum);
    }

    #[test]
    fn receiver_rejects_checksum_and_size_mismatches() {
        let data = b"CCSDS-CFDP-CLASS-1-TEST-PAYLOAD!";
        let good_csum = cfdp_checksum(0, data);
        let meta = MetadataPdu {
            closure_requested: false,
            checksum_type: 0,
            file_size: data.len() as u32,
            source_filename: b"a",
            destination_filename: b"b",
        };

        let mut rx = CfdpReceiver::<128>::new();
        assert_eq!(
            rx.ingest_file_data(&FileDataPdu { offset: 0, data }),
            Err(CfdpError::MissingMetadata)
        );
        rx.ingest_metadata(&meta).unwrap();
        let mut corrupted = *data;
        corrupted[5] ^= 0x01;
        rx.ingest_file_data(&FileDataPdu {
            offset: 0,
            data: &corrupted,
        })
        .unwrap();

        let bad_csum_err = rx
            .finalize_eof(&EofPdu {
                condition_code: 0,
                checksum: good_csum,
                file_size: data.len() as u32,
            })
            .unwrap_err();
        assert_eq!(
            bad_csum_err,
            CfdpError::ChecksumMismatch {
                expected: good_csum,
                actual: cfdp_checksum(0, &corrupted),
            }
        );

        let bad_size_err = rx
            .finalize_eof(&EofPdu {
                condition_code: 0,
                checksum: good_csum,
                file_size: data.len() as u32 + 1,
            })
            .unwrap_err();
        assert_eq!(
            bad_size_err,
            CfdpError::FileSizeMismatch {
                expected: data.len(),
                actual: data.len() + 1,
            }
        );
    }

    #[test]
    fn finished_ack_nak_and_large_file_rejection_round_trip() {
        let mut hdr = sample_header();
        let mut buf = [0u8; 128];

        let fin = FinishedPdu {
            condition_code: CfdpConditionCode::NoError as u8,
            delivery_code: false,
            file_status: 2,
        };
        let n = fin.encode_pdu(&hdr, &mut buf).unwrap();
        let (h, off) = CfdpHeader::parse(&buf[..n]).unwrap();
        assert_eq!(
            FinishedPdu::parse(&buf[off..off + usize::from(h.data_field_len)]).unwrap(),
            fin
        );

        let ack = AckPdu {
            directive_code: CfdpDirective::Eof as u8,
            directive_subtype: 0,
            condition_code: CfdpConditionCode::NoError as u8,
            transaction_status: 1,
        };
        let n = ack.encode_pdu(&hdr, &mut buf).unwrap();
        let (h, off) = CfdpHeader::parse(&buf[..n]).unwrap();
        assert_eq!(
            AckPdu::parse(&buf[off..off + usize::from(h.data_field_len)]).unwrap(),
            ack
        );

        let bad_ack = AckPdu {
            directive_code: CfdpDirective::Metadata as u8,
            directive_subtype: 0,
            condition_code: 0,
            transaction_status: 1,
        };
        assert_eq!(
            bad_ack.encode_data_field(&mut buf),
            Err(CfdpError::InvalidAckDirective { code: 0x07 })
        );

        let segs = [(0u32, 128u32), (256, 384), (1024, 2048)];
        let nak_len = NakPdu::encode_with_segments(0, 2048, &segs, &mut buf).unwrap();
        let nak = NakPdu::parse(&buf[..nak_len]).unwrap();
        assert_eq!(nak.start_of_scope, 0);
        assert_eq!(nak.end_of_scope, 2048);
        assert_eq!(nak.segment_count(), segs.len());
        for (i, &expected_seg) in segs.iter().enumerate() {
            assert_eq!(nak.segment(i), Some(expected_seg));
        }
        assert_eq!(nak.segment(segs.len()), None);

        // Large file flag refused cleanly.
        hdr.large_file_flag = true;
        assert_eq!(
            fin.encode_pdu(&hdr, &mut buf),
            Err(CfdpError::InvalidFileSize { size: u32::MAX })
        );
    }

    #[test]
    fn adversarial_byte_slices_never_panic() {
        let mut seed = 0xCAFE_BABEu32;
        let mut scratch = [0u8; 260];
        for len in 0..=260 {
            for b in &mut scratch[..len] {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                *b = (seed >> 16) as u8;
            }
            let slice = &scratch[..len];
            let _ = CfdpHeader::parse(slice);
            let _ = MetadataPdu::parse(slice);
            let _ = FileDataPdu::parse(slice);
            let _ = EofPdu::parse(slice);
            let _ = FinishedPdu::parse(slice);
            let _ = AckPdu::parse(slice);
            let _ = NakPdu::parse(slice);
            let _ = cfdp_checksum(len as u32, slice);
        }
    }

    fn class2_header(direction: CfdpDirection) -> CfdpHeader {
        CfdpHeader {
            version: CFDP_VERSION,
            pdu_type: CfdpPduType::FileDirective,
            direction,
            mode: CfdpMode::Acknowledged,
            crc_flag: false,
            large_file_flag: false,
            data_field_len: 0,
            segmentation_control: false,
            entity_id_len: 2,
            seq_num_len: 4,
            source_entity_id: 0x0010,
            transaction_seq_num: 42,
            destination_entity_id: 0x0020,
        }
    }

    #[test]
    fn class2_round_trip_with_dropped_middle_chunk_nak_and_retransmit() {
        let mut file_data = [0u8; 320];
        for (i, b) in file_data.iter_mut().enumerate() {
            *b = ((i.wrapping_mul(29)) ^ 0x5A) as u8;
        }
        let checksum = cfdp_checksum(0, &file_data);
        let to_rx = class2_header(CfdpDirection::TowardReceiver);
        let to_tx = class2_header(CfdpDirection::TowardSender);

        let mut tx = CfdpClass2Sender::new();
        let mut rx = CfdpClass2Receiver::<512, 16>::new();
        assert_eq!(rx.phase(), CfdpClass2Phase::AwaitingMetadata);
        assert!(!rx.is_complete());
        assert!(!tx.is_complete());

        let meta = MetadataPdu {
            closure_requested: true,
            checksum_type: 0,
            file_size: file_data.len() as u32,
            source_filename: b"flight.bin",
            destination_filename: b"ground.bin",
        };
        rx.ingest_metadata(&meta).unwrap();
        assert_eq!(rx.phase(), CfdpClass2Phase::ReceivingData);
        assert_eq!(rx.expected_size(), file_data.len() as u32);

        // Send chunks of 64 bytes, intentionally dropping chunk 2 [128..192).
        let mut wire = [0u8; 256];
        for chunk_idx in [0usize, 1, 3, 4] {
            let start = chunk_idx * 64;
            let end = start + 64;
            let fd = FileDataPdu {
                offset: start as u32,
                data: &file_data[start..end],
            };
            let n = fd.encode_pdu(&to_rx, &mut wire).unwrap();
            let (h, off) = CfdpHeader::parse(&wire[..n]).unwrap();
            let parsed =
                FileDataPdu::parse(&wire[off..off + usize::from(h.data_field_len)]).unwrap();
            rx.ingest_file_data(&parsed).unwrap();
        }

        // EOF arrives before retransmit -> receiver emits ACK(EOF) and waits for NAK retransmit.
        let eof = EofPdu {
            condition_code: CfdpConditionCode::NoError as u8,
            checksum,
            file_size: file_data.len() as u32,
        };
        let ack_eof = rx.ingest_eof(&eof).unwrap();
        assert_eq!(ack_eof.directive_code, CfdpDirective::Eof as u8);
        assert_eq!(rx.phase(), CfdpClass2Phase::AwaitingNakRetransmit);
        assert_eq!(rx.try_complete().unwrap(), None);

        tx.ingest_eof_ack(&ack_eof).unwrap();
        assert!(tx.eof_acked());
        assert!(!tx.is_complete());

        // Collect missing gaps and encode/parse NAK over the wire.
        let mut gaps = [(0u32, 0u32); 8];
        let gap_count = rx.collect_missing_segments(&mut gaps);
        assert_eq!(gap_count, 1);
        assert_eq!(gaps[0], (128, 192));

        let mut nak_buf = [0u8; 64];
        let nak_len = NakPdu::encode_with_segments(
            0,
            file_data.len() as u32,
            &gaps[..gap_count],
            &mut nak_buf,
        )
        .unwrap();
        let nak = NakPdu::parse(&nak_buf[..nak_len]).unwrap();
        assert_eq!(nak.segment_count(), 1);
        let (gap_start, gap_end) = nak.segment(0).unwrap();

        // Retransmit ONLY the missing gap in 24-byte chunks.
        let mut cursor = gap_start;
        let mut retransmit_pdus = 0usize;
        while cursor < gap_end {
            let (n, next) = CfdpClass2Sender::retransmit_gap(
                &file_data, cursor, gap_end, 24, &to_rx, &mut wire,
            )
            .unwrap();
            let (h, off) = CfdpHeader::parse(&wire[..n]).unwrap();
            let parsed =
                FileDataPdu::parse(&wire[off..off + usize::from(h.data_field_len)]).unwrap();
            assert!(parsed.offset >= gap_start);
            assert!(parsed.offset + parsed.data.len() as u32 <= gap_end);
            rx.ingest_file_data(&parsed).unwrap();
            cursor = next;
            retransmit_pdus += 1;
        }
        assert_eq!(retransmit_pdus, 3); // 24 + 24 + 16 = 64 bytes
        assert_eq!(rx.collect_missing_segments(&mut gaps), 0);

        // Complete receiver -> FinishedPdu -> Sender ACK(Finished) -> Receiver Complete.
        let finished = rx.try_complete().unwrap().expect("should emit FinishedPdu");
        assert_eq!(finished.condition_code, CfdpConditionCode::NoError as u8);
        assert!(!finished.delivery_code);
        assert_eq!(finished.file_status, 2);
        assert_eq!(rx.phase(), CfdpClass2Phase::AwaitingFinishedAck);

        let mut fin_buf = [0u8; 64];
        let fin_len = finished.encode_pdu(&to_tx, &mut fin_buf).unwrap();
        let (fh, foff) = CfdpHeader::parse(&fin_buf[..fin_len]).unwrap();
        let parsed_fin =
            FinishedPdu::parse(&fin_buf[foff..foff + usize::from(fh.data_field_len)]).unwrap();

        let ack_fin = tx.ingest_finished(&parsed_fin).unwrap();
        assert!(tx.finished_received());
        assert!(tx.is_complete());
        assert_eq!(ack_fin.directive_code, CfdpDirective::Finished as u8);

        rx.ingest_finished_ack(&ack_fin).unwrap();
        assert!(rx.is_complete());
        assert_eq!(rx.phase(), CfdpClass2Phase::Complete);
        assert_eq!(rx.file_bytes(), &file_data[..]);
        assert_eq!(cfdp_checksum(0, rx.file_bytes()), checksum);
    }

    #[test]
    fn class2_multi_gap_nak_recovers_two_dropped_chunks() {
        let mut file_data = [0u8; 250];
        for (i, b) in file_data.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        let checksum = cfdp_checksum(0, &file_data);
        let hdr = class2_header(CfdpDirection::TowardReceiver);

        let mut rx = CfdpClass2Receiver::<256, 8>::new();
        rx.ingest_metadata(&MetadataPdu {
            closure_requested: false,
            checksum_type: 0,
            file_size: file_data.len() as u32,
            source_filename: b"a",
            destination_filename: b"b",
        })
        .unwrap();

        // Keep [0..50), drop [50..100), keep [100..150), drop [150..200), keep [200..250).
        for (start, end) in [(0usize, 50usize), (100, 150), (200, 250)] {
            rx.ingest_file_data(&FileDataPdu {
                offset: start as u32,
                data: &file_data[start..end],
            })
            .unwrap();
        }
        let _ = rx
            .ingest_eof(&EofPdu {
                condition_code: 0,
                checksum,
                file_size: file_data.len() as u32,
            })
            .unwrap();
        assert_eq!(rx.phase(), CfdpClass2Phase::AwaitingNakRetransmit);

        let mut gaps = [(0u32, 0u32); 8];
        let count = rx.collect_missing_segments(&mut gaps);
        assert_eq!(count, 2);
        assert_eq!(gaps[0], (50, 100));
        assert_eq!(gaps[1], (150, 200));

        let mut wire = [0u8; 128];
        for &(gs, ge) in &gaps[..count] {
            let (n, next) =
                CfdpClass2Sender::retransmit_gap(&file_data, gs, ge, 64, &hdr, &mut wire).unwrap();
            assert_eq!(next, ge);
            let (h, off) = CfdpHeader::parse(&wire[..n]).unwrap();
            let fd = FileDataPdu::parse(&wire[off..off + usize::from(h.data_field_len)]).unwrap();
            rx.ingest_file_data(&fd).unwrap();
        }

        let fin = rx
            .try_complete()
            .unwrap()
            .expect("complete after multi-gap");
        let mut tx = CfdpClass2Sender::new();
        let ack_fin = tx.ingest_finished(&fin).unwrap();
        rx.ingest_finished_ack(&ack_fin).unwrap();
        assert!(rx.is_complete());
        assert_eq!(rx.file_bytes(), &file_data[..]);
    }

    #[test]
    fn class2_coalesces_duplicate_adjacent_and_overlapping_segments() {
        let data = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        let checksum = cfdp_checksum(0, data);
        let mut rx = CfdpClass2Receiver::<64, 4>::new();
        rx.ingest_metadata(&MetadataPdu {
            closure_requested: false,
            checksum_type: 0,
            file_size: data.len() as u32,
            source_filename: b"s",
            destination_filename: b"d",
        })
        .unwrap();

        // Insert out-of-order, adjacent, duplicate, and spanning overlapping chunks.
        let ranges = [
            (20usize, 30usize),
            (0, 10),
            (10, 15), // adjacent to [0, 10) -> [0, 15)
            (5, 12),  // duplicate subset inside [0, 15)
            (30, 36), // adjacent to [20, 30) -> [20, 36)
            (12, 24), // bridges [0, 15) and [20, 36) -> single [0, 36)
            (0, 36),  // full duplicate
        ];
        for (start, end) in ranges {
            rx.ingest_file_data(&FileDataPdu {
                offset: start as u32,
                data: &data[start..end],
            })
            .unwrap();
        }
        assert_eq!(rx.segment_count(), 1);

        let mut gaps = [(0u32, 0u32); 4];
        assert_eq!(rx.collect_missing_segments(&mut gaps), 0);

        let _ = rx
            .ingest_eof(&EofPdu {
                condition_code: 0,
                checksum,
                file_size: data.len() as u32,
            })
            .unwrap();
        let fin = rx.try_complete().unwrap().expect("complete");
        assert_eq!(fin.condition_code, CfdpConditionCode::NoError as u8);
        assert_eq!(rx.file_bytes(), &data[..]);

        // Also test segment table capacity error cleanly without panic.
        let mut tiny = CfdpClass2Receiver::<64, 2>::new();
        tiny.ingest_metadata(&MetadataPdu {
            closure_requested: false,
            checksum_type: 0,
            file_size: 20,
            source_filename: b"s",
            destination_filename: b"d",
        })
        .unwrap();
        tiny.ingest_file_data(&FileDataPdu {
            offset: 0,
            data: &data[0..2],
        })
        .unwrap();
        tiny.ingest_file_data(&FileDataPdu {
            offset: 10,
            data: &data[10..12],
        })
        .unwrap();
        assert_eq!(
            tiny.ingest_file_data(&FileDataPdu {
                offset: 5,
                data: &data[5..7],
            }),
            Err(CfdpError::InvalidSegmentCount { count: 3 })
        );
    }

    #[test]
    fn class2_corrupted_retransmission_fails_checksum() {
        let data = b"CCSDS-CFDP-CLASS-2-INTEGRITY-CHECK";
        let expected_checksum = cfdp_checksum(0, data);

        let mut rx = CfdpClass2Receiver::<64, 8>::new();
        rx.ingest_metadata(&MetadataPdu {
            closure_requested: false,
            checksum_type: 0,
            file_size: data.len() as u32,
            source_filename: b"src",
            destination_filename: b"dst",
        })
        .unwrap();
        rx.ingest_file_data(&FileDataPdu {
            offset: 0,
            data: &data[..16],
        })
        .unwrap();
        let _ = rx
            .ingest_eof(&EofPdu {
                condition_code: 0,
                checksum: expected_checksum,
                file_size: data.len() as u32,
            })
            .unwrap();
        assert_eq!(rx.phase(), CfdpClass2Phase::AwaitingNakRetransmit);

        // Retransmit the tail with a single bit flip.
        let mut corrupted = *data;
        corrupted[24] ^= 0x04;
        rx.ingest_file_data(&FileDataPdu {
            offset: 16,
            data: &corrupted[16..],
        })
        .unwrap();

        let err = rx.try_complete().unwrap_err();
        assert_eq!(
            err,
            CfdpError::ChecksumMismatch {
                expected: expected_checksum,
                actual: cfdp_checksum(0, &corrupted),
            }
        );
        assert_eq!(rx.phase(), CfdpClass2Phase::Failed);
        assert!(!rx.is_complete());
    }

    #[test]
    fn class2_rejects_wrong_ack_directives_and_invalid_retransmit_args() {
        let mut tx = CfdpClass2Sender::new();
        let wrong_for_eof = AckPdu {
            directive_code: CfdpDirective::Finished as u8,
            directive_subtype: 1,
            condition_code: 0,
            transaction_status: 2,
        };
        assert_eq!(
            tx.ingest_eof_ack(&wrong_for_eof),
            Err(CfdpError::InvalidAckDirective {
                code: CfdpDirective::Finished as u8
            })
        );

        let mut rx = CfdpClass2Receiver::<32, 4>::new();
        let wrong_for_fin = AckPdu {
            directive_code: CfdpDirective::Eof as u8,
            directive_subtype: 0,
            condition_code: 0,
            transaction_status: 1,
        };
        assert_eq!(
            rx.ingest_finished_ack(&wrong_for_fin),
            Err(CfdpError::InvalidAckDirective {
                code: CfdpDirective::Eof as u8
            })
        );

        let hdr = class2_header(CfdpDirection::TowardReceiver);
        let mut out = [0u8; 64];
        assert_eq!(
            CfdpClass2Sender::retransmit_gap(b"hello", 0, 5, 0, &hdr, &mut out),
            Err(CfdpError::InvalidFileSize { size: 0 })
        );
        assert_eq!(
            CfdpClass2Sender::retransmit_gap(b"hello", 3, 2, 4, &hdr, &mut out),
            Err(CfdpError::OffsetOutOfBounds {
                offset: 3,
                len: 0,
                max: 5
            })
        );
        assert_eq!(
            CfdpClass2Sender::retransmit_gap(b"hello", 2, 2, 4, &hdr, &mut out),
            Ok((0, 2))
        );
    }
}
