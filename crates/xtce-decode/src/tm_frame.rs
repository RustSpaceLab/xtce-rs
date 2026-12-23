//! CCSDS 132.0-B-3 TM Transfer Frame parsing and Space Packet reassembly.
//!
//! A Telemetry (TM) Transfer Frame carries octet-aligned CCSDS Space Packets
//! (CCSDS 133.0-B-2) inside fixed-length frames on a physical channel:
//!
//! ```text
//! +----------------+------------------+------------+-----------+-----------+
//! | Primary Header | Secondary Header | Data Field |    OCF    |   FECF    |
//! |    (6 bytes)   |    (optional)    | (variable) | (4 bytes) | (2 bytes) |
//! +----------------+------------------+------------+-----------+-----------+
//! ```
//!
//! Space Packets may be packed back-to-back within a single frame or fragmented
//! across multiple consecutive frames on the same Virtual Channel. The 11-bit
//! First Header Pointer (FHP) in the Primary Header locates the first Space Packet
//! header starting inside the Data Field, or signals an Only Idle Data (`0x07FE`)
//! or continuation (`0x07FF`) frame.
//!
//! [`TmFrameReassembler`] reassembles fragmented Space Packets in a bounded internal
//! buffer (at most [`MAX_SPACE_PACKET_LEN`] bytes) and emits complete packets with
//! zero intermediate allocations on the hot path via [`TmFrameReassembler::push_frame_with`].

use crate::ccsds::PRIMARY_HEADER_BYTES;

/// Length of the mandatory CCSDS 132.0-B-3 TM Transfer Frame Primary Header in bytes.
pub const TM_PRIMARY_HEADER_LEN: usize = 6;

/// Length of the optional Operational Control Field (OCF) in bytes.
pub const TM_OCF_LEN: usize = 4;

/// Length of the optional Frame Error Control Field (FECF, CRC-16-CCITT) in bytes.
pub const TM_FECF_LEN: usize = 2;

/// First Header Pointer value indicating an Only Idle Data (OID) Transfer Frame (`2046`).
pub const FHP_ONLY_IDLE_DATA: u16 = 0x07FE;

/// First Header Pointer value indicating no Space Packet starts in this frame (`2047`).
pub const FHP_NO_HEADER: u16 = 0x07FF;

/// Maximum possible length of a CCSDS 133.0-B-2 Space Packet in bytes (`6 + 65535 + 1`).
pub const MAX_SPACE_PACKET_LEN: usize = PRIMARY_HEADER_BYTES + (u16::MAX as usize) + 1;

/// CCSDS Space Packet APID reserved for Idle Packets (`2047`).
pub const IDLE_PACKET_APID: u16 = 0x07FF;

/// CRC-16-CCITT generator polynomial ($x^{16} + x^{12} + x^5 + 1$) per CCSDS 132.0-B-3 Annex B.
const CRC16_POLY: u16 = 0x1021;

const fn build_crc16_table() -> [u16; 256] {
    let mut table = [0u16; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = (i as u16) << 8;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ CRC16_POLY;
            } else {
                crc <<= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

/// Precomputed 256-entry lookup table for CCSDS CRC-16-CCITT (`0x1021`, init `0xFFFF`).
const CRC16_TABLE: [u16; 256] = build_crc16_table();

/// Computes the CCSDS 132.0-B-3 Annex B CRC-16-CCITT (`0x1021`, initial `0xFFFF`) over `bytes`.
///
/// Over `b"123456789"` this produces `0x29B1`; computing it over a frame followed by its
/// big-endian 2-byte FECF yields `0x0000`.
#[must_use]
pub const fn crc16_ccitt(bytes: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    let mut idx = 0usize;
    while idx < bytes.len() {
        let lookup = ((crc >> 8) as u8) ^ bytes[idx];
        crc = (crc << 8) ^ CRC16_TABLE[lookup as usize];
        idx += 1;
    }
    crc
}

/// Returns `true` if `frame` ends with a valid 2-byte big-endian FECF CRC-16-CCITT.
#[must_use]
pub const fn verify_fecf(frame: &[u8]) -> bool {
    if frame.len() < TM_FECF_LEN {
        return false;
    }
    crc16_ccitt(frame) == 0
}

/// Errors returned while parsing or reassembling CCSDS 132.0-B-3 TM Transfer Frames.
#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
pub enum TmFrameError {
    /// Input slice is shorter than the required minimum length.
    #[error("TM transfer frame too short: got {actual} byte(s), need at least {minimum}")]
    FrameTooShort {
        /// Actual byte length provided.
        actual: usize,
        /// Minimum required byte length.
        minimum: usize,
    },

    /// Input slice length does not match [`TmFrameConfig::frame_length`].
    #[error("TM transfer frame length mismatch: expected {expected} byte(s), got {actual}")]
    FrameLengthMismatch {
        /// Configured fixed transfer frame length.
        expected: usize,
        /// Actual byte length provided.
        actual: usize,
    },

    /// Transfer Frame Version Number is not `0` (CCSDS 132.0-B-3 Version 1).
    #[error("unsupported TM transfer frame version {version} (expected 0)")]
    UnsupportedVersion {
        /// Parsed 2-bit version number.
        version: u8,
    },

    /// Trailing 2-byte FECF CRC-16-CCITT did not match the computed value.
    #[error(
        "TM transfer frame FECF CRC-16-CCITT mismatch: frame carries 0x{expected:04X}, computed 0x{computed:04X}"
    )]
    FecfMismatch {
        /// 16-bit FECF value carried in the final two bytes of the frame.
        expected: u16,
        /// 16-bit CRC-16-CCITT computed over the frame bytes preceding the FECF.
        computed: u16,
    },

    /// Secondary Header Flag is set, but the declared Secondary Header does not fit in the frame body.
    #[error(
        "TM transfer frame secondary header of {declared} byte(s) exceeds available {available} byte(s)"
    )]
    InvalidSecondaryHeader {
        /// Declared Secondary Header length (`(first_byte & 0x3F) + 1`).
        declared: usize,
        /// Bytes available between the primary header and the trailer (OCF + FECF).
        available: usize,
    },

    /// Synchronization Flag is `1` (`VCA_SDU`); First Header Pointer packet extraction requires `0`.
    #[error(
        "TM transfer frame has synch_flag=1 (VCA_SDU); Space Packet reassembly requires synch_flag=0"
    )]
    UnsupportedSynchFlag,

    /// First Header Pointer points past the end of the Transfer Frame Data Field.
    #[error(
        "TM transfer frame First Header Pointer {pointer} exceeds data field length {data_field_len}"
    )]
    InvalidFirstHeaderPointer {
        /// Parsed 11-bit First Header Pointer.
        pointer: u16,
        /// Byte length of the Transfer Frame Data Field.
        data_field_len: usize,
    },

    /// Configured Virtual Channel ID is outside the 3-bit range `0..=7`.
    #[error("invalid virtual channel ID {vcid} (must be 0..=7)")]
    InvalidVirtualChannel {
        /// Out-of-range virtual channel ID.
        vcid: u8,
    },
}

/// Decoded 6-byte CCSDS 132.0-B-3 TM Transfer Frame Primary Header.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TmFrameHeader {
    /// Transfer Frame Version Number (bits 0..2; `0` for TM Transfer Frame Version 1).
    pub version: u8,
    /// Spacecraft Identifier (bits 2..12; 10-bit identifier `0..=1023`).
    pub spacecraft_id: u16,
    /// Virtual Channel Identifier (bits 12..15; 3-bit identifier `0..=7`).
    pub virtual_channel_id: u8,
    /// Operational Control Field Flag (bit 15; `true` when 4-byte OCF precedes FECF).
    pub ocf_flag: bool,
    /// Master Channel Frame Count (byte 2).
    pub master_channel_frame_count: u8,
    /// Virtual Channel Frame Count (byte 3).
    pub virtual_channel_frame_count: u8,
    /// Transfer Frame Secondary Header Flag (byte 4, bit 7).
    pub secondary_header_flag: bool,
    /// Synchronization Flag (byte 4, bit 6; `false` for octet-synchronized packet telemetry).
    pub synch_flag: bool,
    /// Packet Order Flag (byte 4, bit 5).
    pub packet_order_flag: bool,
    /// Segment Length Identifier (byte 4, bits 3..5).
    pub segment_length_id: u8,
    /// First Header Pointer (11 bits: low 3 bits of byte 4 and byte 5).
    pub first_header_pointer: u16,
}

impl TmFrameHeader {
    /// Parses the 6-byte CCSDS 132.0-B-3 TM Transfer Frame Primary Header.
    ///
    /// # Errors
    ///
    /// Returns [`TmFrameError::FrameTooShort`] if `frame` has fewer than 6 bytes, or
    /// [`TmFrameError::UnsupportedVersion`] if the 2-bit version field is not `0`.
    pub fn parse(frame: &[u8]) -> Result<Self, TmFrameError> {
        let &[b0, b1, mc_fc, vc_fc, b4, b5, ..] = frame else {
            return Err(TmFrameError::FrameTooShort {
                actual: frame.len(),
                minimum: TM_PRIMARY_HEADER_LEN,
            });
        };

        let word0 = u16::from_be_bytes([b0, b1]);
        let version = (word0 >> 14) as u8;
        if version != 0 {
            return Err(TmFrameError::UnsupportedVersion { version });
        }

        let spacecraft_id = (word0 >> 4) & 0x03FF;
        let virtual_channel_id = ((word0 >> 1) & 0x07) as u8;
        let ocf_flag = (word0 & 0x01) != 0;

        let secondary_header_flag = (b4 & 0x80) != 0;
        let synch_flag = (b4 & 0x40) != 0;
        let packet_order_flag = (b4 & 0x20) != 0;
        let segment_length_id = (b4 >> 3) & 0x03;
        let first_header_pointer = u16::from_be_bytes([b4 & 0x07, b5]);

        Ok(Self {
            version,
            spacecraft_id,
            virtual_channel_id,
            ocf_flag,
            master_channel_frame_count: mc_fc,
            virtual_channel_frame_count: vc_fc,
            secondary_header_flag,
            synch_flag,
            packet_order_flag,
            segment_length_id,
            first_header_pointer,
        })
    }

    /// Returns `true` when [`Self::first_header_pointer`] is [`FHP_ONLY_IDLE_DATA`] (`0x07FE`).
    #[must_use]
    pub const fn is_only_idle_data(&self) -> bool {
        self.first_header_pointer == FHP_ONLY_IDLE_DATA
    }

    /// Returns `true` when [`Self::first_header_pointer`] is [`FHP_NO_HEADER`] (`0x07FF`).
    #[must_use]
    pub const fn has_no_packet_start(&self) -> bool {
        self.first_header_pointer == FHP_NO_HEADER
    }
}

/// Configuration for [`TmFrameReassembler`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TmFrameConfig {
    /// Fixed total length of each TM Transfer Frame in bytes (including primary header,
    /// optional secondary header, data field, optional OCF, and optional FECF).
    pub frame_length: usize,
    /// Whether each frame ends with a 2-byte CRC-16-CCITT Frame Error Control Field (FECF).
    pub has_fecf: bool,
    /// Optional Virtual Channel ID filter (`0..=7`). When `Some(vc)`, frames on other
    /// virtual channels are ignored without disturbing the in-progress packet buffer.
    pub virtual_channel: Option<u8>,
}

/// Reassembles CCSDS 133.0-B-2 Space Packets from fixed-length CCSDS 132.0-B-3 TM Transfer Frames.
///
/// The internal partial-packet buffer is strictly bounded to [`MAX_SPACE_PACKET_LEN`]
/// (65,542 bytes). Complete Space Packets contained wholly within a single TM Transfer
/// Frame are passed directly as slices into the input frame with zero copies and zero
/// heap allocations.
#[derive(Debug)]
pub struct TmFrameReassembler {
    config: TmFrameConfig,
    buffer: Vec<u8>,
    in_progress: bool,
}

impl TmFrameReassembler {
    /// Creates a new reassembler with the given [`TmFrameConfig`].
    #[must_use]
    pub const fn new(config: TmFrameConfig) -> Self {
        Self {
            config,
            buffer: Vec::new(),
            in_progress: false,
        }
    }

    /// Returns the configuration this reassembler was created with.
    #[must_use]
    pub const fn config(&self) -> TmFrameConfig {
        self.config
    }

    /// Returns `true` if a partial Space Packet spanning frames is currently buffered.
    #[must_use]
    pub const fn has_partial_packet(&self) -> bool {
        self.in_progress
    }

    /// Discards any buffered partial Space Packet state (e.g. after a link drop).
    pub fn reset(&mut self) {
        self.buffer.clear();
        self.in_progress = false;
    }

    /// Processes one fixed-length TM Transfer Frame and invokes `on_packet` for each
    /// complete non-idle CCSDS Space Packet extracted from it.
    ///
    /// Complete Space Packets that lie wholly within `frame` are borrowed straight from
    /// `frame` without allocating. Packets split across frames are reassembled in the
    /// reusable internal buffer. CCSDS Idle Packets (APID `0x07FF`) are skipped cleanly
    /// while preserving byte synchronization.
    ///
    /// # Errors
    ///
    /// Returns a [`TmFrameError`] if `frame` does not match [`TmFrameConfig::frame_length`],
    /// fails FECF CRC-16-CCITT verification when enabled, carries an unsupported version or
    /// `synch_flag = true`, has a malformed Secondary Header, or specifies an out-of-range
    /// First Header Pointer.
    pub fn push_frame_with<F: FnMut(&[u8])>(
        &mut self,
        frame: &[u8],
        mut on_packet: F,
    ) -> Result<TmFrameHeader, TmFrameError> {
        if let Some(vcid) = self.config.virtual_channel {
            if vcid > 7 {
                return Err(TmFrameError::InvalidVirtualChannel { vcid });
            }
        }

        if frame.len() != self.config.frame_length {
            return Err(TmFrameError::FrameLengthMismatch {
                expected: self.config.frame_length,
                actual: frame.len(),
            });
        }

        let min_len = TM_PRIMARY_HEADER_LEN + if self.config.has_fecf { TM_FECF_LEN } else { 0 };
        if frame.len() < min_len {
            return Err(TmFrameError::FrameTooShort {
                actual: frame.len(),
                minimum: min_len,
            });
        }

        if self.config.has_fecf {
            check_fecf(frame)?;
        }

        let header = TmFrameHeader::parse(frame)?;

        if let Some(target_vc) = self.config.virtual_channel {
            if header.virtual_channel_id != target_vc {
                return Ok(header);
            }
        }

        if header.synch_flag {
            return Err(TmFrameError::UnsupportedSynchFlag);
        }

        let data_field = extract_data_field(frame, &header, self.config.has_fecf)?;

        match header.first_header_pointer {
            FHP_ONLY_IDLE_DATA => {
                // Only Idle Data (OID) frame: ignore the data field completely.
                Ok(header)
            }
            FHP_NO_HEADER => {
                // Continuation frame: no Space Packet begins in this data field.
                self.append_continuation(data_field, &mut on_packet);
                Ok(header)
            }
            fhp => {
                let fhp_offset = usize::from(fhp);
                if fhp_offset >= data_field.len() {
                    return Err(TmFrameError::InvalidFirstHeaderPointer {
                        pointer: fhp,
                        data_field_len: data_field.len(),
                    });
                }

                let (prefix, rest) = data_field.split_at(fhp_offset);
                self.finish_in_progress(prefix, &mut on_packet);
                self.drain_packets_from_slice(rest, &mut on_packet);
                Ok(header)
            }
        }
    }

    /// Processes one fixed-length TM Transfer Frame and appends each extracted Space Packet
    /// as an owned `Vec<u8>` to `out_packets`.
    ///
    /// For zero-allocation packet processing on the hot path, prefer [`Self::push_frame_with`].
    ///
    /// # Errors
    ///
    /// Returns the same [`TmFrameError`] variants as [`Self::push_frame_with`].
    pub fn push_frame(
        &mut self,
        frame: &[u8],
        out_packets: &mut Vec<Vec<u8>>,
    ) -> Result<TmFrameHeader, TmFrameError> {
        self.push_frame_with(frame, |packet| out_packets.push(packet.to_vec()))
    }

    /// Appends a continuation frame's entire data field (`FHP == 0x07FF`) to any in-progress
    /// Space Packet, emitting it if it completes cleanly at the end of this frame.
    fn append_continuation<F: FnMut(&[u8])>(&mut self, data_field: &[u8], on_packet: &mut F) {
        if !self.in_progress {
            return;
        }
        if self.buffer.len().saturating_add(data_field.len()) > MAX_SPACE_PACKET_LEN {
            self.reset();
            return;
        }

        self.buffer.extend_from_slice(data_field);

        if let Some(expected_len) = space_packet_declared_len(&self.buffer) {
            if self.buffer.len() == expected_len {
                emit_if_not_idle(&self.buffer, on_packet);
                self.reset();
            } else if self.buffer.len() > expected_len {
                // Out-of-sync continuation (more bytes than declared packet length without an FHP).
                self.reset();
            }
        }
    }

    /// Finishes any buffered partial Space Packet using `data_field[..fhp]`, then clears
    /// the partial-packet buffer before parsing fresh packets at `fhp`.
    fn finish_in_progress<F: FnMut(&[u8])>(&mut self, prefix: &[u8], on_packet: &mut F) {
        if !self.in_progress {
            return;
        }

        if !prefix.is_empty()
            && self.buffer.len().saturating_add(prefix.len()) <= MAX_SPACE_PACKET_LEN
        {
            self.buffer.extend_from_slice(prefix);
            if let Some(expected_len) = space_packet_declared_len(&self.buffer) {
                if self.buffer.len() == expected_len {
                    emit_if_not_idle(&self.buffer, on_packet);
                }
            }
        }

        self.reset();
    }

    /// Walks back-to-back Space Packets starting at `rest` (`data_field[fhp..]`), emitting
    /// every complete non-idle packet directly from `rest` and buffering any trailing
    /// partial packet for subsequent frames.
    fn drain_packets_from_slice<F: FnMut(&[u8])>(&mut self, mut rest: &[u8], on_packet: &mut F) {
        while !rest.is_empty() {
            let Some(declared_len) = space_packet_declared_len(rest) else {
                // Fewer than 6 bytes left: partial Space Packet primary header.
                self.start_partial(rest);
                break;
            };

            if declared_len <= rest.len() {
                let (packet, tail) = rest.split_at(declared_len);
                emit_if_not_idle(packet, on_packet);
                rest = tail;
            } else {
                // Space Packet spans into the next TM Transfer Frame.
                self.start_partial(rest);
                break;
            }
        }
    }

    /// Copies a trailing partial Space Packet slice into the reusable internal buffer.
    fn start_partial(&mut self, fragment: &[u8]) {
        self.buffer.clear();
        if fragment.len() <= MAX_SPACE_PACKET_LEN {
            self.buffer.extend_from_slice(fragment);
            self.in_progress = true;
        } else {
            self.in_progress = false;
        }
    }
}

/// Validates the trailing 2-byte FECF CRC-16-CCITT on `frame`.
fn check_fecf(frame: &[u8]) -> Result<(), TmFrameError> {
    let body_len = frame
        .len()
        .checked_sub(TM_FECF_LEN)
        .ok_or(TmFrameError::FrameTooShort {
            actual: frame.len(),
            minimum: TM_PRIMARY_HEADER_LEN + TM_FECF_LEN,
        })?;
    let (body, fecf_bytes) = frame.split_at(body_len);
    let &[hi, lo] = fecf_bytes else {
        return Err(TmFrameError::FrameTooShort {
            actual: frame.len(),
            minimum: TM_PRIMARY_HEADER_LEN + TM_FECF_LEN,
        });
    };
    let expected = u16::from_be_bytes([hi, lo]);
    let computed = crc16_ccitt(body);
    if expected != computed {
        return Err(TmFrameError::FecfMismatch { expected, computed });
    }
    Ok(())
}

/// Slices the Transfer Frame Data Field between primary/secondary headers and OCF/FECF trailers.
fn extract_data_field<'a>(
    frame: &'a [u8],
    header: &TmFrameHeader,
    has_fecf: bool,
) -> Result<&'a [u8], TmFrameError> {
    let trailer_len =
        (if header.ocf_flag { TM_OCF_LEN } else { 0 }) + (if has_fecf { TM_FECF_LEN } else { 0 });

    let body_end = frame
        .len()
        .checked_sub(trailer_len)
        .ok_or(TmFrameError::FrameTooShort {
            actual: frame.len(),
            minimum: TM_PRIMARY_HEADER_LEN + trailer_len,
        })?;

    if body_end < TM_PRIMARY_HEADER_LEN {
        return Err(TmFrameError::FrameTooShort {
            actual: frame.len(),
            minimum: TM_PRIMARY_HEADER_LEN + trailer_len,
        });
    }

    let available_body = body_end - TM_PRIMARY_HEADER_LEN;
    let sec_hdr_len = if header.secondary_header_flag {
        if available_body == 0 {
            return Err(TmFrameError::InvalidSecondaryHeader {
                declared: 1,
                available: 0,
            });
        }
        let Some(&sec_id) = frame.get(TM_PRIMARY_HEADER_LEN) else {
            return Err(TmFrameError::InvalidSecondaryHeader {
                declared: 1,
                available: 0,
            });
        };
        // CCSDS 132.0-B-3 §4.1.3.1.3: low 6 bits encode total secondary header length minus 1.
        let declared = usize::from(sec_id & 0x3F) + 1;
        if declared > available_body {
            return Err(TmFrameError::InvalidSecondaryHeader {
                declared,
                available: available_body,
            });
        }
        declared
    } else {
        0
    };

    let data_start = TM_PRIMARY_HEADER_LEN + sec_hdr_len;
    frame
        .get(data_start..body_end)
        .ok_or(TmFrameError::FrameTooShort {
            actual: frame.len(),
            minimum: data_start + trailer_len,
        })
}

/// Returns `6 + data_length + 1` for a slice holding at least a 6-byte Space Packet primary header.
#[inline]
fn space_packet_declared_len(bytes: &[u8]) -> Option<usize> {
    let hi = *bytes.get(4)?;
    let lo = *bytes.get(5)?;
    let data_len = u16::from_be_bytes([hi, lo]);
    Some(PRIMARY_HEADER_BYTES + usize::from(data_len) + 1)
}

/// Returns `true` if `packet` is a CCSDS Space Packet with Idle APID (`0x07FF`).
#[inline]
fn is_idle_packet(packet: &[u8]) -> bool {
    let Some(&hi) = packet.first() else {
        return false;
    };
    let Some(&lo) = packet.get(1) else {
        return false;
    };
    (u16::from_be_bytes([hi, lo]) & 0x07FF) == IDLE_PACKET_APID
}

/// Emits `packet` to `on_packet` unless it is a CCSDS Idle Packet (`APID == 0x07FF`).
#[inline]
fn emit_if_not_idle<F: FnMut(&[u8])>(packet: &[u8], on_packet: &mut F) {
    if !is_idle_packet(packet) {
        on_packet(packet);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        FHP_NO_HEADER, FHP_ONLY_IDLE_DATA, IDLE_PACKET_APID, TM_FECF_LEN, TM_OCF_LEN,
        TM_PRIMARY_HEADER_LEN, TmFrameConfig, TmFrameError, TmFrameHeader, TmFrameReassembler,
        crc16_ccitt, verify_fecf,
    };
    use crate::ccsds::SpacePacketBytes;

    /// Builds a valid CCSDS Space Packet with the given APID, sequence count, and payload bytes.
    fn make_space_packet(apid: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
        assert!(!payload.is_empty(), "CCSDS data field has at least 1 byte");
        let mut pkt = Vec::with_capacity(6 + payload.len());
        let word0 = apid & 0x07FF;
        let word1 = 0xC000 | (seq & 0x3FFF);
        let data_len = (payload.len() - 1) as u16;
        pkt.extend_from_slice(&word0.to_be_bytes());
        pkt.extend_from_slice(&word1.to_be_bytes());
        pkt.extend_from_slice(&data_len.to_be_bytes());
        pkt.extend_from_slice(payload);
        pkt
    }

    struct FrameSpec<'a> {
        version: u8,
        scid: u16,
        vcid: u8,
        mc_fc: u8,
        vc_fc: u8,
        sec_hdr: Option<&'a [u8]>,
        synch_flag: bool,
        packet_order_flag: bool,
        segment_length_id: u8,
        fhp: u16,
        data_field: &'a [u8],
        ocf: Option<[u8; TM_OCF_LEN]>,
        append_fecf: bool,
    }

    impl<'a> FrameSpec<'a> {
        fn simple(vcid: u8, vc_fc: u8, fhp: u16, data_field: &'a [u8]) -> Self {
            Self {
                version: 0,
                scid: 0x042,
                vcid,
                mc_fc: vc_fc,
                vc_fc,
                sec_hdr: None,
                synch_flag: false,
                packet_order_flag: false,
                segment_length_id: 0b11,
                fhp,
                data_field,
                ocf: None,
                append_fecf: false,
            }
        }

        fn build(&self) -> Vec<u8> {
            let mut frame = Vec::new();
            let word0 = (u16::from(self.version & 0x03) << 14)
                | ((self.scid & 0x03FF) << 4)
                | (u16::from(self.vcid & 0x07) << 1)
                | u16::from(self.ocf.is_some());
            frame.extend_from_slice(&word0.to_be_bytes());
            frame.push(self.mc_fc);
            frame.push(self.vc_fc);

            let sec_flag = u8::from(self.sec_hdr.is_some()) << 7;
            let synch = u8::from(self.synch_flag) << 6;
            let order = u8::from(self.packet_order_flag) << 5;
            let seg = (self.segment_length_id & 0x03) << 3;
            let fhp_hi = ((self.fhp >> 8) & 0x07) as u8;
            let fhp_lo = (self.fhp & 0xFF) as u8;
            frame.push(sec_flag | synch | order | seg | fhp_hi);
            frame.push(fhp_lo);

            if let Some(sec_data) = self.sec_hdr {
                assert!(
                    !sec_data.is_empty() && sec_data.len() <= 64,
                    "secondary header is 1..=64 bytes"
                );
                let len_minus_1 = (sec_data.len() - 1) as u8;
                frame.push(len_minus_1 & 0x3F);
                frame.extend_from_slice(&sec_data[1..]);
            }

            frame.extend_from_slice(self.data_field);

            if let Some(ocf) = self.ocf {
                frame.extend_from_slice(&ocf);
            }

            if self.append_fecf {
                let crc = crc16_ccitt(&frame);
                frame.extend_from_slice(&crc.to_be_bytes());
            }

            frame
        }
    }

    #[test]
    fn parses_primary_header_fields_accurately() {
        let frame = FrameSpec {
            version: 0,
            scid: 0x3A5,
            vcid: 5,
            mc_fc: 0x77,
            vc_fc: 0x2A,
            sec_hdr: Some(&[0x00, 0xAA, 0xBB]),
            synch_flag: true,
            packet_order_flag: true,
            segment_length_id: 0b10,
            fhp: 0x05A3,
            data_field: &[0x11, 0x22],
            ocf: Some([0xDE, 0xAD, 0xBE, 0xEF]),
            append_fecf: true,
        }
        .build();

        let header = TmFrameHeader::parse(&frame).expect("valid TM primary header");
        assert_eq!(header.version, 0);
        assert_eq!(header.spacecraft_id, 0x3A5);
        assert_eq!(header.virtual_channel_id, 5);
        assert!(header.ocf_flag);
        assert_eq!(header.master_channel_frame_count, 0x77);
        assert_eq!(header.virtual_channel_frame_count, 0x2A);
        assert!(header.secondary_header_flag);
        assert!(header.synch_flag);
        assert!(header.packet_order_flag);
        assert_eq!(header.segment_length_id, 0b10);
        assert_eq!(header.first_header_pointer, 0x05A3);
        assert!(!header.is_only_idle_data());
        assert!(!header.has_no_packet_start());
    }

    #[test]
    fn rejects_short_or_wrong_version_primary_header() {
        assert_eq!(
            TmFrameHeader::parse(&[0u8; 5]),
            Err(TmFrameError::FrameTooShort {
                actual: 5,
                minimum: TM_PRIMARY_HEADER_LEN,
            })
        );

        let bad_version = FrameSpec {
            version: 2,
            ..FrameSpec::simple(0, 0, 0, &[0u8; 4])
        }
        .build();
        assert_eq!(
            TmFrameHeader::parse(&bad_version),
            Err(TmFrameError::UnsupportedVersion { version: 2 })
        );
    }

    #[test]
    fn crc16_ccitt_matches_ccsds_standard_vector() {
        assert_eq!(crc16_ccitt(b""), 0xFFFF);
        assert_eq!(crc16_ccitt(b"123456789"), 0x29B1);

        let mut buf = b"123456789".to_vec();
        let crc = crc16_ccitt(&buf);
        buf.extend_from_slice(&crc.to_be_bytes());
        assert!(verify_fecf(&buf));

        buf[3] ^= 0x80;
        assert!(!verify_fecf(&buf));
        assert!(!verify_fecf(&[0x00]));
    }

    #[test]
    fn unpacks_multiple_space_packets_from_single_frame() {
        let pkt1 = make_space_packet(100, 1, &[0x11, 0x22, 0x33, 0x44]);
        let pkt2 = make_space_packet(200, 2, &[0xAA, 0xBB]);
        let pkt3 = make_space_packet(300, 3, &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);

        let mut data_field = Vec::new();
        data_field.extend_from_slice(&pkt1);
        data_field.extend_from_slice(&pkt2);
        data_field.extend_from_slice(&pkt3);

        let frame = FrameSpec::simple(0, 0, 0, &data_field).build();
        let mut reassembler = TmFrameReassembler::new(TmFrameConfig {
            frame_length: frame.len(),
            has_fecf: false,
            virtual_channel: None,
        });

        let mut packets = Vec::new();
        let header = reassembler
            .push_frame(&frame, &mut packets)
            .expect("single frame unpacks cleanly");

        assert_eq!(header.virtual_channel_id, 0);
        assert_eq!(packets, vec![pkt1, pkt2, pkt3]);
        assert!(!reassembler.has_partial_packet());
    }

    #[test]
    fn reassembles_large_packet_fragmented_across_three_frames() {
        // 50-byte Space Packet (6 header + 44 payload) + 10-byte trailing packet (6 + 4).
        let payload: Vec<u8> = (0u8..44).collect();
        let big_pkt = make_space_packet(42, 7, &payload);
        assert_eq!(big_pkt.len(), 50);

        let next_pkt = make_space_packet(43, 8, &[0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(next_pkt.len(), 10);

        // Fixed data field length = 20 bytes per frame -> total 60 bytes across 3 frames.
        // Frame 1: big_pkt[0..20], FHP = 0
        // Frame 2: big_pkt[20..40], FHP = 0x07FF (continuation)
        // Frame 3: big_pkt[40..50] || next_pkt[0..10], FHP = 10
        let frame1 = FrameSpec::simple(1, 0, 0, &big_pkt[0..20]).build();
        let frame2 = FrameSpec::simple(1, 1, FHP_NO_HEADER, &big_pkt[20..40]).build();
        let mut df3 = Vec::with_capacity(20);
        df3.extend_from_slice(&big_pkt[40..50]);
        df3.extend_from_slice(&next_pkt);
        let frame3 = FrameSpec::simple(1, 2, 10, &df3).build();

        let frame_len = frame1.len();
        assert_eq!(frame2.len(), frame_len);
        assert_eq!(frame3.len(), frame_len);

        let mut reassembler = TmFrameReassembler::new(TmFrameConfig {
            frame_length: frame_len,
            has_fecf: false,
            virtual_channel: Some(1),
        });

        let mut out = Vec::new();
        reassembler.push_frame(&frame1, &mut out).expect("frame 1");
        assert_eq!(out.len(), 0);
        assert!(reassembler.has_partial_packet());

        let hdr2 = reassembler.push_frame(&frame2, &mut out).expect("frame 2");
        assert!(hdr2.has_no_packet_start());
        assert_eq!(out.len(), 0);
        assert!(reassembler.has_partial_packet());

        reassembler.push_frame(&frame3, &mut out).expect("frame 3");
        assert!(!reassembler.has_partial_packet());
        assert_eq!(out.len(), 2);
        assert_eq!(out[0], big_pkt);
        assert_eq!(out[1], next_pkt);
        assert_eq!(SpacePacketBytes::new(&out[0]).apid(), 42);
        assert_eq!(SpacePacketBytes::new(&out[1]).apid(), 43);
    }

    #[test]
    fn emits_packet_completing_at_exact_end_of_continuation_frame() {
        // 40-byte Space Packet split evenly across two 20-byte data fields.
        let pkt = make_space_packet(99, 1, &[0x55; 34]);
        assert_eq!(pkt.len(), 40);

        let frame1 = FrameSpec::simple(0, 0, 0, &pkt[0..20]).build();
        let frame2 = FrameSpec::simple(0, 1, FHP_NO_HEADER, &pkt[20..40]).build();

        let mut reassembler = TmFrameReassembler::new(TmFrameConfig {
            frame_length: frame1.len(),
            has_fecf: false,
            virtual_channel: None,
        });

        let mut out = Vec::new();
        reassembler.push_frame(&frame1, &mut out).expect("frame 1");
        assert_eq!(out.len(), 0);

        reassembler.push_frame(&frame2, &mut out).expect("frame 2");
        assert_eq!(out, vec![pkt]);
        assert!(!reassembler.has_partial_packet());
    }

    #[test]
    fn reassembles_packet_with_primary_header_split_across_frames() {
        let pkt1 = make_space_packet(10, 0, &[0x11; 15]); // 21 bytes
        let pkt2 = make_space_packet(11, 1, &[0x22; 14]); // 20 bytes
        let pkt3 = make_space_packet(12, 2, &[0x33; 1]); // 7 bytes

        // Frame 1 (24-byte data field): pkt1 (21 bytes) + first 3 bytes of pkt2's 6-byte header.
        let mut df1 = Vec::with_capacity(24);
        df1.extend_from_slice(&pkt1);
        df1.extend_from_slice(&pkt2[..3]);

        // Frame 2 (24-byte data field): remaining 17 bytes of pkt2 + complete pkt3 (7 bytes).
        let mut df2 = Vec::with_capacity(24);
        df2.extend_from_slice(&pkt2[3..]);
        df2.extend_from_slice(&pkt3);

        let frame1 = FrameSpec::simple(0, 0, 0, &df1).build();
        let frame2 = FrameSpec::simple(0, 1, 17, &df2).build();

        let mut reassembler = TmFrameReassembler::new(TmFrameConfig {
            frame_length: frame1.len(),
            has_fecf: false,
            virtual_channel: None,
        });

        let mut out = Vec::new();
        reassembler.push_frame(&frame1, &mut out).expect("frame 1");
        assert_eq!(out, vec![pkt1]);
        assert!(reassembler.has_partial_packet());

        reassembler.push_frame(&frame2, &mut out).expect("frame 2");
        assert_eq!(out.len(), 3);
        assert_eq!(out[1], pkt2);
        assert_eq!(out[2], pkt3);
        assert!(!reassembler.has_partial_packet());
    }

    #[test]
    fn skips_only_idle_data_frame_cleanly() {
        let oid_frame = FrameSpec::simple(0, 5, FHP_ONLY_IDLE_DATA, &[0x55; 24]).build();
        let mut reassembler = TmFrameReassembler::new(TmFrameConfig {
            frame_length: oid_frame.len(),
            has_fecf: false,
            virtual_channel: None,
        });

        let mut out = Vec::new();
        let header = reassembler
            .push_frame(&oid_frame, &mut out)
            .expect("OID frame succeeds");

        assert!(header.is_only_idle_data());
        assert_eq!(out.len(), 0);
        assert!(!reassembler.has_partial_packet());
    }

    #[test]
    fn skips_ccsds_idle_packets_inside_data_field() {
        let real1 = make_space_packet(50, 1, &[0x01, 0x02]);
        let idle = make_space_packet(IDLE_PACKET_APID, 0, &[0xFF; 4]);
        let real2 = make_space_packet(51, 2, &[0x03, 0x04]);

        let mut df = Vec::new();
        df.extend_from_slice(&real1);
        df.extend_from_slice(&idle);
        df.extend_from_slice(&real2);

        let frame = FrameSpec::simple(0, 0, 0, &df).build();
        let mut reassembler = TmFrameReassembler::new(TmFrameConfig {
            frame_length: frame.len(),
            has_fecf: false,
            virtual_channel: None,
        });

        let mut out = Vec::new();
        reassembler
            .push_frame(&frame, &mut out)
            .expect("idle packet skipped cleanly");

        assert_eq!(out, vec![real1, real2]);
    }

    #[test]
    fn filters_by_virtual_channel_id() {
        let pkt_vc1 = make_space_packet(101, 0, &[0xAA; 6]);
        let pkt_vc2 = make_space_packet(202, 0, &[0xBB; 6]);

        let frame_vc1 = FrameSpec::simple(1, 0, 0, &pkt_vc1).build();
        let frame_vc2 = FrameSpec::simple(2, 0, 0, &pkt_vc2).build();
        assert_eq!(frame_vc1.len(), frame_vc2.len());

        let mut reassembler = TmFrameReassembler::new(TmFrameConfig {
            frame_length: frame_vc2.len(),
            has_fecf: false,
            virtual_channel: Some(2),
        });

        let mut out = Vec::new();
        let hdr1 = reassembler
            .push_frame(&frame_vc1, &mut out)
            .expect("VC 1 frame parsed and ignored");
        assert_eq!(hdr1.virtual_channel_id, 1);
        assert_eq!(out.len(), 0);

        let hdr2 = reassembler
            .push_frame(&frame_vc2, &mut out)
            .expect("VC 2 frame accepted");
        assert_eq!(hdr2.virtual_channel_id, 2);
        assert_eq!(out, vec![pkt_vc2]);
    }

    #[test]
    fn verifies_fecf_and_rejects_corrupted_frame() {
        let pkt = make_space_packet(77, 4, &[0x10, 0x20, 0x30, 0x40]);
        let mut frame = FrameSpec {
            append_fecf: true,
            ..FrameSpec::simple(0, 1, 0, &pkt)
        }
        .build();

        let mut reassembler = TmFrameReassembler::new(TmFrameConfig {
            frame_length: frame.len(),
            has_fecf: true,
            virtual_channel: None,
        });

        let mut out = Vec::new();
        reassembler
            .push_frame(&frame, &mut out)
            .expect("valid FECF passes");
        assert_eq!(out, vec![pkt]);

        // Flip one bit in the payload and verify rejection.
        frame[TM_PRIMARY_HEADER_LEN + 2] ^= 0x01;
        let err = reassembler
            .push_frame(&frame, &mut out)
            .expect_err("corrupted FECF must fail");
        assert!(matches!(err, TmFrameError::FecfMismatch { .. }));
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn slices_data_field_around_secondary_header_ocf_and_fecf() {
        let pkt = make_space_packet(88, 9, &[0xCA, 0xFE, 0xBA, 0xBE]);
        // 5-byte secondary header (first byte low 6 bits = 4 -> total length 5).
        let sec_hdr = [0x04, 0x11, 0x22, 0x33, 0x44];
        let ocf = [0x01, 0x02, 0x03, 0x04];

        let frame = FrameSpec {
            sec_hdr: Some(&sec_hdr),
            ocf: Some(ocf),
            append_fecf: true,
            ..FrameSpec::simple(3, 12, 0, &pkt)
        }
        .build();

        assert_eq!(
            frame.len(),
            TM_PRIMARY_HEADER_LEN + sec_hdr.len() + pkt.len() + TM_OCF_LEN + TM_FECF_LEN
        );

        let mut reassembler = TmFrameReassembler::new(TmFrameConfig {
            frame_length: frame.len(),
            has_fecf: true,
            virtual_channel: Some(3),
        });

        let mut emitted = Vec::new();
        let header = reassembler
            .push_frame_with(&frame, |slice| emitted.push(slice.to_vec()))
            .expect("frame with secondary header + OCF + FECF succeeds");

        assert!(header.secondary_header_flag);
        assert!(header.ocf_flag);
        assert_eq!(emitted, vec![pkt]);
    }

    #[test]
    fn rejects_invalid_fhp_and_length_mismatch_and_synch_flag() {
        let pkt = make_space_packet(1, 0, &[0xAA; 4]);
        let bad_fhp = FrameSpec::simple(0, 0, 100, &pkt).build();

        let mut reassembler = TmFrameReassembler::new(TmFrameConfig {
            frame_length: bad_fhp.len(),
            has_fecf: false,
            virtual_channel: None,
        });

        let mut out = Vec::new();
        assert_eq!(
            reassembler.push_frame(&bad_fhp, &mut out),
            Err(TmFrameError::InvalidFirstHeaderPointer {
                pointer: 100,
                data_field_len: pkt.len(),
            })
        );

        assert_eq!(
            reassembler.push_frame(&bad_fhp[..bad_fhp.len() - 1], &mut out),
            Err(TmFrameError::FrameLengthMismatch {
                expected: bad_fhp.len(),
                actual: bad_fhp.len() - 1,
            })
        );

        let synch_frame = FrameSpec {
            synch_flag: true,
            ..FrameSpec::simple(0, 0, 0, &pkt)
        }
        .build();
        assert_eq!(
            reassembler.push_frame(&synch_frame, &mut out),
            Err(TmFrameError::UnsupportedSynchFlag)
        );
    }

    #[test]
    fn synchronizes_cleanly_when_stream_starts_mid_packet() {
        let pkt = make_space_packet(15, 3, &[0x99; 4]); // 10 bytes

        // First frame is a continuation frame before any packet start was observed.
        let orphan_cont = FrameSpec::simple(0, 0, FHP_NO_HEADER, &[0xEE; 16]).build();

        // Second frame has 6 orphan tail bytes before FHP=6, followed by `pkt`.
        let mut df2 = vec![0xDD; 6];
        df2.extend_from_slice(&pkt);
        let sync_frame = FrameSpec::simple(0, 1, 6, &df2).build();

        let mut reassembler = TmFrameReassembler::new(TmFrameConfig {
            frame_length: sync_frame.len(),
            has_fecf: false,
            virtual_channel: None,
        });

        let mut out = Vec::new();
        reassembler
            .push_frame(&orphan_cont, &mut out)
            .expect("orphan continuation ignored");
        assert_eq!(out.len(), 0);

        reassembler
            .push_frame(&sync_frame, &mut out)
            .expect("syncs cleanly at FHP");
        assert_eq!(out, vec![pkt]);
    }

    proptest::proptest! {
        #[test]
        fn header_parse_and_verify_fecf_never_panic(
            data in proptest::collection::vec(proptest::num::u8::ANY, 0..=256),
        ) {
            let _ = TmFrameHeader::parse(&data);
            let _ = verify_fecf(&data);

            // Appending the computed big-endian CRC-16-CCITT must validate cleanly.
            let mut with_fecf = data;
            let crc = crc16_ccitt(&with_fecf);
            with_fecf.extend_from_slice(&crc.to_be_bytes());
            proptest::prop_assert!(verify_fecf(&with_fecf));
        }

        #[test]
        fn reassembler_never_panics_on_arbitrary_bytes(
            data in proptest::collection::vec(proptest::num::u8::ANY, 0..=256),
            frame_length in 0usize..=260,
            has_fecf in proptest::bool::ANY,
            virtual_channel in proptest::option::of(0u8..=9),
        ) {
            let mut reassembler = TmFrameReassembler::new(TmFrameConfig {
                frame_length,
                has_fecf,
                virtual_channel,
            });
            let _ = reassembler.push_frame_with(&data, |_pkt| {});

            // Also push the slice as its own exact-length frame to traverse header/FHP checks.
            let mut exact = TmFrameReassembler::new(TmFrameConfig {
                frame_length: data.len(),
                has_fecf,
                virtual_channel,
            });
            let _ = exact.push_frame_with(&data, |_pkt| {});
        }

        #[test]
        fn reassembler_never_panics_on_multi_frame_streams(
            frames in proptest::collection::vec(
                proptest::collection::vec(proptest::num::u8::ANY, 1..=64),
                1..=6,
            ),
            has_fecf in proptest::bool::ANY,
            virtual_channel in proptest::option::of(0u8..=7),
        ) {
            let frame_length = frames[0].len();
            let mut reassembler = TmFrameReassembler::new(TmFrameConfig {
                frame_length,
                has_fecf,
                virtual_channel,
            });
            for mut frame in frames {
                frame.resize(frame_length, 0);
                // Force version=0 so the reassembler reaches synch/secondary-header/FHP paths.
                frame[0] &= 0x3F;
                if has_fecf && frame.len() >= TM_FECF_LEN {
                    let body_end = frame.len() - TM_FECF_LEN;
                    let crc = crc16_ccitt(&frame[..body_end]);
                    let [hi, lo] = crc.to_be_bytes();
                    frame[body_end] = hi;
                    frame[body_end + 1] = lo;
                }
                let _ = reassembler.push_frame_with(&frame, |_pkt| {});
            }
        }
    }
}
