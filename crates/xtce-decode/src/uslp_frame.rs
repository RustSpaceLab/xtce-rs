//! CCSDS 732.1-B-2 USLP (Unified Space Data Link Protocol) Transfer Frame parsing
//! and Space Packet reassembly.
//!
//! A non-truncated USLP Transfer Frame carries a variable-length Primary Header
//! (7 bytes plus 0..=7 bytes of Virtual Channel Frame Count), an optional Insert Zone,
//! a Transfer Frame Data Field (TFDF) consisting of a TFDF Header and Transfer Frame Data Zone
//! (TFDZ), an optional 4-byte Operational Control Field (OCF), and an optional 2-byte
//! Frame Error Control Field (FECF, CRC-16-CCITT):
//!
//! ```text
//! +----------------+-------------+-------------+-------------+-----------+-----------+
//! | Primary Header | Insert Zone | TFDF Header |    TFDZ     |    OCF    |   FECF    |
//! | (7 + 0..7 B)   |  (optional) |  (1 or 3 B) |  (variable) | (4 bytes) | (2 bytes) |
//! +----------------+-------------+-------------+-------------+-----------+-----------+
//! ```
//!
//! For TFDZ Construction Rule `0b000` (Packets Spanning Multiple Frames), the 3-byte TFDF
//! Header carries a 16-bit First Header Pointer (FHP) locating the first CCSDS Space Packet
//! header starting inside the TFDZ, or signaling an idle (`0xFFFE`) or continuation (`0xFFFF`)
//! frame.
//!
//! [`UslpFrameReassembler`] reassembles fragmented Space Packets in a bounded internal buffer
//! (at most [`MAX_SPACE_PACKET_LEN`] bytes) and emits complete non-idle packets with zero
//! intermediate allocations on the hot path via [`UslpFrameReassembler::push_frame_with`] and
//! [`UslpFrameReassembler::push_stream_with`].

use crate::ccsds::PRIMARY_HEADER_BYTES;
use crate::tm_frame::{IDLE_PACKET_APID, MAX_SPACE_PACKET_LEN, crc16_ccitt, verify_fecf};

/// CCSDS 732.1-B-2 USLP Transfer Frame Version Number (`0b1100`).
pub const USLP_VERSION: u8 = 12;

/// Maximum valid 6-bit Virtual Channel ID for CCSDS 732.1-B-2 USLP Transfer Frames.
pub const USLP_MAX_VCID: u8 = 63;

/// Maximum valid 4-bit MAP ID for CCSDS 732.1-B-2 USLP Transfer Frames.
pub const USLP_MAX_MAP_ID: u8 = 15;

/// Minimum length of a non-truncated USLP Transfer Frame Primary Header (when `vcf_count_len == 0`).
pub const USLP_MIN_PRIMARY_HEADER_LEN: usize = 7;

/// Length of the optional Operational Control Field (OCF) in bytes.
pub const USLP_OCF_LEN: usize = 4;

/// Length of the optional Frame Error Control Field (FECF, CRC-16-CCITT) in bytes.
pub const USLP_FECF_LEN: usize = 2;

/// 16-bit First Header Pointer indicating no Space Packet starts in this TFDZ (continuation frame).
pub const USLP_FHP_NO_HEADER: u16 = 0xFFFF;

/// 16-bit First Header Pointer indicating an idle TFDZ containing no valid Space Packet data.
pub const USLP_FHP_IDLE: u16 = 0xFFFE;

/// TFDZ Construction Rule for octet-aligned packets spanning multiple frames (`0b000`).
pub const USLP_RULE_PACKETS_SPANNING_FRAMES: u8 = 0b000;

/// Maximum valid 3-bit VCF Count Length in bytes.
const USLP_MAX_VCF_COUNT_LEN: u8 = 7;

/// Length of the TFDF header when `construction_rule == 0b000` (1-byte control + 2-byte FHP).
const USLP_TFDF_HEADER_LEN_WITH_FHP: usize = 3;

/// Minimum length of a non-truncated USLP header prefix containing the End of Frame Primary Header Flag.
const USLP_PREFIX_LEN: usize = 4;

/// Errors returned while parsing or reassembling CCSDS 732.1-B-2 USLP Transfer Frames.
#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
pub enum UslpFrameError {
    /// Input slice is shorter than the required minimum length.
    #[error("USLP transfer frame too short: got {actual} byte(s), need at least {minimum}")]
    FrameTooShort {
        /// Actual byte length provided.
        actual: usize,
        /// Minimum required byte length.
        minimum: usize,
    },

    /// Transfer Frame Version Number is not `12` (`0b1100`, CCSDS 732.1-B-2 §4.1.2.2).
    #[error("unsupported USLP transfer frame version {version} (expected 12)")]
    UnsupportedVersion {
        /// Parsed 4-bit version number.
        version: u8,
    },

    /// End of Frame Primary Header Flag is `1` (truncated USLP frame, not supported).
    #[error("truncated USLP transfer frames (end_of_frame_primary_header=1) are not supported")]
    TruncatedFrameUnsupported,

    /// Input slice length does not match [`UslpFrameHeader::total_frame_len`].
    #[error(
        "USLP transfer frame length mismatch: header declares {expected} byte(s), got {actual}"
    )]
    LengthMismatch {
        /// Total frame byte length declared by the header (`frame_length + 1`).
        expected: usize,
        /// Actual byte length provided.
        actual: usize,
    },

    /// Configured Virtual Channel ID is outside the 6-bit range `0..=63`.
    #[error("invalid USLP virtual channel ID {vcid} (must be 0..=63)")]
    InvalidVirtualChannel {
        /// Out-of-range virtual channel ID.
        vcid: u8,
    },

    /// Configured MAP ID is outside the 4-bit range `0..=15`.
    #[error("invalid USLP MAP ID {map_id} (must be 0..=15)")]
    InvalidMapId {
        /// Out-of-range MAP ID.
        map_id: u8,
    },

    /// VCF Count Length is outside the 3-bit range `0..=7`.
    #[error("invalid USLP VCF count length {len} (must be 0..=7)")]
    InvalidVcfCountLen {
        /// Out-of-range VCF count length in bytes.
        len: u8,
    },

    /// TFDF Construction Rule is not `0b000` (Packets Spanning Multiple Frames).
    #[error(
        "unsupported USLP TFDF construction rule {rule:#05b} (Space Packet reassembly requires 0b000)"
    )]
    UnsupportedConstructionRule {
        /// Parsed 3-bit TFDZ construction rule.
        rule: u8,
    },

    /// Trailing 2-byte FECF CRC-16-CCITT did not match the computed value.
    #[error(
        "USLP transfer frame FECF CRC-16-CCITT mismatch: frame carries 0x{expected:04X}, computed 0x{computed:04X}"
    )]
    FecfMismatch {
        /// 16-bit FECF value carried in the final two bytes of the frame.
        expected: u16,
        /// 16-bit CRC-16-CCITT computed over the frame bytes preceding the FECF.
        computed: u16,
    },

    /// First Header Pointer points past the end of the TFDZ.
    #[error(
        "USLP transfer frame First Header Pointer {pointer} exceeds data field length {data_field_len}"
    )]
    InvalidFirstHeaderPointer {
        /// Parsed 16-bit First Header Pointer.
        pointer: u16,
        /// Byte length of the TFDZ.
        data_field_len: usize,
    },
}

/// Decoded non-truncated CCSDS 732.1-B-2 USLP Transfer Frame Primary Header.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct UslpFrameHeader {
    /// Transfer Frame Version Number (bits 0..4; must be `12` / `0b1100`).
    pub version: u8,
    /// Spacecraft Identifier (bits 4..20; 16-bit identifier).
    pub spacecraft_id: u16,
    /// Source or Destination Identifier (bit 20; `false` = source, `true` = destination).
    pub source_or_dest_id: bool,
    /// Virtual Channel Identifier (bits 21..27; 6-bit identifier `0..=63`).
    pub virtual_channel_id: u8,
    /// Multiplexer Access Point Identifier (bits 27..31; 4-bit identifier `0..=15`).
    pub map_id: u8,
    /// End of Frame Primary Header Flag (bit 31; `false` for non-truncated frames).
    pub end_of_frame_primary_header: bool,
    /// Frame Length field (wire value equal to total frame length in bytes minus 1).
    pub frame_length: u16,
    /// Bypass / Sequence Control Flag (byte 6, bit 7).
    pub bypass_flag: bool,
    /// Protocol Control Command Flag (byte 6, bit 6).
    pub protocol_control_cmd_flag: bool,
    /// Operational Control Field Flag (byte 6, bit 3; `true` when 4-byte OCF precedes FECF).
    pub ocf_flag: bool,
    /// Virtual Channel Frame Count Length in bytes (byte 6, bits 0..3; range `0..=7`).
    pub vcf_count_len: u8,
    /// Virtual Channel Frame Count decoded big-endian from the trailing `vcf_count_len` bytes.
    pub vcf_count: u64,
}

impl UslpFrameHeader {
    /// Returns the total byte length of this Primary Header (`7 + vcf_count_len`).
    #[must_use]
    pub const fn header_len(&self) -> usize {
        USLP_MIN_PRIMARY_HEADER_LEN + self.vcf_count_len as usize
    }

    /// Returns the total byte length of the Transfer Frame (`frame_length + 1`).
    #[must_use]
    pub const fn total_frame_len(&self) -> usize {
        self.frame_length as usize + 1
    }

    /// Parses a non-truncated CCSDS 732.1-B-2 USLP Transfer Frame Primary Header.
    ///
    /// # Errors
    ///
    /// Returns [`UslpFrameError::FrameTooShort`] if `bytes` is too short for the fixed header
    /// prefix or the declared VCF Count Length, [`UslpFrameError::UnsupportedVersion`] if the
    /// 4-bit version field is not `12`, or [`UslpFrameError::TruncatedFrameUnsupported`] if the
    /// End of Frame Primary Header Flag is set.
    pub fn parse(bytes: &[u8]) -> Result<Self, UslpFrameError> {
        let &[b0, b1, b2, b3, ..] = bytes else {
            return Err(UslpFrameError::FrameTooShort {
                actual: bytes.len(),
                minimum: USLP_MIN_PRIMARY_HEADER_LEN,
            });
        };

        let word0 = u32::from_be_bytes([b0, b1, b2, b3]);
        let version = (word0 >> 28) as u8;
        if version != USLP_VERSION {
            return Err(UslpFrameError::UnsupportedVersion { version });
        }

        let end_of_frame_primary_header = (word0 & 1) != 0;
        if end_of_frame_primary_header {
            return Err(UslpFrameError::TruncatedFrameUnsupported);
        }

        let &[_, _, _, _, len_hi, len_lo, flags, ref rest @ ..] = bytes else {
            return Err(UslpFrameError::FrameTooShort {
                actual: bytes.len(),
                minimum: USLP_MIN_PRIMARY_HEADER_LEN,
            });
        };

        let spacecraft_id = ((word0 >> 12) & 0xFFFF) as u16;
        let source_or_dest_id = ((word0 >> 11) & 1) != 0;
        let virtual_channel_id = ((word0 >> 5) & 0x3F) as u8;
        let map_id = ((word0 >> 1) & 0x0F) as u8;

        let frame_length = u16::from_be_bytes([len_hi, len_lo]);
        let bypass_flag = (flags & 0x80) != 0;
        let protocol_control_cmd_flag = (flags & 0x40) != 0;
        let ocf_flag = (flags & 0x08) != 0;
        let vcf_count_len = flags & 0x07;
        if vcf_count_len > USLP_MAX_VCF_COUNT_LEN {
            return Err(UslpFrameError::InvalidVcfCountLen { len: vcf_count_len });
        }

        let vcf_bytes =
            rest.get(..usize::from(vcf_count_len))
                .ok_or(UslpFrameError::FrameTooShort {
                    actual: bytes.len(),
                    minimum: USLP_MIN_PRIMARY_HEADER_LEN + usize::from(vcf_count_len),
                })?;

        let mut vcf_count = 0u64;
        for &byte in vcf_bytes {
            vcf_count = (vcf_count << 8) | u64::from(byte);
        }

        Ok(Self {
            version,
            spacecraft_id,
            source_or_dest_id,
            virtual_channel_id,
            map_id,
            end_of_frame_primary_header,
            frame_length,
            bypass_flag,
            protocol_control_cmd_flag,
            ocf_flag,
            vcf_count_len,
            vcf_count,
        })
    }
}

/// Validates the first 7 bytes of a USLP Transfer Frame header read from a byte stream
/// and returns its declared total frame length in bytes (`frame_length + 1`).
///
/// # Errors
///
/// Returns [`UslpFrameError`] if the prefix is too short, carries a version other than `12`,
/// sets the truncated-frame flag, or declares a total frame length shorter than its own header.
pub fn parse_stream_frame_len(prefix: &[u8]) -> Result<usize, UslpFrameError> {
    let &[b0, b1, b2, b3, ..] = prefix else {
        return Err(UslpFrameError::FrameTooShort {
            actual: prefix.len(),
            minimum: USLP_PREFIX_LEN,
        });
    };

    let word0 = u32::from_be_bytes([b0, b1, b2, b3]);
    let version = (word0 >> 28) as u8;
    if version != USLP_VERSION {
        return Err(UslpFrameError::UnsupportedVersion { version });
    }
    if (word0 & 1) != 0 {
        return Err(UslpFrameError::TruncatedFrameUnsupported);
    }

    let &[_, _, _, _, len_hi, len_lo, flags, ..] = prefix else {
        return Err(UslpFrameError::FrameTooShort {
            actual: prefix.len(),
            minimum: USLP_MIN_PRIMARY_HEADER_LEN,
        });
    };

    let total_len = usize::from(u16::from_be_bytes([len_hi, len_lo])) + 1;
    let vcf_count_len = flags & 0x07;
    let min_header_len = USLP_MIN_PRIMARY_HEADER_LEN + usize::from(vcf_count_len);
    if total_len < min_header_len {
        return Err(UslpFrameError::FrameTooShort {
            actual: total_len,
            minimum: min_header_len,
        });
    }
    Ok(total_len)
}

/// Decoded CCSDS 732.1-B-2 Transfer Frame Data Field (TFDF) Header.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct UslpTfdfHeader {
    /// TFDZ Construction Rules (3 bits; `0b000` = Packets Spanning Multiple Frames).
    pub construction_rule: u8,
    /// USLP Protocol Identifier (5 bits).
    pub uslp_protocol_id: u8,
    /// 16-bit First Header Pointer when `construction_rule == 0b000`, `None` otherwise.
    pub first_header_pointer: Option<u16>,
}

impl UslpTfdfHeader {
    /// Returns the length of this TFDF header in bytes (`3` if `construction_rule == 0b000`, else `1`).
    #[must_use]
    pub const fn header_len(&self) -> usize {
        if self.construction_rule == USLP_RULE_PACKETS_SPANNING_FRAMES {
            USLP_TFDF_HEADER_LEN_WITH_FHP
        } else {
            1
        }
    }

    /// Parses a USLP TFDF Header from the start of the Transfer Frame Data Field.
    ///
    /// # Errors
    ///
    /// Returns [`UslpFrameError::FrameTooShort`] if `bytes` is empty, or if
    /// `construction_rule == 0b000` and fewer than 3 bytes are available.
    pub fn parse(bytes: &[u8]) -> Result<Self, UslpFrameError> {
        let Some(&control) = bytes.first() else {
            return Err(UslpFrameError::FrameTooShort {
                actual: 0,
                minimum: 1,
            });
        };

        let construction_rule = (control >> 5) & 0x07;
        let uslp_protocol_id = control & 0x1F;

        let first_header_pointer = if construction_rule == USLP_RULE_PACKETS_SPANNING_FRAMES {
            let &[_, fhp_hi, fhp_lo, ..] = bytes else {
                return Err(UslpFrameError::FrameTooShort {
                    actual: bytes.len(),
                    minimum: USLP_TFDF_HEADER_LEN_WITH_FHP,
                });
            };
            Some(u16::from_be_bytes([fhp_hi, fhp_lo]))
        } else {
            None
        };

        Ok(Self {
            construction_rule,
            uslp_protocol_id,
            first_header_pointer,
        })
    }
}

/// Configuration for [`UslpFrameReassembler`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct UslpFrameConfig {
    /// Fixed byte length of the optional Insert Zone immediately after the Primary Header (`0` if absent).
    pub insert_zone_length: usize,
    /// Whether each frame ends with a 2-byte CRC-16-CCITT Frame Error Control Field (FECF).
    pub has_fecf: bool,
    /// Optional Virtual Channel ID filter (`0..=63`). When `Some(vc)`, frames on other
    /// virtual channels are ignored without disturbing the in-progress packet buffer.
    pub virtual_channel: Option<u8>,
    /// Optional MAP ID filter (`0..=15`). When `Some(map)`, frames on other MAP IDs are
    /// ignored without disturbing the in-progress packet buffer.
    pub map_id: Option<u8>,
}

/// Reassembles CCSDS 133.0-B-2 Space Packets from CCSDS 732.1-B-2 USLP Transfer Frames.
///
/// The internal partial-packet buffer is strictly bounded to [`MAX_SPACE_PACKET_LEN`]
/// (65,542 bytes). Complete Space Packets contained wholly within a single USLP Transfer
/// Frame are passed directly as slices into the input frame with zero copies and zero
/// heap allocations.
#[derive(Debug)]
pub struct UslpFrameReassembler {
    config: UslpFrameConfig,
    buffer: Vec<u8>,
    in_progress: bool,
}

impl UslpFrameReassembler {
    /// Creates a new reassembler with the given [`UslpFrameConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`UslpFrameError::InvalidVirtualChannel`] if `config.virtual_channel` exceeds `63`,
    /// or [`UslpFrameError::InvalidMapId`] if `config.map_id` exceeds `15`.
    pub fn new(config: UslpFrameConfig) -> Result<Self, UslpFrameError> {
        if let Some(vcid) = config.virtual_channel {
            if vcid > USLP_MAX_VCID {
                return Err(UslpFrameError::InvalidVirtualChannel { vcid });
            }
        }
        if let Some(map_id) = config.map_id {
            if map_id > USLP_MAX_MAP_ID {
                return Err(UslpFrameError::InvalidMapId { map_id });
            }
        }
        Ok(Self {
            config,
            buffer: Vec::new(),
            in_progress: false,
        })
    }

    /// Returns the configuration this reassembler was created with.
    #[must_use]
    pub const fn config(&self) -> UslpFrameConfig {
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

    /// Processes one USLP Transfer Frame and invokes `on_packet` for each complete non-idle
    /// CCSDS Space Packet extracted from its TFDZ.
    ///
    /// Complete Space Packets that lie wholly within `frame` are borrowed straight from
    /// `frame` without allocating. Packets split across frames are reassembled in the
    /// reusable internal buffer. CCSDS Idle Packets (APID `0x07FF`) are skipped cleanly
    /// while preserving byte synchronization.
    ///
    /// # Errors
    ///
    /// Returns a [`UslpFrameError`] if the Primary Header or TFDF Header is invalid, if
    /// `frame.len()` does not match the header's declared length, if the frame is too short
    /// for its configured Insert Zone / OCF / FECF, if FECF verification fails when enabled,
    /// if the TFDF construction rule is not `0b000`, or if the First Header Pointer exceeds
    /// the TFDZ length.
    pub fn push_frame_with(
        &mut self,
        frame: &[u8],
        mut on_packet: impl FnMut(&[u8]),
    ) -> Result<(), UslpFrameError> {
        let header = UslpFrameHeader::parse(frame)?;
        let expected_len = header.total_frame_len();
        if frame.len() != expected_len {
            return Err(UslpFrameError::LengthMismatch {
                expected: expected_len,
                actual: frame.len(),
            });
        }

        let trailer_len = (if header.ocf_flag { USLP_OCF_LEN } else { 0 })
            + (if self.config.has_fecf {
                USLP_FECF_LEN
            } else {
                0
            });
        let data_zone_start = header
            .header_len()
            .saturating_add(self.config.insert_zone_length);
        let min_len = data_zone_start.saturating_add(trailer_len);
        if frame.len() < min_len {
            return Err(UslpFrameError::FrameTooShort {
                actual: frame.len(),
                minimum: min_len,
            });
        }

        if self.config.has_fecf {
            check_fecf(frame, min_len)?;
        }

        if !self.matches_filter(&header) {
            return Ok(());
        }

        let data_field_end = frame.len() - trailer_len;
        let data_field =
            frame
                .get(data_zone_start..data_field_end)
                .ok_or(UslpFrameError::FrameTooShort {
                    actual: frame.len(),
                    minimum: min_len,
                })?;

        let tfdf_header = UslpTfdfHeader::parse(data_field)?;
        if tfdf_header.construction_rule != USLP_RULE_PACKETS_SPANNING_FRAMES {
            return Err(UslpFrameError::UnsupportedConstructionRule {
                rule: tfdf_header.construction_rule,
            });
        }
        let Some(fhp) = tfdf_header.first_header_pointer else {
            return Err(UslpFrameError::UnsupportedConstructionRule {
                rule: tfdf_header.construction_rule,
            });
        };

        let data_zone =
            data_field
                .get(tfdf_header.header_len()..)
                .ok_or(UslpFrameError::FrameTooShort {
                    actual: frame.len(),
                    minimum: min_len.saturating_add(tfdf_header.header_len()),
                })?;

        self.process_tfdz(fhp, data_zone, &mut on_packet)
    }

    /// Walks consecutive fixed- or variable-length USLP Transfer Frames in `stream`, using
    /// each frame header's declared [`UslpFrameHeader::total_frame_len`].
    ///
    /// Returns `(frames_processed, trailing_bytes)` where `trailing_bytes` is the count of
    /// incomplete bytes left at the end of `stream`.
    ///
    /// # Errors
    ///
    /// Returns a [`UslpFrameError`] if any complete frame (or frame header prefix with at
    /// least [`USLP_MIN_PRIMARY_HEADER_LEN`] bytes) is invalid.
    pub fn push_stream_with(
        &mut self,
        stream: &[u8],
        mut on_packet: impl FnMut(&[u8]),
    ) -> Result<(usize, usize), UslpFrameError> {
        let mut offset = 0usize;
        let mut frames_processed = 0usize;

        while offset < stream.len() {
            let Some(remaining) = stream.get(offset..) else {
                break;
            };
            if remaining.len() < USLP_MIN_PRIMARY_HEADER_LEN {
                break;
            }
            let header = match UslpFrameHeader::parse(remaining) {
                Ok(header) => header,
                Err(UslpFrameError::FrameTooShort { .. }) => break,
                Err(err) => return Err(err),
            };
            let frame_len = header.total_frame_len();
            if frame_len > remaining.len() {
                break;
            }
            let Some(frame) = remaining.get(..frame_len) else {
                break;
            };
            self.push_frame_with(frame, &mut on_packet)?;
            offset += frame_len;
            frames_processed += 1;
        }

        Ok((frames_processed, stream.len() - offset))
    }

    fn matches_filter(&self, header: &UslpFrameHeader) -> bool {
        if let Some(target_vc) = self.config.virtual_channel {
            if header.virtual_channel_id != target_vc {
                return false;
            }
        }
        if let Some(target_map) = self.config.map_id {
            if header.map_id != target_map {
                return false;
            }
        }
        true
    }

    fn process_tfdz(
        &mut self,
        fhp: u16,
        tfdz: &[u8],
        on_packet: &mut impl FnMut(&[u8]),
    ) -> Result<(), UslpFrameError> {
        match fhp {
            USLP_FHP_IDLE => Ok(()),
            USLP_FHP_NO_HEADER => {
                self.append_continuation(tfdz, on_packet);
                Ok(())
            }
            offset => {
                let fhp_offset = usize::from(offset);
                if fhp_offset >= tfdz.len() {
                    return Err(UslpFrameError::InvalidFirstHeaderPointer {
                        pointer: offset,
                        data_field_len: tfdz.len(),
                    });
                }

                let (prefix, rest) = tfdz.split_at(fhp_offset);
                self.finish_in_progress(prefix, on_packet);
                self.drain_packets_from_slice(rest, on_packet);
                Ok(())
            }
        }
    }

    /// Appends a continuation frame's entire TFDZ (`FHP == 0xFFFF`) to any in-progress Space
    /// Packet, emitting it if it completes cleanly at the end of this frame.
    fn append_continuation(&mut self, tfdz: &[u8], on_packet: &mut impl FnMut(&[u8])) {
        if !self.in_progress {
            return;
        }
        if self.buffer.len().saturating_add(tfdz.len()) > MAX_SPACE_PACKET_LEN {
            self.reset();
            return;
        }

        self.buffer.extend_from_slice(tfdz);

        if let Some(expected_len) = space_packet_declared_len(&self.buffer) {
            if self.buffer.len() == expected_len {
                emit_if_not_idle(&self.buffer, on_packet);
                self.reset();
            } else if self.buffer.len() > expected_len {
                self.reset();
            }
        }
    }

    /// Finishes any buffered partial Space Packet using `tfdz[..fhp]`, then clears the
    /// partial-packet buffer before parsing fresh packets at `fhp`.
    fn finish_in_progress(&mut self, prefix: &[u8], on_packet: &mut impl FnMut(&[u8])) {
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

    /// Walks back-to-back Space Packets starting at `rest` (`tfdz[fhp..]`), emitting every
    /// complete non-idle packet directly from `rest` and buffering any trailing partial packet.
    fn drain_packets_from_slice(&mut self, mut rest: &[u8], on_packet: &mut impl FnMut(&[u8])) {
        while !rest.is_empty() {
            let Some(declared_len) = space_packet_declared_len(rest) else {
                self.start_partial(rest);
                break;
            };

            if declared_len <= rest.len() {
                let (packet, tail) = rest.split_at(declared_len);
                emit_if_not_idle(packet, on_packet);
                rest = tail;
            } else {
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

/// Validates the trailing 2-byte FECF CRC-16-CCITT on `frame` using [`verify_fecf`].
fn check_fecf(frame: &[u8], minimum: usize) -> Result<(), UslpFrameError> {
    if verify_fecf(frame) {
        return Ok(());
    }
    let body_len = frame
        .len()
        .checked_sub(USLP_FECF_LEN)
        .ok_or(UslpFrameError::FrameTooShort {
            actual: frame.len(),
            minimum,
        })?;
    let (body, fecf_bytes) = frame.split_at(body_len);
    let &[hi, lo] = fecf_bytes else {
        return Err(UslpFrameError::FrameTooShort {
            actual: frame.len(),
            minimum,
        });
    };
    let expected = u16::from_be_bytes([hi, lo]);
    let computed = crc16_ccitt(body);
    Err(UslpFrameError::FecfMismatch { expected, computed })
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
fn emit_if_not_idle(packet: &[u8], on_packet: &mut impl FnMut(&[u8])) {
    if !is_idle_packet(packet) {
        on_packet(packet);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        USLP_FECF_LEN, USLP_FHP_IDLE, USLP_FHP_NO_HEADER, USLP_MIN_PRIMARY_HEADER_LEN,
        USLP_OCF_LEN, USLP_RULE_PACKETS_SPANNING_FRAMES, USLP_VERSION, UslpFrameConfig,
        UslpFrameError, UslpFrameHeader, UslpFrameReassembler, UslpTfdfHeader,
        parse_stream_frame_len,
    };
    use crate::tm_frame::{IDLE_PACKET_APID, crc16_ccitt};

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

    #[allow(clippy::struct_excessive_bools)]
    struct UslpFrameSpec<'a> {
        version: u8,
        scid: u16,
        source_or_dest_id: bool,
        vcid: u8,
        map_id: u8,
        truncated: bool,
        bypass_flag: bool,
        protocol_control_cmd_flag: bool,
        vcf_count_len: u8,
        vcf_count: u64,
        insert_zone: &'a [u8],
        construction_rule: u8,
        protocol_id: u8,
        fhp: Option<u16>,
        tfdz: &'a [u8],
        ocf: Option<[u8; USLP_OCF_LEN]>,
        append_fecf: bool,
    }

    impl<'a> UslpFrameSpec<'a> {
        fn simple(vcid: u8, map_id: u8, fhp: u16, tfdz: &'a [u8]) -> Self {
            Self {
                version: USLP_VERSION,
                scid: 0x1234,
                source_or_dest_id: false,
                vcid,
                map_id,
                truncated: false,
                bypass_flag: false,
                protocol_control_cmd_flag: false,
                vcf_count_len: 0,
                vcf_count: 0,
                insert_zone: &[],
                construction_rule: USLP_RULE_PACKETS_SPANNING_FRAMES,
                protocol_id: 0,
                fhp: Some(fhp),
                tfdz,
                ocf: None,
                append_fecf: false,
            }
        }

        fn build(&self) -> Vec<u8> {
            let mut frame = Vec::new();
            let word0 = (u32::from(self.version & 0x0F) << 28)
                | (u32::from(self.scid) << 12)
                | (u32::from(self.source_or_dest_id) << 11)
                | (u32::from(self.vcid & 0x3F) << 5)
                | (u32::from(self.map_id & 0x0F) << 1)
                | u32::from(self.truncated);
            frame.extend_from_slice(&word0.to_be_bytes());
            if self.truncated {
                return frame;
            }

            // Placeholder for Frame Length (bytes 4..6).
            frame.extend_from_slice(&[0, 0]);

            let flags = (u8::from(self.bypass_flag) << 7)
                | (u8::from(self.protocol_control_cmd_flag) << 6)
                | (u8::from(self.ocf.is_some()) << 3)
                | (self.vcf_count_len & 0x07);
            frame.push(flags);

            let vcf_bytes = self.vcf_count.to_be_bytes();
            let vcf_start = vcf_bytes.len() - usize::from(self.vcf_count_len);
            frame.extend_from_slice(&vcf_bytes[vcf_start..]);

            frame.extend_from_slice(self.insert_zone);

            let tfdf_ctrl = ((self.construction_rule & 0x07) << 5) | (self.protocol_id & 0x1F);
            frame.push(tfdf_ctrl);
            if self.construction_rule == USLP_RULE_PACKETS_SPANNING_FRAMES {
                frame.extend_from_slice(&self.fhp.unwrap_or(0).to_be_bytes());
            }

            frame.extend_from_slice(self.tfdz);

            if let Some(ocf) = self.ocf {
                frame.extend_from_slice(&ocf);
            }

            let total_len = frame.len() + if self.append_fecf { USLP_FECF_LEN } else { 0 };
            let len_field = (total_len - 1) as u16;
            let [len_hi, len_lo] = len_field.to_be_bytes();
            frame[4] = len_hi;
            frame[5] = len_lo;

            if self.append_fecf {
                let crc = crc16_ccitt(&frame);
                frame.extend_from_slice(&crc.to_be_bytes());
            }

            frame
        }
    }

    #[test]
    fn round_trips_primary_header_with_varied_vcf_count_lengths() {
        for &(vcf_count_len, vcf_count) in &[
            (0u8, 0u64),
            (1, 0xAB),
            (3, 0x12_3456),
            (7, 0x0011_2233_4455_6677),
        ] {
            let frame = UslpFrameSpec {
                version: USLP_VERSION,
                scid: 0xBEEF,
                source_or_dest_id: true,
                vcid: 57,
                map_id: 13,
                truncated: false,
                bypass_flag: true,
                protocol_control_cmd_flag: true,
                vcf_count_len,
                vcf_count,
                insert_zone: &[],
                construction_rule: USLP_RULE_PACKETS_SPANNING_FRAMES,
                protocol_id: 0b00101,
                fhp: Some(0x0000),
                tfdz: &[0x11, 0x22],
                ocf: Some([0x01, 0x02, 0x03, 0x04]),
                append_fecf: true,
            }
            .build();

            let header = UslpFrameHeader::parse(&frame).expect("valid USLP primary header");
            assert_eq!(header.version, USLP_VERSION);
            assert_eq!(header.spacecraft_id, 0xBEEF);
            assert!(header.source_or_dest_id);
            assert_eq!(header.virtual_channel_id, 57);
            assert_eq!(header.map_id, 13);
            assert!(!header.end_of_frame_primary_header);
            assert!(header.bypass_flag);
            assert!(header.protocol_control_cmd_flag);
            assert!(header.ocf_flag);
            assert_eq!(header.vcf_count_len, vcf_count_len);
            assert_eq!(header.vcf_count, vcf_count);
            assert_eq!(
                header.header_len(),
                USLP_MIN_PRIMARY_HEADER_LEN + usize::from(vcf_count_len)
            );
            assert_eq!(header.total_frame_len(), frame.len());
            assert_eq!(parse_stream_frame_len(&frame[..7]).unwrap(), frame.len());

            let tfdf = UslpTfdfHeader::parse(&frame[header.header_len()..]).expect("valid TFDF");
            assert_eq!(tfdf.construction_rule, 0b000);
            assert_eq!(tfdf.uslp_protocol_id, 0b00101);
            assert_eq!(tfdf.first_header_pointer, Some(0x0000));
            assert_eq!(tfdf.header_len(), 3);
        }
    }

    #[test]
    fn parses_non_spanning_tfdf_header_as_one_byte() {
        let tfdf = UslpTfdfHeader::parse(&[(0b011 << 5) | 0b10101, 0xAA, 0xBB])
            .expect("valid non-spanning TFDF header");
        assert_eq!(tfdf.construction_rule, 0b011);
        assert_eq!(tfdf.uslp_protocol_id, 0b10101);
        assert_eq!(tfdf.first_header_pointer, None);
        assert_eq!(tfdf.header_len(), 1);
    }

    #[test]
    fn rejects_invalid_version_truncated_and_short_headers() {
        assert_eq!(
            UslpFrameHeader::parse(&[0u8; 3]),
            Err(UslpFrameError::FrameTooShort {
                actual: 3,
                minimum: USLP_MIN_PRIMARY_HEADER_LEN,
            })
        );

        let bad_version = UslpFrameSpec {
            version: 0b0101,
            ..UslpFrameSpec::simple(0, 0, 0, &[0u8; 4])
        }
        .build();
        assert_eq!(
            UslpFrameHeader::parse(&bad_version),
            Err(UslpFrameError::UnsupportedVersion { version: 5 })
        );

        let truncated = UslpFrameSpec {
            truncated: true,
            ..UslpFrameSpec::simple(0, 0, 0, &[])
        }
        .build();
        assert_eq!(truncated.len(), 4);
        assert_eq!(
            UslpFrameHeader::parse(&truncated),
            Err(UslpFrameError::TruncatedFrameUnsupported)
        );
        assert_eq!(
            parse_stream_frame_len(&truncated),
            Err(UslpFrameError::TruncatedFrameUnsupported)
        );

        let short_vcf = UslpFrameSpec {
            vcf_count_len: 3,
            vcf_count: 0x010203,
            ..UslpFrameSpec::simple(0, 0, 0, &[0u8; 2])
        }
        .build();
        assert_eq!(
            UslpFrameHeader::parse(&short_vcf[..9]),
            Err(UslpFrameError::FrameTooShort {
                actual: 9,
                minimum: 10,
            })
        );
    }

    #[test]
    fn reassembles_fragmented_space_packet_with_insert_zone_ocf_fecf_and_vcf_count() {
        let payload: Vec<u8> = (0u8..18).collect();
        let pkt1 = make_space_packet(42, 7, &payload); // 24 bytes
        let pkt2 = make_space_packet(43, 8, &[0xDE, 0xAD]); // 8 bytes

        let mut tfdz2 = Vec::with_capacity(16);
        tfdz2.extend_from_slice(&pkt1[16..24]);
        tfdz2.extend_from_slice(&pkt2);

        let insert_zone = [0xAA, 0xBB, 0xCC];
        let ocf = [0x01, 0x02, 0x03, 0x04];

        let frame1 = UslpFrameSpec {
            vcf_count_len: 2,
            vcf_count: 0x1234,
            insert_zone: &insert_zone,
            ocf: Some(ocf),
            append_fecf: true,
            ..UslpFrameSpec::simple(20, 5, 0, &pkt1[0..16])
        }
        .build();
        let frame2 = UslpFrameSpec {
            vcf_count_len: 2,
            vcf_count: 0x1235,
            insert_zone: &insert_zone,
            ocf: Some(ocf),
            append_fecf: true,
            ..UslpFrameSpec::simple(20, 5, 8, &tfdz2)
        }
        .build();

        let mut reassembler = UslpFrameReassembler::new(UslpFrameConfig {
            insert_zone_length: insert_zone.len(),
            has_fecf: true,
            virtual_channel: Some(20),
            map_id: Some(5),
        })
        .expect("valid config");

        let mut emitted = Vec::new();
        reassembler
            .push_frame_with(&frame1, |pkt| emitted.push(pkt.to_vec()))
            .expect("frame 1");
        assert_eq!(emitted.len(), 0);
        assert!(reassembler.has_partial_packet());

        reassembler
            .push_frame_with(&frame2, |pkt| emitted.push(pkt.to_vec()))
            .expect("frame 2");
        assert!(!reassembler.has_partial_packet());
        assert_eq!(emitted, vec![pkt1, pkt2]);
    }

    #[test]
    fn push_stream_with_handles_variable_length_frames_and_trailing_bytes() {
        let pkt1 = make_space_packet(10, 1, &[0x11, 0x22, 0x33]); // 9 bytes
        let pkt2 = make_space_packet(11, 2, &[0xAA; 20]); // 26 bytes
        let pkt3 = make_space_packet(12, 3, &[0x55, 0x66]); // 8 bytes

        let f1 = UslpFrameSpec {
            vcf_count_len: 1,
            vcf_count: 1,
            append_fecf: true,
            ..UslpFrameSpec::simple(3, 1, 0, &pkt1)
        }
        .build();
        let f2 = UslpFrameSpec {
            vcf_count_len: 3,
            vcf_count: 2,
            ocf: Some([1, 2, 3, 4]),
            append_fecf: true,
            ..UslpFrameSpec::simple(3, 1, 0, &pkt2)
        }
        .build();
        let f3 = UslpFrameSpec {
            vcf_count_len: 0,
            vcf_count: 0,
            append_fecf: true,
            ..UslpFrameSpec::simple(3, 1, 0, &pkt3)
        }
        .build();

        assert_ne!(f1.len(), f2.len());
        assert_ne!(f2.len(), f3.len());

        let mut stream = Vec::new();
        stream.extend_from_slice(&f1);
        stream.extend_from_slice(&f2);
        stream.extend_from_slice(&f3);
        // Append incomplete trailing frame (first 5 bytes of f1).
        stream.extend_from_slice(&f1[..5]);

        let mut reassembler = UslpFrameReassembler::new(UslpFrameConfig {
            insert_zone_length: 0,
            has_fecf: true,
            virtual_channel: Some(3),
            map_id: Some(1),
        })
        .expect("valid config");

        let mut emitted = Vec::new();
        let (frames, trailing) = reassembler
            .push_stream_with(&stream, |pkt| emitted.push(pkt.to_vec()))
            .expect("variable-length stream");
        assert_eq!(frames, 3);
        assert_eq!(trailing, 5);
        assert_eq!(emitted, vec![pkt1.clone(), pkt2, pkt3]);

        // Verify incomplete trailing frame longer than 7 bytes also reports trailing bytes.
        let mut partial_stream = f1.clone();
        partial_stream.extend_from_slice(&f2[..9]);
        let mut emitted2 = Vec::new();
        let (frames2, trailing2) = reassembler
            .push_stream_with(&partial_stream, |pkt| emitted2.push(pkt.to_vec()))
            .expect("partial vcf trailing stream");
        assert_eq!(frames2, 1);
        assert_eq!(trailing2, 9);
        assert_eq!(emitted2, vec![pkt1]);
    }

    #[test]
    fn filters_vcid_and_map_id_and_skips_idle_and_handles_continuation() {
        let pkt = make_space_packet(77, 1, &[0x44; 34]); // 40 bytes
        let idle = make_space_packet(IDLE_PACKET_APID, 0, &[0xEE; 4]); // 10 bytes
        let pkt_after_idle = make_space_packet(78, 2, &[0x99, 0x88]); // 8 bytes

        let f_part1 = UslpFrameSpec::simple(12, 4, 0, &pkt[0..20]).build();
        let f_wrong_vc = UslpFrameSpec::simple(13, 4, 0, &pkt_after_idle).build();
        let f_wrong_map = UslpFrameSpec::simple(12, 5, 0, &pkt_after_idle).build();
        let f_idle = UslpFrameSpec::simple(12, 4, USLP_FHP_IDLE, &[0x55; 16]).build();
        let f_cont = UslpFrameSpec::simple(12, 4, USLP_FHP_NO_HEADER, &pkt[20..40]).build();

        let mut tfdz_idle = Vec::new();
        tfdz_idle.extend_from_slice(&idle);
        tfdz_idle.extend_from_slice(&pkt_after_idle);
        let f_mixed = UslpFrameSpec::simple(12, 4, 0, &tfdz_idle).build();

        let mut reassembler = UslpFrameReassembler::new(UslpFrameConfig {
            insert_zone_length: 0,
            has_fecf: false,
            virtual_channel: Some(12),
            map_id: Some(4),
        })
        .expect("valid config");

        let mut emitted = Vec::new();
        for frame in [f_part1, f_wrong_vc, f_wrong_map, f_idle, f_cont, f_mixed] {
            reassembler
                .push_frame_with(&frame, |p| emitted.push(p.to_vec()))
                .expect("frame processed");
        }
        assert_eq!(emitted, vec![pkt, pkt_after_idle]);
        assert!(!reassembler.has_partial_packet());
    }

    #[test]
    fn rejects_invalid_config_fecf_length_rule_and_fhp() {
        assert_eq!(
            UslpFrameReassembler::new(UslpFrameConfig {
                insert_zone_length: 0,
                has_fecf: false,
                virtual_channel: Some(64),
                map_id: None,
            })
            .unwrap_err(),
            UslpFrameError::InvalidVirtualChannel { vcid: 64 }
        );
        assert_eq!(
            UslpFrameReassembler::new(UslpFrameConfig {
                insert_zone_length: 0,
                has_fecf: false,
                virtual_channel: None,
                map_id: Some(16),
            })
            .unwrap_err(),
            UslpFrameError::InvalidMapId { map_id: 16 }
        );

        let pkt = make_space_packet(1, 0, &[0xAA; 4]);
        let mut fecf_frame = UslpFrameSpec {
            append_fecf: true,
            ..UslpFrameSpec::simple(0, 0, 0, &pkt)
        }
        .build();
        let mut fecf_reassembler = UslpFrameReassembler::new(UslpFrameConfig {
            insert_zone_length: 0,
            has_fecf: true,
            virtual_channel: None,
            map_id: None,
        })
        .expect("valid config");

        assert!(matches!(
            fecf_reassembler.push_frame_with(&fecf_frame[..fecf_frame.len() - 1], |_| {}),
            Err(UslpFrameError::LengthMismatch { .. })
        ));

        fecf_frame[8] ^= 0x01;
        assert!(matches!(
            fecf_reassembler.push_frame_with(&fecf_frame, |_| {}),
            Err(UslpFrameError::FecfMismatch { .. })
        ));

        let mut plain_reassembler = UslpFrameReassembler::new(UslpFrameConfig {
            insert_zone_length: 0,
            has_fecf: false,
            virtual_channel: None,
            map_id: None,
        })
        .expect("valid config");

        let bad_rule = UslpFrameSpec {
            construction_rule: 0b111,
            fhp: None,
            ..UslpFrameSpec::simple(0, 0, 0, &pkt)
        }
        .build();
        assert_eq!(
            plain_reassembler.push_frame_with(&bad_rule, |_| {}),
            Err(UslpFrameError::UnsupportedConstructionRule { rule: 0b111 })
        );

        let bad_fhp = UslpFrameSpec::simple(0, 0, 99, &pkt).build();
        assert_eq!(
            plain_reassembler.push_frame_with(&bad_fhp, |_| {}),
            Err(UslpFrameError::InvalidFirstHeaderPointer {
                pointer: 99,
                data_field_len: pkt.len(),
            })
        );
    }

    proptest::proptest! {
        #[test]
        fn header_and_tfdf_parse_never_panic(
            data in proptest::collection::vec(proptest::num::u8::ANY, 0..=256),
        ) {
            let _ = UslpFrameHeader::parse(&data);
            let _ = UslpTfdfHeader::parse(&data);
            let _ = parse_stream_frame_len(&data);
        }

        #[test]
        fn reassembler_never_panics_on_arbitrary_bytes_or_streams(
            data in proptest::collection::vec(proptest::num::u8::ANY, 0..=256),
            insert_zone_length in 0usize..=16,
            has_fecf in proptest::bool::ANY,
            virtual_channel in proptest::option::of(0u8..=63),
            map_id in proptest::option::of(0u8..=15),
        ) {
            let mut reassembler = UslpFrameReassembler::new(UslpFrameConfig {
                insert_zone_length,
                has_fecf,
                virtual_channel,
                map_id,
            }).expect("valid config");
            let _ = reassembler.push_frame_with(&data, |_pkt| {});
            let _ = reassembler.push_stream_with(&data, |_pkt| {});
        }
    }
}
