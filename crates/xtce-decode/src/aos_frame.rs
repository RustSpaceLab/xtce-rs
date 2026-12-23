//! CCSDS 732.0-B-4 AOS Space Data Link Protocol Transfer Frame parsing and Space Packet reassembly.
//!
//! An Advanced Orbiting Systems (AOS) Transfer Frame carries octet-aligned CCSDS Space Packets
//! (CCSDS 133.0-B-2) inside fixed-length frames on a physical channel using the `M_PDU` service:
//!
//! ```text
//! +----------------+-------------+-------------+-------------+-----------+-----------+
//! | Primary Header | Insert Zone | M_PDU Hdr   | Packet Zone |    OCF    |   FECF    |
//! |    (6 bytes)   |  (optional) |  (2 bytes)  |  (variable) | (4 bytes) | (2 bytes) |
//! +----------------+-------------+-------------+-------------+-----------+-----------+
//! ```
//!
//! Space Packets may be packed back-to-back within a single frame or fragmented
//! across multiple consecutive frames on the same Virtual Channel. The 11-bit
//! First Header Pointer (FHP) in the 2-byte `M_PDU` Header locates the first Space Packet
//! header starting inside the Packet Zone, or signals an Only Idle Data (`0x07FE`)
//! or continuation (`0x07FF`) frame.
//!
//! [`AosFrameReassembler`] reassembles fragmented Space Packets in a bounded internal
//! buffer (at most [`MAX_SPACE_PACKET_LEN`] bytes) and emits complete packets with
//! zero intermediate allocations on the hot path via [`AosFrameReassembler::push_frame_with`].

use crate::ccsds::PRIMARY_HEADER_BYTES;
use crate::tm_frame::{
    FHP_NO_HEADER, FHP_ONLY_IDLE_DATA, IDLE_PACKET_APID, MAX_SPACE_PACKET_LEN, TM_FECF_LEN,
    TM_OCF_LEN, crc16_ccitt, verify_fecf,
};

/// Length of the mandatory CCSDS 732.0-B-4 AOS Transfer Frame Primary Header in bytes.
pub const AOS_PRIMARY_HEADER_LEN: usize = 6;

/// Length of the `M_PDU` Header preceding the Packet Zone in bytes.
pub const AOS_MPDU_HEADER_LEN: usize = 2;

/// Length of the optional Operational Control Field (OCF) in bytes.
pub const AOS_OCF_LEN: usize = TM_OCF_LEN;

/// Length of the optional Frame Error Control Field (FECF, CRC-16-CCITT) in bytes.
pub const AOS_FECF_LEN: usize = TM_FECF_LEN;

/// Maximum valid 6-bit Virtual Channel ID for CCSDS 732.0-B-4 AOS Transfer Frames.
pub const AOS_MAX_VCID: u8 = 63;

/// Errors returned while parsing or reassembling CCSDS 732.0-B-4 AOS Transfer Frames.
#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
pub enum AosFrameError {
    /// Input slice is shorter than the required minimum length.
    #[error("AOS transfer frame too short: got {actual} byte(s), need at least {minimum}")]
    FrameTooShort {
        /// Actual byte length provided.
        actual: usize,
        /// Minimum required byte length.
        minimum: usize,
    },

    /// Input slice length does not match [`AosFrameConfig::frame_length`].
    #[error("AOS transfer frame length mismatch: expected {expected} byte(s), got {actual}")]
    FrameLengthMismatch {
        /// Configured fixed transfer frame length.
        expected: usize,
        /// Actual byte length provided.
        actual: usize,
    },

    /// Transfer Frame Version Number is not `1` (`0b01`, CCSDS 732.0-B-4 §4.1.2.2).
    #[error("unsupported AOS transfer frame version {version} (expected 1)")]
    UnsupportedVersion {
        /// Parsed 2-bit version number.
        version: u8,
    },

    /// Trailing 2-byte FECF CRC-16-CCITT did not match the computed value.
    #[error(
        "AOS transfer frame FECF CRC-16-CCITT mismatch: frame carries 0x{expected:04X}, computed 0x{computed:04X}"
    )]
    FecfMismatch {
        /// 16-bit FECF value carried in the final two bytes of the frame.
        expected: u16,
        /// 16-bit CRC-16-CCITT computed over the frame bytes preceding the FECF.
        computed: u16,
    },

    /// First Header Pointer points past the end of the `M_PDU` Packet Zone.
    #[error(
        "AOS transfer frame First Header Pointer {pointer} exceeds packet zone length {data_field_len}"
    )]
    InvalidFirstHeaderPointer {
        /// Parsed 11-bit First Header Pointer.
        pointer: u16,
        /// Byte length of the `M_PDU` Packet Zone.
        data_field_len: usize,
    },

    /// Configured Virtual Channel ID is outside the 6-bit range `0..=63`.
    #[error("invalid AOS virtual channel ID {vcid} (must be 0..=63)")]
    InvalidVirtualChannel {
        /// Out-of-range virtual channel ID.
        vcid: u8,
    },
}

/// Decoded 6-byte CCSDS 732.0-B-4 AOS Transfer Frame Primary Header (plus optional `M_PDU` FHP).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AosFrameHeader {
    /// Transfer Frame Version Number (bits 0..2; must be `1` for AOS Transfer Frame).
    pub version: u8,
    /// Spacecraft Identifier (bits 2..10; 8-bit identifier `0..=255`).
    pub spacecraft_id: u8,
    /// Virtual Channel Identifier (bits 10..16; 6-bit identifier `0..=63`).
    pub virtual_channel_id: u8,
    /// Virtual Channel Frame Count (bytes 2..5; 24-bit counter `0..=16_777_215`).
    pub virtual_channel_frame_count: u32,
    /// Replay Flag (byte 5, bit 7).
    pub replay_flag: bool,
    /// Virtual Channel Frame Count Cycle Use Flag (byte 5, bit 6).
    pub vc_frame_count_cycle_use_flag: bool,
    /// Reserved Spare (byte 5, bits 4..6).
    pub reserved_spare: u8,
    /// Virtual Channel Frame Count Cycle (byte 5, bits 0..4).
    pub vc_frame_count_cycle: u8,
    /// 11-bit `M_PDU` First Header Pointer when parsed by [`AosFrameReassembler`].
    pub first_header_pointer: Option<u16>,
}

impl AosFrameHeader {
    /// Parses the 6-byte CCSDS 732.0-B-4 AOS Transfer Frame Primary Header.
    ///
    /// [`Self::first_header_pointer`] is left as `None` because locating the 2-byte `M_PDU` Header
    /// requires the configured Insert Zone length.
    ///
    /// # Errors
    ///
    /// Returns [`AosFrameError::FrameTooShort`] if `frame` has fewer than 6 bytes, or
    /// [`AosFrameError::UnsupportedVersion`] if the 2-bit version field is not `1`.
    pub fn parse(frame: &[u8]) -> Result<Self, AosFrameError> {
        let &[b0, b1, fc0, fc1, fc2, sig, ..] = frame else {
            return Err(AosFrameError::FrameTooShort {
                actual: frame.len(),
                minimum: AOS_PRIMARY_HEADER_LEN,
            });
        };

        let word0 = u16::from_be_bytes([b0, b1]);
        let version = (word0 >> 14) as u8;
        if version != 1 {
            return Err(AosFrameError::UnsupportedVersion { version });
        }

        let spacecraft_id = ((word0 >> 6) & 0x00FF) as u8;
        let virtual_channel_id = (word0 & 0x003F) as u8;
        let virtual_channel_frame_count = u32::from_be_bytes([0, fc0, fc1, fc2]);

        let replay_flag = (sig & 0x80) != 0;
        let vc_frame_count_cycle_use_flag = (sig & 0x40) != 0;
        let reserved_spare = (sig >> 4) & 0x03;
        let vc_frame_count_cycle = sig & 0x0F;

        Ok(Self {
            version,
            spacecraft_id,
            virtual_channel_id,
            virtual_channel_frame_count,
            replay_flag,
            vc_frame_count_cycle_use_flag,
            reserved_spare,
            vc_frame_count_cycle,
            first_header_pointer: None,
        })
    }

    /// Returns `true` when [`Self::first_header_pointer`] is `Some(0x07FE)` (Only Idle Data).
    #[must_use]
    pub const fn is_only_idle_data(&self) -> bool {
        matches!(self.first_header_pointer, Some(FHP_ONLY_IDLE_DATA))
    }

    /// Returns `true` when [`Self::first_header_pointer`] is `Some(0x07FF)` (continuation frame).
    #[must_use]
    pub const fn has_no_packet_start(&self) -> bool {
        matches!(self.first_header_pointer, Some(FHP_NO_HEADER))
    }
}

/// Configuration for [`AosFrameReassembler`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AosFrameConfig {
    /// Fixed total length of each AOS Transfer Frame in bytes (including primary header,
    /// optional Insert Zone, 2-byte `M_PDU` header, packet zone, optional OCF, and optional FECF).
    pub frame_length: usize,
    /// Fixed byte length of the optional Insert Zone immediately after the Primary Header (`0` if absent).
    pub insert_zone_length: usize,
    /// Whether each frame includes a 4-byte Operational Control Field (OCF) before the FECF.
    pub has_ocf: bool,
    /// Whether each frame ends with a 2-byte CRC-16-CCITT Frame Error Control Field (FECF).
    pub has_fecf: bool,
    /// Optional Virtual Channel ID filter (`0..=63`). When `Some(vc)`, frames on other
    /// virtual channels are ignored without disturbing the in-progress packet buffer.
    pub virtual_channel: Option<u8>,
}

/// Reassembles CCSDS 133.0-B-2 Space Packets from fixed-length CCSDS 732.0-B-4 AOS Transfer Frames.
///
/// The internal partial-packet buffer is strictly bounded to [`MAX_SPACE_PACKET_LEN`]
/// (65,542 bytes). Complete Space Packets contained wholly within a single AOS Transfer
/// Frame are passed directly as slices into the input frame with zero copies and zero
/// heap allocations.
#[derive(Debug)]
pub struct AosFrameReassembler {
    config: AosFrameConfig,
    buffer: Vec<u8>,
    in_progress: bool,
}

impl AosFrameReassembler {
    /// Creates a new reassembler with the given [`AosFrameConfig`].
    #[must_use]
    pub const fn new(config: AosFrameConfig) -> Self {
        Self {
            config,
            buffer: Vec::new(),
            in_progress: false,
        }
    }

    /// Returns the configuration this reassembler was created with.
    #[must_use]
    pub const fn config(&self) -> AosFrameConfig {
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

    /// Processes one fixed-length AOS Transfer Frame and invokes `on_packet` for each
    /// complete non-idle CCSDS Space Packet extracted from its `M_PDU` Packet Zone.
    ///
    /// Complete Space Packets that lie wholly within `frame` are borrowed straight from
    /// `frame` without allocating. Packets split across frames are reassembled in the
    /// reusable internal buffer. CCSDS Idle Packets (APID `0x07FF`) are skipped cleanly
    /// while preserving byte synchronization.
    ///
    /// # Errors
    ///
    /// Returns an [`AosFrameError`] if `config.virtual_channel` exceeds `63`, if `frame` does not
    /// match [`AosFrameConfig::frame_length`] or is too short for the configured headers/trailers,
    /// if FECF CRC-16-CCITT verification fails when enabled, if the version number is not `1`, or
    /// if the `M_PDU` First Header Pointer exceeds the Packet Zone length.
    pub fn push_frame_with<F: FnMut(&[u8])>(
        &mut self,
        frame: &[u8],
        mut on_packet: F,
    ) -> Result<AosFrameHeader, AosFrameError> {
        if let Some(vcid) = self.config.virtual_channel {
            if vcid > AOS_MAX_VCID {
                return Err(AosFrameError::InvalidVirtualChannel { vcid });
            }
        }

        if frame.len() != self.config.frame_length {
            return Err(AosFrameError::FrameLengthMismatch {
                expected: self.config.frame_length,
                actual: frame.len(),
            });
        }

        let trailer_len = (if self.config.has_ocf { AOS_OCF_LEN } else { 0 })
            + (if self.config.has_fecf {
                AOS_FECF_LEN
            } else {
                0
            });
        let min_len = AOS_PRIMARY_HEADER_LEN
            .saturating_add(self.config.insert_zone_length)
            .saturating_add(AOS_MPDU_HEADER_LEN)
            .saturating_add(trailer_len);
        if frame.len() < min_len {
            return Err(AosFrameError::FrameTooShort {
                actual: frame.len(),
                minimum: min_len,
            });
        }

        if self.config.has_fecf {
            check_fecf(frame)?;
        }

        let mut header = AosFrameHeader::parse(frame)?;

        if let Some(target_vc) = self.config.virtual_channel {
            if header.virtual_channel_id != target_vc {
                return Ok(header);
            }
        }

        let mpdu_start = AOS_PRIMARY_HEADER_LEN + self.config.insert_zone_length;
        let data_start = mpdu_start + AOS_MPDU_HEADER_LEN;
        let data_end = frame.len() - trailer_len;

        let Some(mpdu_bytes) = frame.get(mpdu_start..data_start) else {
            return Err(AosFrameError::FrameTooShort {
                actual: frame.len(),
                minimum: min_len,
            });
        };
        let &[mpdu_hi, mpdu_lo] = mpdu_bytes else {
            return Err(AosFrameError::FrameTooShort {
                actual: frame.len(),
                minimum: min_len,
            });
        };
        let fhp = u16::from_be_bytes([mpdu_hi, mpdu_lo]) & 0x07FF;
        header.first_header_pointer = Some(fhp);

        let Some(packet_zone) = frame.get(data_start..data_end) else {
            return Err(AosFrameError::FrameTooShort {
                actual: frame.len(),
                minimum: min_len,
            });
        };

        match fhp {
            FHP_ONLY_IDLE_DATA => {
                // Only Idle Data (OID) frame: ignore the packet zone completely.
                Ok(header)
            }
            FHP_NO_HEADER => {
                // Continuation frame: no Space Packet begins in this packet zone.
                self.append_continuation(packet_zone, &mut on_packet);
                Ok(header)
            }
            offset => {
                let fhp_offset = usize::from(offset);
                if fhp_offset >= packet_zone.len() {
                    return Err(AosFrameError::InvalidFirstHeaderPointer {
                        pointer: offset,
                        data_field_len: packet_zone.len(),
                    });
                }

                let (prefix, rest) = packet_zone.split_at(fhp_offset);
                self.finish_in_progress(prefix, &mut on_packet);
                self.drain_packets_from_slice(rest, &mut on_packet);
                Ok(header)
            }
        }
    }

    /// Processes one fixed-length AOS Transfer Frame and appends each extracted Space Packet
    /// as an owned `Vec<u8>` to `out_packets`.
    ///
    /// For zero-allocation packet processing on the hot path, prefer [`Self::push_frame_with`].
    ///
    /// # Errors
    ///
    /// Returns the same [`AosFrameError`] variants as [`Self::push_frame_with`].
    pub fn push_frame(
        &mut self,
        frame: &[u8],
        out_packets: &mut Vec<Vec<u8>>,
    ) -> Result<AosFrameHeader, AosFrameError> {
        self.push_frame_with(frame, |packet| out_packets.push(packet.to_vec()))
    }

    /// Appends a continuation frame's entire packet zone (`FHP == 0x07FF`) to any in-progress
    /// Space Packet, emitting it if it completes cleanly at the end of this frame.
    fn append_continuation<F: FnMut(&[u8])>(&mut self, packet_zone: &[u8], on_packet: &mut F) {
        if !self.in_progress {
            return;
        }
        if self.buffer.len().saturating_add(packet_zone.len()) > MAX_SPACE_PACKET_LEN {
            self.reset();
            return;
        }

        self.buffer.extend_from_slice(packet_zone);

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

    /// Finishes any buffered partial Space Packet using `packet_zone[..fhp]`, then clears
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

    /// Walks back-to-back Space Packets starting at `rest` (`packet_zone[fhp..]`), emitting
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
                // Space Packet spans into the next AOS Transfer Frame.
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
fn check_fecf(frame: &[u8]) -> Result<(), AosFrameError> {
    if verify_fecf(frame) {
        return Ok(());
    }
    let body_len = frame
        .len()
        .checked_sub(AOS_FECF_LEN)
        .ok_or(AosFrameError::FrameTooShort {
            actual: frame.len(),
            minimum: AOS_PRIMARY_HEADER_LEN + AOS_MPDU_HEADER_LEN + AOS_FECF_LEN,
        })?;
    let (body, fecf_bytes) = frame.split_at(body_len);
    let &[hi, lo] = fecf_bytes else {
        return Err(AosFrameError::FrameTooShort {
            actual: frame.len(),
            minimum: AOS_PRIMARY_HEADER_LEN + AOS_MPDU_HEADER_LEN + AOS_FECF_LEN,
        });
    };
    let expected = u16::from_be_bytes([hi, lo]);
    let computed = crc16_ccitt(body);
    Err(AosFrameError::FecfMismatch { expected, computed })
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
        AOS_FECF_LEN, AOS_MPDU_HEADER_LEN, AOS_OCF_LEN, AOS_PRIMARY_HEADER_LEN, AosFrameConfig,
        AosFrameError, AosFrameHeader, AosFrameReassembler,
    };
    use crate::tm_frame::{FHP_NO_HEADER, FHP_ONLY_IDLE_DATA, IDLE_PACKET_APID, crc16_ccitt};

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

    struct AosFrameSpec<'a> {
        version: u8,
        scid: u8,
        vcid: u8,
        vc_fc: u32,
        replay_flag: bool,
        vc_fc_cycle_use: bool,
        reserved_spare: u8,
        vc_fc_cycle: u8,
        insert_zone: &'a [u8],
        mpdu_spare: u8,
        fhp: u16,
        packet_zone: &'a [u8],
        ocf: Option<[u8; AOS_OCF_LEN]>,
        append_fecf: bool,
    }

    impl<'a> AosFrameSpec<'a> {
        fn simple(vcid: u8, vc_fc: u32, fhp: u16, packet_zone: &'a [u8]) -> Self {
            Self {
                version: 1,
                scid: 0x42,
                vcid,
                vc_fc,
                replay_flag: false,
                vc_fc_cycle_use: false,
                reserved_spare: 0,
                vc_fc_cycle: 0,
                insert_zone: &[],
                mpdu_spare: 0,
                fhp,
                packet_zone,
                ocf: None,
                append_fecf: false,
            }
        }

        fn build(&self) -> Vec<u8> {
            let mut frame = Vec::new();
            let word0 = (u16::from(self.version & 0x03) << 14)
                | (u16::from(self.scid) << 6)
                | u16::from(self.vcid & 0x3F);
            frame.extend_from_slice(&word0.to_be_bytes());

            let fc_bytes = self.vc_fc.to_be_bytes();
            frame.extend_from_slice(&fc_bytes[1..4]);

            let sig = (u8::from(self.replay_flag) << 7)
                | (u8::from(self.vc_fc_cycle_use) << 6)
                | ((self.reserved_spare & 0x03) << 4)
                | (self.vc_fc_cycle & 0x0F);
            frame.push(sig);

            frame.extend_from_slice(self.insert_zone);

            let mpdu_word = (u16::from(self.mpdu_spare & 0x1F) << 11) | (self.fhp & 0x07FF);
            frame.extend_from_slice(&mpdu_word.to_be_bytes());

            frame.extend_from_slice(self.packet_zone);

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
        let frame = AosFrameSpec {
            version: 1,
            scid: 0xAB,
            vcid: 45,
            vc_fc: 0x0012_3456,
            replay_flag: true,
            vc_fc_cycle_use: true,
            reserved_spare: 0b10,
            vc_fc_cycle: 0x0C,
            insert_zone: &[0xDE, 0xAD],
            mpdu_spare: 0b10101,
            fhp: 0x0345,
            packet_zone: &[0x11, 0x22],
            ocf: Some([0x01, 0x02, 0x03, 0x04]),
            append_fecf: true,
        }
        .build();

        let header = AosFrameHeader::parse(&frame).expect("valid AOS primary header");
        assert_eq!(header.version, 1);
        assert_eq!(header.spacecraft_id, 0xAB);
        assert_eq!(header.virtual_channel_id, 45);
        assert_eq!(header.virtual_channel_frame_count, 0x0012_3456);
        assert!(header.replay_flag);
        assert!(header.vc_frame_count_cycle_use_flag);
        assert_eq!(header.reserved_spare, 0b10);
        assert_eq!(header.vc_frame_count_cycle, 0x0C);
        assert_eq!(header.first_header_pointer, None);
    }

    #[test]
    fn rejects_short_and_wrong_version_frames() {
        assert_eq!(
            AosFrameHeader::parse(&[0u8; 5]),
            Err(AosFrameError::FrameTooShort {
                actual: 5,
                minimum: AOS_PRIMARY_HEADER_LEN,
            })
        );

        let tm_version = AosFrameSpec {
            version: 0,
            ..AosFrameSpec::simple(0, 0, 0, &[0u8; 4])
        }
        .build();
        assert_eq!(
            AosFrameHeader::parse(&tm_version),
            Err(AosFrameError::UnsupportedVersion { version: 0 })
        );

        let bad_version = AosFrameSpec {
            version: 2,
            ..AosFrameSpec::simple(0, 0, 0, &[0u8; 4])
        }
        .build();
        assert_eq!(
            AosFrameHeader::parse(&bad_version),
            Err(AosFrameError::UnsupportedVersion { version: 2 })
        );
    }

    #[test]
    fn skips_insert_zone_and_verifies_ocf_and_fecf() {
        let pkt = make_space_packet(88, 9, &[0xCA, 0xFE, 0xBA, 0xBE]);
        let insert_zone = [0x10, 0x20, 0x30, 0x40, 0x50];
        let ocf = [0x01, 0x02, 0x03, 0x04];

        let mut frame = AosFrameSpec {
            insert_zone: &insert_zone,
            ocf: Some(ocf),
            append_fecf: true,
            mpdu_spare: 0b11001,
            ..AosFrameSpec::simple(37, 12, 0, &pkt)
        }
        .build();

        assert_eq!(
            frame.len(),
            AOS_PRIMARY_HEADER_LEN
                + insert_zone.len()
                + AOS_MPDU_HEADER_LEN
                + pkt.len()
                + AOS_OCF_LEN
                + AOS_FECF_LEN
        );

        let mut reassembler = AosFrameReassembler::new(AosFrameConfig {
            frame_length: frame.len(),
            insert_zone_length: insert_zone.len(),
            has_ocf: true,
            has_fecf: true,
            virtual_channel: Some(37),
        });

        let mut emitted = Vec::new();
        let header = reassembler
            .push_frame_with(&frame, |slice| emitted.push(slice.to_vec()))
            .expect("frame with insert zone + OCF + FECF succeeds");

        assert_eq!(header.virtual_channel_id, 37);
        assert_eq!(header.first_header_pointer, Some(0));
        assert_eq!(emitted, vec![pkt]);

        // Corrupt a byte in the Insert Zone and ensure FECF catches it.
        frame[AOS_PRIMARY_HEADER_LEN + 1] ^= 0x01;
        let err = reassembler
            .push_frame_with(&frame, |slice| emitted.push(slice.to_vec()))
            .expect_err("corrupted FECF must fail");
        assert!(matches!(err, AosFrameError::FecfMismatch { .. }));
        assert_eq!(emitted.len(), 1);
    }

    #[test]
    fn filters_by_virtual_channel_id_up_to_63() {
        let pkt_vc12 = make_space_packet(101, 0, &[0xAA; 6]);
        let pkt_vc63 = make_space_packet(202, 0, &[0xBB; 6]);

        let frame_vc12 = AosFrameSpec::simple(12, 0, 0, &pkt_vc12).build();
        let frame_vc63 = AosFrameSpec::simple(63, 1, 0, &pkt_vc63).build();

        let mut reassembler = AosFrameReassembler::new(AosFrameConfig {
            frame_length: frame_vc63.len(),
            insert_zone_length: 0,
            has_ocf: false,
            has_fecf: false,
            virtual_channel: Some(63),
        });

        let mut out = Vec::new();
        let hdr1 = reassembler
            .push_frame(&frame_vc12, &mut out)
            .expect("VC 12 ignored");
        assert_eq!(hdr1.virtual_channel_id, 12);
        assert_eq!(out.len(), 0);

        let hdr2 = reassembler
            .push_frame(&frame_vc63, &mut out)
            .expect("VC 63 accepted");
        assert_eq!(hdr2.virtual_channel_id, 63);
        assert_eq!(out, vec![pkt_vc63]);

        let mut bad_cfg = AosFrameReassembler::new(AosFrameConfig {
            frame_length: frame_vc63.len(),
            insert_zone_length: 0,
            has_ocf: false,
            has_fecf: false,
            virtual_channel: Some(64),
        });
        assert_eq!(
            bad_cfg.push_frame(&frame_vc63, &mut out),
            Err(AosFrameError::InvalidVirtualChannel { vcid: 64 })
        );
    }

    #[test]
    fn skips_only_idle_data_frame_and_idle_packets() {
        let oid_frame = AosFrameSpec::simple(0, 5, FHP_ONLY_IDLE_DATA, &[0x55; 24]).build();
        let mut oid_reassembler = AosFrameReassembler::new(AosFrameConfig {
            frame_length: oid_frame.len(),
            insert_zone_length: 0,
            has_ocf: false,
            has_fecf: false,
            virtual_channel: None,
        });

        let mut out = Vec::new();
        let oid_hdr = oid_reassembler
            .push_frame(&oid_frame, &mut out)
            .expect("OID frame succeeds");
        assert!(oid_hdr.is_only_idle_data());
        assert_eq!(out.len(), 0);
        assert!(!oid_reassembler.has_partial_packet());

        let real1 = make_space_packet(50, 1, &[0x01, 0x02]);
        let idle = make_space_packet(IDLE_PACKET_APID, 0, &[0xFF; 4]);
        let real2 = make_space_packet(51, 2, &[0x03, 0x04]);

        let mut pz = Vec::new();
        pz.extend_from_slice(&real1);
        pz.extend_from_slice(&idle);
        pz.extend_from_slice(&real2);

        let frame = AosFrameSpec::simple(0, 6, 0, &pz).build();
        let mut reassembler = AosFrameReassembler::new(AosFrameConfig {
            frame_length: frame.len(),
            insert_zone_length: 0,
            has_ocf: false,
            has_fecf: false,
            virtual_channel: None,
        });

        reassembler
            .push_frame(&frame, &mut out)
            .expect("idle packet skipped cleanly");
        assert_eq!(out, vec![real1, real2]);
    }

    #[test]
    fn reassembles_fragmented_space_packet_spanning_two_aos_frames() {
        // 24-byte Space Packet (6 header + 18 payload) split across two 16-byte Packet Zones.
        let payload: Vec<u8> = (0u8..18).collect();
        let pkt1 = make_space_packet(42, 7, &payload);
        assert_eq!(pkt1.len(), 24);
        let pkt2 = make_space_packet(43, 8, &[0xDE, 0xAD]);
        assert_eq!(pkt2.len(), 8);

        // Frame 1: pkt1[0..16], FHP = 0
        // Frame 2: pkt1[16..24] || pkt2[0..8], FHP = 8
        let mut pz2 = Vec::with_capacity(16);
        pz2.extend_from_slice(&pkt1[16..24]);
        pz2.extend_from_slice(&pkt2);

        let frame1 = AosFrameSpec {
            insert_zone: &[0xAA, 0xBB],
            append_fecf: true,
            ..AosFrameSpec::simple(20, 100, 0, &pkt1[0..16])
        }
        .build();
        let frame2 = AosFrameSpec {
            insert_zone: &[0xAA, 0xBB],
            append_fecf: true,
            ..AosFrameSpec::simple(20, 101, 8, &pz2)
        }
        .build();

        let mut reassembler = AosFrameReassembler::new(AosFrameConfig {
            frame_length: frame1.len(),
            insert_zone_length: 2,
            has_ocf: false,
            has_fecf: true,
            virtual_channel: Some(20),
        });

        let mut out = Vec::new();
        reassembler.push_frame(&frame1, &mut out).expect("frame 1");
        assert_eq!(out.len(), 0);
        assert!(reassembler.has_partial_packet());

        reassembler.push_frame(&frame2, &mut out).expect("frame 2");
        assert!(!reassembler.has_partial_packet());
        assert_eq!(out, vec![pkt1, pkt2]);
    }

    #[test]
    fn reassembles_across_continuation_frame() {
        let pkt = make_space_packet(99, 1, &[0x55; 34]); // 40 bytes total
        assert_eq!(pkt.len(), 40);

        let frame1 = AosFrameSpec::simple(5, 0, 0, &pkt[0..20]).build();
        let frame2 = AosFrameSpec::simple(5, 1, FHP_NO_HEADER, &pkt[20..40]).build();

        let mut reassembler = AosFrameReassembler::new(AosFrameConfig {
            frame_length: frame1.len(),
            insert_zone_length: 0,
            has_ocf: false,
            has_fecf: false,
            virtual_channel: None,
        });

        let mut out = Vec::new();
        reassembler.push_frame(&frame1, &mut out).expect("frame 1");
        assert_eq!(out.len(), 0);

        let hdr2 = reassembler.push_frame(&frame2, &mut out).expect("frame 2");
        assert!(hdr2.has_no_packet_start());
        assert_eq!(out, vec![pkt]);
        assert!(!reassembler.has_partial_packet());
    }

    #[test]
    fn rejects_invalid_fhp_and_length_mismatch() {
        let pkt = make_space_packet(1, 0, &[0xAA; 4]);
        let bad_fhp = AosFrameSpec::simple(0, 0, 100, &pkt).build();

        let mut reassembler = AosFrameReassembler::new(AosFrameConfig {
            frame_length: bad_fhp.len(),
            insert_zone_length: 0,
            has_ocf: false,
            has_fecf: false,
            virtual_channel: None,
        });

        let mut out = Vec::new();
        assert_eq!(
            reassembler.push_frame(&bad_fhp, &mut out),
            Err(AosFrameError::InvalidFirstHeaderPointer {
                pointer: 100,
                data_field_len: pkt.len(),
            })
        );

        assert_eq!(
            reassembler.push_frame(&bad_fhp[..bad_fhp.len() - 1], &mut out),
            Err(AosFrameError::FrameLengthMismatch {
                expected: bad_fhp.len(),
                actual: bad_fhp.len() - 1,
            })
        );
    }
}
