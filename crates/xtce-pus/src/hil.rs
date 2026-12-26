//! `#![no_std]` Hardware-in-the-Loop (HIL) On-Board Computer (OBC) ECSS PUS responder.
//!
//! `PusResponder` implements a deterministic, zero-allocation spacecraft command and telemetry
//! handler suitable for flashing onto an STM32 (`thumbv7em-none-eabihf`), RP2040/RP2350, or
//! ESP32 microcontroller connected over UART/CAN/UDP, as well as running in closed-loop
//! desktop integration tests for Earth Observation and dual-use constellations.

use crate::crc::crc16_ccitt;
use crate::packet::{CucTimestamp, PusError, PusHeader, PusPacket, TmParams, encode_tm};
use crate::services::ObcHousekeeping;

/// Maximum byte size of a single response frame emitted by [`PusResponder`].
pub const MAX_HIL_FRAME_LEN: usize = 64;

/// Size of the on-board scratchpad RAM partition (`Memory_ID = 1`) managed by `ST[06]`.
pub const OBC_SCRATCHPAD_LEN: usize = 64;

/// Failure code reported in `TM[1,2]` when a telecommand fails CRC-16-CCITT verification.
pub const ERR_CODE_CRC_MISMATCH: u16 = 0xBAD0;

/// Failure code reported in `TM[1,2]` when a frame is not a telecommand.
pub const ERR_CODE_NOT_A_TC: u16 = 0xBAD1;

/// Failure code reported in `TM[1,8]` when a service, subtype, or argument is unsupported.
pub const ERR_CODE_UNSUPPORTED: u16 = 0x0404;

/// Event ID emitted in `TM[5,2]` when a corrupted telecommand is rejected.
pub const EVENT_ID_CORRUPTED_TC: u16 = 0x0101;

/// Event ID emitted in `TM[5,1]` when periodic housekeeping is enabled.
pub const EVENT_ID_HK_ENABLED: u16 = 0x0305;

/// Event ID emitted in `TM[5,1]` when optical Earth Observation imaging is triggered (`ST[08]`).
pub const EVENT_ID_EO_CAPTURE: u16 = 0x0810;

/// Event ID emitted in `TM[5,1]` when on-board DPU AI cloud-mask inference completes (`ST[08]`).
pub const EVENT_ID_DPU_INFERENCE: u16 = 0x0820;

/// `ST[08]` Function ID: trigger Earth Observation optical telescope capture.
pub const FUNC_EO_OPTICAL_CAPTURE: u16 = 0x0010;

/// `ST[08]` Function ID: run on-board DPU neural cloud-mask segmentation.
pub const FUNC_DPU_AI_INFERENCE: u16 = 0x0020;

/// `ST[08]` Function ID: command spacecraft into `SAFE` mode (`mode = 0`).
pub const FUNC_ENTER_SAFE_MODE: u16 = 0x00FF;

/// `ST[20]` On-Board Parameter ID: optical payload integration exposure time in microseconds.
pub const PARAM_EO_EXPOSURE_US: u16 = 0x0001;

/// Deterministic, zero-heap ECSS PUS spacecraft responder state machine.
#[derive(Clone, Debug)]
#[allow(clippy::struct_excessive_bools)]
pub struct PusResponder {
    /// 11-bit CCSDS Application Process ID for emitted telemetry.
    pub apid: u16,
    /// Ground destination ID written into PUS-C telemetry secondary headers.
    pub destination_id: u16,
    /// 14-bit monotonic CCSDS sequence counter.
    pub tm_seq_count: u16,
    /// 16-bit monotonic PUS message counter.
    pub msg_counter: u16,
    /// Current on-board housekeeping values.
    pub hk: ObcHousekeeping,
    /// Whether periodic `TM[3,25]` housekeeping generation is enabled.
    pub periodic_hk_enabled: bool,
    /// Whether the `ST[11]` time-based command scheduler is enabled.
    pub schedule_enabled: bool,
    /// Number of time-tagged activities currently queued in `ST[11]`.
    pub scheduled_count: u16,
    /// Whether `ST[12]` autonomous on-board parameter limit monitoring (FDIR) is enabled.
    pub monitoring_enabled: bool,
    /// Tunable optical payload exposure duration in microseconds (`ST[20]`, `Param_ID = 1`).
    pub eo_exposure_us: i32,
    /// On-board scratchpad RAM (`Memory_ID = 1`) accessible via `ST[06]` load/dump/check.
    pub scratchpad: [u8; OBC_SCRATCHPAD_LEN],
}

impl PusResponder {
    /// Creates a new responder in `NOMINAL` mode (`mode = 2`, 28.20 V bus, 22.50 °C OBC).
    #[must_use]
    pub const fn new(apid: u16, destination_id: u16) -> Self {
        Self {
            apid: apid & 0x07FF,
            destination_id,
            tm_seq_count: 0,
            msg_counter: 0,
            hk: ObcHousekeeping {
                uptime_s: 1,
                bus_voltage_mv: 28_200,
                obc_temp_cdeg: 2_250,
                mode: 2,
            },
            periodic_hk_enabled: false,
            schedule_enabled: false,
            scheduled_count: 0,
            monitoring_enabled: false,
            eo_exposure_us: 15_000,
            scratchpad: [0u8; OBC_SCRATCHPAD_LEN],
        }
    }

    /// Advances on-board time by 1 second and updates simulated bus voltage and temperature.
    pub const fn tick_second(&mut self) {
        self.hk.uptime_s = self.hk.uptime_s.wrapping_add(1);
        let phase = (self.hk.uptime_s % 8) as i16;
        self.hk.bus_voltage_mv = 28_150 + (phase as u16) * 15;
        self.hk.obc_temp_cdeg = 2_240 + (phase - 4) * 5;
    }

    /// Processes one incoming telecommand frame and writes the resulting telemetry response
    /// frames into `out_frames[..count]` with their byte lengths in `out_lens[..count]`.
    ///
    /// Returns the number of telemetry frames emitted.
    ///
    /// # Errors
    ///
    /// Returns [`PusError`] only if `out_frames` / `out_lens` lack capacity for the response
    /// packets or if a frame is shorter than the 4-byte CCSDS request identifier.
    pub fn process_telecommand(
        &mut self,
        tc_frame: &[u8],
        out_frames: &mut [[u8; MAX_HIL_FRAME_LEN]],
        out_lens: &mut [usize],
    ) -> Result<usize, PusError> {
        let max_slots = out_frames.len().min(out_lens.len());
        let mut count = 0usize;

        let packet = match PusPacket::parse(tc_frame) {
            Ok(pkt) => pkt,
            Err(PusError::CrcMismatch { expected, computed }) => {
                let [r0, r1, r2, r3, ..] = *tc_frame else {
                    return Err(PusError::CrcMismatch { expected, computed });
                };
                let req_id = u32::from_be_bytes([r0, r1, r2, r3]);
                self.push_tm_1_2(
                    req_id,
                    ERR_CODE_CRC_MISMATCH,
                    out_frames,
                    out_lens,
                    &mut count,
                    max_slots,
                )?;
                let aux = expected.to_be_bytes();
                self.push_event(
                    2,
                    EVENT_ID_CORRUPTED_TC,
                    &aux,
                    out_frames,
                    out_lens,
                    &mut count,
                    max_slots,
                )?;
                return Ok(count);
            }
            Err(err) => return Err(err),
        };

        let PusHeader::Telecommand {
            ack,
            service,
            subtype,
            ..
        } = packet.header
        else {
            self.push_tm_1_2(
                packet.request_id,
                ERR_CODE_NOT_A_TC,
                out_frames,
                out_lens,
                &mut count,
                max_slots,
            )?;
            return Ok(count);
        };

        if ack.acceptance {
            self.push_tm_1_1(
                packet.request_id,
                out_frames,
                out_lens,
                &mut count,
                max_slots,
            )?;
        }

        let exec_ok = self.execute_service(
            service,
            subtype,
            packet.app_data,
            out_frames,
            out_lens,
            &mut count,
            max_slots,
        )?;

        if exec_ok {
            if ack.completion {
                self.push_tm_1_7(
                    packet.request_id,
                    out_frames,
                    out_lens,
                    &mut count,
                    max_slots,
                )?;
            }
        } else {
            self.push_tm_1_8(
                packet.request_id,
                ERR_CODE_UNSUPPORTED,
                out_frames,
                out_lens,
                &mut count,
                max_slots,
            )?;
        }

        Ok(count)
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_service(
        &mut self,
        service: u8,
        subtype: u8,
        app_data: &[u8],
        out_frames: &mut [[u8; MAX_HIL_FRAME_LEN]],
        out_lens: &mut [usize],
        count: &mut usize,
        max_slots: usize,
    ) -> Result<bool, PusError> {
        match service {
            3 => self.execute_st03(subtype, app_data, out_frames, out_lens, count, max_slots),
            6 => self.execute_st06(subtype, app_data, out_frames, out_lens, count, max_slots),
            8 => self.execute_st08(subtype, app_data, out_frames, out_lens, count, max_slots),
            11 => self.execute_st11(subtype, app_data, out_frames, out_lens, count, max_slots),
            12 => Ok(self.execute_st12(subtype)),
            17 if subtype == 1 => {
                self.emit_frame(17, 2, &[], out_frames, out_lens, count, max_slots)?;
                Ok(true)
            }
            20 => self.execute_st20(subtype, app_data, out_frames, out_lens, count, max_slots),
            _ => Ok(false),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_st03(
        &mut self,
        subtype: u8,
        app_data: &[u8],
        out_frames: &mut [[u8; MAX_HIL_FRAME_LEN]],
        out_lens: &mut [usize],
        count: &mut usize,
        max_slots: usize,
    ) -> Result<bool, PusError> {
        if app_data.len() < 2 {
            return Ok(false);
        }
        let sid = u16::from_be_bytes([app_data[0], app_data[1]]);
        if sid != ObcHousekeeping::SID {
            return Ok(false);
        }
        match subtype {
            27 => {
                let payload = self.hk.to_app_data();
                self.emit_frame(3, 25, &payload, out_frames, out_lens, count, max_slots)?;
                Ok(true)
            }
            5 => {
                self.periodic_hk_enabled = true;
                self.push_event(
                    1,
                    EVENT_ID_HK_ENABLED,
                    &app_data[..2],
                    out_frames,
                    out_lens,
                    count,
                    max_slots,
                )?;
                Ok(true)
            }
            6 => {
                self.periodic_hk_enabled = false;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_st06(
        &mut self,
        subtype: u8,
        app_data: &[u8],
        out_frames: &mut [[u8; MAX_HIL_FRAME_LEN]],
        out_lens: &mut [usize],
        count: &mut usize,
        max_slots: usize,
    ) -> Result<bool, PusError> {
        match subtype {
            2 => {
                let [mem_id, a0, a1, a2, a3, data @ ..] = app_data else {
                    return Ok(false);
                };
                let addr = u32::from_be_bytes([*a0, *a1, *a2, *a3]) as usize;
                let Some(end) = addr.checked_add(data.len()) else {
                    return Ok(false);
                };
                if *mem_id != 1 {
                    return Ok(false);
                }
                let Some(dst) = self.scratchpad.get_mut(addr..end) else {
                    return Ok(false);
                };
                dst.copy_from_slice(data);
                Ok(true)
            }
            5 => {
                let [mem_id, a0, a1, a2, a3, l0, l1, ..] = app_data else {
                    return Ok(false);
                };
                let addr = u32::from_be_bytes([*a0, *a1, *a2, *a3]) as usize;
                let len = u16::from_be_bytes([*l0, *l1]) as usize;
                let Some(end) = addr.checked_add(len) else {
                    return Ok(false);
                };
                if *mem_id != 1 || len > 32 {
                    return Ok(false);
                }
                let Some(src) = self.scratchpad.get(addr..end) else {
                    return Ok(false);
                };
                let mut report = [0u8; 37];
                let Some(hdr_dst) = report.get_mut(..5) else {
                    return Ok(false);
                };
                hdr_dst.copy_from_slice(&[*mem_id, *a0, *a1, *a2, *a3]);
                let Some(data_dst) = report.get_mut(5..5 + src.len()) else {
                    return Ok(false);
                };
                data_dst.copy_from_slice(src);
                let Some(payload) = report.get(..5 + src.len()) else {
                    return Ok(false);
                };
                self.emit_frame(6, 6, payload, out_frames, out_lens, count, max_slots)?;
                Ok(true)
            }
            9 => {
                let [mem_id, a0, a1, a2, a3, l0, l1, ..] = app_data else {
                    return Ok(false);
                };
                let addr = u32::from_be_bytes([*a0, *a1, *a2, *a3]) as usize;
                let len = u16::from_be_bytes([*l0, *l1]) as usize;
                let Some(end) = addr.checked_add(len) else {
                    return Ok(false);
                };
                if *mem_id != 1 {
                    return Ok(false);
                }
                let Some(src) = self.scratchpad.get(addr..end) else {
                    return Ok(false);
                };
                let checksum = crc16_ccitt(src);
                let [c0, c1] = checksum.to_be_bytes();
                let report = [*mem_id, *a0, *a1, *a2, *a3, *l0, *l1, c0, c1];
                self.emit_frame(6, 10, &report, out_frames, out_lens, count, max_slots)?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_st08(
        &mut self,
        subtype: u8,
        app_data: &[u8],
        out_frames: &mut [[u8; MAX_HIL_FRAME_LEN]],
        out_lens: &mut [usize],
        count: &mut usize,
        max_slots: usize,
    ) -> Result<bool, PusError> {
        if subtype != 1 || app_data.len() < 2 {
            return Ok(false);
        }
        let func_id = u16::from_be_bytes([app_data[0], app_data[1]]);
        let args = &app_data[2..];
        match func_id {
            FUNC_EO_OPTICAL_CAPTURE => {
                self.hk.mode = 3; // EO_IMAGING
                self.push_event(
                    1,
                    EVENT_ID_EO_CAPTURE,
                    args,
                    out_frames,
                    out_lens,
                    count,
                    max_slots,
                )?;
                Ok(true)
            }
            FUNC_DPU_AI_INFERENCE => {
                self.push_event(
                    1,
                    EVENT_ID_DPU_INFERENCE,
                    args,
                    out_frames,
                    out_lens,
                    count,
                    max_slots,
                )?;
                Ok(true)
            }
            FUNC_ENTER_SAFE_MODE => {
                self.hk.mode = 0; // SAFE
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_st11(
        &mut self,
        subtype: u8,
        app_data: &[u8],
        out_frames: &mut [[u8; MAX_HIL_FRAME_LEN]],
        out_lens: &mut [usize],
        count: &mut usize,
        max_slots: usize,
    ) -> Result<bool, PusError> {
        match subtype {
            1 => {
                self.schedule_enabled = true;
                Ok(true)
            }
            2 => {
                self.schedule_enabled = false;
                Ok(true)
            }
            3 => {
                self.scheduled_count = 0;
                Ok(true)
            }
            4 if app_data.len() >= 4 => {
                self.scheduled_count = self.scheduled_count.saturating_add(1);
                let cnt = self.scheduled_count.to_be_bytes();
                let summary = [u8::from(self.schedule_enabled), cnt[0], cnt[1]];
                self.emit_frame(11, 13, &summary, out_frames, out_lens, count, max_slots)?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn execute_st12(&mut self, subtype: u8) -> bool {
        match subtype {
            1 => {
                self.monitoring_enabled = true;
                true
            }
            2 => {
                self.monitoring_enabled = false;
                true
            }
            _ => false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_st20(
        &mut self,
        subtype: u8,
        app_data: &[u8],
        out_frames: &mut [[u8; MAX_HIL_FRAME_LEN]],
        out_lens: &mut [usize],
        count: &mut usize,
        max_slots: usize,
    ) -> Result<bool, PusError> {
        match subtype {
            1 if app_data.len() >= 2 => {
                let param_id = u16::from_be_bytes([app_data[0], app_data[1]]);
                if param_id != PARAM_EO_EXPOSURE_US {
                    return Ok(false);
                }
                let val_bytes = self.eo_exposure_us.to_be_bytes();
                let report = [
                    app_data[0],
                    app_data[1],
                    val_bytes[0],
                    val_bytes[1],
                    val_bytes[2],
                    val_bytes[3],
                ];
                self.emit_frame(20, 2, &report, out_frames, out_lens, count, max_slots)?;
                Ok(true)
            }
            3 if app_data.len() >= 6 => {
                let param_id = u16::from_be_bytes([app_data[0], app_data[1]]);
                if param_id != PARAM_EO_EXPOSURE_US {
                    return Ok(false);
                }
                self.eo_exposure_us =
                    i32::from_be_bytes([app_data[2], app_data[3], app_data[4], app_data[5]]);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn push_tm_1_1(
        &mut self,
        request_id: u32,
        out_frames: &mut [[u8; MAX_HIL_FRAME_LEN]],
        out_lens: &mut [usize],
        count: &mut usize,
        max_slots: usize,
    ) -> Result<(), PusError> {
        let payload = request_id.to_be_bytes();
        self.emit_frame(1, 1, &payload, out_frames, out_lens, count, max_slots)
    }

    fn push_tm_1_2(
        &mut self,
        request_id: u32,
        failure_code: u16,
        out_frames: &mut [[u8; MAX_HIL_FRAME_LEN]],
        out_lens: &mut [usize],
        count: &mut usize,
        max_slots: usize,
    ) -> Result<(), PusError> {
        let r = request_id.to_be_bytes();
        let c = failure_code.to_be_bytes();
        let payload = [r[0], r[1], r[2], r[3], c[0], c[1]];
        self.emit_frame(1, 2, &payload, out_frames, out_lens, count, max_slots)
    }

    fn push_tm_1_7(
        &mut self,
        request_id: u32,
        out_frames: &mut [[u8; MAX_HIL_FRAME_LEN]],
        out_lens: &mut [usize],
        count: &mut usize,
        max_slots: usize,
    ) -> Result<(), PusError> {
        let payload = request_id.to_be_bytes();
        self.emit_frame(1, 7, &payload, out_frames, out_lens, count, max_slots)
    }

    fn push_tm_1_8(
        &mut self,
        request_id: u32,
        failure_code: u16,
        out_frames: &mut [[u8; MAX_HIL_FRAME_LEN]],
        out_lens: &mut [usize],
        count: &mut usize,
        max_slots: usize,
    ) -> Result<(), PusError> {
        let r = request_id.to_be_bytes();
        let c = failure_code.to_be_bytes();
        let payload = [r[0], r[1], r[2], r[3], c[0], c[1]];
        self.emit_frame(1, 8, &payload, out_frames, out_lens, count, max_slots)
    }

    #[allow(clippy::too_many_arguments)]
    fn push_event(
        &mut self,
        subtype: u8,
        event_id: u16,
        aux: &[u8],
        out_frames: &mut [[u8; MAX_HIL_FRAME_LEN]],
        out_lens: &mut [usize],
        count: &mut usize,
        max_slots: usize,
    ) -> Result<(), PusError> {
        let [id0, id1] = event_id.to_be_bytes();
        let mut buf = [0u8; 16];
        buf[0] = id0;
        buf[1] = id1;
        let max_aux = buf.len() - 2;
        let copy_len = aux.len().min(max_aux);
        if let (Some(dst), Some(src)) = (buf.get_mut(2..2 + copy_len), aux.get(..copy_len)) {
            dst.copy_from_slice(src);
        }
        let Some(payload) = buf.get(..2 + copy_len) else {
            return Ok(());
        };
        self.emit_frame(5, subtype, payload, out_frames, out_lens, count, max_slots)
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_frame(
        &mut self,
        service: u8,
        subtype: u8,
        app_data: &[u8],
        out_frames: &mut [[u8; MAX_HIL_FRAME_LEN]],
        out_lens: &mut [usize],
        count: &mut usize,
        max_slots: usize,
    ) -> Result<(), PusError> {
        if *count >= max_slots {
            return Err(PusError::BufferTooSmall {
                required: *count + 1,
                available: max_slots,
            });
        }

        let params = TmParams {
            apid: self.apid,
            sequence_count: self.tm_seq_count,
            service,
            subtype,
            msg_counter: self.msg_counter,
            destination_id: self.destination_id,
            timestamp: CucTimestamp {
                coarse_seconds: self.hk.uptime_s,
                fine_subseconds: 0,
            },
        };

        let Some(frame_slot) = out_frames.get_mut(*count) else {
            return Err(PusError::BufferTooSmall {
                required: count.saturating_add(1),
                available: max_slots,
            });
        };
        let Some(len_slot) = out_lens.get_mut(*count) else {
            return Err(PusError::BufferTooSmall {
                required: count.saturating_add(1),
                available: max_slots,
            });
        };
        let len = encode_tm(&params, app_data, frame_slot)?;
        *len_slot = len;
        *count = count.saturating_add(1);
        self.tm_seq_count = (self.tm_seq_count + 1) & 0x3FFF;
        self.msg_counter = self.msg_counter.wrapping_add(1);
        Ok(())
    }
}
