//! Client-side WebAssembly (`wasm32-unknown-unknown`) XTCE 1.2 & ECSS-E-ST-70-41C (PUS-C)
//! telemetry, PCAP, and mission database inspector.
//!
//! This crate compiles to a pure, zero-bindgen-CLI `cdylib` targeting `wasm32-unknown-unknown`
//! with raw C-ABI exports and linear-memory helpers so any browser or WebAssembly runtime can
//! inspect XTCE 1.2 XML definitions, decode raw CCSDS / ECSS PUS-C streams or Wireshark `.pcap`
//! captures, and generate deterministic fault-injection telemetry streams entirely in the browser
//! with zero server uploads.

#![deny(missing_docs)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![deny(clippy::todo, clippy::unimplemented)]
#![warn(clippy::pedantic)]
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    clippy::module_name_repetitions,
    clippy::similar_names,
    clippy::too_many_lines
)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use std::alloc::{Layout, alloc, dealloc};
use std::cell::RefCell;
use std::fmt::Write as _;

use xtce_decode::aos_frame::{
    AOS_FECF_LEN, AOS_MAX_VCID, AOS_MPDU_HEADER_LEN, AOS_OCF_LEN, AOS_PRIMARY_HEADER_LEN,
    AosFrameConfig, AosFrameError, AosFrameReassembler,
};
use xtce_decode::tm_frame::{
    FHP_NO_HEADER, IDLE_PACKET_APID, TM_FECF_LEN, TM_OCF_LEN, TM_PRIMARY_HEADER_LEN, TmFrameConfig,
    TmFrameError, TmFrameReassembler,
};
use xtce_decode::uslp_frame::{
    USLP_MAX_MAP_ID, USLP_MAX_VCID, USLP_MIN_PRIMARY_HEADER_LEN, UslpFrameConfig, UslpFrameError,
    UslpFrameHeader, UslpFrameReassembler,
};
use xtce_decode::{DecodeError, Decoder, PacketIter, SpacePacketBytes};
use xtce_model::{AlarmLevel, TypeKind, XtceDb};
use xtce_pus::coding::{
    CADU_ASM, CADU_RS255_I5_LEN, CADU_RS255_LEN, CodingError, RS_I5_MSG_LEN, RS_K,
    RS_MAX_INTERLEAVE, RS_N, decode_cadu_interleaved, decode_cadu_rs255_223,
    encode_cadu_interleaved, encode_cadu_rs255_223,
};
use xtce_pus::cop1::{Cop1Error, Farm1Decision, Farm1State, Fop1Action, Fop1State};
use xtce_pus::{
    AckFlags, AckPdu, BCH_CODEBLOCK_LEN, BCH_DATA_LEN, CFDP_VERSION, CLTU_START_SEQ, CLTU_TAIL_SEQ,
    CfdpClass2Receiver, CfdpClass2Sender, CfdpConditionCode, CfdpDirection, CfdpError, CfdpHeader,
    CfdpMode, CfdpPduType, CfdpReceiver, Clcw, CucTimestamp, EofPdu, FileDataPdu, FinishedPdu,
    MAX_HIL_FRAME_LEN, MAX_TC_FRAME_LEN, MetadataPdu, NakPdu, ObcHousekeeping, PusHeader,
    PusPacket, PusResponder, SDLS_IV_SALT_LEN, SDLS_KEY_LEN, SDLS_OVERHEAD_LEN, SDLS_TAG_LEN,
    SdlsError, SdlsSecurityAssociation, SdlsServiceType, TcFrameHeader, TcParams, TmParams,
    build_auth_trailer, cfdp_checksum, crc16_ccitt, decode_cltu, encode_cltu, encode_tc,
    encode_tc_frame, encode_tm, verify_crc16_ccitt,
};

thread_local! {
    static RESULT_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

fn store_result(bytes: Vec<u8>) {
    RESULT_BUF.with(|cell| {
        *cell.borrow_mut() = bytes;
    });
}

fn store_json_error(msg: &str) -> i32 {
    let mut out = String::with_capacity(msg.len() + 32);
    out.push_str("{\"ok\":false,\"error\":");
    push_json_str(&mut out, msg);
    out.push('}');
    store_result(out.into_bytes());
    1
}

/// Allocates `len` bytes in WebAssembly linear memory and returns a pointer for the host to write to.
#[unsafe(no_mangle)]
pub extern "C" fn wasm_alloc(len: usize) -> *mut u8 {
    if len == 0 {
        return std::ptr::null_mut();
    }
    let Ok(layout) = Layout::from_size_align(len, 1) else {
        return std::ptr::null_mut();
    };
    // SAFETY: `layout` has non-zero size (`len > 0`) and alignment 1.
    unsafe { alloc(layout) }
}

/// Frees a buffer previously allocated by [`wasm_alloc`].
///
/// # Safety
///
/// `ptr` must have been returned by [`wasm_alloc`] with the exact same `len`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wasm_free(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    if let Ok(layout) = Layout::from_size_align(len, 1) {
        // SAFETY: Caller guarantees `ptr` was allocated via `wasm_alloc(len)`.
        unsafe {
            dealloc(ptr, layout);
        }
    }
}

/// Returns a pointer to the latest result buffer (JSON UTF-8 or binary stream) in linear memory.
#[unsafe(no_mangle)]
pub extern "C" fn wasm_result_ptr() -> *const u8 {
    RESULT_BUF.with(|cell| cell.borrow().as_ptr())
}

/// Returns the byte length of the latest result buffer in linear memory.
#[unsafe(no_mangle)]
pub extern "C" fn wasm_result_len() -> usize {
    RESULT_BUF.with(|cell| cell.borrow().len())
}

/// Inspects an XTCE 1.2 XML document in memory and writes a JSON summary of all space systems,
/// parameters, sequence containers, telecommands, and unsupported constructs into the result buffer.
///
/// Returns `0` on success, or `1` if the XML cannot be parsed as a valid XTCE document.
///
/// # Safety
///
/// `xml_ptr` must point to a valid byte slice of length `xml_len` in linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wasm_inspect_xtce(xml_ptr: *const u8, xml_len: usize) -> i32 {
    if xml_ptr.is_null() || xml_len == 0 {
        return store_json_error("empty XTCE XML buffer");
    }
    // SAFETY: Caller guarantees `xml_ptr..xml_ptr + xml_len` is valid initialized memory.
    let xml_bytes = unsafe { std::slice::from_raw_parts(xml_ptr, xml_len) };
    let Ok(xml_str) = std::str::from_utf8(xml_bytes) else {
        return store_json_error("XTCE XML is not valid UTF-8");
    };
    match inspect_xtce_to_json(xml_str) {
        Ok(json) => {
            store_result(json.into_bytes());
            0
        }
        Err(err) => store_json_error(&err),
    }
}

/// Decodes a raw CCSDS packet stream or Wireshark `.pcap` capture against an XTCE 1.2 XML
/// definition and ECSS-E-ST-70-41C (PUS-C) parser, writing the complete JSON result into the
/// result buffer.
///
/// Automatically detects `.pcap` global headers (`0xA1B2C3D4`, `0xD4C3B2A1`, `0xA1B23C4D`,
/// `0x4D3CB2A1`) and strips the 24-byte global header and 16-byte record headers in memory.
///
/// Returns `0` on success, or `1` on fatal error.
///
/// # Safety
///
/// `xml_ptr` and `pkt_ptr` must point to valid byte slices of lengths `xml_len` and `pkt_len`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wasm_decode_xtce_and_packets(
    xml_ptr: *const u8,
    xml_len: usize,
    pkt_ptr: *const u8,
    pkt_len: usize,
    max_packets: usize,
) -> i32 {
    if xml_ptr.is_null() || xml_len == 0 {
        return store_json_error("empty XTCE XML buffer");
    }
    if pkt_ptr.is_null() || pkt_len == 0 {
        return store_json_error("empty packet/PCAP buffer");
    }
    // SAFETY: Caller guarantees both slices are valid in linear memory.
    let xml_bytes = unsafe { std::slice::from_raw_parts(xml_ptr, xml_len) };
    // SAFETY: Caller guarantees both slices are valid in linear memory.
    let pkt_bytes = unsafe { std::slice::from_raw_parts(pkt_ptr, pkt_len) };
    let Ok(xml_str) = std::str::from_utf8(xml_bytes) else {
        return store_json_error("XTCE XML is not valid UTF-8");
    };

    let limit = if max_packets == 0 { 500 } else { max_packets };
    match decode_xtce_and_packets_to_json(xml_str, pkt_bytes, limit) {
        Ok(json) => {
            store_result(json.into_bytes());
            0
        }
        Err(err) => store_json_error(&err),
    }
}

/// Reassembles fixed-length CCSDS 132.0-B-3 TM Transfer Frames into CCSDS 133.0-B-2 Space
/// Packets directly in WebAssembly linear memory, decodes them against an XTCE 1.2 XML
/// definition, and writes the complete JSON report into the result buffer.
///
/// Pass `vcid_filter < 0` to accept all Virtual Channels (`0..=7`), or `0..=7` to filter
/// reassembly to a single Virtual Channel. Set `has_fecf != 0` when each transfer frame carries
/// a trailing 2-byte CRC-16-CCITT Frame Error Control Field.
///
/// Returns `0` on success, or `1` on fatal error.
///
/// # Safety
///
/// `xml_ptr` and `frames_ptr` must point to valid byte slices of lengths `xml_len` and
/// `frames_len` in linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wasm_decode_tm_frames(
    xml_ptr: *const u8,
    xml_len: usize,
    frames_ptr: *const u8,
    frames_len: usize,
    frame_length: usize,
    has_fecf: u32,
    vcid_filter: i32,
    max_packets: usize,
) -> i32 {
    if xml_ptr.is_null() || xml_len == 0 {
        return store_json_error("empty XTCE XML buffer");
    }
    if frames_ptr.is_null() || frames_len == 0 {
        return store_json_error("empty TM transfer frame buffer");
    }
    // SAFETY: Caller guarantees both slices are valid in linear memory.
    let xml_bytes = unsafe { std::slice::from_raw_parts(xml_ptr, xml_len) };
    // SAFETY: Caller guarantees both slices are valid in linear memory.
    let frames_bytes = unsafe { std::slice::from_raw_parts(frames_ptr, frames_len) };
    let Ok(xml_str) = std::str::from_utf8(xml_bytes) else {
        return store_json_error("XTCE XML is not valid UTF-8");
    };

    let limit = if max_packets == 0 { 500 } else { max_packets };
    match decode_tm_frames_to_json(
        xml_str,
        frames_bytes,
        frame_length,
        has_fecf != 0,
        vcid_filter,
        limit,
    ) {
        Ok(json) => {
            store_result(json.into_bytes());
            0
        }
        Err(err) => store_json_error(&err),
    }
}

/// Reassembles fixed-length CCSDS 732.0-B-4 AOS Transfer Frames (`M_PDU` service) into
/// CCSDS 133.0-B-2 Space Packets directly in WebAssembly linear memory, decodes them against an
/// XTCE 1.2 XML definition, and writes the complete JSON report into the result buffer.
///
/// Pass `vcid_filter < 0` to accept all Virtual Channels (`0..=63`), or `0..=63` to filter
/// reassembly to a single Virtual Channel. Set `has_ocf != 0` when each transfer frame carries
/// a 4-byte Operational Control Field, and `has_fecf != 0` when each frame carries a trailing
/// 2-byte CRC-16-CCITT Frame Error Control Field.
///
/// Returns `0` on success, or `1` on fatal error.
///
/// # Safety
///
/// `xml_ptr` and `frames_ptr` must point to valid byte slices of lengths `xml_len` and
/// `frames_len` in linear memory.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn wasm_decode_aos_frames(
    xml_ptr: *const u8,
    xml_len: usize,
    frames_ptr: *const u8,
    frames_len: usize,
    frame_length: usize,
    insert_zone_len: usize,
    has_ocf: u32,
    has_fecf: u32,
    vcid_filter: i32,
    max_packets: usize,
) -> i32 {
    if xml_ptr.is_null() || xml_len == 0 {
        return store_json_error("empty XTCE XML buffer");
    }
    if frames_ptr.is_null() || frames_len == 0 {
        return store_json_error("empty AOS transfer frame buffer");
    }
    // SAFETY: Caller guarantees both slices are valid in linear memory.
    let xml_bytes = unsafe { std::slice::from_raw_parts(xml_ptr, xml_len) };
    // SAFETY: Caller guarantees both slices are valid in linear memory.
    let frames_bytes = unsafe { std::slice::from_raw_parts(frames_ptr, frames_len) };
    let Ok(xml_str) = std::str::from_utf8(xml_bytes) else {
        return store_json_error("XTCE XML is not valid UTF-8");
    };

    let limit = if max_packets == 0 { 500 } else { max_packets };
    match decode_aos_frames_to_json(
        xml_str,
        frames_bytes,
        frame_length,
        insert_zone_len,
        has_ocf != 0,
        has_fecf != 0,
        vcid_filter,
        limit,
    ) {
        Ok(json) => {
            store_result(json.into_bytes());
            0
        }
        Err(err) => store_json_error(&err),
    }
}

/// Reassembles CCSDS 732.1-B-2 USLP Transfer Frames (`TFDF` rule `0b000`, Packets Spanning
/// Multiple Frames) into CCSDS 133.0-B-2 Space Packets directly in WebAssembly linear memory,
/// decodes them against an XTCE 1.2 XML definition, and writes the complete JSON report into
/// the result buffer.
///
/// Pass `vcid_filter < 0` to accept all Virtual Channels (`0..=63`), or `0..=63` to filter to a
/// single Virtual Channel. Pass `map_filter < 0` to accept all MAP IDs (`0..=15`), or `0..=15`
/// to filter to a single MAP ID. Set `has_fecf != 0` when each transfer frame carries a trailing
/// 2-byte CRC-16-CCITT Frame Error Control Field.
///
/// Returns `0` on success, or `1` on fatal error.
///
/// # Safety
///
/// `xml_ptr` and `frames_ptr` must point to valid byte slices of lengths `xml_len` and
/// `frames_len` in linear memory.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn wasm_decode_uslp_frames(
    xml_ptr: *const u8,
    xml_len: usize,
    frames_ptr: *const u8,
    frames_len: usize,
    insert_zone_len: usize,
    has_fecf: u32,
    vcid_filter: i32,
    map_filter: i32,
    max_packets: usize,
) -> i32 {
    if xml_ptr.is_null() || xml_len == 0 {
        return store_json_error("empty XTCE XML buffer");
    }
    if frames_ptr.is_null() || frames_len == 0 {
        return store_json_error("empty USLP transfer frame buffer");
    }
    // SAFETY: Caller guarantees both slices are valid in linear memory.
    let xml_bytes = unsafe { std::slice::from_raw_parts(xml_ptr, xml_len) };
    // SAFETY: Caller guarantees both slices are valid in linear memory.
    let frames_bytes = unsafe { std::slice::from_raw_parts(frames_ptr, frames_len) };
    let Ok(xml_str) = std::str::from_utf8(xml_bytes) else {
        return store_json_error("XTCE XML is not valid UTF-8");
    };

    let limit = if max_packets == 0 { 500 } else { max_packets };
    match decode_uslp_frames_to_json(
        xml_str,
        frames_bytes,
        insert_zone_len,
        has_fecf != 0,
        vcid_filter,
        map_filter,
        limit,
    ) {
        Ok(json) => {
            store_result(json.into_bytes());
            0
        }
        Err(err) => store_json_error(&err),
    }
}

/// Generates a deterministic CCSDS / ECSS-E-ST-70-41C (PUS-C) binary stream (or `.pcap` capture
/// when `as_pcap != 0`) directly in WebAssembly memory and stores the bytes in the result buffer.
///
/// `scenario_id`:
/// * `0` = Nominal orbital pass
/// * `1` = Eclipse voltage drop (21.4 V -> SAFE mode)
/// * `2` = OBC thermal runaway (+68.5 °C -> SAFE mode)
/// * `3` = RF downlink sequence gap
/// * `4` = Watchdog cold reboot
/// * `5` = ADCS attitude tumble
/// * `6` = ADC sensor glitch spike
#[unsafe(no_mangle)]
pub extern "C" fn wasm_generate_pus_stream(
    scenario_id: u32,
    packet_count: usize,
    seed: u64,
    as_pcap: u32,
) -> i32 {
    let count = packet_count.clamp(1, 5_000);
    let raw = generate_pus_stream_bytes(scenario_id, count, seed);
    if as_pcap != 0 {
        let pcap = wrap_in_pcap(&raw);
        store_result(pcap);
    } else {
        store_result(raw);
    }
    0
}

/// Generates fixed-length CCSDS 132.0-B-3 TM Transfer Frames packing and fragmenting the
/// deterministic ECSS PUS-C telemetry stream (`scenario_id`) directly in WebAssembly memory and
/// stores the raw concatenated frames in the result buffer.
///
/// Each frame carries a 6-byte Primary Header (`ocf_flag = 1`), a 4-byte OCF containing a nominal
/// COP-1 [`Clcw`], and a 2-byte CRC-16-CCITT FECF. Pass `corrupt_frame_idx >= 0` to flip the
/// final byte of that 0-based frame index for deterministic FECF error testing.
///
/// Returns `0` on success, or `1` with a JSON error payload for invalid arguments.
#[unsafe(no_mangle)]
pub extern "C" fn wasm_generate_tm_frames(
    scenario_id: u32,
    packet_count: usize,
    frame_len: usize,
    vcid: u8,
    corrupt_frame_idx: i32,
) -> i32 {
    match generate_tm_frames(
        scenario_id,
        packet_count,
        frame_len,
        vcid,
        corrupt_frame_idx,
    ) {
        Ok(bytes) => {
            store_result(bytes);
            0
        }
        Err(err) => store_json_error(&err),
    }
}

/// Generates fixed-length CCSDS 732.0-B-4 AOS Transfer Frames (`M_PDU` service) packing and
/// fragmenting the deterministic ECSS PUS-C telemetry stream (`scenario_id`) directly in
/// WebAssembly memory and stores the raw concatenated frames in the result buffer.
///
/// Each frame carries a 6-byte Primary Header (`version = 1`, 8-bit masked `scid = 0x0123`,
/// `vcid <= 63`), a 4-byte Insert Zone (`[0xA0, 0x50, 0x00, vc_fc]`), a 2-byte `M_PDU` header
/// with exact 11-bit First Header Pointer, a 4-byte OCF containing a nominal COP-1 [`Clcw`], and
/// a 2-byte CRC-16-CCITT FECF. Pass `corrupt_frame_idx >= 0` to flip the final byte of that
/// 0-based frame index for deterministic FECF error testing.
///
/// Returns `0` on success, or `1` with a JSON error payload for invalid arguments.
#[unsafe(no_mangle)]
pub extern "C" fn wasm_generate_aos_frames(
    scenario_id: u32,
    packet_count: usize,
    frame_len: usize,
    vcid: u8,
    corrupt_frame_idx: i32,
) -> i32 {
    match generate_aos_frames(
        scenario_id,
        packet_count,
        frame_len,
        vcid,
        corrupt_frame_idx,
    ) {
        Ok(bytes) => {
            store_result(bytes);
            0
        }
        Err(err) => store_json_error(&err),
    }
}

/// Wraps a raw ECSS PUS-C Telecommand packet in a CCSDS 232.0-B-4 TC Transfer Frame (with
/// CRC-16-CCITT FECF) and a CCSDS 231.0-B-4 CLTU with BCH(63,56) codeblocks, verifies round-trip
/// decoding via [`decode_cltu`], encodes a nominal 4-byte COP-1 [`Clcw`], and writes the JSON
/// report to the result buffer.
///
/// Returns `0` on success, or `1` with a JSON error payload on invalid input or encoding failure.
///
/// # Safety
///
/// `pus_tc_ptr` must point to a valid byte slice of length `pus_tc_len` in linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wasm_encode_cltu_and_tc(
    scid: u16,
    vcid: u8,
    seq: u8,
    pus_tc_ptr: *const u8,
    pus_tc_len: usize,
) -> i32 {
    if pus_tc_ptr.is_null() || pus_tc_len == 0 {
        return store_json_error("empty PUS TC buffer");
    }
    // SAFETY: Caller guarantees `pus_tc_ptr..pus_tc_ptr + pus_tc_len` is valid initialized memory.
    let pus_tc = unsafe { std::slice::from_raw_parts(pus_tc_ptr, pus_tc_len) };

    match encode_cltu_and_tc_to_json(scid, vcid, seq, pus_tc) {
        Ok(json) => {
            store_result(json.into_bytes());
            0
        }
        Err(err) => store_json_error(&err),
    }
}

fn push_json_escaped(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    push_json_escaped(out, s);
    out.push('"');
}

struct JsonEscapingWriter<'a>(&'a mut String);

impl std::fmt::Write for JsonEscapingWriter<'_> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        push_json_escaped(self.0, s);
        Ok(())
    }
}

fn type_kind_label(kind: &TypeKind) -> &'static str {
    match kind {
        TypeKind::Integer => "integer",
        TypeKind::Float => "float",
        TypeKind::String => "string",
        TypeKind::Binary => "binary",
        TypeKind::Boolean { .. } => "boolean",
        TypeKind::Enumerated(_) => "enumerated",
        TypeKind::AbsoluteTime { .. } => "absolute-time",
        TypeKind::RelativeTime => "relative-time",
        TypeKind::Aggregate { .. } => "aggregate",
        TypeKind::Array { .. } => "array",
        TypeKind::Unsupported { .. } => "unsupported",
    }
}

/// Parses an XTCE 1.2 XML string and returns a JSON summary of the database.
///
/// # Errors
///
/// Returns an error string if the XML is malformed or fails XTCE lowering.
pub fn inspect_xtce_to_json(xml_str: &str) -> Result<String, String> {
    let db = XtceDb::from_xml(xml_str).map_err(|e| e.to_string())?;
    let stats = db.stats();

    let root_name = db
        .space_systems()
        .first()
        .map_or("Unknown", |ss| db.name(ss.name));
    let default_root_container = db
        .default_root_container()
        .and_then(|id| db.container(id))
        .map(|c| db.name(c.name));

    let mut out = String::with_capacity(4096);
    out.push_str("{\"ok\":true,\"root_space_system\":");
    push_json_str(&mut out, root_name);
    out.push_str(",\"xmlns\":");
    if let Some(ns) = db.xmlns() {
        push_json_str(&mut out, ns);
    } else {
        out.push_str("null");
    }
    out.push_str(",\"default_root_container\":");
    if let Some(rc) = default_root_container {
        push_json_str(&mut out, rc);
    } else {
        out.push_str("null");
    }

    let _ = write!(
        out,
        ",\"stats\":{{\"space_systems\":{},\"parameters\":{},\"parameter_types\":{},\"decodable_parameter_types\":{},\"containers\":{},\"abstract_containers\":{},\"concrete_containers\":{},\"entries\":{},\"meta_commands\":{},\"unsupported\":{}}}",
        stats.space_systems,
        stats.parameters,
        stats.parameter_types,
        stats.decodable_parameter_types,
        stats.containers,
        stats.abstract_containers,
        stats.containers.saturating_sub(stats.abstract_containers),
        stats.entries,
        stats.meta_commands,
        stats.unsupported
    );

    out.push_str(",\"space_systems\":[");
    for (i, ss) in db.space_systems().iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"name\":");
        push_json_str(&mut out, db.name(ss.name));
        out.push_str(",\"qualified_name\":");
        push_json_str(&mut out, db.name(ss.qualified_name));
        out.push('}');
    }
    out.push(']');

    out.push_str(",\"containers\":[");
    for (i, c) in db.containers().iter().take(200).enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"name\":");
        push_json_str(&mut out, db.name(c.name));
        out.push_str(",\"qualified_name\":");
        push_json_str(&mut out, db.name(c.qualified_name));
        let base_name = c
            .base
            .and_then(|bid| db.container(bid))
            .map(|b| db.name(b.name));
        out.push_str(",\"base\":");
        if let Some(bn) = base_name {
            push_json_str(&mut out, bn);
        } else {
            out.push_str("null");
        }
        let _ = write!(
            out,
            ",\"abstract\":{},\"is_command\":{},\"entries\":{}}}",
            c.is_abstract,
            c.is_command,
            c.entries.len()
        );
    }
    out.push(']');

    out.push_str(",\"parameters\":[");
    for (i, p) in db.parameters().iter().take(250).enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"name\":");
        push_json_str(&mut out, db.name(p.name));
        let (kind_str, bits_opt, unit_str) =
            db.parameter_type(p.type_id)
                .map_or(("unknown", None, ""), |ty| {
                    let u = ty.units.first().map_or("", |uid| db.name(*uid));
                    (type_kind_label(&ty.kind), ty.fixed_size_in_bits(), u)
                });
        out.push_str(",\"kind\":");
        push_json_str(&mut out, kind_str);
        out.push_str(",\"bits\":");
        if let Some(b) = bits_opt {
            let _ = write!(out, "{b}");
        } else {
            out.push_str("null");
        }
        out.push_str(",\"unit\":");
        push_json_str(&mut out, unit_str);
        out.push('}');
    }
    out.push(']');

    out.push_str(",\"telecommands\":[");
    for (i, cmd) in db.meta_commands().iter().take(100).enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"name\":");
        push_json_str(&mut out, db.name(cmd.name));
        let _ = write!(
            out,
            ",\"abstract\":{},\"arguments\":{}}}",
            cmd.is_abstract,
            cmd.arguments.len()
        );
    }
    out.push(']');

    out.push_str(",\"unsupported\":[");
    for (i, u) in db.unsupported().iter().take(50).enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"element\":");
        push_json_str(&mut out, &u.element);
        out.push_str(",\"path\":");
        push_json_str(&mut out, &u.path);
        out.push_str(",\"reason\":");
        push_json_str(&mut out, u.reason);
        out.push('}');
    }
    out.push_str("]}");

    Ok(out)
}

/// Checks if `bytes` begins with a standard libpcap global header magic number and, if so,
/// extracts the concatenated raw packet payloads from all PCAP records.
#[must_use]
pub fn extract_packets_if_pcap(bytes: &[u8]) -> (bool, Vec<u8>) {
    if bytes.len() < 24 {
        return (false, Vec::new());
    }
    let magic_le = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let (is_pcap, little_endian) = match magic_le {
        0xA1B2_C3D4 | 0xA1B2_3C4D => (true, true),
        0xD4C3_B2A1 | 0x4D3C_B2A1 => (true, false),
        _ => (false, true),
    };
    if !is_pcap {
        return (false, Vec::new());
    }

    let mut out = Vec::with_capacity(bytes.len());
    let mut offset = 24usize;
    while offset + 16 <= bytes.len() {
        let incl_len = if little_endian {
            u32::from_le_bytes([
                bytes[offset + 8],
                bytes[offset + 9],
                bytes[offset + 10],
                bytes[offset + 11],
            ]) as usize
        } else {
            u32::from_be_bytes([
                bytes[offset + 8],
                bytes[offset + 9],
                bytes[offset + 10],
                bytes[offset + 11],
            ]) as usize
        };
        offset += 16;
        if offset + incl_len > bytes.len() {
            break;
        }
        out.extend_from_slice(&bytes[offset..offset + incl_len]);
        offset += incl_len;
    }
    (true, out)
}

struct PacketMeta {
    index: usize,
    apid: u16,
    seq_count: u16,
    pkt_type: u8,
    crc_ok: bool,
    crc_val: u16,
    pus_info: Option<(&'static str, u8, u8, u32)>,
}

struct PacketBatchAccumulator<'db> {
    total_packets: usize,
    decoded_packets: usize,
    unrecognized_packets: usize,
    failed_packets: usize,
    crc_valid_packets: usize,
    payload_bytes: usize,
    max_packets: usize,
    container_counts: Vec<(&'db str, usize)>,
    packets_json: String,
    first_pkt_entry: bool,
}

impl<'db> PacketBatchAccumulator<'db> {
    fn new(max_packets: usize) -> Self {
        let mut packets_json = String::with_capacity(16_384);
        packets_json.push('[');
        Self {
            total_packets: 0,
            decoded_packets: 0,
            unrecognized_packets: 0,
            failed_packets: 0,
            crc_valid_packets: 0,
            payload_bytes: 0,
            max_packets,
            container_counts: Vec::new(),
            packets_json,
            first_pkt_entry: true,
        }
    }

    fn process_packet(&mut self, db: &'db XtceDb, decoder: &Decoder<'db>, raw: &[u8]) {
        self.total_packets += 1;
        self.payload_bytes += raw.len();

        let sp = SpacePacketBytes::new(raw);
        let crc_ok = raw.len() >= 8 && verify_crc16_ccitt(raw);
        if crc_ok {
            self.crc_valid_packets += 1;
        }
        let crc_val = if raw.len() >= 2 {
            u16::from_be_bytes([raw[raw.len() - 2], raw[raw.len() - 1]])
        } else {
            0
        };
        let pus_info = PusPacket::parse(raw).ok().map(|p| match p.header {
            PusHeader::Telemetry {
                service,
                subtype,
                timestamp,
                ..
            } => ("TM", service, subtype, timestamp.coarse_seconds),
            PusHeader::Telecommand {
                service, subtype, ..
            } => ("TC", service, subtype, 0),
        });

        let meta = PacketMeta {
            index: self.total_packets - 1,
            apid: sp.apid(),
            seq_count: sp.sequence_count(),
            pkt_type: sp.packet_type(),
            crc_ok,
            crc_val,
            pus_info,
        };

        match decoder.decode(raw) {
            Ok(decoded) => {
                self.decoded_packets += 1;
                let cname = db
                    .container(decoded.container())
                    .map_or("?", |c| db.name(c.name));
                if let Some(entry) = self.container_counts.iter_mut().find(|(n, _)| *n == cname) {
                    entry.1 += 1;
                } else {
                    self.container_counts.push((cname, 1));
                }

                if self.total_packets <= self.max_packets {
                    if !self.first_pkt_entry {
                        self.packets_json.push(',');
                    }
                    self.first_pkt_entry = false;
                    append_decoded_packet_json(
                        &mut self.packets_json,
                        db,
                        cname,
                        &meta,
                        raw,
                        &decoded,
                    );
                }
            }
            Err(DecodeError::UnrecognizedPacket { container, .. }) => {
                self.unrecognized_packets += 1;
                if self.total_packets <= self.max_packets {
                    if !self.first_pkt_entry {
                        self.packets_json.push(',');
                    }
                    self.first_pkt_entry = false;
                    append_unrecognized_packet_json(
                        &mut self.packets_json,
                        &container,
                        &meta,
                        raw.len(),
                    );
                }
            }
            Err(err) => {
                self.failed_packets += 1;
                if self.total_packets <= self.max_packets {
                    if !self.first_pkt_entry {
                        self.packets_json.push(',');
                    }
                    self.first_pkt_entry = false;
                    append_decode_error_json(&mut self.packets_json, &err, &meta, raw.len());
                }
            }
        }
    }

    fn finish_packets_json(&mut self) {
        self.packets_json.push(']');
    }
}

/// Decodes a packet stream (raw CCSDS or `.pcap`) against an XTCE 1.2 XML string and returns JSON.
///
/// # Errors
///
/// Returns an error string if the XTCE XML cannot be parsed or has no root container.
pub fn decode_xtce_and_packets_to_json(
    xml_str: &str,
    pkt_bytes: &[u8],
    max_packets: usize,
) -> Result<String, String> {
    let db = XtceDb::from_xml(xml_str).map_err(|e| e.to_string())?;
    let stats = db.stats();
    let decoder = Decoder::new(&db).map_err(|e| e.to_string())?;

    let (is_pcap, extracted) = extract_packets_if_pcap(pkt_bytes);
    let stream: &[u8] = if is_pcap { &extracted } else { pkt_bytes };

    let root_name = db
        .space_systems()
        .first()
        .map_or("Unknown", |ss| db.name(ss.name));

    let mut acc = PacketBatchAccumulator::new(max_packets);

    for framed_res in PacketIter::new(stream, 0) {
        let Ok(framed) = framed_res else {
            acc.failed_packets += 1;
            break;
        };
        acc.process_packet(&db, &decoder, framed.bytes());
    }
    acc.finish_packets_json();

    let mut out = String::with_capacity(acc.packets_json.len() + 1024);
    out.push_str("{\"ok\":true,\"root_space_system\":");
    push_json_str(&mut out, root_name);
    let _ = write!(
        out,
        ",\"is_pcap\":{is_pcap},\"input_bytes\":{},\"stream_bytes\":{},\"total_packets\":{},\"decoded_packets\":{},\"unrecognized_packets\":{},\"failed_packets\":{},\"crc_valid_packets\":{}",
        pkt_bytes.len(),
        acc.payload_bytes,
        acc.total_packets,
        acc.decoded_packets,
        acc.unrecognized_packets,
        acc.failed_packets,
        acc.crc_valid_packets
    );
    append_db_stats_json(&mut out, &stats);
    append_container_distribution_json(&mut out, &acc.container_counts);
    out.push_str(",\"packets\":");
    out.push_str(&acc.packets_json);
    out.push('}');

    Ok(out)
}

/// Reassembles fixed-length CCSDS 132.0-B-3 TM Transfer Frames into CCSDS 133.0-B-2 Space
/// Packets and decodes them against an XTCE 1.2 XML definition, returning a JSON report.
///
/// `vcid_filter < 0` accepts all Virtual Channels (`0..=7`); values `0..=7` filter packet
/// reassembly to that single Virtual Channel.
///
/// # Errors
///
/// Returns an error string if `vcid_filter > 7`, `frame_length` is smaller than the minimum
/// valid TM transfer frame length, or the XTCE XML cannot be parsed / has no root container.
pub fn decode_tm_frames_to_json(
    xml_str: &str,
    frames_bytes: &[u8],
    frame_length: usize,
    has_fecf: bool,
    vcid_filter: i32,
    max_packets: usize,
) -> Result<String, String> {
    let virtual_channel = if vcid_filter < 0 {
        None
    } else if vcid_filter <= 7 {
        Some(vcid_filter as u8)
    } else {
        return Err(format!(
            "invalid VCID filter {vcid_filter} (expected < 0 for all or 0..=7)"
        ));
    };

    let min_frame_len = TM_PRIMARY_HEADER_LEN + if has_fecf { TM_FECF_LEN } else { 0 };
    if frame_length < min_frame_len {
        return Err(format!(
            "TM transfer frame length {frame_length} is below minimum {min_frame_len} byte(s)"
        ));
    }

    let db = XtceDb::from_xml(xml_str).map_err(|e| e.to_string())?;
    let stats = db.stats();
    let decoder = Decoder::new(&db).map_err(|e| e.to_string())?;

    let root_name = db
        .space_systems()
        .first()
        .map_or("Unknown", |ss| db.name(ss.name));

    let mut reassembler = TmFrameReassembler::new(TmFrameConfig {
        frame_length,
        has_fecf,
        virtual_channel,
    });

    let mut frames_processed = 0usize;
    let mut fecf_errors = 0usize;
    let mut frame_errors = 0usize;
    let mut vcid_counts = [0usize; 8];
    let mut acc = PacketBatchAccumulator::new(max_packets);

    let chunks = frames_bytes.chunks_exact(frame_length);
    let trailing_bytes = chunks.remainder().len();

    for chunk in chunks {
        frames_processed += 1;
        match reassembler.push_frame_with(chunk, |packet_bytes| {
            acc.process_packet(&db, &decoder, packet_bytes);
        }) {
            Ok(header) => {
                vcid_counts[usize::from(header.virtual_channel_id)] += 1;
            }
            Err(TmFrameError::FecfMismatch { .. }) => {
                fecf_errors += 1;
            }
            Err(_) => {
                frame_errors += 1;
            }
        }
    }
    acc.finish_packets_json();

    let mut out = String::with_capacity(acc.packets_json.len() + 1024);
    out.push_str("{\"ok\":true,\"root_space_system\":");
    push_json_str(&mut out, root_name);
    let _ = write!(
        out,
        ",\"frame_length\":{frame_length},\"has_fecf\":{has_fecf},\"vcid_filter\":"
    );
    if let Some(vcid) = virtual_channel {
        let _ = write!(out, "{vcid}");
    } else {
        out.push_str("null");
    }
    let _ = write!(
        out,
        ",\"input_bytes\":{},\"trailing_bytes\":{trailing_bytes},\"frames_processed\":{frames_processed},\"fecf_errors\":{fecf_errors},\"frame_errors\":{frame_errors},\"vcid_counts\":",
        frames_bytes.len()
    );
    append_vcid_counts_json(&mut out, &vcid_counts);
    let _ = write!(
        out,
        ",\"packets_reassembled\":{},\"decoded_packets\":{},\"unrecognized_packets\":{},\"failed_packets\":{},\"crc_valid_packets\":{},\"stream_bytes\":{}",
        acc.total_packets,
        acc.decoded_packets,
        acc.unrecognized_packets,
        acc.failed_packets,
        acc.crc_valid_packets,
        acc.payload_bytes
    );
    append_db_stats_json(&mut out, &stats);
    append_container_distribution_json(&mut out, &acc.container_counts);
    out.push_str(",\"packets\":");
    out.push_str(&acc.packets_json);
    out.push('}');

    Ok(out)
}

/// Reassembles fixed-length CCSDS 732.0-B-4 AOS Transfer Frames (`M_PDU` service) into
/// CCSDS 133.0-B-2 Space Packets and decodes them against an XTCE 1.2 XML definition,
/// returning a JSON report.
///
/// `vcid_filter < 0` accepts all Virtual Channels (`0..=63`); values `0..=63` filter packet
/// reassembly to that single Virtual Channel.
///
/// # Errors
///
/// Returns an error string if `vcid_filter > 63`, `frame_length` is smaller than the minimum
/// valid AOS transfer frame length, or the XTCE XML cannot be parsed / has no root container.
#[allow(clippy::too_many_arguments)]
pub fn decode_aos_frames_to_json(
    xml_str: &str,
    frames_bytes: &[u8],
    frame_length: usize,
    insert_zone_len: usize,
    has_ocf: bool,
    has_fecf: bool,
    vcid_filter: i32,
    max_packets: usize,
) -> Result<String, String> {
    let virtual_channel = if vcid_filter < 0 {
        None
    } else if vcid_filter <= i32::from(AOS_MAX_VCID) {
        Some(vcid_filter as u8)
    } else {
        return Err(format!(
            "invalid AOS VCID filter {vcid_filter} (expected < 0 for all or 0..={AOS_MAX_VCID})"
        ));
    };

    let min_frame_len = AOS_PRIMARY_HEADER_LEN
        .saturating_add(insert_zone_len)
        .saturating_add(AOS_MPDU_HEADER_LEN)
        .saturating_add(if has_ocf { AOS_OCF_LEN } else { 0 })
        .saturating_add(if has_fecf { AOS_FECF_LEN } else { 0 });
    if frame_length < min_frame_len {
        return Err(format!(
            "AOS transfer frame length {frame_length} is below minimum {min_frame_len} byte(s)"
        ));
    }

    let db = XtceDb::from_xml(xml_str).map_err(|e| e.to_string())?;
    let stats = db.stats();
    let decoder = Decoder::new(&db).map_err(|e| e.to_string())?;

    let root_name = db
        .space_systems()
        .first()
        .map_or("Unknown", |ss| db.name(ss.name));

    let mut reassembler = AosFrameReassembler::new(AosFrameConfig {
        frame_length,
        insert_zone_length: insert_zone_len,
        has_ocf,
        has_fecf,
        virtual_channel,
    });

    let mut frames_processed = 0usize;
    let mut fecf_errors = 0usize;
    let mut frame_errors = 0usize;
    let mut vcid_counts = [0usize; (AOS_MAX_VCID as usize) + 1];
    let mut acc = PacketBatchAccumulator::new(max_packets);

    let chunks = frames_bytes.chunks_exact(frame_length);
    let trailing_bytes = chunks.remainder().len();

    for chunk in chunks {
        frames_processed += 1;
        match reassembler.push_frame_with(chunk, |packet_bytes| {
            acc.process_packet(&db, &decoder, packet_bytes);
        }) {
            Ok(header) => {
                if let Some(count) = vcid_counts.get_mut(usize::from(header.virtual_channel_id)) {
                    *count += 1;
                }
            }
            Err(AosFrameError::FecfMismatch { .. }) => {
                fecf_errors += 1;
            }
            Err(_) => {
                frame_errors += 1;
            }
        }
    }
    acc.finish_packets_json();

    let mut out = String::with_capacity(acc.packets_json.len() + 1024);
    out.push_str("{\"ok\":true,\"root_space_system\":");
    push_json_str(&mut out, root_name);
    let _ = write!(
        out,
        ",\"frame_length\":{frame_length},\"insert_zone_len\":{insert_zone_len},\"has_ocf\":{has_ocf},\"has_fecf\":{has_fecf},\"vcid_filter\":"
    );
    if let Some(vcid) = virtual_channel {
        let _ = write!(out, "{vcid}");
    } else {
        out.push_str("null");
    }
    let _ = write!(
        out,
        ",\"input_bytes\":{},\"trailing_bytes\":{trailing_bytes},\"frames_processed\":{frames_processed},\"fecf_errors\":{fecf_errors},\"frame_errors\":{frame_errors},\"vcid_counts\":",
        frames_bytes.len()
    );
    append_vcid_counts_json(&mut out, &vcid_counts);
    let _ = write!(
        out,
        ",\"packets_reassembled\":{},\"decoded_packets\":{},\"unrecognized_packets\":{},\"failed_packets\":{},\"crc_valid_packets\":{},\"stream_bytes\":{}",
        acc.total_packets,
        acc.decoded_packets,
        acc.unrecognized_packets,
        acc.failed_packets,
        acc.crc_valid_packets,
        acc.payload_bytes
    );
    append_db_stats_json(&mut out, &stats);
    append_container_distribution_json(&mut out, &acc.container_counts);
    out.push_str(",\"packets\":");
    out.push_str(&acc.packets_json);
    out.push('}');

    Ok(out)
}

/// Reassembles variable- or fixed-length CCSDS 732.1-B-2 USLP Transfer Frames (`TFDF` rule
/// `0b000`) into CCSDS 133.0-B-2 Space Packets and decodes them against an XTCE 1.2 XML
/// definition, returning a JSON report.
///
/// `vcid_filter < 0` accepts all Virtual Channels (`0..=63`); values `0..=63` filter packet
/// reassembly to that single Virtual Channel. `map_filter < 0` accepts all MAP IDs (`0..=15`);
/// values `0..=15` filter packet reassembly to that single MAP ID.
///
/// # Errors
///
/// Returns an error string if `vcid_filter > 63`, `map_filter > 15`, or the XTCE XML cannot be
/// parsed / has no root container.
#[allow(clippy::too_many_arguments)]
pub fn decode_uslp_frames_to_json(
    xml_str: &str,
    frames_bytes: &[u8],
    insert_zone_len: usize,
    has_fecf: bool,
    vcid_filter: i32,
    map_filter: i32,
    max_packets: usize,
) -> Result<String, String> {
    let virtual_channel = if vcid_filter < 0 {
        None
    } else if vcid_filter <= i32::from(USLP_MAX_VCID) {
        Some(vcid_filter as u8)
    } else {
        return Err(format!(
            "invalid USLP VCID filter {vcid_filter} (expected < 0 for all or 0..={USLP_MAX_VCID})"
        ));
    };

    let map_id = if map_filter < 0 {
        None
    } else if map_filter <= i32::from(USLP_MAX_MAP_ID) {
        Some(map_filter as u8)
    } else {
        return Err(format!(
            "invalid USLP MAP ID filter {map_filter} (expected < 0 for all or 0..={USLP_MAX_MAP_ID})"
        ));
    };

    let db = XtceDb::from_xml(xml_str).map_err(|e| e.to_string())?;
    let stats = db.stats();
    let decoder = Decoder::new(&db).map_err(|e| e.to_string())?;

    let root_name = db
        .space_systems()
        .first()
        .map_or("Unknown", |ss| db.name(ss.name));

    let mut reassembler = UslpFrameReassembler::new(UslpFrameConfig {
        insert_zone_length: insert_zone_len,
        has_fecf,
        virtual_channel,
        map_id,
    })
    .map_err(|e| e.to_string())?;

    let mut frames_processed = 0usize;
    let mut fecf_errors = 0usize;
    let mut frame_errors = 0usize;
    let mut trailing_bytes = 0usize;
    let mut vcid_counts = [0usize; (USLP_MAX_VCID as usize) + 1];
    let mut map_counts = [0usize; (USLP_MAX_MAP_ID as usize) + 1];
    let mut acc = PacketBatchAccumulator::new(max_packets);
    let mut offset = 0usize;

    while offset < frames_bytes.len() {
        let Some(remaining) = frames_bytes.get(offset..) else {
            break;
        };
        if remaining.len() < USLP_MIN_PRIMARY_HEADER_LEN {
            trailing_bytes = remaining.len();
            break;
        }
        let header = match UslpFrameHeader::parse(remaining) {
            Ok(header) => header,
            Err(UslpFrameError::FrameTooShort { .. }) => {
                trailing_bytes = remaining.len();
                break;
            }
            Err(_) => {
                frame_errors += 1;
                break;
            }
        };
        let frame_len = header.total_frame_len();
        if frame_len < header.header_len() {
            frame_errors += 1;
            break;
        }
        if frame_len > remaining.len() {
            trailing_bytes = remaining.len();
            break;
        }
        let Some(frame) = remaining.get(..frame_len) else {
            trailing_bytes = remaining.len();
            break;
        };
        frames_processed += 1;
        match reassembler.push_frame_with(frame, |packet_bytes| {
            acc.process_packet(&db, &decoder, packet_bytes);
        }) {
            Ok(()) => {
                if let Some(count) = vcid_counts.get_mut(usize::from(header.virtual_channel_id)) {
                    *count += 1;
                }
                if let Some(count) = map_counts.get_mut(usize::from(header.map_id)) {
                    *count += 1;
                }
            }
            Err(UslpFrameError::FecfMismatch { .. }) => {
                fecf_errors += 1;
            }
            Err(_) => {
                frame_errors += 1;
            }
        }
        offset += frame_len;
    }
    acc.finish_packets_json();

    let mut out = String::with_capacity(acc.packets_json.len() + 1024);
    out.push_str("{\"ok\":true,\"root_space_system\":");
    push_json_str(&mut out, root_name);
    let _ = write!(
        out,
        ",\"insert_zone_len\":{insert_zone_len},\"has_fecf\":{has_fecf},\"vcid_filter\":"
    );
    if let Some(vcid) = virtual_channel {
        let _ = write!(out, "{vcid}");
    } else {
        out.push_str("null");
    }
    out.push_str(",\"map_filter\":");
    if let Some(mid) = map_id {
        let _ = write!(out, "{mid}");
    } else {
        out.push_str("null");
    }
    let _ = write!(
        out,
        ",\"input_bytes\":{},\"trailing_bytes\":{trailing_bytes},\"frames_processed\":{frames_processed},\"fecf_errors\":{fecf_errors},\"frame_errors\":{frame_errors},\"vcid_counts\":",
        frames_bytes.len()
    );
    append_vcid_counts_json(&mut out, &vcid_counts);
    out.push_str(",\"map_counts\":");
    append_vcid_counts_json(&mut out, &map_counts);
    let _ = write!(
        out,
        ",\"packets_reassembled\":{},\"decoded_packets\":{},\"unrecognized_packets\":{},\"failed_packets\":{},\"crc_valid_packets\":{},\"stream_bytes\":{}",
        acc.total_packets,
        acc.decoded_packets,
        acc.unrecognized_packets,
        acc.failed_packets,
        acc.crc_valid_packets,
        acc.payload_bytes
    );
    append_db_stats_json(&mut out, &stats);
    append_container_distribution_json(&mut out, &acc.container_counts);
    out.push_str(",\"packets\":");
    out.push_str(&acc.packets_json);
    out.push('}');

    Ok(out)
}

fn append_db_stats_json(out: &mut String, stats: &xtce_model::Stats) {
    let _ = write!(
        out,
        ",\"db_stats\":{{\"space_systems\":{},\"parameters\":{},\"parameter_types\":{},\"containers\":{},\"meta_commands\":{},\"unsupported\":{}}}",
        stats.space_systems,
        stats.parameters,
        stats.parameter_types,
        stats.containers,
        stats.meta_commands,
        stats.unsupported
    );
}

fn append_container_distribution_json(out: &mut String, container_counts: &[(&str, usize)]) {
    out.push_str(",\"container_distribution\":[");
    for (i, (cname, ccount)) in container_counts.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"container\":");
        push_json_str(out, cname);
        let _ = write!(out, ",\"count\":{ccount}}}");
    }
    out.push(']');
}

fn append_vcid_counts_json(out: &mut String, vcid_counts: &[usize]) {
    out.push('{');
    let mut first = true;
    for (vcid, &count) in vcid_counts.iter().enumerate() {
        if count > 0 {
            if !first {
                out.push(',');
            }
            first = false;
            let _ = write!(out, "\"{vcid}\":{count}");
        }
    }
    out.push('}');
}

fn append_decoded_packet_json(
    out: &mut String,
    db: &XtceDb,
    cname: &str,
    meta: &PacketMeta,
    raw: &[u8],
    decoded: &xtce_decode::DecodedPacket<'_, '_>,
) {
    let max_alarm = decoded
        .values()
        .iter()
        .map(|pval| pval.alarm_level(db))
        .max()
        .unwrap_or(AlarmLevel::Normal);

    let _ = write!(
        out,
        "{{\"index\":{},\"status\":\"decoded\",\"container\":",
        meta.index
    );
    push_json_str(out, cname);
    let _ = write!(
        out,
        ",\"apid\":\"0x{:03X}\",\"apid_num\":{},\"seq_count\":{},\"direction\":\"{}\",\"length\":{},\"bits_consumed\":{},\"trailing_bits\":{},\"crc_ok\":{},\"crc_hex\":\"0x{:04X}\",\"max_alarm\":\"{}\"",
        meta.apid,
        meta.apid,
        meta.seq_count,
        if meta.pkt_type == 1 { "TC" } else { "TM" },
        raw.len(),
        decoded.bits_consumed(),
        decoded.trailing_bits(),
        meta.crc_ok,
        meta.crc_val,
        max_alarm.label()
    );

    if let Some((dir, st, sub, coarse_s)) = meta.pus_info {
        let _ = write!(
            out,
            ",\"pus_label\":\"{dir}[{st},{sub}]\",\"pus_service\":{st},\"pus_subtype\":{sub},\"cuc_coarse_s\":{coarse_s}"
        );
    } else {
        out.push_str(",\"pus_label\":null");
    }

    out.push_str(",\"hex_preview\":\"");
    for (bi, b) in raw.iter().take(28).enumerate() {
        if bi > 0 {
            out.push(' ');
        }
        let _ = write!(out, "{b:02X}");
    }
    if raw.len() > 28 {
        out.push_str(" ...");
    }
    out.push('"');

    out.push_str(",\"parameters\":[");
    for (pi, (pname, pval)) in decoded.iter_named().enumerate() {
        if pi > 0 {
            out.push(',');
        }
        append_decoded_param_json(out, db, pname, pval);
    }
    out.push_str("]}");
}

fn append_decoded_param_json(
    out: &mut String,
    db: &XtceDb,
    pname: &str,
    pval: &xtce_decode::ParameterValue<'_, '_>,
) {
    let unit_str = db
        .type_of(pval.parameter)
        .and_then(|ty| ty.units.first())
        .map_or("", |uid| db.name(*uid));
    let alarm = pval.alarm_level(db).label();
    let valid_range = pval.is_within_valid_range(db);

    out.push_str("{\"name\":");
    push_json_str(out, pname);
    out.push_str(",\"raw\":\"");
    let _ = write!(JsonEscapingWriter(out), "{}", pval.raw);
    out.push_str("\",\"eng\":\"");
    let _ = write!(JsonEscapingWriter(out), "{}", pval.eng);
    out.push_str("\",\"unit\":");
    push_json_str(out, unit_str);
    let _ = write!(
        out,
        ",\"alarm\":\"{alarm}\",\"valid_range\":{valid_range},\"bit_offset\":{},\"bit_width\":{}}}",
        pval.bit_offset, pval.bit_width
    );
}

fn append_unrecognized_packet_json(
    out: &mut String,
    container: &str,
    meta: &PacketMeta,
    len: usize,
) {
    let _ = write!(
        out,
        "{{\"index\":{},\"status\":\"unrecognized\",\"container\":",
        meta.index
    );
    push_json_str(out, container);
    let _ = write!(
        out,
        ",\"apid\":\"0x{:03X}\",\"apid_num\":{},\"seq_count\":{},\"direction\":\"{}\",\"length\":{},\"crc_ok\":{},\"crc_hex\":\"0x{:04X}\",\"max_alarm\":\"NORMAL\",\"parameters\":[]}}",
        meta.apid,
        meta.apid,
        meta.seq_count,
        if meta.pkt_type == 1 { "TC" } else { "TM" },
        len,
        meta.crc_ok,
        meta.crc_val
    );
}

fn append_decode_error_json(out: &mut String, err: &DecodeError, meta: &PacketMeta, len: usize) {
    let _ = write!(
        out,
        "{{\"index\":{},\"status\":\"error\",\"error\":\"",
        meta.index
    );
    let _ = write!(JsonEscapingWriter(out), "{err}");
    let _ = write!(
        out,
        "\",\"apid\":\"0x{:03X}\",\"seq_count\":{},\"length\":{},\"crc_ok\":{},\"max_alarm\":\"NORMAL\",\"parameters\":[]}}",
        meta.apid, meta.seq_count, len, meta.crc_ok
    );
}

/// Deterministic `SplitMix64` PRNG for client-side WASM telemetry simulation.
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    const fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    const fn jitter_i16(&mut self, span: u16) -> i16 {
        if span == 0 {
            return 0;
        }
        let r = (self.next_u64() % ((span as u64) * 2 + 1)) as i16;
        r - (span as i16)
    }
}

/// Generates a deterministic sequence of CCSDS / ECSS PUS-C frames in memory.
#[must_use]
pub fn generate_pus_stream_bytes(scenario_id: u32, packet_count: usize, seed: u64) -> Vec<u8> {
    let mut rng = SplitMix64::new(seed);
    let mut stream = Vec::with_capacity(packet_count * 36);

    let apid: u16 = 0x010;
    let destination_id: u16 = 0x0001;
    let mut seq_count: u16 = 0;
    let mut msg_counter: u16 = 0;
    let mut uptime_s: u32 = 100;
    let mut mode: u8 = 2; // NOMINAL
    let mut frame_buf = [0u8; MAX_HIL_FRAME_LEN];
    let fault_step = (packet_count / 2).max(1);

    for step in 0..packet_count {
        uptime_s = uptime_s.wrapping_add(1);
        let v_jitter = rng.jitter_i16(25);
        let t_jitter = rng.jitter_i16(10);

        let mut bus_voltage_mv: u16 = (28_200i32 + i32::from(v_jitter)) as u16;
        let mut obc_temp_cdeg: i16 = 2_250 + t_jitter;

        match scenario_id {
            1 if step >= fault_step => {
                let drop = ((step - fault_step + 1) * 900).min(6_800) as u16;
                bus_voltage_mv = bus_voltage_mv.saturating_sub(drop);
                if bus_voltage_mv < 24_000 {
                    mode = 0;
                }
            }
            2 if step >= fault_step => {
                let rise = ((step - fault_step + 1) * 650).min(4_600) as i16;
                obc_temp_cdeg = obc_temp_cdeg.saturating_add(rise);
                if obc_temp_cdeg > 5_500 {
                    mode = 0;
                }
            }
            3 if step == fault_step => {
                seq_count = (seq_count + 17) & 0x3FFF;
            }
            4 if step == fault_step => {
                uptime_s = 1;
                seq_count = 0;
                mode = 0;
            }
            5 if step >= fault_step => {
                mode = 0;
            }
            6 if step == fault_step + 1 => {
                bus_voltage_mv = 35_900;
                obc_temp_cdeg = 8_500;
            }
            _ => {}
        }

        let (service, subtype, payload_len, payload) = if step == fault_step && scenario_id != 0 {
            let (ev_id, aux_val): (u16, u16) = match scenario_id {
                1 => (0x1201, bus_voltage_mv),
                2 => (0x1202, obc_temp_cdeg as u16),
                3 => (0x0502, 17),
                4 => (0x0503, 1),
                5 => (0x0504, 0),
                6 => (0x0505, 0xFFFF),
                _ => (0x0000, 0),
            };
            let id_b = ev_id.to_be_bytes();
            let aux_b = aux_val.to_be_bytes();
            let mut app = [0u8; 11];
            app[0] = id_b[0];
            app[1] = id_b[1];
            app[2] = aux_b[0];
            app[3] = aux_b[1];
            (5u8, 2u8, 4usize, app)
        } else if step % 5 == 4 {
            (17u8, 2u8, 0usize, [0u8; 11])
        } else {
            let hk = ObcHousekeeping {
                uptime_s,
                bus_voltage_mv,
                obc_temp_cdeg,
                mode,
            };
            (3u8, 25u8, 11usize, hk.to_app_data())
        };

        let params = TmParams {
            apid,
            sequence_count: seq_count,
            service,
            subtype,
            msg_counter,
            destination_id,
            timestamp: CucTimestamp {
                coarse_seconds: uptime_s,
                fine_subseconds: 0,
            },
        };

        if let Ok(written) = encode_tm(&params, &payload[..payload_len], &mut frame_buf) {
            stream.extend_from_slice(&frame_buf[..written]);
        }

        seq_count = (seq_count + 1) & 0x3FFF;
        msg_counter = msg_counter.wrapping_add(1);
    }

    stream
}

/// Wraps a raw CCSDS packet stream in a libpcap (`.pcap`, `DLT_USER0 = 147`) capture buffer.
#[must_use]
pub fn wrap_in_pcap(raw_stream: &[u8]) -> Vec<u8> {
    const GLOBAL_HEADER: [u8; 24] = [
        0xD4, 0xC3, 0xB2, 0xA1, 0x02, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0xFF, 0xFF, 0x00, 0x00, 0x93, 0x00, 0x00, 0x00,
    ];
    let mut out = Vec::with_capacity(24 + raw_stream.len() + 256);
    out.extend_from_slice(&GLOBAL_HEADER);

    for (idx, framed_res) in PacketIter::new(raw_stream, 0).enumerate() {
        let Ok(framed) = framed_res else {
            break;
        };
        let bytes = framed.bytes();
        let pkt_len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        let idx_u32 = u32::try_from(idx).unwrap_or(u32::MAX);
        let seconds = idx_u32 / 1_000;
        let micros = (idx_u32 % 1_000) * 1_000;

        out.extend_from_slice(&seconds.to_le_bytes());
        out.extend_from_slice(&micros.to_le_bytes());
        out.extend_from_slice(&pkt_len.to_le_bytes());
        out.extend_from_slice(&pkt_len.to_le_bytes());
        out.extend_from_slice(bytes);
    }
    out
}

/// Generates fixed-length CCSDS 132.0-B-3 TM Transfer Frames packing and fragmenting a
/// deterministic ECSS PUS-C telemetry stream (`scenario_id`).
///
/// Each frame contains:
/// * a 6-byte TM Primary Header (`version = 0`, `scid = 0x0123`, `vcid`, `ocf_flag = 1`,
///   incrementing `mc_fc`/`vc_fc`, `secondary_header_flag = 0`, `synch_flag = 0`,
///   `packet_order_flag = 0`, `segment_length_id = 3`, exact 11-bit `first_header_pointer`),
/// * a fixed-length Transfer Frame Data Field (with a trailing CCSDS Idle Packet of
///   `APID = 0x07FF` when at least 7 bytes remain in the final frame, or `0x00` padding when
///   fewer than 7 bytes remain),
/// * a 4-byte Operational Control Field carrying a nominal COP-1 [`Clcw`], and
/// * a 2-byte big-endian CRC-16-CCITT FECF.
///
/// When `corrupt_frame_idx >= 0`, the final byte of that 0-based frame index is XOR-flipped
/// with `0xFF` so downstream decoders flag an FECF mismatch.
///
/// # Errors
///
/// Returns an error string if `vcid > 7` or `frame_len` is outside `16..=2048`.
pub fn generate_tm_frames(
    scenario_id: u32,
    packet_count: usize,
    frame_len: usize,
    vcid: u8,
    corrupt_frame_idx: i32,
) -> Result<Vec<u8>, String> {
    const SCID: u16 = 0x0123;
    const DEFAULT_SEED: u64 = 42;
    const OVERHEAD_LEN: usize = TM_PRIMARY_HEADER_LEN + TM_OCF_LEN + TM_FECF_LEN;

    if vcid > 7 {
        return Err(format!("invalid VCID {vcid} (expected 0..=7)"));
    }
    if !(16..=2048).contains(&frame_len) {
        return Err(format!(
            "invalid TM frame length {frame_len} (expected 16..=2048)"
        ));
    }

    let count = packet_count.clamp(1, 5_000);
    let data_field_len = frame_len - OVERHEAD_LEN;
    let raw_stream = generate_pus_stream_bytes(scenario_id, count, DEFAULT_SEED);

    let mut pkt_starts = Vec::with_capacity(count);
    let mut offset = 0usize;
    for framed_res in PacketIter::new(&raw_stream, 0) {
        let Ok(framed) = framed_res else {
            break;
        };
        pkt_starts.push(offset);
        offset += framed.bytes().len();
    }

    let frame_count = raw_stream.len().div_ceil(data_field_len).max(1);
    let mut out = Vec::with_capacity(frame_count * frame_len);
    let mut start_cursor = 0usize;

    for frame_idx in 0..frame_count {
        let data_start = frame_idx * data_field_len;
        let data_end = (data_start + data_field_len).min(raw_stream.len());
        let used = data_end - data_start;
        let remaining = data_field_len - used;

        while start_cursor < pkt_starts.len() && pkt_starts[start_cursor] < data_start {
            start_cursor += 1;
        }

        let fhp = if start_cursor < pkt_starts.len() && pkt_starts[start_cursor] < data_end {
            (pkt_starts[start_cursor] - data_start) as u16
        } else if frame_idx + 1 == frame_count && remaining >= 7 {
            used as u16
        } else {
            FHP_NO_HEADER
        };

        let frame_byte_start = out.len();
        let word0 = ((SCID & 0x03FF) << 4) | (u16::from(vcid & 0x07) << 1) | 1;
        let mc_fc = (frame_idx & 0xFF) as u8;
        let vc_fc = (frame_idx & 0xFF) as u8;
        let b4 = 0b0001_1000 | (((fhp >> 8) & 0x07) as u8);
        let b5 = (fhp & 0xFF) as u8;

        out.extend_from_slice(&word0.to_be_bytes());
        out.push(mc_fc);
        out.push(vc_fc);
        out.push(b4);
        out.push(b5);

        out.extend_from_slice(&raw_stream[data_start..data_end]);
        if remaining >= 7 {
            let idle_data_len = (remaining - 7) as u16;
            out.extend_from_slice(&IDLE_PACKET_APID.to_be_bytes());
            out.extend_from_slice(&0xC000u16.to_be_bytes());
            out.extend_from_slice(&idle_data_len.to_be_bytes());
            out.resize(out.len() + remaining - 6, 0x00);
        } else if remaining > 0 {
            out.resize(out.len() + remaining, 0x00);
        }

        let clcw = Clcw {
            control_word_type: 0,
            clcw_version: 0,
            status_field: 0,
            cop_in_effect: 1,
            virtual_channel_id: vcid,
            rsvd_spare: 0,
            no_rf_available: false,
            no_bit_lock: false,
            lockout: false,
            wait: false,
            retransmit: false,
            farm_b_counter: 0,
            report_value: vc_fc,
        };
        let ocf = clcw
            .encode()
            .map_err(|e| format!("CLCW encode error: {e}"))?;
        out.extend_from_slice(&ocf);

        let crc = crc16_ccitt(&out[frame_byte_start..]);
        out.extend_from_slice(&crc.to_be_bytes());

        if corrupt_frame_idx >= 0 && (corrupt_frame_idx as usize) == frame_idx {
            let last = out.len() - 1;
            out[last] ^= 0xFF;
        }
    }

    Ok(out)
}

/// Generates fixed-length CCSDS 732.0-B-4 AOS Transfer Frames (`M_PDU` service) packing and
/// fragmenting a deterministic ECSS PUS-C telemetry stream (`scenario_id`).
///
/// Each frame contains:
/// * a 6-byte AOS Primary Header (`version = 1`, `scid = 0x0123 & 0x00FF`, `vcid`, 24-bit
///   incrementing `vc_fc`, signaling byte `0x00`),
/// * a 4-byte Insert Zone (`[0xA0, 0x50, 0x00, vc_fc & 0xFF]`),
/// * a 2-byte `M_PDU` Header carrying the exact 11-bit First Header Pointer,
/// * a fixed-length Packet Zone (with a trailing CCSDS Idle Packet of `APID = 0x07FF` when at
///   least 7 bytes remain in the final frame, or `0x00` padding when fewer than 7 bytes remain),
/// * a 4-byte Operational Control Field carrying a nominal COP-1 [`Clcw`], and
/// * a 2-byte big-endian CRC-16-CCITT FECF.
///
/// When `corrupt_frame_idx >= 0`, the final byte of that 0-based frame index is XOR-flipped
/// with `0xFF` so downstream decoders flag an FECF mismatch.
///
/// # Errors
///
/// Returns an error string if `vcid > 63` or `frame_len` is outside `22..=2048`, or if CLCW
/// encoding fails.
pub fn generate_aos_frames(
    scenario_id: u32,
    packet_count: usize,
    frame_len: usize,
    vcid: u8,
    corrupt_frame_idx: i32,
) -> Result<Vec<u8>, String> {
    const SCID: u16 = 0x0123;
    const DEFAULT_SEED: u64 = 42;
    const INSERT_ZONE_LEN: usize = 4;
    const OVERHEAD_LEN: usize =
        AOS_PRIMARY_HEADER_LEN + INSERT_ZONE_LEN + AOS_MPDU_HEADER_LEN + AOS_OCF_LEN + AOS_FECF_LEN;

    if vcid > AOS_MAX_VCID {
        return Err(format!(
            "invalid AOS VCID {vcid} (expected 0..={AOS_MAX_VCID})"
        ));
    }
    if !(22..=2048).contains(&frame_len) {
        return Err(format!(
            "invalid AOS frame length {frame_len} (expected 22..=2048)"
        ));
    }

    let count = packet_count.clamp(1, 5_000);
    let packet_zone_len = frame_len - OVERHEAD_LEN;
    let raw_stream = generate_pus_stream_bytes(scenario_id, count, DEFAULT_SEED);

    let mut pkt_starts = Vec::with_capacity(count);
    let mut offset = 0usize;
    for framed_res in PacketIter::new(&raw_stream, 0) {
        let Ok(framed) = framed_res else {
            break;
        };
        pkt_starts.push(offset);
        offset += framed.bytes().len();
    }

    let frame_count = raw_stream.len().div_ceil(packet_zone_len).max(1);
    let mut out = Vec::with_capacity(frame_count * frame_len);
    let mut start_cursor = 0usize;
    let word0 = (1u16 << 14) | ((SCID & 0x00FF) << 6) | u16::from(vcid & AOS_MAX_VCID);
    let mut clcw = Clcw {
        control_word_type: 0,
        clcw_version: 0,
        status_field: 0,
        cop_in_effect: 1,
        virtual_channel_id: vcid,
        rsvd_spare: 0,
        no_rf_available: false,
        no_bit_lock: false,
        lockout: false,
        wait: false,
        retransmit: false,
        farm_b_counter: 0,
        report_value: 0,
    };

    for frame_idx in 0..frame_count {
        let data_start = frame_idx * packet_zone_len;
        let data_end = (data_start + packet_zone_len).min(raw_stream.len());
        let used = data_end - data_start;
        let remaining = packet_zone_len - used;

        while start_cursor < pkt_starts.len() && pkt_starts[start_cursor] < data_start {
            start_cursor += 1;
        }

        let fhp = if start_cursor < pkt_starts.len() && pkt_starts[start_cursor] < data_end {
            (pkt_starts[start_cursor] - data_start) as u16
        } else if frame_idx + 1 == frame_count && remaining > 0 {
            used as u16
        } else {
            FHP_NO_HEADER
        };

        let vc_fc = (frame_idx & 0xFF) as u8;
        clcw.report_value = vc_fc;
        write_aos_frame(
            &mut out,
            word0,
            frame_idx,
            vc_fc,
            fhp,
            &raw_stream[data_start..data_end],
            remaining,
            &clcw,
        )?;

        if corrupt_frame_idx >= 0 && (corrupt_frame_idx as usize) == frame_idx {
            if let Some(last) = out.last_mut() {
                *last ^= 0xFF;
            }
        }
    }

    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn write_aos_frame(
    out: &mut Vec<u8>,
    word0: u16,
    frame_idx: usize,
    vc_fc: u8,
    fhp: u16,
    payload: &[u8],
    remaining: usize,
    clcw: &Clcw,
) -> Result<(), String> {
    let frame_byte_start = out.len();
    let fc_bytes = (frame_idx as u32).to_be_bytes();

    // 6-byte AOS Primary Header
    out.extend_from_slice(&word0.to_be_bytes());
    out.push(fc_bytes[1]);
    out.push(fc_bytes[2]);
    out.push(fc_bytes[3]);
    out.push(0x00);

    // 4-byte Insert Zone
    out.extend_from_slice(&[0xA0, 0x50, 0x00, vc_fc]);

    // 2-byte M_PDU Header (11-bit First Header Pointer)
    out.extend_from_slice(&(fhp & 0x07FF).to_be_bytes());

    // Packet Zone
    out.extend_from_slice(payload);
    if remaining >= 7 {
        let idle_data_len = (remaining - 7) as u16;
        out.extend_from_slice(&IDLE_PACKET_APID.to_be_bytes());
        out.extend_from_slice(&0xC000u16.to_be_bytes());
        out.extend_from_slice(&idle_data_len.to_be_bytes());
        out.resize(out.len() + remaining - 6, 0x00);
    } else if remaining > 0 {
        out.resize(out.len() + remaining, 0x00);
    }

    // 4-byte OCF carrying nominal COP-1 CLCW
    let ocf = clcw.encode().map_err(clcw_err_to_string)?;
    out.extend_from_slice(&ocf);

    // 2-byte CRC-16-CCITT FECF
    let crc = crc16_ccitt(&out[frame_byte_start..]);
    out.extend_from_slice(&crc.to_be_bytes());
    Ok(())
}

fn clcw_err_to_string(err: xtce_pus::LinkError) -> String {
    format!("CLCW encode error: {err}")
}

/// Wraps a PUS-C telecommand payload in a CCSDS 232.0-B-4 TC Transfer Frame (with FECF) and a
/// CCSDS 231.0-B-4 CLTU, verifies round-trip decoding via [`decode_cltu`], encodes a nominal
/// COP-1 [`Clcw`], and formats the result as JSON.
///
/// # Errors
///
/// Returns an error string if `pus_tc` is empty or exceeds the TC Transfer Frame limit, if header
/// fields are out of range, or if CLTU / CLCW encoding or verification fails.
pub fn encode_cltu_and_tc_to_json(
    scid: u16,
    vcid: u8,
    seq: u8,
    pus_tc: &[u8],
) -> Result<String, String> {
    const MAX_CLTU_LEN: usize = CLTU_START_SEQ.len()
        + MAX_TC_FRAME_LEN.div_ceil(BCH_DATA_LEN) * BCH_CODEBLOCK_LEN
        + CLTU_TAIL_SEQ.len();

    if pus_tc.is_empty() {
        return Err(String::from("empty PUS TC buffer"));
    }

    let header = TcFrameHeader {
        version: 0,
        bypass_flag: false,
        control_command_flag: false,
        spacecraft_id: scid,
        virtual_channel_id: vcid,
        frame_length: 0,
        frame_sequence_number: seq,
    };

    let mut tc_frame_buf = [0u8; MAX_TC_FRAME_LEN];
    let tc_frame_len = encode_tc_frame(&header, pus_tc, true, &mut tc_frame_buf)
        .map_err(|e| format!("TC frame encode error: {e}"))?;
    let tc_frame = &tc_frame_buf[..tc_frame_len];

    let mut cltu_buf = [0u8; MAX_CLTU_LEN];
    let cltu_len =
        encode_cltu(tc_frame, &mut cltu_buf).map_err(|e| format!("CLTU encode error: {e}"))?;
    let cltu = &cltu_buf[..cltu_len];
    let codeblocks = tc_frame_len.div_ceil(BCH_DATA_LEN);

    let mut decoded_buf = [0u8; MAX_TC_FRAME_LEN + BCH_DATA_LEN];
    let (decoded_len, _corrected) =
        decode_cltu(cltu, &mut decoded_buf).map_err(|e| format!("CLTU decode error: {e}"))?;
    let cltu_decoded_ok = decoded_len >= tc_frame_len && &decoded_buf[..tc_frame_len] == tc_frame;

    let clcw = Clcw {
        control_word_type: 0,
        clcw_version: 0,
        status_field: 0,
        cop_in_effect: 1,
        virtual_channel_id: vcid,
        rsvd_spare: 0,
        no_rf_available: false,
        no_bit_lock: false,
        lockout: false,
        wait: false,
        retransmit: false,
        farm_b_counter: 0,
        report_value: seq.wrapping_add(1),
    };
    let clcw_bytes = clcw
        .encode()
        .map_err(|e| format!("CLCW encode error: {e}"))?;

    let mut out = String::with_capacity(tc_frame_len * 2 + cltu_len * 2 + 160);
    out.push_str("{\"ok\":true,\"tc_frame_hex\":\"");
    write_hex_into(tc_frame, &mut out);
    let _ = write!(out, "\",\"tc_frame_len\":{tc_frame_len},\"cltu_hex\":\"");
    write_hex_into(cltu, &mut out);
    let _ = write!(
        out,
        "\",\"cltu_len\":{cltu_len},\"codeblocks\":{codeblocks},\"clcw_nominal_hex\":\""
    );
    write_hex_into(&clcw_bytes, &mut out);
    let _ = write!(out, "\",\"cltu_decoded_ok\":{cltu_decoded_ok}}}");

    Ok(out)
}

/// Assembles an ECSS-E-ST-70-41C (PUS-C) Telecommand (`TC[service, subtype]`) in WebAssembly
/// linear memory, optionally signs it with a 12-byte SipHash-2-4 dual-use authentication trailer
/// (`TC_AUTH_TRAILER_LEN`), runs it against the `#![no_std]` [`PusResponder`] On-Board Computer
/// simulator, and stores a JSON report of the encoded TC hex, CRC-16-CCITT syndrome, and all
/// closed-loop OBC Telemetry responses (`TM[1,1]`, `TM[1,7]`, `TM[3,25]`, `TM[5,x]`, `TM[17,2]`)
/// in the result buffer.
///
/// # Safety
///
/// If `app_data_len > 0`, `app_data_ptr` must point to a valid byte slice of `app_data_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wasm_encode_pus_tc_and_hil(
    apid: u16,
    seq_count: u16,
    service: u8,
    subtype: u8,
    source_id: u16,
    app_data_ptr: *const u8,
    app_data_len: usize,
    corrupt_crc: u32,
    sign_auth: u32,
    counter: u32,
) -> i32 {
    let app_data: &[u8] = if app_data_ptr.is_null() || app_data_len == 0 {
        &[]
    } else {
        // SAFETY: Caller guarantees `app_data_ptr..app_data_ptr + app_data_len` is valid.
        unsafe { std::slice::from_raw_parts(app_data_ptr, app_data_len.min(180)) }
    };

    match encode_pus_tc_and_hil_to_json(
        apid,
        seq_count,
        service,
        subtype,
        source_id,
        app_data,
        corrupt_crc != 0,
        sign_auth != 0,
        counter,
    ) {
        Ok(json) => {
            store_result(json.into_bytes());
            0
        }
        Err(err) => store_json_error(&err),
    }
}

/// Pure-Rust implementation of [`wasm_encode_pus_tc_and_hil`].
///
/// # Errors
///
/// Returns an error string if the telecommand frame cannot be encoded.
#[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
pub fn encode_pus_tc_and_hil_to_json(
    apid: u16,
    seq_count: u16,
    service: u8,
    subtype: u8,
    source_id: u16,
    app_data: &[u8],
    corrupt_crc: bool,
    sign_auth: bool,
    counter: u32,
) -> Result<String, String> {
    const MISSION_KEY: [u8; 16] = *b"RUSTSPACELAB2027";

    let mut payload_buf = [0u8; 220];
    let copy_len = app_data.len().min(192);
    payload_buf[..copy_len].copy_from_slice(&app_data[..copy_len]);

    let mut total_app_len = copy_len;
    let mut auth_tag_hex = String::new();

    if sign_auth {
        let trailer = build_auth_trailer(&MISSION_KEY, counter, &payload_buf[..copy_len]);
        payload_buf[copy_len..copy_len + trailer.len()].copy_from_slice(&trailer);
        total_app_len += trailer.len();
        write_hex_into(&trailer[4..12], &mut auth_tag_hex);
    }

    let mut tc_buf = [0u8; MAX_HIL_FRAME_LEN];
    let tc_len = encode_tc(
        &TcParams {
            apid: apid & 0x07FF,
            sequence_count: seq_count & 0x3FFF,
            ack: AckFlags::ACCEPT_AND_COMPLETE,
            service,
            subtype,
            source_id,
        },
        &payload_buf[..total_app_len],
        &mut tc_buf,
    )
    .map_err(|e| format!("TC encode error: {e:?}"))?;

    if corrupt_crc && tc_len >= 2 {
        tc_buf[tc_len - 1] ^= 0xFF;
    }

    let crc_valid = verify_crc16_ccitt(&tc_buf[..tc_len]);
    let computed_crc = if tc_len >= 2 {
        u16::from_be_bytes([tc_buf[tc_len - 2], tc_buf[tc_len - 1]])
    } else {
        crc16_ccitt(&tc_buf[..tc_len])
    };

    let mut tc_hex = String::with_capacity(tc_len * 2);
    write_hex_into(&tc_buf[..tc_len], &mut tc_hex);

    let mut responder = PusResponder::new(apid & 0x07FF, 0x0001);
    let mut out_frames = [[0u8; MAX_HIL_FRAME_LEN]; 4];
    let mut out_lens = [0usize; 4];
    let resp_count = responder
        .process_telecommand(&tc_buf[..tc_len], &mut out_frames, &mut out_lens)
        .unwrap_or(0);

    let mut out = String::with_capacity(2048);
    let _ = write!(
        out,
        "{{\"ok\":true,\"tc\":{{\"service\":{service},\"subtype\":{subtype},\"apid\":{},\"seq\":{},\"source_id\":{source_id},\"byte_len\":{tc_len},\"hex\":\"{tc_hex}\",\"crc16\":\"0x{computed_crc:04X}\",\"crc_valid\":{crc_valid},\"signed_siphash\":{sign_auth},\"counter\":{counter},\"siphash_tag\":",
        apid & 0x07FF,
        seq_count & 0x3FFF
    );
    if sign_auth {
        push_json_str(&mut out, &auth_tag_hex);
    } else {
        out.push_str("null");
    }
    out.push_str("},\"obc_responses\":[");

    for idx in 0..resp_count {
        let frame = &out_frames[idx][..out_lens[idx]];
        append_hil_tm_response_json(&mut out, idx, frame);
    }

    out.push_str("]}");
    Ok(out)
}

fn append_hil_tm_response_json(out: &mut String, idx: usize, frame: &[u8]) {
    if idx > 0 {
        out.push(',');
    }
    let mut hex_str = String::with_capacity(frame.len() * 2);
    write_hex_into(frame, &mut hex_str);
    let crc_ok = verify_crc16_ccitt(frame);
    if let Ok(pkt) = PusPacket::parse(frame) {
        let (srv, sub) = match pkt.header {
            PusHeader::Telemetry {
                service, subtype, ..
            }
            | PusHeader::Telecommand {
                service, subtype, ..
            } => (service, subtype),
        };
        let label = pus_tm_label(srv, sub);
        let _ = write!(
            out,
            "{{\"index\":{idx},\"service\":{srv},\"subtype\":{sub},\"label\":",
        );
        push_json_str(out, label);
        let _ = write!(
            out,
            ",\"byte_len\":{},\"crc_valid\":{crc_ok},\"hex\":\"{hex_str}\"}}",
            frame.len()
        );
    } else {
        let _ = write!(
            out,
            "{{\"index\":{idx},\"byte_len\":{},\"crc_valid\":{crc_ok},\"hex\":\"{hex_str}\"}}",
            frame.len()
        );
    }
}

const fn pus_tm_label(service: u8, subtype: u8) -> &'static str {
    match (service, subtype) {
        (1, 1) => "TM[1,1] Telecommand Acceptance Success",
        (1, 2) => "TM[1,2] Telecommand Acceptance Failure (CRC/Reject)",
        (1, 7) => "TM[1,7] Telecommand Execution Completion Success",
        (1, 8) => "TM[1,8] Telecommand Execution Completion Failure",
        (3, 25) => "TM[3,25] OBC Housekeeping Parameter Report",
        (5, 1) => "TM[5,1] Informative On-Board Event Report",
        (5, 2) => "TM[5,2] Low-Severity Anomaly Event Report",
        (5, 4) => "TM[5,4] High-Severity Fault Event Report",
        (6, 6) => "TM[6,6] On-Board Memory Dump Report",
        (6, 10) => "TM[6,10] On-Board Memory CRC-16 Scrub Report",
        (17, 2) => "TM[17,2] Are-You-Alive Connection Test Report",
        _ => "TM[?,?] ECSS PUS-C Telemetry Frame",
    }
}

fn write_hex_into(bytes: &[u8], out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
}

/// Maximum simulated file size for [`wasm_simulate_cfdp_transfer`].
const MAX_CFDP_DEMO_BYTES: usize = 4096;

/// Runs a deterministic end-to-end CCSDS 727.0-B-5 CFDP Class 1 file transfer simulation
/// (`MetadataPdu -> FileDataPdu chunks -> EofPdu`) entirely in memory using
/// [`xtce_pus::CfdpReceiver`], writing the JSON result into the result buffer.
///
/// Pass `corrupt_byte >= 0` (within `0..file_size`) to flip one bit in transit and demonstrate
/// modular 32-bit CCSDS checksum mismatch detection.
///
/// Returns `0` on success, or `1` if the arguments are invalid.
#[unsafe(no_mangle)]
pub extern "C" fn wasm_simulate_cfdp_transfer(
    file_size: usize,
    chunk_size: usize,
    corrupt_byte: i32,
) -> i32 {
    match simulate_cfdp_transfer_to_json(file_size, chunk_size, corrupt_byte) {
        Ok(json) => {
            store_result(json.into_bytes());
            0
        }
        Err(err) => store_json_error(&err),
    }
}

/// Pure-Rust helper backing [`wasm_simulate_cfdp_transfer`].
///
/// # Errors
///
/// Returns an error string when `file_size == 0`, `file_size > 4096`, `chunk_size == 0`,
/// or a PDU fails to encode/parse.
pub fn simulate_cfdp_transfer_to_json(
    file_size: usize,
    chunk_size: usize,
    corrupt_byte: i32,
) -> Result<String, String> {
    if file_size == 0 || file_size > MAX_CFDP_DEMO_BYTES {
        return Err(format!(
            "file_size must be in 1..={MAX_CFDP_DEMO_BYTES}, got {file_size}"
        ));
    }
    if chunk_size == 0 {
        return Err("chunk_size must be greater than 0".to_owned());
    }
    let effective_chunk = chunk_size.min(file_size);

    let mut payload = [0u8; MAX_CFDP_DEMO_BYTES];
    let mut state: u64 = 0x5049_4153_544D_2026;
    for byte in payload.iter_mut().take(file_size) {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        *byte = (state >> 32) as u8;
    }

    let expected_checksum = cfdp_checksum(0, &payload[..file_size]);
    let base_header = CfdpHeader {
        version: CFDP_VERSION,
        pdu_type: CfdpPduType::FileDirective,
        direction: CfdpDirection::TowardReceiver,
        mode: CfdpMode::Unacknowledged,
        crc_flag: false,
        large_file_flag: false,
        data_field_len: 0,
        segmentation_control: false,
        entity_id_len: 2,
        seq_num_len: 2,
        source_entity_id: 0x0101,
        transaction_seq_num: 1,
        destination_entity_id: 0x0202,
    };

    let mut pdu_buf = [0u8; MAX_CFDP_DEMO_BYTES + 64];
    let mut receiver: CfdpReceiver<MAX_CFDP_DEMO_BYTES> = CfdpReceiver::new();
    let mut pdus_sent: usize = 0;

    // 1. Metadata PDU
    let meta = MetadataPdu {
        closure_requested: false,
        checksum_type: 0,
        file_size: file_size as u32,
        source_filename: b"eo_tile.bin",
        destination_filename: b"/gs/eo_tile.bin",
    };
    let meta_len = meta
        .encode_pdu(&base_header, &mut pdu_buf)
        .map_err(|e| e.to_string())?;
    let (_, meta_hdr_len) = CfdpHeader::parse(&pdu_buf[..meta_len]).map_err(|e| e.to_string())?;
    let rx_meta =
        MetadataPdu::parse(&pdu_buf[meta_hdr_len..meta_len]).map_err(|e| e.to_string())?;
    receiver
        .ingest_metadata(&rx_meta)
        .map_err(|e| e.to_string())?;
    pdus_sent += 1;

    // 2. FileData PDUs (streamed in-place with zero heap allocations)
    let corrupt_idx = usize::try_from(corrupt_byte).ok();
    let mut offset = 0usize;
    let mut chunk_buf = [0u8; MAX_CFDP_DEMO_BYTES];
    let fd_header = CfdpHeader {
        pdu_type: CfdpPduType::FileData,
        ..base_header
    };
    while offset < file_size {
        let end = (offset + effective_chunk).min(file_size);
        let len = end - offset;
        let slice = &mut chunk_buf[..len];
        slice.copy_from_slice(&payload[offset..end]);
        if let Some(bad) = corrupt_idx {
            if bad >= offset && bad < end {
                if let Some(b) = slice.get_mut(bad - offset) {
                    *b ^= 0xFF;
                }
            }
        }
        transfer_cfdp_chunk(offset, slice, &fd_header, &mut pdu_buf, &mut receiver)?;
        pdus_sent += 1;
        offset = end;
    }

    // 3. EOF PDU & modular checksum verification
    let eof = EofPdu {
        condition_code: CfdpConditionCode::NoError as u8,
        checksum: expected_checksum,
        file_size: file_size as u32,
    };
    let eof_len = eof
        .encode_pdu(&base_header, &mut pdu_buf)
        .map_err(|e| e.to_string())?;
    let (_, eof_hdr_len) = CfdpHeader::parse(&pdu_buf[..eof_len]).map_err(|e| e.to_string())?;
    let rx_eof = EofPdu::parse(&pdu_buf[eof_hdr_len..eof_len]).map_err(|e| e.to_string())?;
    pdus_sent += 1;

    let (received_checksum, checksum_ok, status) = match receiver.finalize_eof(&rx_eof) {
        Ok((_, sum)) => (sum, true, "COMPLETE_OK"),
        Err(CfdpError::ChecksumMismatch { actual, .. }) => (actual, false, "CHECKSUM_MISMATCH"),
        Err(err) => return Err(err.to_string()),
    };

    let mut out = String::with_capacity(224);
    let _ = write!(
        out,
        "{{\"ok\":true,\"file_size\":{file_size},\"chunk_size\":{effective_chunk},\"pdus_sent\":{pdus_sent},\"expected_checksum_hex\":\"{expected_checksum:08x}\",\"received_checksum_hex\":\"{received_checksum:08x}\",\"checksum_ok\":{checksum_ok},\"status\":\"{status}\"}}"
    );
    Ok(out)
}

fn transfer_cfdp_chunk(
    offset: usize,
    slice: &[u8],
    fd_header: &CfdpHeader,
    pdu_buf: &mut [u8],
    receiver: &mut CfdpReceiver<MAX_CFDP_DEMO_BYTES>,
) -> Result<(), String> {
    let fd = FileDataPdu {
        offset: offset as u32,
        data: slice,
    };
    let fd_len = fd
        .encode_pdu(fd_header, pdu_buf)
        .map_err(|e| e.to_string())?;
    let (_, fd_hdr_len) = CfdpHeader::parse(&pdu_buf[..fd_len]).map_err(|e| e.to_string())?;
    let rx_fd = FileDataPdu::parse(&pdu_buf[fd_hdr_len..fd_len]).map_err(|e| e.to_string())?;
    receiver.ingest_file_data(&rx_fd).map_err(|e| e.to_string())
}

/// Runs a deterministic CCSDS 355.0-B-2 SDLS (AES-128-GCM) protection and verification simulation
/// over a real ECSS PUS-C `TC[17,1]` Are-You-Alive packet in memory and writes the JSON result
/// into the result buffer.
///
/// The 6-byte CCSDS Space Packet primary header is authenticated as AAD while the remaining packet
/// bytes (TC secondary header + PEC) form the SDLS payload. `seq` is clamped to `0..=64` so the
/// demo advances the Security Association sequence counter cleanly in bounded time.
///
/// Set `encrypt != 0` for `AEAD_ENCRYPT` (`AuthenticatedEncryption`), or `0` for `AUTH_ONLY`
/// (`AuthenticationOnly`). Pass `tamper_byte >= 0` (within `0..secured_len`) to flip one byte in
/// transit (`^= 0xFF`) and verify constant-time tag/SPI rejection (`"AUTH_FAILED"`).
///
/// Both `"AUTH_OK"` and `"AUTH_FAILED"` are valid simulation outcomes and return `0`; `1` is
/// returned only on unexpected encoding or internal errors.
#[unsafe(no_mangle)]
pub extern "C" fn wasm_simulate_sdls_frame(
    spi: u16,
    seq: u32,
    encrypt: u32,
    tamper_byte: i32,
) -> i32 {
    match simulate_sdls_frame_to_json(spi, seq, encrypt != 0, tamper_byte) {
        Ok(json) => {
            store_result(json.into_bytes());
            0
        }
        Err(err) => store_json_error(&err),
    }
}

/// Pure-Rust helper backing [`wasm_simulate_sdls_frame`].
///
/// Encodes a real ECSS PUS-C `TC[17,1]` packet, splits its 6-byte CCSDS primary header as AAD and
/// the remaining bytes as payload, applies CCSDS 355.0-B-2 SDLS protection via
/// [`SdlsSecurityAssociation::apply_security`], optionally flips one byte at `tamper_byte`, and
/// verifies the frame on a fresh receiver [`SdlsSecurityAssociation`].
///
/// # Errors
///
/// Returns an error string if the `TC[17,1]` packet or SDLS framing fails unexpectedly.
pub fn simulate_sdls_frame_to_json(
    spi: u16,
    seq: u32,
    encrypt: bool,
    tamper_byte: i32,
) -> Result<String, String> {
    const DEMO_KEY: [u8; SDLS_KEY_LEN] = *b"RUSTSPACELAB2027";
    const DEMO_SALT: [u8; SDLS_IV_SALT_LEN] = [0x50, 0x49, 0x41, 0x53];
    const MAX_DEMO_SEQ: u32 = 64;
    const CCSDS_HDR_LEN: usize = 6;

    let used_seq = seq.min(MAX_DEMO_SEQ);
    let (mode, mode_label) = if encrypt {
        (SdlsServiceType::AuthenticatedEncryption, "AEAD_ENCRYPT")
    } else {
        (SdlsServiceType::AuthenticationOnly, "AUTH_ONLY")
    };

    let mut tc_buf = [0u8; MAX_HIL_FRAME_LEN];
    let tc_len = encode_tc(
        &TcParams {
            apid: 0x010,
            sequence_count: (used_seq & 0x3FFF) as u16,
            ack: AckFlags::ACCEPT_AND_COMPLETE,
            service: 17,
            subtype: 1,
            source_id: 0x0042,
        },
        &[],
        &mut tc_buf,
    )
    .map_err(|e| format!("TC encode error: {e:?}"))?;

    let tc_bytes = tc_buf
        .get(..tc_len)
        .ok_or_else(|| String::from("encoded TC length out of bounds"))?;
    let (aad, payload) = tc_bytes
        .split_at_checked(CCSDS_HDR_LEN)
        .ok_or_else(|| String::from("encoded TC shorter than CCSDS primary header"))?;

    let mut tx_sa = SdlsSecurityAssociation::new(spi, mode, DEMO_KEY, DEMO_SALT);
    let mut secured_buf = [0u8; MAX_HIL_FRAME_LEN + SDLS_OVERHEAD_LEN];
    let secured_len = apply_sdls_with_seq(&mut tx_sa, used_seq, aad, payload, &mut secured_buf)
        .map_err(|e| e.to_string())?;

    let secured_mut = secured_buf
        .get_mut(..secured_len)
        .ok_or_else(|| String::from("SDLS secured length out of bounds"))?;
    if tamper_byte >= 0 {
        if let Some(byte) = secured_mut.get_mut(tamper_byte as usize) {
            *byte ^= 0xFF;
        }
    }
    let secured: &[u8] = secured_mut;

    let tag_start = secured_len.saturating_sub(SDLS_TAG_LEN);
    let tag = secured
        .get(tag_start..secured_len)
        .ok_or_else(|| String::from("SDLS tag slice out of bounds"))?;

    let mut rx_sa = SdlsSecurityAssociation::new(spi, mode, DEMO_KEY, DEMO_SALT);
    let mut plain_out = [0u8; MAX_HIL_FRAME_LEN];
    let (verified, status) = match rx_sa.process_security(aad, secured, &mut plain_out) {
        Ok(dec_len) if dec_len == payload.len() && plain_out.get(..dec_len) == Some(payload) => {
            (true, "AUTH_OK")
        }
        Ok(_) | Err(SdlsError::AuthenticationFailed | SdlsError::UnknownSpi { .. }) => {
            (false, "AUTH_FAILED")
        }
        Err(err) => return Err(err.to_string()),
    };

    let mut out = String::with_capacity(256 + payload.len() * 2 + secured_len * 2);
    let _ = write!(
        out,
        "{{\"ok\":true,\"spi\":{spi},\"seq\":{used_seq},\"mode\":\"{mode_label}\",\"plaintext_len\":{},\"secured_len\":{secured_len},\"plaintext_hex\":\"",
        payload.len()
    );
    write_hex_into(payload, &mut out);
    out.push_str("\",\"secured_hex\":\"");
    write_hex_into(secured, &mut out);
    out.push_str("\",\"tag_hex\":\"");
    write_hex_into(tag, &mut out);
    let _ = write!(out, "\",\"verified\":{verified},\"status\":\"{status}\"}}");

    Ok(out)
}

fn apply_sdls_with_seq(
    tx_sa: &mut SdlsSecurityAssociation,
    used_seq: u32,
    aad: &[u8],
    payload: &[u8],
    secured_buf: &mut [u8],
) -> Result<usize, SdlsError> {
    let mut secured_len = 0usize;
    for _ in 0..=used_seq {
        secured_len = tx_sa.apply_security(aad, payload, secured_buf)?;
    }
    Ok(secured_len)
}

/// Simulates a 5-frame Ground **FOP-1** ↔ Spacecraft **FARM-1** CCSDS 232.1-B-2 COP-1 session
/// (`vcid = 1`, `PW = NW = 10`, `K = 5`, `retransmit_limit = 3`) in WebAssembly memory and writes
/// the JSON report into the result buffer.
///
/// * `loss_frame_idx < 0` and `force_lockout == 0`: nominal delivery (`"NOMINAL_OK"`).
/// * `loss_frame_idx >= 0` (clamped into `0..5`) and `force_lockout == 0`: drops that TC frame
///   once in flight and recovers via Go-Back-N retransmission (`"RECOVERED_VIA_GOBACKN"`).
/// * `force_lockout != 0`: delivers frames `0..=1`, injects out-of-window `N(S) = 50` to trigger
///   FARM-1 lockout, recovers via Type-BC `Unlock`, and delivers the remaining frames cleanly
///   (`"RECOVERED_FROM_LOCKOUT"`).
///
/// Returns `0` on success, or `1` with a JSON error payload on unexpected failure.
#[unsafe(no_mangle)]
pub extern "C" fn wasm_simulate_cop1_link(loss_frame_idx: i32, force_lockout: u32) -> i32 {
    match simulate_cop1_link_to_json(loss_frame_idx, force_lockout != 0) {
        Ok(json) => {
            store_result(json.into_bytes());
            0
        }
        Err(err) => store_json_error(&err),
    }
}

/// Pure-Rust helper backing [`wasm_simulate_cop1_link`].
///
/// # Errors
///
/// Returns an error string if the COP-1 state machine or CLCW encoding fails unexpectedly.
pub fn simulate_cop1_link_to_json(
    loss_frame_idx: i32,
    force_lockout: bool,
) -> Result<String, String> {
    const COP1_FRAME_COUNT: usize = 5;
    const COP1_VCID: u8 = 1;
    const COP1_POS_WINDOW: u8 = 10;
    const COP1_NEG_WINDOW: u8 = 10;
    const COP1_SLIDING_WINDOW_K: u8 = 5;
    const COP1_RETRANSMIT_LIMIT: u8 = 3;

    let mut fop: Fop1State<8> = Fop1State::new(COP1_SLIDING_WINDOW_K, COP1_RETRANSMIT_LIMIT);
    let mut farm =
        Farm1State::new(COP1_VCID, COP1_POS_WINDOW, COP1_NEG_WINDOW).map_err(cop1_err_to_string)?;

    let mut events = String::with_capacity(640);
    events.push('[');
    let mut first_event = true;
    let mut retransmissions: u32 = 0;
    let mut lockout_triggered = false;

    let status = if force_lockout {
        run_cop1_lockout_scenario(
            &mut fop,
            &mut farm,
            COP1_FRAME_COUNT,
            &mut lockout_triggered,
            &mut events,
            &mut first_event,
        )?;
        "RECOVERED_FROM_LOCKOUT"
    } else if loss_frame_idx >= 0 {
        let drop_idx = (loss_frame_idx as usize).min(COP1_FRAME_COUNT - 1);
        run_cop1_loss_scenario(
            &mut fop,
            &mut farm,
            COP1_FRAME_COUNT,
            drop_idx,
            &mut retransmissions,
            &mut events,
            &mut first_event,
        )?;
        "RECOVERED_VIA_GOBACKN"
    } else {
        run_cop1_nominal_scenario(
            &mut fop,
            &mut farm,
            COP1_FRAME_COUNT,
            &mut events,
            &mut first_event,
        )?;
        "NOMINAL_OK"
    };
    events.push(']');

    let final_vr = farm.v_r();
    let final_clcw = farm.build_clcw();
    let final_clcw_bytes = final_clcw.encode().map_err(clcw_err_to_string)?;

    let mut out = String::with_capacity(events.len() + 192);
    let _ = write!(
        out,
        "{{\"ok\":true,\"status\":\"{status}\",\"frames_sent\":{COP1_FRAME_COUNT},\"retransmissions\":{retransmissions},\"final_vr\":{final_vr},\"final_clcw_hex\":\""
    );
    write_hex_into(&final_clcw_bytes, &mut out);
    let _ = write!(
        out,
        "\",\"lockout_triggered\":{lockout_triggered},\"events\":{events}}}"
    );
    Ok(out)
}

fn cop1_err_to_string(err: Cop1Error) -> String {
    err.to_string()
}

fn push_cop1_event(events: &mut String, first: &mut bool, args: std::fmt::Arguments<'_>) {
    if !*first {
        events.push(',');
    }
    *first = false;
    events.push('"');
    let _ = write!(JsonEscapingWriter(events), "{args}");
    events.push('"');
}

fn log_farm1_decision(
    events: &mut String,
    first: &mut bool,
    prefix: &str,
    ns: u8,
    decision: Farm1Decision,
) {
    match decision {
        Farm1Decision::Accepted { new_vr } => push_cop1_event(
            events,
            first,
            format_args!("{prefix} N(S)={ns} -> FARM-1 Accepted, V(R)={new_vr}"),
        ),
        Farm1Decision::RetransmitRequested {
            expected_vr,
            received_ns,
        } => push_cop1_event(
            events,
            first,
            format_args!(
                "{prefix} N(S)={received_ns} -> FARM-1 RetransmitRequested (expected V(R)={expected_vr})"
            ),
        ),
        Farm1Decision::DuplicateDiscarded {
            expected_vr,
            received_ns,
        } => push_cop1_event(
            events,
            first,
            format_args!(
                "{prefix} N(S)={received_ns} -> FARM-1 DuplicateDiscarded (V(R)={expected_vr})"
            ),
        ),
        Farm1Decision::LockoutEntered {
            expected_vr,
            received_ns,
        } => push_cop1_event(
            events,
            first,
            format_args!(
                "{prefix} N(S)={received_ns} -> FARM-1 LockoutEntered (expected V(R)={expected_vr})"
            ),
        ),
        Farm1Decision::LockedOut { expected_vr } => push_cop1_event(
            events,
            first,
            format_args!("{prefix} N(S)={ns} -> FARM-1 LockedOut (V(R)={expected_vr})"),
        ),
    }
}

fn log_final_clcw_ack(
    fop: &mut Fop1State<8>,
    farm: &Farm1State,
    events: &mut String,
    first: &mut bool,
) {
    let clcw = farm.build_clcw();
    let action = fop.process_clcw(&clcw);
    match action {
        Fop1Action::Acknowledged { count, nn_r } => push_cop1_event(
            events,
            first,
            format_args!(
                "CLCW report_value={} retransmit={} lockout={} -> FOP-1 Acknowledged count={count} NN(R)={nn_r}",
                clcw.report_value, clcw.retransmit, clcw.lockout
            ),
        ),
        Fop1Action::Idle => push_cop1_event(
            events,
            first,
            format_args!(
                "CLCW report_value={} retransmit={} lockout={} -> FOP-1 Idle",
                clcw.report_value, clcw.retransmit, clcw.lockout
            ),
        ),
        Fop1Action::RetransmitFrom {
            start_seq,
            count,
            attempt,
        } => push_cop1_event(
            events,
            first,
            format_args!(
                "CLCW report_value={} -> FOP-1 RetransmitFrom start={start_seq} count={count} attempt={attempt}",
                clcw.report_value
            ),
        ),
        Fop1Action::LockoutDetected { report_value } => push_cop1_event(
            events,
            first,
            format_args!("CLCW report_value={report_value} -> FOP-1 LockoutDetected"),
        ),
        Fop1Action::RetransmitLimitExceeded {
            start_seq,
            attempts,
        } => push_cop1_event(
            events,
            first,
            format_args!(
                "CLCW report_value={} -> FOP-1 RetransmitLimitExceeded start={start_seq} attempts={attempts}",
                clcw.report_value
            ),
        ),
    }
}

fn run_cop1_nominal_scenario(
    fop: &mut Fop1State<8>,
    farm: &mut Farm1State,
    frame_count: usize,
    events: &mut String,
    first: &mut bool,
) -> Result<(), String> {
    for _ in 0..frame_count {
        let ns = fop.send_ad_frame().map_err(cop1_err_to_string)?;
        let decision = farm.accept_ad_frame(ns);
        log_farm1_decision(events, first, "TX AD", ns, decision);
    }
    log_final_clcw_ack(fop, farm, events, first);
    Ok(())
}

fn run_cop1_loss_scenario(
    fop: &mut Fop1State<8>,
    farm: &mut Farm1State,
    frame_count: usize,
    drop_idx: usize,
    retransmissions: &mut u32,
    events: &mut String,
    first: &mut bool,
) -> Result<(), String> {
    for idx in 0..frame_count {
        let ns = fop.send_ad_frame().map_err(cop1_err_to_string)?;
        if idx == drop_idx {
            push_cop1_event(events, first, format_args!("TX AD N(S)={ns} -> DROPPED"));
            continue;
        }
        let decision = farm.accept_ad_frame(ns);
        log_farm1_decision(events, first, "TX AD", ns, decision);
    }

    let clcw = farm.build_clcw();
    let (start_seq, count) = match fop.process_clcw(&clcw) {
        Fop1Action::RetransmitFrom {
            start_seq,
            count,
            attempt,
        } => {
            push_cop1_event(
                events,
                first,
                format_args!(
                    "CLCW report_value={} retransmit={} -> FOP-1 RetransmitFrom start={start_seq} count={count} attempt={attempt}",
                    clcw.report_value, clcw.retransmit
                ),
            );
            (start_seq, count)
        }
        Fop1Action::Acknowledged { count, nn_r } if fop.queued_len() > 0 => {
            let pending = fop.queued_len() as u8;
            push_cop1_event(
                events,
                first,
                format_args!(
                    "CLCW report_value={} -> FOP-1 Acknowledged count={count} NN(R)={nn_r}, timeout Go-Back-N from N(S)={nn_r}",
                    clcw.report_value
                ),
            );
            (nn_r, pending)
        }
        _ => (0, 0),
    };

    for offset in 0..count {
        let seq = start_seq.wrapping_add(offset);
        *retransmissions = retransmissions.saturating_add(1);
        let decision = farm.accept_ad_frame(seq);
        log_farm1_decision(events, first, "RETX AD", seq, decision);
    }

    log_final_clcw_ack(fop, farm, events, first);
    Ok(())
}

fn run_cop1_lockout_scenario(
    fop: &mut Fop1State<8>,
    farm: &mut Farm1State,
    frame_count: usize,
    lockout_triggered: &mut bool,
    events: &mut String,
    first: &mut bool,
) -> Result<(), String> {
    const COP1_LOCKOUT_BAD_NS: u8 = 50;
    const INITIAL_DELIVERED: usize = 2;

    for _ in 0..INITIAL_DELIVERED {
        let ns = fop.send_ad_frame().map_err(cop1_err_to_string)?;
        let decision = farm.accept_ad_frame(ns);
        log_farm1_decision(events, first, "TX AD", ns, decision);
    }

    let bad_decision = farm.accept_ad_frame(COP1_LOCKOUT_BAD_NS);
    if matches!(bad_decision, Farm1Decision::LockoutEntered { .. }) {
        *lockout_triggered = true;
    }
    log_farm1_decision(
        events,
        first,
        "INJECT OOW",
        COP1_LOCKOUT_BAD_NS,
        bad_decision,
    );

    let lockout_clcw = farm.build_clcw();
    if let Fop1Action::LockoutDetected { report_value } = fop.process_clcw(&lockout_clcw) {
        push_cop1_event(
            events,
            first,
            format_args!("CLCW lockout=true report_value={report_value} -> FOP-1 LockoutDetected"),
        );
        farm.accept_bc_unlock();
        let unlocked_clcw = farm.build_clcw();
        fop.apply_unlock_complete(unlocked_clcw.report_value);
        push_cop1_event(
            events,
            first,
            format_args!(
                "TX BC Unlock -> FARM-1 unlocked (FARM-B={}), FOP-1 resynced to V(S)=NN(R)={}",
                farm.farm_b_counter(),
                unlocked_clcw.report_value
            ),
        );
    }

    for _ in INITIAL_DELIVERED..frame_count {
        let ns = fop.send_ad_frame().map_err(cop1_err_to_string)?;
        let decision = farm.accept_ad_frame(ns);
        log_farm1_decision(events, first, "TX AD", ns, decision);
    }

    log_final_clcw_ack(fop, farm, events, first);
    Ok(())
}

/// Runs a deterministic CCSDS 131.0-B-5 CADU framing, §10 pseudo-randomizer, and
/// Reed-Solomon RS(255,223) forward error correction simulation in memory and writes the JSON
/// result into the result buffer.
///
/// Builds a 223-byte transfer frame payload carrying a real encoded ECSS PUS-C `TM[3,25]`
/// housekeeping packet, encodes it into a 259-byte CADU (`0x1ACFFC1D` + 255-byte randomized
/// RS codeword), deterministically flips `byte_errors.min(32)` distinct bytes inside the
/// randomized codeword, and runs [`decode_cadu_rs255_223`].
///
/// Both `"CORRECTED_OK"` (0..=16 errors) and `"UNCORRECTABLE"` (17..=32 errors) are valid
/// simulation outcomes and return `0`; `1` is returned only on unexpected internal errors.
#[unsafe(no_mangle)]
pub extern "C" fn wasm_simulate_cadu_rs255_223(byte_errors: u32) -> i32 {
    match simulate_cadu_rs255_223_to_json(byte_errors) {
        Ok(json) => {
            store_result(json.into_bytes());
            0
        }
        Err(err) => store_json_error(&err),
    }
}

/// Pure-Rust helper backing [`wasm_simulate_cadu_rs255_223`].
///
/// # Errors
///
/// Returns an error string if the PUS-C payload fails to encode or CADU decoding fails with an
/// unexpected error other than [`CodingError::Uncorrectable`].
pub fn simulate_cadu_rs255_223_to_json(byte_errors: u32) -> Result<String, String> {
    const MAX_DEMO_ERRORS: u32 = 32;

    let mut payload = [0u8; RS_K];
    let hk = ObcHousekeeping {
        uptime_s: 1234,
        bus_voltage_mv: 28_250,
        obc_temp_cdeg: 2_310,
        mode: 2,
    };
    let app = hk.to_app_data();
    let params = TmParams {
        apid: 0x010,
        sequence_count: 1,
        service: 3,
        subtype: 25,
        msg_counter: 1,
        destination_id: 0x0001,
        timestamp: CucTimestamp {
            coarse_seconds: 1234,
            fine_subseconds: 0,
        },
    };
    encode_tm(&params, &app, &mut payload).map_err(|e| format!("TM encode error: {e:?}"))?;

    let mut cadu = [0u8; CADU_RS255_LEN];
    encode_cadu_rs255_223(&payload, &mut cadu);

    let injected_errors = byte_errors.min(MAX_DEMO_ERRORS);
    // Stride 7 is coprime to 255, so all 32 flipped indices inside `cadu[4..259]` are distinct.
    for i in 0..injected_errors {
        let offset = 4usize + ((i as usize * 7 + 3) % RS_N);
        if let Some(byte) = cadu.get_mut(offset) {
            *byte ^= 0xA5;
        }
    }

    let mut recovered_payload = [0u8; RS_K];
    let (recovered, corrected_errors, payload_exact_match, status) =
        match decode_cadu_rs255_223(&cadu, &mut recovered_payload) {
            Ok(corrected) => (
                true,
                corrected,
                recovered_payload == payload,
                "CORRECTED_OK",
            ),
            Err(CodingError::Uncorrectable { .. }) => (false, 0, false, "UNCORRECTABLE"),
            Err(err) => return Err(err.to_string()),
        };

    let mut out = String::with_capacity(224);
    let _ = write!(
        out,
        "{{\"ok\":true,\"cadu_len\":{CADU_RS255_LEN},\"asm_hex\":\"1ACFFC1D\",\"injected_errors\":{injected_errors},\"corrected_errors\":{corrected_errors},\"recovered\":{recovered},\"payload_exact_match\":{payload_exact_match},\"status\":\"{status}\"}}"
    );
    Ok(out)
}

/// Runs a deterministic end-to-end CCSDS 727.0-B-5 CFDP Class 2 (acknowledged) file transfer
/// simulation in memory using [`CfdpClass2Receiver`] and [`CfdpClass2Sender`], writing the JSON
/// report into the result buffer.
///
/// Streams a deterministic payload as `MetadataPdu -> FileDataPdu chunks -> EofPdu`. When
/// `drop_chunk_idx >= 0` matches a 0-based chunk index on the first pass, that chunk is dropped
/// to exercise `ACK(EOF)`, `NAK` gap detection, targeted retransmission via
/// [`CfdpClass2Sender::retransmit_gap`], modular 32-bit checksum verification, `FinishedPdu`,
/// and `ACK(Finished)` closure.
///
/// Returns `0` on success, or `1` with a JSON error payload for invalid arguments or protocol
/// errors.
#[unsafe(no_mangle)]
pub extern "C" fn wasm_simulate_cfdp_class2(
    file_size: usize,
    chunk_size: usize,
    drop_chunk_idx: i32,
) -> i32 {
    match simulate_cfdp_class2_to_json(file_size, chunk_size, drop_chunk_idx) {
        Ok(json) => {
            store_result(json.into_bytes());
            0
        }
        Err(err) => store_json_error(&err),
    }
}

/// Pure-Rust helper backing [`wasm_simulate_cfdp_class2`].
///
/// # Errors
///
/// Returns an error string when `file_size == 0`, `file_size > 4096`, `chunk_size == 0`, or any
/// Class 2 PDU or state-machine transition fails unexpectedly.
pub fn simulate_cfdp_class2_to_json(
    file_size: usize,
    chunk_size: usize,
    drop_chunk_idx: i32,
) -> Result<String, String> {
    const MAX_CFDP2_SEGMENTS: usize = 32;

    if file_size == 0 || file_size > MAX_CFDP_DEMO_BYTES {
        return Err(format!(
            "file_size must be in 1..={MAX_CFDP_DEMO_BYTES}, got {file_size}"
        ));
    }
    if chunk_size == 0 {
        return Err("chunk_size must be greater than 0".to_owned());
    }
    let effective_chunk = chunk_size.min(file_size);

    let mut payload = [0u8; MAX_CFDP_DEMO_BYTES];
    fill_deterministic_bytes(&mut payload[..file_size], 0x5049_4153_544D_2026);
    let expected_checksum = cfdp_checksum(0, &payload[..file_size]);

    let rx_dir_hdr = CfdpHeader {
        version: CFDP_VERSION,
        pdu_type: CfdpPduType::FileDirective,
        direction: CfdpDirection::TowardReceiver,
        mode: CfdpMode::Acknowledged,
        crc_flag: false,
        large_file_flag: false,
        data_field_len: 0,
        segmentation_control: false,
        entity_id_len: 2,
        seq_num_len: 2,
        source_entity_id: 0x0101,
        transaction_seq_num: 2,
        destination_entity_id: 0x0202,
    };
    let tx_dir_hdr = CfdpHeader {
        direction: CfdpDirection::TowardSender,
        ..rx_dir_hdr
    };
    let fd_hdr = CfdpHeader {
        pdu_type: CfdpPduType::FileData,
        ..rx_dir_hdr
    };

    let mut pdu_buf = [0u8; MAX_CFDP_DEMO_BYTES + 64];
    let mut receiver: CfdpClass2Receiver<MAX_CFDP_DEMO_BYTES, MAX_CFDP2_SEGMENTS> =
        CfdpClass2Receiver::new();
    let mut sender = CfdpClass2Sender::new();
    let mut events = String::with_capacity(640);
    events.push('[');
    let mut first_event = true;

    // 1. Metadata PDU
    let meta = MetadataPdu {
        closure_requested: false,
        checksum_type: 0,
        file_size: file_size as u32,
        source_filename: b"eo_tile.bin",
        destination_filename: b"/gs/eo_tile.bin",
    };
    let meta_len = meta
        .encode_pdu(&rx_dir_hdr, &mut pdu_buf)
        .map_err(cfdp_err_to_string)?;
    let (_, meta_hdr_len) = CfdpHeader::parse(&pdu_buf[..meta_len]).map_err(cfdp_err_to_string)?;
    let rx_meta =
        MetadataPdu::parse(&pdu_buf[meta_hdr_len..meta_len]).map_err(cfdp_err_to_string)?;
    receiver
        .ingest_metadata(&rx_meta)
        .map_err(cfdp_err_to_string)?;
    push_json_event(
        &mut events,
        &mut first_event,
        format_args!("TX Metadata size={file_size} chunk={effective_chunk}"),
    );

    // 2. First-pass FileData PDUs (optionally dropping one chunk)
    let drop_target = usize::try_from(drop_chunk_idx).ok();
    let mut dropped_chunk: i32 = -1;
    let mut chunk_idx = 0usize;
    let mut offset = 0usize;
    while offset < file_size {
        let end = (offset + effective_chunk).min(file_size);
        if drop_target == Some(chunk_idx) {
            dropped_chunk = chunk_idx as i32;
            push_json_event(
                &mut events,
                &mut first_event,
                format_args!("TX FileData #{chunk_idx} [{offset}..{end}) -> DROPPED"),
            );
        } else {
            let chunk = &payload[offset..end];
            transfer_cfdp2_chunk(offset, chunk, &fd_hdr, &mut pdu_buf, &mut receiver)?;
            push_json_event(
                &mut events,
                &mut first_event,
                format_args!(
                    "TX FileData #{chunk_idx} [{offset}..{end}) ({} bytes)",
                    chunk.len()
                ),
            );
        }
        offset = end;
        chunk_idx = chunk_idx.saturating_add(1);
    }

    // 3. EOF PDU -> ACK(EOF)
    let eof = EofPdu {
        condition_code: CfdpConditionCode::NoError as u8,
        checksum: expected_checksum,
        file_size: file_size as u32,
    };
    let eof_len = eof
        .encode_pdu(&rx_dir_hdr, &mut pdu_buf)
        .map_err(cfdp_err_to_string)?;
    let (_, eof_hdr_len) = CfdpHeader::parse(&pdu_buf[..eof_len]).map_err(cfdp_err_to_string)?;
    let rx_eof = EofPdu::parse(&pdu_buf[eof_hdr_len..eof_len]).map_err(cfdp_err_to_string)?;
    let ack_eof = receiver.ingest_eof(&rx_eof).map_err(cfdp_err_to_string)?;
    let ack_eof_len = ack_eof
        .encode_pdu(&tx_dir_hdr, &mut pdu_buf)
        .map_err(cfdp_err_to_string)?;
    let (_, ack_eof_hdr_len) =
        CfdpHeader::parse(&pdu_buf[..ack_eof_len]).map_err(cfdp_err_to_string)?;
    let rx_ack_eof =
        AckPdu::parse(&pdu_buf[ack_eof_hdr_len..ack_eof_len]).map_err(cfdp_err_to_string)?;
    sender
        .ingest_eof_ack(&rx_ack_eof)
        .map_err(cfdp_err_to_string)?;
    push_json_event(
        &mut events,
        &mut first_event,
        format_args!("TX EOF checksum={expected_checksum:08x} -> RX ACK(EOF)"),
    );

    // 4. NAK missing-segment collection & targeted retransmission
    let mut missing = [(0u32, 0u32); MAX_CFDP2_SEGMENTS];
    let nak_gaps = receiver.collect_missing_segments(&mut missing);
    let mut retransmitted_bytes = 0usize;
    if nak_gaps > 0 {
        let mut nak_buf =
            [0u8; NakPdu::MIN_DATA_FIELD_LEN + MAX_CFDP2_SEGMENTS * NakPdu::SEGMENT_ENTRY_LEN];
        let nak_data_len =
            NakPdu::encode_with_segments(0, file_size as u32, &missing[..nak_gaps], &mut nak_buf)
                .map_err(cfdp_err_to_string)?;
        let rx_nak = NakPdu::parse(&nak_buf[..nak_data_len]).map_err(cfdp_err_to_string)?;
        let seg_count = rx_nak.segment_count();
        push_json_event(
            &mut events,
            &mut first_event,
            format_args!("RX NAK requesting {seg_count} gap(s)"),
        );
        for gap_idx in 0..seg_count {
            if let Some((gap_start, gap_end)) = rx_nak.segment(gap_idx) {
                retransmitted_bytes = retransmitted_bytes.saturating_add(retransmit_cfdp2_gap(
                    &payload[..file_size],
                    gap_start,
                    gap_end,
                    effective_chunk,
                    &fd_hdr,
                    &mut pdu_buf,
                    &mut receiver,
                    &mut events,
                    &mut first_event,
                )?);
            }
        }
    }

    // 5. Checksum verification -> Finished PDU -> ACK(Finished)
    let finished = receiver
        .try_complete()
        .map_err(cfdp_err_to_string)?
        .ok_or_else(|| String::from("CFDP Class 2 receiver still incomplete after NAK recovery"))?;
    let actual_checksum = cfdp_checksum(0, receiver.file_bytes());
    let fin_len = finished
        .encode_pdu(&tx_dir_hdr, &mut pdu_buf)
        .map_err(cfdp_err_to_string)?;
    let (_, fin_hdr_len) = CfdpHeader::parse(&pdu_buf[..fin_len]).map_err(cfdp_err_to_string)?;
    let rx_fin = FinishedPdu::parse(&pdu_buf[fin_hdr_len..fin_len]).map_err(cfdp_err_to_string)?;
    let ack_fin = sender
        .ingest_finished(&rx_fin)
        .map_err(cfdp_err_to_string)?;
    let ack_fin_len = ack_fin
        .encode_pdu(&rx_dir_hdr, &mut pdu_buf)
        .map_err(cfdp_err_to_string)?;
    let (_, ack_fin_hdr_len) =
        CfdpHeader::parse(&pdu_buf[..ack_fin_len]).map_err(cfdp_err_to_string)?;
    let rx_ack_fin =
        AckPdu::parse(&pdu_buf[ack_fin_hdr_len..ack_fin_len]).map_err(cfdp_err_to_string)?;
    receiver
        .ingest_finished_ack(&rx_ack_fin)
        .map_err(cfdp_err_to_string)?;
    if !receiver.is_complete() || !sender.is_complete() {
        return Err(String::from(
            "CFDP Class 2 transaction did not reach complete state",
        ));
    }
    push_json_event(
        &mut events,
        &mut first_event,
        format_args!(
            "RX Finished (checksum={actual_checksum:08x}) -> TX ACK(Finished) -> COMPLETE_ACKED"
        ),
    );
    events.push(']');

    let mut out = String::with_capacity(events.len() + 224);
    let _ = write!(
        out,
        "{{\"ok\":true,\"file_size\":{file_size},\"chunk_size\":{effective_chunk},\"dropped_chunk\":{dropped_chunk},\"nak_gaps\":{nak_gaps},\"retransmitted_bytes\":{retransmitted_bytes},\"checksum_hex\":\"{actual_checksum:08x}\",\"status\":\"COMPLETE_ACKED\",\"events\":{events}}}"
    );
    Ok(out)
}

fn cfdp_err_to_string(err: CfdpError) -> String {
    err.to_string()
}

fn fill_deterministic_bytes(buf: &mut [u8], seed: u64) {
    let mut state = seed;
    for byte in buf {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        *byte = (state >> 32) as u8;
    }
}

fn push_json_event(events: &mut String, first: &mut bool, args: std::fmt::Arguments<'_>) {
    if !*first {
        events.push(',');
    }
    *first = false;
    events.push('"');
    let _ = write!(JsonEscapingWriter(events), "{args}");
    events.push('"');
}

fn transfer_cfdp2_chunk<const MAX_FILE_BYTES: usize, const MAX_SEGMENTS: usize>(
    offset: usize,
    slice: &[u8],
    fd_header: &CfdpHeader,
    pdu_buf: &mut [u8],
    receiver: &mut CfdpClass2Receiver<MAX_FILE_BYTES, MAX_SEGMENTS>,
) -> Result<(), String> {
    let fd = FileDataPdu {
        offset: offset as u32,
        data: slice,
    };
    let fd_len = fd
        .encode_pdu(fd_header, pdu_buf)
        .map_err(cfdp_err_to_string)?;
    let (_, fd_hdr_len) = CfdpHeader::parse(&pdu_buf[..fd_len]).map_err(cfdp_err_to_string)?;
    let rx_fd = FileDataPdu::parse(&pdu_buf[fd_hdr_len..fd_len]).map_err(cfdp_err_to_string)?;
    receiver
        .ingest_file_data(&rx_fd)
        .map_err(cfdp_err_to_string)
}

#[allow(clippy::too_many_arguments)]
fn retransmit_cfdp2_gap<const MAX_FILE_BYTES: usize, const MAX_SEGMENTS: usize>(
    payload: &[u8],
    gap_start: u32,
    gap_end: u32,
    max_chunk: usize,
    fd_header: &CfdpHeader,
    pdu_buf: &mut [u8],
    receiver: &mut CfdpClass2Receiver<MAX_FILE_BYTES, MAX_SEGMENTS>,
    events: &mut String,
    first_event: &mut bool,
) -> Result<usize, String> {
    let mut cursor = gap_start;
    let mut sent_bytes = 0usize;
    while cursor < gap_end {
        let (wire_len, next_offset) = CfdpClass2Sender::retransmit_gap(
            payload, cursor, gap_end, max_chunk, fd_header, pdu_buf,
        )
        .map_err(cfdp_err_to_string)?;
        if wire_len == 0 {
            break;
        }
        let (_, hdr_len) = CfdpHeader::parse(&pdu_buf[..wire_len]).map_err(cfdp_err_to_string)?;
        let rx_fd = FileDataPdu::parse(&pdu_buf[hdr_len..wire_len]).map_err(cfdp_err_to_string)?;
        let chunk_len = rx_fd.data.len();
        receiver
            .ingest_file_data(&rx_fd)
            .map_err(cfdp_err_to_string)?;
        sent_bytes = sent_bytes.saturating_add(chunk_len);
        push_json_event(
            events,
            first_event,
            format_args!("RETX FileData [{cursor}..{next_offset}) ({chunk_len} bytes)"),
        );
        cursor = next_offset;
    }
    Ok(sent_bytes)
}

/// Runs a deterministic CCSDS 131.0-B-5 `I = 5` interleaved Reed-Solomon RS(255,223) CADU
/// burst-error correction simulation in memory and writes the JSON result into the result buffer.
///
/// Packs a deterministic 1,115-byte payload (`RS_I5_MSG_LEN`) into a 1,279-byte `I = 5` CADU,
/// flips `burst_bytes.min(128)` consecutive bytes starting at offset `40` inside the randomized
/// codeblock (`cadu[4 + 40 ..]`), and runs [`decode_cadu_interleaved`].
///
/// Both `"CORRECTED_OK"` (0..=80 consecutive burst bytes) and `"UNCORRECTABLE"` (81..=128
/// consecutive burst bytes) are valid simulation outcomes and return `0`; `1` is returned only
/// on unexpected internal errors.
#[unsafe(no_mangle)]
pub extern "C" fn wasm_simulate_cadu_interleaved_i5(burst_bytes: u32) -> i32 {
    match simulate_cadu_interleaved_i5_to_json(burst_bytes) {
        Ok(json) => {
            store_result(json.into_bytes());
            0
        }
        Err(err) => store_json_error(&err),
    }
}

/// Pure-Rust helper backing [`wasm_simulate_cadu_interleaved_i5`].
///
/// # Errors
///
/// Returns an error string if encoding fails or decoding fails with an unexpected error other
/// than [`CodingError::Uncorrectable`].
pub fn simulate_cadu_interleaved_i5_to_json(burst_bytes: u32) -> Result<String, String> {
    const MAX_DEMO_BURST_BYTES: u32 = 128;
    const BURST_OFFSET: usize = 40;

    let mut payload = [0u8; RS_I5_MSG_LEN];
    fill_deterministic_bytes(&mut payload, 0x4341_4455_4935_2026);

    let mut cadu = [0u8; CADU_RS255_I5_LEN];
    encode_cadu_interleaved(RS_MAX_INTERLEAVE, &payload, &mut cadu).map_err(|e| e.to_string())?;

    let injected_burst = burst_bytes.min(MAX_DEMO_BURST_BYTES);
    let start = CADU_ASM.len() + BURST_OFFSET;
    let end = start + injected_burst as usize;
    if let Some(burst_slice) = cadu.get_mut(start..end) {
        for byte in burst_slice.iter_mut() {
            *byte ^= 0xA5;
        }
    }

    let mut recovered_payload = [0u8; RS_I5_MSG_LEN];
    let (recovered, corrected_symbols, payload_exact_match, status) =
        match decode_cadu_interleaved(RS_MAX_INTERLEAVE, &cadu, &mut recovered_payload) {
            Ok(corrected) => (
                true,
                corrected,
                recovered_payload == payload,
                "CORRECTED_OK",
            ),
            Err(CodingError::Uncorrectable { .. }) => (false, 0, false, "UNCORRECTABLE"),
            Err(err) => return Err(err.to_string()),
        };

    let mut out = String::with_capacity(224);
    let _ = write!(
        out,
        "{{\"ok\":true,\"interleave\":{RS_MAX_INTERLEAVE},\"cadu_len\":{CADU_RS255_I5_LEN},\"payload_len\":{RS_I5_MSG_LEN},\"burst_bytes\":{injected_burst},\"corrected_symbols\":{corrected_symbols},\"recovered\":{recovered},\"payload_exact_match\":{payload_exact_match},\"status\":\"{status}\"}}"
    );
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasm_stream_and_pcap_roundtrip_decode() {
        let raw = generate_pus_stream_bytes(1, 10, 42);
        let pcap = wrap_in_pcap(&raw);
        let (is_pcap, stripped) = extract_packets_if_pcap(&pcap);
        assert!(is_pcap);
        assert_eq!(stripped, raw);
    }

    #[test]
    fn extract_packets_if_pcap_edge_cases_and_invalid_magic() {
        let empty: &[u8] = &[];
        let (is_pcap_empty, extracted_empty) = extract_packets_if_pcap(empty);
        assert!(!is_pcap_empty);
        assert_eq!(extracted_empty, [] as [u8; 0]);

        let short_bytes: &[u8] = &[0xD4, 0xC3, 0xB2, 0xA1, 0x02, 0x00];
        let (is_pcap_short, extracted_short) = extract_packets_if_pcap(short_bytes);
        assert!(!is_pcap_short);
        assert_eq!(extracted_short, [] as [u8; 0]);

        let mut invalid_header_pcap = vec![0x11, 0x22, 0x33, 0x44];
        invalid_header_pcap.resize(24, 0);
        let (is_pcap_invalid, extracted_invalid) = extract_packets_if_pcap(&invalid_header_pcap);
        assert!(!is_pcap_invalid);
        assert_eq!(extracted_invalid, [] as [u8; 0]);
    }

    #[test]
    fn wasm_encode_pus_tc_and_hil_roundtrips_st17_and_corrupted_crc() {
        let json_ok = encode_pus_tc_and_hil_to_json(0x010, 42, 17, 1, 0x0042, &[], false, true, 7)
            .expect("encodes TC[17,1]");
        assert!(json_ok.contains("\"crc_valid\":true"));
        assert!(json_ok.contains("\"signed_siphash\":true"));
        assert!(json_ok.contains("TM[1,1] Telecommand Acceptance Success"));
        assert!(json_ok.contains("TM[17,2] Are-You-Alive Connection Test Report"));

        let json_bad = encode_pus_tc_and_hil_to_json(0x010, 43, 17, 1, 0x0042, &[], true, false, 8)
            .expect("encodes corrupted TC[17,1]");
        assert!(json_bad.contains("\"crc_valid\":false"));
        assert!(json_bad.contains("TM[1,2] Telecommand Acceptance Failure"));
    }

    const ALARM_CCSDS_XML: &str = r#"<xtce:SpaceSystem xmlns:xtce="http://www.omg.org/spec/XTCE/20180204" name="SatPower">
      <xtce:TelemetryMetaData>
        <xtce:ParameterTypeSet>
          <xtce:IntegerParameterType name="U16">
            <xtce:IntegerDataEncoding sizeInBits="16" encoding="unsigned"/>
          </xtce:IntegerParameterType>
          <xtce:IntegerParameterType name="BusVoltageType">
            <xtce:UnitSet><xtce:Unit>V</xtce:Unit></xtce:UnitSet>
            <xtce:IntegerDataEncoding sizeInBits="16" encoding="unsigned">
              <xtce:DefaultCalibrator>
                <xtce:PolynomialCalibrator>
                  <xtce:Term exponent="1" coefficient="0.001"/>
                </xtce:PolynomialCalibrator>
              </xtce:DefaultCalibrator>
            </xtce:IntegerDataEncoding>
            <xtce:ValidRangeSet validRangeAppliesToCalibrated="true">
              <xtce:ValidRange minInclusive="18.0" maxInclusive="34.0"/>
            </xtce:ValidRangeSet>
            <xtce:DefaultAlarm>
              <xtce:StaticAlarmRanges>
                <xtce:WatchRange minInclusive="26.0" maxInclusive="29.5"/>
                <xtce:WarningRange minInclusive="24.5" maxInclusive="30.5"/>
                <xtce:CriticalRange minInclusive="22.0" maxInclusive="32.0"/>
                <xtce:SevereRange minInclusive="20.0" maxInclusive="33.0"/>
              </xtce:StaticAlarmRanges>
            </xtce:DefaultAlarm>
          </xtce:IntegerParameterType>
          <xtce:IntegerParameterType name="TempType">
            <xtce:UnitSet><xtce:Unit>C</xtce:Unit></xtce:UnitSet>
            <xtce:IntegerDataEncoding sizeInBits="16" encoding="twosComplement"/>
            <xtce:ValidRangeSet validRangeAppliesToCalibrated="true">
              <xtce:ValidRange minInclusive="-40.0" maxInclusive="85.0"/>
            </xtce:ValidRangeSet>
            <xtce:DefaultAlarm>
              <xtce:StaticAlarmRanges>
                <xtce:WatchRange minInclusive="0.0" maxInclusive="45.0"/>
                <xtce:WarningRange minInclusive="-10.0" maxInclusive="55.0"/>
                <xtce:CriticalRange minInclusive="-20.0" maxInclusive="65.0"/>
                <xtce:SevereRange minInclusive="-30.0" maxInclusive="75.0"/>
              </xtce:StaticAlarmRanges>
            </xtce:DefaultAlarm>
          </xtce:IntegerParameterType>
        </xtce:ParameterTypeSet>
        <xtce:ParameterSet>
          <xtce:Parameter name="HDR_W0" parameterTypeRef="U16"/>
          <xtce:Parameter name="HDR_W1" parameterTypeRef="U16"/>
          <xtce:Parameter name="HDR_LEN" parameterTypeRef="U16"/>
          <xtce:Parameter name="VBUS" parameterTypeRef="BusVoltageType"/>
          <xtce:Parameter name="TEMP" parameterTypeRef="TempType"/>
        </xtce:ParameterSet>
        <xtce:ContainerSet>
          <xtce:SequenceContainer name="EpsHkPacket">
            <xtce:EntryList>
              <xtce:ParameterRefEntry parameterRef="HDR_W0"/>
              <xtce:ParameterRefEntry parameterRef="HDR_W1"/>
              <xtce:ParameterRefEntry parameterRef="HDR_LEN"/>
              <xtce:ParameterRefEntry parameterRef="VBUS"/>
              <xtce:ParameterRefEntry parameterRef="TEMP"/>
            </xtce:EntryList>
          </xtce:SequenceContainer>
        </xtce:ContainerSet>
      </xtce:TelemetryMetaData>
    </xtce:SpaceSystem>"#;

    fn make_ccsds_packet(apid: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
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

    fn make_tm_frame(vcid: u8, vc_fc: u8, fhp: u16, data_field: &[u8], with_fecf: bool) -> Vec<u8> {
        let mut frame = Vec::with_capacity(6 + data_field.len() + if with_fecf { 2 } else { 0 });
        let scid: u16 = 0x042;
        let word0 = ((scid & 0x03FF) << 4) | (u16::from(vcid & 0x07) << 1);
        frame.extend_from_slice(&word0.to_be_bytes());
        frame.push(vc_fc);
        frame.push(vc_fc);
        let b4 = 0b0001_1000 | (((fhp >> 8) & 0x07) as u8);
        let b5 = (fhp & 0xFF) as u8;
        frame.push(b4);
        frame.push(b5);
        frame.extend_from_slice(data_field);
        if with_fecf {
            let crc = xtce_decode::tm_frame::crc16_ccitt(&frame);
            frame.extend_from_slice(&crc.to_be_bytes());
        }
        frame
    }

    #[test]
    fn decode_xtce_and_packets_reports_alarm_levels_valid_range_and_max_alarm() {
        let cases = [
            // (vbus_mv, temp_c, expected_vbus_alarm, expected_vbus_valid, expected_max_alarm)
            (28_000u16, 25i16, "NORMAL", true, "NORMAL"),
            (25_000u16, 25i16, "WATCH", true, "WATCH"),
            (23_000u16, 25i16, "WARNING", true, "WARNING"),
            (21_000u16, 25i16, "CRITICAL", true, "CRITICAL"),
            (15_000u16, 25i16, "SEVERE", false, "SEVERE"),
            // VBUS is WATCH, TEMP is CRITICAL -> packet max_alarm must be CRITICAL
            (25_000u16, 70i16, "WATCH", true, "CRITICAL"),
        ];

        for (seq, (vbus_mv, temp_c, exp_alarm, exp_valid, exp_max)) in cases.into_iter().enumerate()
        {
            let mut payload = Vec::with_capacity(4);
            payload.extend_from_slice(&vbus_mv.to_be_bytes());
            payload.extend_from_slice(&temp_c.to_be_bytes());
            let pkt = make_ccsds_packet(0x042, seq as u16, &payload);

            let json = decode_xtce_and_packets_to_json(ALARM_CCSDS_XML, &pkt, 10)
                .expect("decodes alarm packet");

            assert!(
                json.contains(&format!("\"max_alarm\":\"{exp_max}\"")),
                "case {seq}: expected max_alarm={exp_max}, got: {json}"
            );
            assert!(
                json.contains(&format!("\"name\":\"VBUS\",\"raw\":\"{vbus_mv}\"")),
                "case {seq}: missing VBUS param in: {json}"
            );
            assert!(
                json.contains(&format!(
                    "\"unit\":\"V\",\"alarm\":\"{exp_alarm}\",\"valid_range\":{exp_valid}"
                )),
                "case {seq}: expected VBUS alarm={exp_alarm} valid_range={exp_valid}, got: {json}"
            );
        }
    }

    #[test]
    fn decode_tm_frames_reassembles_fragmented_space_packet_with_fecf() {
        // 10-byte Space Packet: 6-byte CCSDS header + 4-byte payload (VBUS=21000 mV -> CRITICAL, TEMP=24 C -> NORMAL)
        let mut payload = Vec::with_capacity(4);
        payload.extend_from_slice(&21_000u16.to_be_bytes());
        payload.extend_from_slice(&24i16.to_be_bytes());
        let pkt = make_ccsds_packet(0x042, 7, &payload);
        assert_eq!(pkt.len(), 10);

        // Fixed TM frame length = 17 bytes: 6-byte primary header + 9-byte data field + 2-byte FECF.
        // Frame 1 carries bytes 0..9 of the 10-byte Space Packet (FHP = 0).
        // Frame 2 carries byte 9..10 (1 byte) followed by an 8-byte CCSDS Idle Packet (FHP = 1).
        let idle_pkt = make_ccsds_packet(0x07FF, 0, &[0xAA, 0xBB]);
        assert_eq!(idle_pkt.len(), 8);

        let f1 = make_tm_frame(2, 0, 0, &pkt[0..9], true);
        let mut df2 = Vec::with_capacity(9);
        df2.extend_from_slice(&pkt[9..10]);
        df2.extend_from_slice(&idle_pkt);
        let f2 = make_tm_frame(2, 1, 1, &df2, true);
        assert_eq!(f1.len(), 17);
        assert_eq!(f2.len(), 17);

        let mut stream = Vec::with_capacity(34);
        stream.extend_from_slice(&f1);
        stream.extend_from_slice(&f2);

        let json = decode_tm_frames_to_json(ALARM_CCSDS_XML, &stream, 17, true, -1, 100)
            .expect("reassembles and decodes fragmented packet");

        assert!(json.contains("\"ok\":true"), "got: {json}");
        assert!(json.contains("\"frames_processed\":2"), "got: {json}");
        assert!(json.contains("\"fecf_errors\":0"), "got: {json}");
        assert!(json.contains("\"vcid_counts\":{\"2\":2}"), "got: {json}");
        assert!(json.contains("\"packets_reassembled\":1"), "got: {json}");
        assert!(json.contains("\"decoded_packets\":1"), "got: {json}");
        assert!(json.contains("\"max_alarm\":\"CRITICAL\""), "got: {json}");
        assert!(
            json.contains("\"name\":\"VBUS\",\"raw\":\"21000\",\"eng\":\"21\",\"unit\":\"V\",\"alarm\":\"CRITICAL\",\"valid_range\":true"),
            "got: {json}"
        );
        assert!(
            json.contains("\"name\":\"TEMP\",\"raw\":\"24\",\"eng\":\"24\",\"unit\":\"C\",\"alarm\":\"NORMAL\",\"valid_range\":true"),
            "got: {json}"
        );

        // Verify FECF CRC-16-CCITT error detection on a corrupted frame.
        let mut bad_frame = f1;
        let last = bad_frame.len() - 1;
        bad_frame[last] ^= 0xFF;
        let bad_json = decode_tm_frames_to_json(ALARM_CCSDS_XML, &bad_frame, 17, true, -1, 100)
            .expect("reports FECF error without failing");
        assert!(
            bad_json.contains("\"frames_processed\":1"),
            "got: {bad_json}"
        );
        assert!(bad_json.contains("\"fecf_errors\":1"), "got: {bad_json}");
        assert!(
            bad_json.contains("\"packets_reassembled\":0"),
            "got: {bad_json}"
        );

        // Verify VCID filtering: filter to VCID 3 ignores packets on VCID 2 while counting VCID 2 frames.
        let filtered_json = decode_tm_frames_to_json(ALARM_CCSDS_XML, &stream, 17, true, 3, 100)
            .expect("filters VCID cleanly");
        assert!(
            filtered_json.contains("\"vcid_filter\":3"),
            "got: {filtered_json}"
        );
        assert!(
            filtered_json.contains("\"vcid_counts\":{\"2\":2}"),
            "got: {filtered_json}"
        );
        assert!(
            filtered_json.contains("\"packets_reassembled\":0"),
            "got: {filtered_json}"
        );

        // Reject out-of-range VCID filter and too-small frame length.
        assert!(decode_tm_frames_to_json(ALARM_CCSDS_XML, &stream, 17, true, 8, 100).is_err());
        assert!(decode_tm_frames_to_json(ALARM_CCSDS_XML, &stream, 4, true, -1, 100).is_err());

        // Exercise C-ABI export `wasm_decode_tm_frames` directly (happy path + null-buffer error).
        // SAFETY: Both slices are valid UTF-8 / byte buffers for the duration of the call.
        let rc = unsafe {
            wasm_decode_tm_frames(
                ALARM_CCSDS_XML.as_ptr(),
                ALARM_CCSDS_XML.len(),
                stream.as_ptr(),
                stream.len(),
                17,
                1,
                -1,
                0,
            )
        };
        assert_eq!(rc, 0);
        // SAFETY: `wasm_result_ptr` / `wasm_result_len` point to the thread-local result buffer.
        let abi_json = unsafe {
            std::str::from_utf8(std::slice::from_raw_parts(
                wasm_result_ptr(),
                wasm_result_len(),
            ))
            .expect("valid UTF-8 JSON")
        };
        assert!(abi_json.contains("\"packets_reassembled\":1"));
        assert!(abi_json.contains("\"max_alarm\":\"CRITICAL\""));

        // SAFETY: Passing null pointers is explicitly handled and returns error code 1.
        let rc_err = unsafe {
            wasm_decode_tm_frames(std::ptr::null(), 0, std::ptr::null(), 0, 17, 1, -1, 0)
        };
        assert_eq!(rc_err, 1);
    }

    #[test]
    fn generate_tm_frames_roundtrips_through_wasm_tm_frame_decoder() {
        let frames =
            generate_tm_frames(1, 12, 64, 2, -1).expect("generates 12 packets in TM frames");
        assert_eq!(frames.len() % 64, 0);
        assert!(frames.len() >= 128, "expected multiple TM frames");

        // Verify nominal OCF CLCW inside the first frame.
        let first_hdr = xtce_decode::tm_frame::TmFrameHeader::parse(&frames[..64])
            .expect("valid TM primary header");
        assert_eq!(first_hdr.version, 0);
        assert_eq!(first_hdr.spacecraft_id, 0x0123);
        assert_eq!(first_hdr.virtual_channel_id, 2);
        assert!(first_hdr.ocf_flag);
        assert_eq!(first_hdr.segment_length_id, 3);
        let ocf: [u8; 4] = frames[64 - 6..64 - 2].try_into().expect("4-byte OCF");
        let clcw = Clcw::parse(ocf).expect("valid CLCW");
        assert_eq!(clcw.cop_in_effect, 1);
        assert_eq!(clcw.virtual_channel_id, 2);
        assert_eq!(clcw.report_value, first_hdr.virtual_channel_frame_count);

        let json = decode_tm_frames_to_json(ALARM_CCSDS_XML, &frames, 64, true, -1, 100)
            .expect("decodes generated TM frames");
        assert!(json.contains("\"fecf_errors\":0"), "got: {json}");
        assert!(json.contains("\"frame_errors\":0"), "got: {json}");
        assert!(json.contains("\"packets_reassembled\":12"), "got: {json}");
        assert!(json.contains("\"trailing_bytes\":0"), "got: {json}");

        let corrupted =
            generate_tm_frames(1, 12, 64, 2, 1).expect("generates frames with frame 1 corrupted");
        let corrupt_json = decode_tm_frames_to_json(ALARM_CCSDS_XML, &corrupted, 64, true, -1, 100)
            .expect("reports FECF error");
        assert!(
            corrupt_json.contains("\"fecf_errors\":1"),
            "got: {corrupt_json}"
        );

        // Reject invalid frame lengths and VCIDs.
        assert!(generate_tm_frames(0, 4, 15, 0, -1).is_err());
        assert!(generate_tm_frames(0, 4, 2049, 0, -1).is_err());
        assert!(generate_tm_frames(0, 4, 64, 8, -1).is_err());

        // Exercise C-ABI export `wasm_generate_tm_frames`.
        assert_eq!(wasm_generate_tm_frames(0, 12, 64, 1, -1), 0);
        // SAFETY: `wasm_result_ptr` / `wasm_result_len` point to the thread-local result buffer.
        let abi_bytes = unsafe { std::slice::from_raw_parts(wasm_result_ptr(), wasm_result_len()) };
        assert_eq!(abi_bytes.len() % 64, 0);
        assert_eq!(wasm_generate_tm_frames(0, 12, 64, 9, -1), 1);
    }

    #[test]
    fn encode_cltu_and_tc_roundtrips_real_pus_tc() {
        let mut tc_buf = [0u8; MAX_HIL_FRAME_LEN];
        let tc_len = encode_tc(
            &TcParams {
                apid: 0x010,
                sequence_count: 5,
                ack: AckFlags::ACCEPT_AND_COMPLETE,
                service: 17,
                subtype: 1,
                source_id: 0x0042,
            },
            &[],
            &mut tc_buf,
        )
        .expect("encodes TC[17,1]");
        let pus_tc = &tc_buf[..tc_len];

        let json = encode_cltu_and_tc_to_json(0x0123, 2, 7, pus_tc)
            .expect("wraps TC[17,1] in TC frame and CLTU");
        assert!(json.contains("\"ok\":true"), "got: {json}");
        assert!(json.contains("\"cltu_decoded_ok\":true"), "got: {json}");
        assert!(
            json.to_ascii_uppercase().contains("\"CLTU_HEX\":\"EB90"),
            "missing EB90 start sequence in: {json}"
        );

        // Exercise C-ABI export `wasm_encode_cltu_and_tc` (happy path + null buffer error).
        // SAFETY: `pus_tc` is valid for the duration of the call.
        let rc = unsafe { wasm_encode_cltu_and_tc(0x0123, 2, 7, pus_tc.as_ptr(), pus_tc.len()) };
        assert_eq!(rc, 0);
        // SAFETY: `wasm_result_ptr` / `wasm_result_len` point to the thread-local result buffer.
        let abi_json = unsafe {
            std::str::from_utf8(std::slice::from_raw_parts(
                wasm_result_ptr(),
                wasm_result_len(),
            ))
            .expect("valid UTF-8 JSON")
        };
        assert!(abi_json.contains("\"cltu_decoded_ok\":true"));

        // SAFETY: Passing a null pointer is explicitly handled and returns error code 1.
        let rc_err = unsafe { wasm_encode_cltu_and_tc(0x0123, 2, 7, std::ptr::null(), 0) };
        assert_eq!(rc_err, 1);
    }

    #[test]
    fn simulate_cfdp_transfer_verifies_nominal_and_corrupted_checksum() {
        let ok_json = simulate_cfdp_transfer_to_json(1024, 250, -1).expect("nominal CFDP");
        assert!(ok_json.contains("\"ok\":true"), "got: {ok_json}");
        assert!(ok_json.contains("\"checksum_ok\":true"), "got: {ok_json}");
        assert!(
            ok_json.contains("\"status\":\"COMPLETE_OK\""),
            "got: {ok_json}"
        );
        assert!(ok_json.contains("\"pdus_sent\":7"), "got: {ok_json}");

        let bad_json = simulate_cfdp_transfer_to_json(1024, 250, 300).expect("corrupted CFDP");
        assert!(
            bad_json.contains("\"checksum_ok\":false"),
            "got: {bad_json}"
        );
        assert!(
            bad_json.contains("\"status\":\"CHECKSUM_MISMATCH\""),
            "got: {bad_json}"
        );

        assert!(simulate_cfdp_transfer_to_json(0, 128, -1).is_err());
        assert!(simulate_cfdp_transfer_to_json(5000, 128, -1).is_err());
        assert!(simulate_cfdp_transfer_to_json(128, 0, -1).is_err());

        assert_eq!(wasm_simulate_cfdp_transfer(512, 128, -1), 0);
        assert_eq!(wasm_simulate_cfdp_transfer(0, 128, -1), 1);
    }

    fn make_aos_frame(
        vcid: u8,
        vc_fc: u32,
        insert_zone: &[u8],
        fhp: u16,
        packet_zone: &[u8],
        ocf: Option<[u8; AOS_OCF_LEN]>,
        with_fecf: bool,
    ) -> Vec<u8> {
        let mut frame = Vec::new();
        let scid: u8 = 0x42;
        let word0 = (1u16 << 14) | (u16::from(scid) << 6) | u16::from(vcid & AOS_MAX_VCID);
        frame.extend_from_slice(&word0.to_be_bytes());
        let fc_bytes = vc_fc.to_be_bytes();
        frame.extend_from_slice(&fc_bytes[1..4]);
        frame.push(0x00);
        frame.extend_from_slice(insert_zone);
        frame.extend_from_slice(&(fhp & 0x07FF).to_be_bytes());
        frame.extend_from_slice(packet_zone);
        if let Some(ocf_bytes) = ocf {
            frame.extend_from_slice(&ocf_bytes);
        }
        if with_fecf {
            let crc = xtce_decode::tm_frame::crc16_ccitt(&frame);
            frame.extend_from_slice(&crc.to_be_bytes());
        }
        frame
    }

    #[test]
    fn simulate_sdls_frame_encrypt_auth_only_and_tamper_rejection() {
        // AEAD_ENCRYPT nominal round-trip with bounded sequence advance.
        let enc_json =
            simulate_sdls_frame_to_json(0x0101, 5, true, -1).expect("AEAD encrypt simulation");
        assert!(enc_json.contains("\"ok\":true"), "got: {enc_json}");
        assert!(enc_json.contains("\"spi\":257"), "got: {enc_json}");
        assert!(enc_json.contains("\"seq\":5"), "got: {enc_json}");
        assert!(
            enc_json.contains("\"mode\":\"AEAD_ENCRYPT\""),
            "got: {enc_json}"
        );
        assert!(enc_json.contains("\"verified\":true"), "got: {enc_json}");
        assert!(
            enc_json.contains("\"status\":\"AUTH_OK\""),
            "got: {enc_json}"
        );

        // Verify seq is clamped to 64.
        let clamped_json =
            simulate_sdls_frame_to_json(0x0101, 999, true, -1).expect("clamped seq simulation");
        assert!(clamped_json.contains("\"seq\":64"), "got: {clamped_json}");
        assert!(
            clamped_json.contains("\"status\":\"AUTH_OK\""),
            "got: {clamped_json}"
        );

        // AUTH_ONLY nominal round-trip: payload remains plaintext inside secured_hex.
        let auth_json =
            simulate_sdls_frame_to_json(0x0202, 0, false, -1).expect("AUTH_ONLY simulation");
        assert!(
            auth_json.contains("\"mode\":\"AUTH_ONLY\""),
            "got: {auth_json}"
        );
        assert!(auth_json.contains("\"verified\":true"), "got: {auth_json}");
        assert!(
            auth_json.contains("\"status\":\"AUTH_OK\""),
            "got: {auth_json}"
        );
        assert!(
            auth_json.contains("\"plaintext_len\":7,\"secured_len\":37"),
            "got: {auth_json}"
        );

        // Tamper in payload body -> AUTH_FAILED.
        let tampered_body =
            simulate_sdls_frame_to_json(0x0101, 2, true, 16).expect("tampered body simulation");
        assert!(
            tampered_body.contains("\"verified\":false"),
            "got: {tampered_body}"
        );
        assert!(
            tampered_body.contains("\"status\":\"AUTH_FAILED\""),
            "got: {tampered_body}"
        );

        // Tamper in SPI header byte 0 -> AUTH_FAILED (not fatal error).
        let tampered_spi =
            simulate_sdls_frame_to_json(0x0101, 2, true, 0).expect("tampered SPI simulation");
        assert!(
            tampered_spi.contains("\"verified\":false"),
            "got: {tampered_spi}"
        );
        assert!(
            tampered_spi.contains("\"status\":\"AUTH_FAILED\""),
            "got: {tampered_spi}"
        );

        // C-ABI export `wasm_simulate_sdls_frame`.
        assert_eq!(wasm_simulate_sdls_frame(0x0101, 3, 1, -1), 0);
        // SAFETY: `wasm_result_ptr` / `wasm_result_len` point to the thread-local result buffer.
        let abi_ok = unsafe {
            std::str::from_utf8(std::slice::from_raw_parts(
                wasm_result_ptr(),
                wasm_result_len(),
            ))
            .expect("valid UTF-8 JSON")
        };
        assert!(abi_ok.contains("\"status\":\"AUTH_OK\""), "got: {abi_ok}");

        assert_eq!(wasm_simulate_sdls_frame(0x0101, 3, 0, 14), 0);
        // SAFETY: `wasm_result_ptr` / `wasm_result_len` point to the thread-local result buffer.
        let abi_bad = unsafe {
            std::str::from_utf8(std::slice::from_raw_parts(
                wasm_result_ptr(),
                wasm_result_len(),
            ))
            .expect("valid UTF-8 JSON")
        };
        assert!(
            abi_bad.contains("\"status\":\"AUTH_FAILED\""),
            "got: {abi_bad}"
        );
    }

    #[test]
    fn decode_aos_frames_reassembles_fragmented_packet_with_insert_zone_ocf_fecf() {
        // 10-byte Space Packet: 6-byte CCSDS header + 4-byte payload (VBUS=21000 mV -> CRITICAL, TEMP=24 C -> NORMAL)
        let mut payload = Vec::with_capacity(4);
        payload.extend_from_slice(&21_000u16.to_be_bytes());
        payload.extend_from_slice(&24i16.to_be_bytes());
        let pkt = make_ccsds_packet(0x042, 7, &payload);
        assert_eq!(pkt.len(), 10);

        let insert_zone = [0xAA, 0xBB, 0xCC, 0xDD];
        let ocf = [0x01, 0x02, 0x03, 0x04];
        let idle_pkt = make_ccsds_packet(IDLE_PACKET_APID, 0, &[0x11, 0x22]);
        assert_eq!(idle_pkt.len(), 8);

        // Fixed AOS frame length = 27 bytes:
        // 6-byte primary header + 4-byte insert zone + 2-byte M_PDU header + 9-byte packet zone + 4-byte OCF + 2-byte FECF.
        let f1 = make_aos_frame(42, 0, &insert_zone, 0, &pkt[0..9], Some(ocf), true);
        let mut pz2 = Vec::with_capacity(9);
        pz2.extend_from_slice(&pkt[9..10]);
        pz2.extend_from_slice(&idle_pkt);
        let f2 = make_aos_frame(42, 1, &insert_zone, 1, &pz2, Some(ocf), true);
        assert_eq!(f1.len(), 27);
        assert_eq!(f2.len(), 27);

        let mut stream = Vec::with_capacity(54);
        stream.extend_from_slice(&f1);
        stream.extend_from_slice(&f2);

        let json = decode_aos_frames_to_json(ALARM_CCSDS_XML, &stream, 27, 4, true, true, -1, 100)
            .expect("reassembles and decodes fragmented AOS packet");
        assert!(json.contains("\"ok\":true"), "got: {json}");
        assert!(json.contains("\"insert_zone_len\":4"), "got: {json}");
        assert!(json.contains("\"has_ocf\":true"), "got: {json}");
        assert!(json.contains("\"has_fecf\":true"), "got: {json}");
        assert!(json.contains("\"frames_processed\":2"), "got: {json}");
        assert!(json.contains("\"fecf_errors\":0"), "got: {json}");
        assert!(json.contains("\"vcid_counts\":{\"42\":2}"), "got: {json}");
        assert!(json.contains("\"packets_reassembled\":1"), "got: {json}");
        assert!(json.contains("\"decoded_packets\":1"), "got: {json}");
        assert!(json.contains("\"max_alarm\":\"CRITICAL\""), "got: {json}");
        assert!(
            json.contains("\"name\":\"VBUS\",\"raw\":\"21000\",\"eng\":\"21\",\"unit\":\"V\",\"alarm\":\"CRITICAL\",\"valid_range\":true"),
            "got: {json}"
        );

        // Verify FECF CRC-16-CCITT error detection on a corrupted frame.
        let mut bad_frame = f1;
        let last = bad_frame.len() - 1;
        bad_frame[last] ^= 0xFF;
        let bad_json =
            decode_aos_frames_to_json(ALARM_CCSDS_XML, &bad_frame, 27, 4, true, true, -1, 100)
                .expect("reports FECF error without failing");
        assert!(bad_json.contains("\"fecf_errors\":1"), "got: {bad_json}");
        assert!(
            bad_json.contains("\"packets_reassembled\":0"),
            "got: {bad_json}"
        );

        // Verify VCID filtering (VCID 63 ignores packets on VCID 42).
        let filtered_json =
            decode_aos_frames_to_json(ALARM_CCSDS_XML, &stream, 27, 4, true, true, 63, 100)
                .expect("filters VCID cleanly");
        assert!(
            filtered_json.contains("\"vcid_filter\":63"),
            "got: {filtered_json}"
        );
        assert!(
            filtered_json.contains("\"vcid_counts\":{\"42\":2}"),
            "got: {filtered_json}"
        );
        assert!(
            filtered_json.contains("\"packets_reassembled\":0"),
            "got: {filtered_json}"
        );

        // Reject out-of-range VCID filter (> 63) and too-small frame length.
        assert!(
            decode_aos_frames_to_json(ALARM_CCSDS_XML, &stream, 27, 4, true, true, 64, 100)
                .is_err()
        );
        assert!(
            decode_aos_frames_to_json(ALARM_CCSDS_XML, &stream, 17, 4, true, true, -1, 100)
                .is_err()
        );

        // Exercise C-ABI export `wasm_decode_aos_frames` (happy path + null buffer error).
        // SAFETY: Both slices are valid UTF-8 / byte buffers for the duration of the call.
        let rc = unsafe {
            wasm_decode_aos_frames(
                ALARM_CCSDS_XML.as_ptr(),
                ALARM_CCSDS_XML.len(),
                stream.as_ptr(),
                stream.len(),
                27,
                4,
                1,
                1,
                -1,
                0,
            )
        };
        assert_eq!(rc, 0);
        // SAFETY: `wasm_result_ptr` / `wasm_result_len` point to the thread-local result buffer.
        let abi_json = unsafe {
            std::str::from_utf8(std::slice::from_raw_parts(
                wasm_result_ptr(),
                wasm_result_len(),
            ))
            .expect("valid UTF-8 JSON")
        };
        assert!(abi_json.contains("\"packets_reassembled\":1"));
        assert!(abi_json.contains("\"max_alarm\":\"CRITICAL\""));

        // SAFETY: Passing null pointers is explicitly handled and returns error code 1.
        let rc_err = unsafe {
            wasm_decode_aos_frames(std::ptr::null(), 0, std::ptr::null(), 0, 27, 4, 1, 1, -1, 0)
        };
        assert_eq!(rc_err, 1);
    }

    #[test]
    fn simulate_cop1_link_nominal_gobackn_and_lockout_recovery() {
        // 1. Nominal delivery (loss_frame_idx < 0, force_lockout = false).
        let nominal = simulate_cop1_link_to_json(-1, false).expect("nominal COP-1 session");
        assert!(nominal.contains("\"ok\":true"), "got: {nominal}");
        assert!(
            nominal.contains("\"status\":\"NOMINAL_OK\""),
            "got: {nominal}"
        );
        assert!(nominal.contains("\"frames_sent\":5"), "got: {nominal}");
        assert!(nominal.contains("\"retransmissions\":0"), "got: {nominal}");
        assert!(nominal.contains("\"final_vr\":5"), "got: {nominal}");
        assert!(
            nominal.contains("\"lockout_triggered\":false"),
            "got: {nominal}"
        );
        assert!(nominal.contains("\"events\":["), "got: {nominal}");

        // 2. Dropped frame -> Go-Back-N recovery (middle frame, first frame, last frame, clamped).
        for drop_idx in [0, 2, 4, 99] {
            let recovered =
                simulate_cop1_link_to_json(drop_idx, false).expect("Go-Back-N COP-1 recovery");
            assert!(
                recovered.contains("\"status\":\"RECOVERED_VIA_GOBACKN\""),
                "drop_idx={drop_idx}, got: {recovered}"
            );
            assert!(
                recovered.contains("\"frames_sent\":5"),
                "drop_idx={drop_idx}, got: {recovered}"
            );
            assert!(
                recovered.contains("\"final_vr\":5"),
                "drop_idx={drop_idx}, got: {recovered}"
            );
            assert!(
                !recovered.contains("\"retransmissions\":0"),
                "drop_idx={drop_idx}, expected retransmissions >= 1, got: {recovered}"
            );
            assert!(
                recovered.contains("\"lockout_triggered\":false"),
                "drop_idx={drop_idx}, got: {recovered}"
            );
        }
        let drop_mid = simulate_cop1_link_to_json(2, false).expect("drop frame 2");
        assert!(drop_mid.contains("RetransmitFrom"), "got: {drop_mid}");

        // 3. Forced lockout -> Type-BC Unlock recovery.
        let lockout = simulate_cop1_link_to_json(-1, true).expect("COP-1 lockout recovery");
        assert!(
            lockout.contains("\"status\":\"RECOVERED_FROM_LOCKOUT\""),
            "got: {lockout}"
        );
        assert!(lockout.contains("\"final_vr\":5"), "got: {lockout}");
        assert!(
            lockout.contains("\"lockout_triggered\":true"),
            "got: {lockout}"
        );
        assert!(lockout.contains("LockoutEntered"), "got: {lockout}");
        assert!(lockout.contains("LockoutDetected"), "got: {lockout}");
        assert!(lockout.contains("TX BC Unlock"), "got: {lockout}");

        // 4. Verify final_clcw_hex decodes cleanly back to a 4-byte CLCW.
        let hex_key = "\"final_clcw_hex\":\"";
        let start = nominal.find(hex_key).expect("clcw hex key") + hex_key.len();
        let hex = &nominal[start..start + 8];
        let clcw_bytes = [
            u8::from_str_radix(&hex[0..2], 16).expect("byte 0"),
            u8::from_str_radix(&hex[2..4], 16).expect("byte 1"),
            u8::from_str_radix(&hex[4..6], 16).expect("byte 2"),
            u8::from_str_radix(&hex[6..8], 16).expect("byte 3"),
        ];
        let parsed_clcw = Clcw::parse(clcw_bytes).expect("valid CLCW");
        assert_eq!(parsed_clcw.virtual_channel_id, 1);
        assert_eq!(parsed_clcw.report_value, 5);
        assert!(!parsed_clcw.lockout);
        assert!(!parsed_clcw.retransmit);

        // 5. Exercise C-ABI export `wasm_simulate_cop1_link`.
        assert_eq!(wasm_simulate_cop1_link(-1, 0), 0);
        // SAFETY: `wasm_result_ptr` / `wasm_result_len` point to the thread-local result buffer.
        let abi_nom = unsafe {
            std::str::from_utf8(std::slice::from_raw_parts(
                wasm_result_ptr(),
                wasm_result_len(),
            ))
            .expect("valid UTF-8 JSON")
        };
        assert!(abi_nom.contains("\"status\":\"NOMINAL_OK\""));

        assert_eq!(wasm_simulate_cop1_link(1, 0), 0);
        // SAFETY: `wasm_result_ptr` / `wasm_result_len` point to the thread-local result buffer.
        let abi_gbn = unsafe {
            std::str::from_utf8(std::slice::from_raw_parts(
                wasm_result_ptr(),
                wasm_result_len(),
            ))
            .expect("valid UTF-8 JSON")
        };
        assert!(abi_gbn.contains("\"status\":\"RECOVERED_VIA_GOBACKN\""));

        assert_eq!(wasm_simulate_cop1_link(-1, 1), 0);
        // SAFETY: `wasm_result_ptr` / `wasm_result_len` point to the thread-local result buffer.
        let abi_lock = unsafe {
            std::str::from_utf8(std::slice::from_raw_parts(
                wasm_result_ptr(),
                wasm_result_len(),
            ))
            .expect("valid UTF-8 JSON")
        };
        assert!(abi_lock.contains("\"status\":\"RECOVERED_FROM_LOCKOUT\""));
    }

    #[test]
    fn generate_aos_frames_roundtrips_through_wasm_aos_decoder() {
        let frames =
            generate_aos_frames(1, 12, 64, 42, -1).expect("generates 12 packets in AOS frames");
        assert_eq!(frames.len() % 64, 0);
        assert!(frames.len() >= 128, "expected multiple AOS frames");

        // Verify AOS primary header, 4-byte insert zone, and nominal 4-byte OCF CLCW.
        let first_hdr = xtce_decode::aos_frame::AosFrameHeader::parse(&frames[..64])
            .expect("valid AOS primary header");
        assert_eq!(first_hdr.version, 1);
        assert_eq!(first_hdr.spacecraft_id, 0x23);
        assert_eq!(first_hdr.virtual_channel_id, 42);
        assert_eq!(first_hdr.virtual_channel_frame_count, 0);
        assert_eq!(&frames[6..10], &[0xA0, 0x50, 0x00, 0x00]);
        let ocf: [u8; 4] = frames[64 - 6..64 - 2].try_into().expect("4-byte OCF");
        let clcw = Clcw::parse(ocf).expect("valid CLCW");
        assert_eq!(clcw.cop_in_effect, 1);
        assert_eq!(clcw.virtual_channel_id, 42);
        assert_eq!(clcw.report_value, 0);

        let json = decode_aos_frames_to_json(ALARM_CCSDS_XML, &frames, 64, 4, true, true, -1, 100)
            .expect("decodes generated AOS frames");
        assert!(json.contains("\"fecf_errors\":0"), "got: {json}");
        assert!(json.contains("\"frame_errors\":0"), "got: {json}");
        assert!(json.contains("\"packets_reassembled\":12"), "got: {json}");
        assert!(json.contains("\"trailing_bytes\":0"), "got: {json}");
        assert!(json.contains("\"vcid_counts\":{\"42\":"), "got: {json}");

        // Verify FECF corruption detection.
        let corrupted =
            generate_aos_frames(1, 12, 64, 42, 1).expect("generates AOS frames with frame 1 bad");
        let corrupt_json =
            decode_aos_frames_to_json(ALARM_CCSDS_XML, &corrupted, 64, 4, true, true, -1, 100)
                .expect("reports FECF error");
        assert!(
            corrupt_json.contains("\"fecf_errors\":1"),
            "got: {corrupt_json}"
        );

        // Verify round-trip across multiple frame lengths (covering short trailing padding).
        for flen in [48usize, 50, 64, 70, 128] {
            let varied = generate_aos_frames(0, 7, flen, 7, -1).expect("generates AOS frames");
            let vjson =
                decode_aos_frames_to_json(ALARM_CCSDS_XML, &varied, flen, 4, true, true, -1, 100)
                    .expect("decodes varied AOS frame length");
            assert!(
                vjson.contains("\"fecf_errors\":0")
                    && vjson.contains("\"frame_errors\":0")
                    && vjson.contains("\"packets_reassembled\":7")
                    && vjson.contains("\"trailing_bytes\":0"),
                "flen={flen}, got: {vjson}"
            );
        }

        // Reject invalid frame lengths and VCIDs (> 63).
        assert!(generate_aos_frames(0, 4, 21, 0, -1).is_err());
        assert!(generate_aos_frames(0, 4, 2049, 0, -1).is_err());
        assert!(generate_aos_frames(0, 4, 64, 64, -1).is_err());

        // Exercise C-ABI export `wasm_generate_aos_frames`.
        assert_eq!(wasm_generate_aos_frames(0, 12, 64, 63, -1), 0);
        // SAFETY: `wasm_result_ptr` / `wasm_result_len` point to the thread-local result buffer.
        let abi_bytes = unsafe { std::slice::from_raw_parts(wasm_result_ptr(), wasm_result_len()) };
        assert_eq!(abi_bytes.len() % 64, 0);
        let abi_json =
            decode_aos_frames_to_json(ALARM_CCSDS_XML, abi_bytes, 64, 4, true, true, 63, 100)
                .expect("decodes C-ABI AOS frames");
        assert!(abi_json.contains("\"packets_reassembled\":12"));
        assert_eq!(wasm_generate_aos_frames(0, 12, 64, 64, -1), 1);
    }

    #[test]
    fn simulate_cadu_rs255_223_recovers_16_and_rejects_17_errors() {
        for (errors, expected_injected, expected_corrected) in [
            (0u32, "\"injected_errors\":0", "\"corrected_errors\":0"),
            (8, "\"injected_errors\":8", "\"corrected_errors\":8"),
            (16, "\"injected_errors\":16", "\"corrected_errors\":16"),
        ] {
            let json = simulate_cadu_rs255_223_to_json(errors).expect("CADU RS simulation");
            assert!(json.contains("\"ok\":true"), "got: {json}");
            assert!(json.contains("\"cadu_len\":259"), "got: {json}");
            assert!(json.contains("\"asm_hex\":\"1ACFFC1D\""), "got: {json}");
            assert!(json.contains(expected_injected), "got: {json}");
            assert!(json.contains(expected_corrected), "got: {json}");
            assert!(json.contains("\"recovered\":true"), "got: {json}");
            assert!(json.contains("\"payload_exact_match\":true"), "got: {json}");
            assert!(json.contains("\"status\":\"CORRECTED_OK\""), "got: {json}");
        }

        let uncorrectable =
            simulate_cadu_rs255_223_to_json(17).expect("17-error CADU RS simulation");
        assert!(
            uncorrectable.contains("\"injected_errors\":17"),
            "got: {uncorrectable}"
        );
        assert!(
            uncorrectable.contains("\"corrected_errors\":0"),
            "got: {uncorrectable}"
        );
        assert!(
            uncorrectable.contains("\"recovered\":false"),
            "got: {uncorrectable}"
        );
        assert!(
            uncorrectable.contains("\"payload_exact_match\":false"),
            "got: {uncorrectable}"
        );
        assert!(
            uncorrectable.contains("\"status\":\"UNCORRECTABLE\""),
            "got: {uncorrectable}"
        );

        // Error count is clamped to 32.
        let clamped = simulate_cadu_rs255_223_to_json(99).expect("clamped CADU RS simulation");
        assert!(clamped.contains("\"injected_errors\":32"), "got: {clamped}");
        assert!(
            clamped.contains("\"status\":\"UNCORRECTABLE\""),
            "got: {clamped}"
        );

        // C-ABI export `wasm_simulate_cadu_rs255_223`.
        assert_eq!(wasm_simulate_cadu_rs255_223(16), 0);
        // SAFETY: `wasm_result_ptr` / `wasm_result_len` point to the thread-local result buffer.
        let abi_ok = unsafe {
            std::str::from_utf8(std::slice::from_raw_parts(
                wasm_result_ptr(),
                wasm_result_len(),
            ))
            .expect("valid UTF-8 JSON")
        };
        assert!(
            abi_ok.contains("\"status\":\"CORRECTED_OK\""),
            "got: {abi_ok}"
        );

        assert_eq!(wasm_simulate_cadu_rs255_223(17), 0);
        // SAFETY: `wasm_result_ptr` / `wasm_result_len` point to the thread-local result buffer.
        let abi_bad = unsafe {
            std::str::from_utf8(std::slice::from_raw_parts(
                wasm_result_ptr(),
                wasm_result_len(),
            ))
            .expect("valid UTF-8 JSON")
        };
        assert!(
            abi_bad.contains("\"status\":\"UNCORRECTABLE\""),
            "got: {abi_bad}"
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn make_uslp_frame(
        vcid: u8,
        map_id: u8,
        vcf_count_bytes: &[u8],
        insert_zone: &[u8],
        fhp: u16,
        tfdz: &[u8],
        ocf: Option<[u8; 4]>,
        with_fecf: bool,
    ) -> Vec<u8> {
        let scid: u16 = 0x0123;
        let vcf_count_len = vcf_count_bytes.len() as u8;
        let total_len = 7
            + vcf_count_bytes.len()
            + insert_zone.len()
            + 3
            + tfdz.len()
            + if ocf.is_some() { 4 } else { 0 }
            + if with_fecf { 2 } else { 0 };
        let word0 = (12u32 << 28)
            | (u32::from(scid) << 12)
            | (u32::from(vcid & USLP_MAX_VCID) << 5)
            | (u32::from(map_id & USLP_MAX_MAP_ID) << 1);
        let flags = (if ocf.is_some() { 0x08 } else { 0 }) | (vcf_count_len & 0x07);

        let mut frame = Vec::with_capacity(total_len);
        frame.extend_from_slice(&word0.to_be_bytes());
        frame.extend_from_slice(&((total_len - 1) as u16).to_be_bytes());
        frame.push(flags);
        frame.extend_from_slice(vcf_count_bytes);
        frame.extend_from_slice(insert_zone);
        frame.push(0x00);
        frame.extend_from_slice(&fhp.to_be_bytes());
        frame.extend_from_slice(tfdz);
        if let Some(ocf_bytes) = ocf {
            frame.extend_from_slice(&ocf_bytes);
        }
        if with_fecf {
            let crc = xtce_decode::tm_frame::crc16_ccitt(&frame);
            frame.extend_from_slice(&crc.to_be_bytes());
        }
        frame
    }

    #[test]
    fn decode_uslp_frames_reassembles_fragmented_packet_with_filters_and_fecf() {
        let mut payload = Vec::with_capacity(4);
        payload.extend_from_slice(&21_000u16.to_be_bytes());
        payload.extend_from_slice(&24i16.to_be_bytes());
        let pkt = make_ccsds_packet(0x042, 7, &payload);
        assert_eq!(pkt.len(), 10);

        let insert_zone = [0xAA, 0xBB];
        let ocf = [0x01, 0x02, 0x03, 0x04];
        let f1 = make_uslp_frame(
            42,
            7,
            &[0x00, 0x01],
            &insert_zone,
            0,
            &pkt[0..5],
            Some(ocf),
            true,
        );
        let wrong_vc = make_uslp_frame(
            12,
            7,
            &[0x00, 0x01],
            &insert_zone,
            0,
            &[0xFF; 4],
            Some(ocf),
            true,
        );
        let wrong_map = make_uslp_frame(
            42,
            3,
            &[0x00, 0x01],
            &insert_zone,
            0,
            &[0xEE; 4],
            Some(ocf),
            true,
        );
        let f2 = make_uslp_frame(
            42,
            7,
            &[0x00, 0x02],
            &insert_zone,
            xtce_decode::uslp_frame::USLP_FHP_NO_HEADER,
            &pkt[5..10],
            Some(ocf),
            true,
        );

        let mut stream = Vec::new();
        stream.extend_from_slice(&f1);
        stream.extend_from_slice(&wrong_vc);
        stream.extend_from_slice(&wrong_map);
        stream.extend_from_slice(&f2);

        let json = decode_uslp_frames_to_json(ALARM_CCSDS_XML, &stream, 2, true, 42, 7, 100)
            .expect("reassembles and decodes fragmented USLP packet");
        assert!(json.contains("\"ok\":true"), "got: {json}");
        assert!(json.contains("\"insert_zone_len\":2"), "got: {json}");
        assert!(json.contains("\"has_fecf\":true"), "got: {json}");
        assert!(json.contains("\"vcid_filter\":42"), "got: {json}");
        assert!(json.contains("\"map_filter\":7"), "got: {json}");
        assert!(json.contains("\"frames_processed\":4"), "got: {json}");
        assert!(json.contains("\"fecf_errors\":0"), "got: {json}");
        assert!(json.contains("\"frame_errors\":0"), "got: {json}");
        assert!(json.contains("\"trailing_bytes\":0"), "got: {json}");
        assert!(
            json.contains("\"vcid_counts\":{\"12\":1,\"42\":3}"),
            "got: {json}"
        );
        assert!(
            json.contains("\"map_counts\":{\"3\":1,\"7\":3}"),
            "got: {json}"
        );
        assert!(json.contains("\"packets_reassembled\":1"), "got: {json}");
        assert!(json.contains("\"decoded_packets\":1"), "got: {json}");
        assert!(json.contains("\"max_alarm\":\"CRITICAL\""), "got: {json}");
        assert!(
            json.contains("\"name\":\"VBUS\",\"raw\":\"21000\",\"eng\":\"21\",\"unit\":\"V\",\"alarm\":\"CRITICAL\",\"valid_range\":true"),
            "got: {json}"
        );

        // Verify FECF CRC-16-CCITT error detection on a corrupted frame.
        let mut bad_frame = f1;
        if let Some(last) = bad_frame.last_mut() {
            *last ^= 0xFF;
        }
        let bad_json =
            decode_uslp_frames_to_json(ALARM_CCSDS_XML, &bad_frame, 2, true, -1, -1, 100)
                .expect("reports FECF error without failing");
        assert!(bad_json.contains("\"fecf_errors\":1"), "got: {bad_json}");
        assert!(
            bad_json.contains("\"packets_reassembled\":0"),
            "got: {bad_json}"
        );

        // Reject out-of-range VCID (> 63) and MAP ID (> 15) filters.
        assert!(
            decode_uslp_frames_to_json(ALARM_CCSDS_XML, &stream, 2, true, 64, -1, 100).is_err()
        );
        assert!(
            decode_uslp_frames_to_json(ALARM_CCSDS_XML, &stream, 2, true, -1, 16, 100).is_err()
        );

        // Exercise C-ABI export `wasm_decode_uslp_frames` (happy path + null buffer error).
        // SAFETY: Both slices are valid UTF-8 / byte buffers for the duration of the call.
        let rc = unsafe {
            wasm_decode_uslp_frames(
                ALARM_CCSDS_XML.as_ptr(),
                ALARM_CCSDS_XML.len(),
                stream.as_ptr(),
                stream.len(),
                2,
                1,
                42,
                7,
                0,
            )
        };
        assert_eq!(rc, 0);
        // SAFETY: `wasm_result_ptr` / `wasm_result_len` point to the thread-local result buffer.
        let abi_json = unsafe {
            std::str::from_utf8(std::slice::from_raw_parts(
                wasm_result_ptr(),
                wasm_result_len(),
            ))
            .expect("valid UTF-8 JSON")
        };
        assert!(abi_json.contains("\"packets_reassembled\":1"));
        assert!(abi_json.contains("\"max_alarm\":\"CRITICAL\""));

        // SAFETY: Passing null pointers is explicitly handled and returns error code 1.
        let rc_err = unsafe {
            wasm_decode_uslp_frames(std::ptr::null(), 0, std::ptr::null(), 0, 2, 1, -1, -1, 0)
        };
        assert_eq!(rc_err, 1);
    }

    #[test]
    fn simulate_cfdp_class2_nominal_and_dropped_chunk_nak_recovery() {
        let nominal = simulate_cfdp_class2_to_json(1024, 250, -1).expect("nominal CFDP Class 2");
        assert!(nominal.contains("\"ok\":true"), "got: {nominal}");
        assert!(nominal.contains("\"file_size\":1024"), "got: {nominal}");
        assert!(nominal.contains("\"chunk_size\":250"), "got: {nominal}");
        assert!(nominal.contains("\"dropped_chunk\":-1"), "got: {nominal}");
        assert!(nominal.contains("\"nak_gaps\":0"), "got: {nominal}");
        assert!(
            nominal.contains("\"retransmitted_bytes\":0"),
            "got: {nominal}"
        );
        assert!(
            nominal.contains("\"status\":\"COMPLETE_ACKED\""),
            "got: {nominal}"
        );
        assert!(nominal.contains("\"events\":["), "got: {nominal}");

        let dropped = simulate_cfdp_class2_to_json(1024, 250, 2).expect("dropped-chunk Class 2");
        assert!(dropped.contains("\"ok\":true"), "got: {dropped}");
        assert!(dropped.contains("\"dropped_chunk\":2"), "got: {dropped}");
        assert!(dropped.contains("\"nak_gaps\":1"), "got: {dropped}");
        assert!(
            dropped.contains("\"retransmitted_bytes\":250"),
            "got: {dropped}"
        );
        assert!(
            dropped.contains("\"status\":\"COMPLETE_ACKED\""),
            "got: {dropped}"
        );
        assert!(
            dropped.contains("RX NAK requesting 1 gap(s)"),
            "got: {dropped}"
        );
        assert!(
            dropped.contains("RETX FileData [500..750)"),
            "got: {dropped}"
        );

        // Invalid sizes and chunk size errors.
        assert!(simulate_cfdp_class2_to_json(0, 128, -1).is_err());
        assert!(simulate_cfdp_class2_to_json(4097, 128, -1).is_err());
        assert!(simulate_cfdp_class2_to_json(256, 0, -1).is_err());

        // C-ABI export `wasm_simulate_cfdp_class2`.
        assert_eq!(wasm_simulate_cfdp_class2(1024, 250, 2), 0);
        // SAFETY: `wasm_result_ptr` / `wasm_result_len` point to the thread-local result buffer.
        let abi_ok = unsafe {
            std::str::from_utf8(std::slice::from_raw_parts(
                wasm_result_ptr(),
                wasm_result_len(),
            ))
            .expect("valid UTF-8 JSON")
        };
        assert!(abi_ok.contains("\"nak_gaps\":1"), "got: {abi_ok}");
        assert!(
            abi_ok.contains("\"status\":\"COMPLETE_ACKED\""),
            "got: {abi_ok}"
        );

        assert_eq!(wasm_simulate_cfdp_class2(0, 250, -1), 1);
    }

    #[test]
    fn simulate_cadu_interleaved_i5_recovers_80_and_rejects_81_byte_burst() {
        for (burst, expected_corrected) in [
            (0u32, "\"corrected_symbols\":0"),
            (80, "\"corrected_symbols\":80"),
        ] {
            let json =
                simulate_cadu_interleaved_i5_to_json(burst).expect("CADU I=5 burst simulation");
            assert!(json.contains("\"ok\":true"), "got: {json}");
            assert!(json.contains("\"interleave\":5"), "got: {json}");
            assert!(json.contains("\"cadu_len\":1279"), "got: {json}");
            assert!(json.contains("\"payload_len\":1115"), "got: {json}");
            assert!(
                json.contains(&format!("\"burst_bytes\":{burst}")),
                "got: {json}"
            );
            assert!(json.contains(expected_corrected), "got: {json}");
            assert!(json.contains("\"recovered\":true"), "got: {json}");
            assert!(json.contains("\"payload_exact_match\":true"), "got: {json}");
            assert!(json.contains("\"status\":\"CORRECTED_OK\""), "got: {json}");
        }

        let rejected =
            simulate_cadu_interleaved_i5_to_json(81).expect("81-byte burst CADU I=5 simulation");
        assert!(rejected.contains("\"burst_bytes\":81"), "got: {rejected}");
        assert!(
            rejected.contains("\"corrected_symbols\":0"),
            "got: {rejected}"
        );
        assert!(rejected.contains("\"recovered\":false"), "got: {rejected}");
        assert!(
            rejected.contains("\"payload_exact_match\":false"),
            "got: {rejected}"
        );
        assert!(
            rejected.contains("\"status\":\"UNCORRECTABLE\""),
            "got: {rejected}"
        );

        // C-ABI export `wasm_simulate_cadu_interleaved_i5`.
        assert_eq!(wasm_simulate_cadu_interleaved_i5(80), 0);
        // SAFETY: `wasm_result_ptr` / `wasm_result_len` point to the thread-local result buffer.
        let abi_ok = unsafe {
            std::str::from_utf8(std::slice::from_raw_parts(
                wasm_result_ptr(),
                wasm_result_len(),
            ))
            .expect("valid UTF-8 JSON")
        };
        assert!(
            abi_ok.contains("\"status\":\"CORRECTED_OK\""),
            "got: {abi_ok}"
        );

        assert_eq!(wasm_simulate_cadu_interleaved_i5(81), 0);
        // SAFETY: `wasm_result_ptr` / `wasm_result_len` point to the thread-local result buffer.
        let abi_bad = unsafe {
            std::str::from_utf8(std::slice::from_raw_parts(
                wasm_result_ptr(),
                wasm_result_len(),
            ))
            .expect("valid UTF-8 JSON")
        };
        assert!(
            abi_bad.contains("\"status\":\"UNCORRECTABLE\""),
            "got: {abi_bad}"
        );
    }
}
