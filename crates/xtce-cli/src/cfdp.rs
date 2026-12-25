//! `xtce cfdp` — send, receive, and inspect CCSDS 727.0-B-5 CFDP Class 1 PDU streams.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use clap::Subcommand;
use xtce_pus::{
    AckPdu, CFDP_VERSION, CfdpConditionCode, CfdpDirection, CfdpDirective, CfdpHeader, CfdpMode,
    CfdpPduType, EofPdu, FileDataPdu, FinishedPdu, MetadataPdu, NakPdu, cfdp_checksum,
};

/// Maximum file payload carried in a single File Data PDU (`u16::MAX - 4` bytes).
const MAX_CHUNK_SIZE: usize = (u16::MAX as usize) - FileDataPdu::MIN_DATA_FIELD_LEN;

/// Safety cap for files reassembled by `xtce cfdp recv` (64 MiB).
const MAX_RECV_FILE_BYTES: usize = 64 * 1024 * 1024;

/// Optional 16-bit CRC trailer length when `CfdpHeader::crc_flag` is set.
const CRC_TRAILER_LEN: usize = 2;

/// Subcommands under `xtce cfdp`.
#[derive(Subcommand)]
pub enum CfdpCommand {
    /// Wrap a local file into concatenated CFDP Class 1 PDUs (Metadata, File Data, EOF).
    Send {
        /// Input file to transmit.
        input: PathBuf,

        /// Output file for concatenated CFDP PDUs.
        #[arg(long, short)]
        out: PathBuf,

        /// Maximum file payload bytes per File Data PDU (1..=65531).
        #[arg(long, default_value_t = 256)]
        chunk_size: usize,

        /// Source entity ID.
        #[arg(long, default_value_t = 1)]
        source_id: u64,

        /// Destination entity ID.
        #[arg(long, default_value_t = 2)]
        dest_id: u64,

        /// Transaction sequence number.
        #[arg(long, default_value_t = 1)]
        seq: u64,

        /// Destination filename recorded in the Metadata PDU (defaults to input basename).
        #[arg(long)]
        dest_name: Option<String>,
    },

    /// Reassemble a file from concatenated CFDP Class 1 PDUs and verify size and checksum.
    Recv {
        /// Input file containing concatenated CFDP PDUs.
        pdu_in: PathBuf,

        /// Output path for the reassembled file.
        #[arg(long, short)]
        out: PathBuf,
    },

    /// Parse and display every CFDP PDU in a concatenated PDU stream.
    Inspect {
        /// Input file containing concatenated CFDP PDUs.
        pdu_in: PathBuf,

        /// Emit a JSON array of parsed PDU objects instead of a table.
        #[arg(long)]
        json: bool,
    },
}

/// Summary returned by [`send_file`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendSummary {
    pub bytes: usize,
    pub chunk_size: usize,
    pub pdus: usize,
    pub checksum: u32,
}

/// Summary returned by [`recv_file`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecvSummary {
    pub bytes: usize,
    pub pdus: usize,
    pub file_data_pdus: usize,
    pub checksum: u32,
}

/// Dispatches a `xtce cfdp` subcommand.
///
/// # Errors
///
/// Returns an error if arguments are invalid, I/O fails, any PDU is malformed, or
/// size/checksum verification fails.
pub fn run(command: &CfdpCommand) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        CfdpCommand::Send {
            input,
            out,
            chunk_size,
            source_id,
            dest_id,
            seq,
            dest_name,
        } => {
            let summary = send_file(
                input,
                out,
                *chunk_size,
                *source_id,
                *dest_id,
                *seq,
                dest_name.as_deref(),
            )?;
            println!(
                "sent {} byte(s) in {} PDU(s) (chunk_size={}, checksum=0x{:08x}) -> {}",
                summary.bytes,
                summary.pdus,
                summary.chunk_size,
                summary.checksum,
                out.display()
            );
            Ok(())
        }
        CfdpCommand::Recv { pdu_in, out } => {
            let summary = recv_file(pdu_in, out)?;
            println!(
                "received {} byte(s) from {} PDU(s) ({} FileData, checksum=0x{:08x}) -> {}",
                summary.bytes,
                summary.pdus,
                summary.file_data_pdus,
                summary.checksum,
                out.display()
            );
            Ok(())
        }
        CfdpCommand::Inspect { pdu_in, json } => {
            let stdout = std::io::stdout();
            let mut out = BufWriter::new(stdout.lock());
            inspect_file(pdu_in, *json, &mut out)?;
            out.flush()?;
            Ok(())
        }
    }
}

/// Encodes `input` into a concatenated CFDP Class 1 PDU stream written to `out`.
///
/// # Errors
///
/// Returns an error if `chunk_size` is outside `1..=65531`, if the file size exceeds `u32::MAX`,
/// if filenames exceed 255 bytes, or if I/O or PDU encoding fails.
pub fn send_file(
    input: &Path,
    out: &Path,
    chunk_size: usize,
    source_id: u64,
    dest_id: u64,
    seq: u64,
    dest_name: Option<&str>,
) -> Result<SendSummary, Box<dyn std::error::Error>> {
    if chunk_size == 0 || chunk_size > MAX_CHUNK_SIZE {
        return Err(format!("chunk_size must be in 1..={MAX_CHUNK_SIZE}, got {chunk_size}").into());
    }

    let payload = std::fs::read(input)?;
    let file_size = u32::try_from(payload.len()).map_err(|_| {
        format!(
            "input file exceeds 32-bit CFDP limit: {} bytes",
            payload.len()
        )
    })?;
    let checksum = cfdp_checksum(0, &payload);

    let src_name = input
        .file_name()
        .map(|name| name.to_string_lossy())
        .unwrap_or_default();
    let resolved_dest_name = dest_name.unwrap_or(src_name.as_ref());

    let entity_id_len = min_wire_len(source_id.max(dest_id));
    let seq_num_len = min_wire_len(seq);
    let header = CfdpHeader {
        version: CFDP_VERSION,
        pdu_type: CfdpPduType::FileDirective,
        direction: CfdpDirection::TowardReceiver,
        mode: CfdpMode::Unacknowledged,
        crc_flag: false,
        large_file_flag: false,
        data_field_len: 0,
        segmentation_control: false,
        entity_id_len,
        seq_num_len,
        source_entity_id: source_id,
        transaction_seq_num: seq,
        destination_entity_id: dest_id,
    };

    let meta = MetadataPdu {
        closure_requested: false,
        checksum_type: 0,
        file_size,
        source_filename: src_name.as_bytes(),
        destination_filename: resolved_dest_name.as_bytes(),
    };
    let meta_pdu_len = header.wire_len()
        + MetadataPdu::MIN_DATA_FIELD_LEN
        + meta.source_filename.len()
        + meta.destination_filename.len();
    let data_pdu_len = header.wire_len() + FileDataPdu::MIN_DATA_FIELD_LEN + chunk_size;
    let eof_pdu_len = header.wire_len() + EofPdu::DATA_FIELD_LEN;
    let mut pdu_buf = vec![0u8; meta_pdu_len.max(data_pdu_len).max(eof_pdu_len)];

    let file = File::create(out)?;
    let mut writer = BufWriter::new(file);
    let mut pdus = 0usize;

    write_metadata_pdu(&header, &meta, &mut pdu_buf, &mut writer)?;
    pdus += 1;

    let mut offset = 0u32;
    for chunk in payload.chunks(chunk_size) {
        write_file_data_pdu(&header, offset, chunk, &mut pdu_buf, &mut writer)?;
        let chunk_len =
            u32::try_from(chunk.len()).map_err(|_| "CFDP chunk length exceeded u32::MAX")?;
        offset = offset.saturating_add(chunk_len);
        pdus += 1;
    }

    let eof = EofPdu {
        condition_code: CfdpConditionCode::NoError as u8,
        checksum,
        file_size,
    };
    write_eof_pdu(&header, &eof, &mut pdu_buf, &mut writer)?;
    pdus += 1;

    writer.flush()?;

    Ok(SendSummary {
        bytes: payload.len(),
        chunk_size,
        pdus,
        checksum,
    })
}

/// Reassembles a file from concatenated CFDP Class 1 PDUs at `pdu_in` and writes it to `out`.
///
/// # Errors
///
/// Returns an error on malformed/truncated PDUs, missing Metadata or EOF PDU, out-of-bounds
/// offsets, files exceeding `MAX_RECV_FILE_BYTES`, non-`NoError` EOF condition code, file size
/// mismatch, checksum mismatch, or I/O failure.
pub fn recv_file(pdu_in: &Path, out: &Path) -> Result<RecvSummary, Box<dyn std::error::Error>> {
    let stream = std::fs::read(pdu_in)?;
    let mut cursor = 0usize;
    let mut pdus = 0usize;
    let mut file_data_pdus = 0usize;
    let mut has_metadata = false;
    let mut expected_size = 0usize;
    let mut file_buf: Vec<u8> = Vec::new();
    let mut eof_checksum: Option<u32> = None;

    while cursor < stream.len() {
        let (header, data_field, next_cursor) = next_pdu(&stream, cursor)?;
        cursor = next_cursor;
        pdus += 1;

        match header.pdu_type {
            CfdpPduType::FileDirective => {
                let directive = read_directive(data_field)?;
                match directive {
                    CfdpDirective::Metadata => {
                        let meta = MetadataPdu::parse(data_field)?;
                        let size = usize::try_from(meta.file_size)
                            .map_err(|_| "CFDP file size does not fit usize")?;
                        if size > MAX_RECV_FILE_BYTES {
                            return Err(format!(
                                "CFDP file size {size} byte(s) exceeds safety cap {MAX_RECV_FILE_BYTES} byte(s)"
                            )
                            .into());
                        }
                        file_buf.clear();
                        file_buf.resize(size, 0);
                        expected_size = size;
                        has_metadata = true;
                        file_data_pdus = 0;
                        eof_checksum = None;
                    }
                    CfdpDirective::Eof => {
                        let eof = EofPdu::parse(data_field)?;
                        eof_checksum =
                            Some(verify_eof(has_metadata, expected_size, &file_buf, &eof)?);
                    }
                    CfdpDirective::Finished => {
                        let _ = FinishedPdu::parse(data_field)?;
                    }
                    CfdpDirective::Ack => {
                        let _ = AckPdu::parse(data_field)?;
                    }
                    CfdpDirective::Nak => {
                        let _ = NakPdu::parse(data_field)?;
                    }
                    CfdpDirective::KeepAlive => {}
                }
            }
            CfdpPduType::FileData => {
                if !has_metadata {
                    return Err("CFDP File Data PDU arrived before Metadata PDU".into());
                }
                let fd = FileDataPdu::parse(data_field)?;
                copy_file_data_segment(&mut file_buf, expected_size, &fd)?;
                file_data_pdus += 1;
            }
        }
    }

    let Some(checksum) = eof_checksum else {
        return Err("missing EOF PDU in CFDP stream".into());
    };

    std::fs::write(out, &file_buf)?;

    Ok(RecvSummary {
        bytes: file_buf.len(),
        pdus,
        file_data_pdus,
        checksum,
    })
}

/// Parses every CFDP PDU in `pdu_in` and writes either a human-readable table or JSON array.
///
/// # Errors
///
/// Returns an error if reading fails, any PDU is malformed/truncated, or writing fails.
pub fn inspect_file<W: Write>(
    pdu_in: &Path,
    json: bool,
    out: &mut W,
) -> Result<(), Box<dyn std::error::Error>> {
    let stream = std::fs::read(pdu_in)?;
    inspect_bytes(&stream, json, out)
}

/// Parses every CFDP PDU in `stream` and writes either a human-readable table or JSON array.
///
/// # Errors
///
/// Returns an error if any PDU is malformed/truncated or writing fails.
pub fn inspect_bytes<W: Write>(
    stream: &[u8],
    json: bool,
    out: &mut W,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut cursor = 0usize;
    let mut index = 0usize;
    let mut json_map = serde_json::Map::new();

    if json {
        writeln!(out, "[")?;
    } else {
        writeln!(
            out,
            "{:<5} {:<10} {:<6} {:>6} {:>6} {:>6}  DETAILS",
            "IDX", "TYPE", "MODE", "SRC", "DST", "SEQ"
        )?;
    }

    while cursor < stream.len() {
        let (header, data_field, next_cursor) = next_pdu(stream, cursor)?;
        cursor = next_cursor;

        if json {
            if index > 0 {
                writeln!(out, ",")?;
            }
            write_pdu_json(out, index, &header, data_field, &mut json_map)?;
        } else {
            write_pdu_table_row(out, index, &header, data_field)?;
        }
        index += 1;
    }

    if json {
        if index > 0 {
            writeln!(out)?;
        }
        writeln!(out, "]")?;
    } else {
        writeln!(out, "\n{index} PDU(s)")?;
    }

    Ok(())
}

fn write_metadata_pdu<W: Write>(
    header: &CfdpHeader,
    meta: &MetadataPdu<'_>,
    pdu_buf: &mut [u8],
    writer: &mut W,
) -> Result<(), Box<dyn std::error::Error>> {
    let written = meta.encode_pdu(header, pdu_buf)?;
    writer.write_all(&pdu_buf[..written])?;
    Ok(())
}

fn write_file_data_pdu<W: Write>(
    header: &CfdpHeader,
    offset: u32,
    chunk: &[u8],
    pdu_buf: &mut [u8],
    writer: &mut W,
) -> Result<(), Box<dyn std::error::Error>> {
    let fd = FileDataPdu {
        offset,
        data: chunk,
    };
    let written = fd.encode_pdu(header, pdu_buf)?;
    writer.write_all(&pdu_buf[..written])?;
    Ok(())
}

fn write_eof_pdu<W: Write>(
    header: &CfdpHeader,
    eof: &EofPdu,
    pdu_buf: &mut [u8],
    writer: &mut W,
) -> Result<(), Box<dyn std::error::Error>> {
    let written = eof.encode_pdu(header, pdu_buf)?;
    writer.write_all(&pdu_buf[..written])?;
    Ok(())
}

fn next_pdu(
    stream: &[u8],
    cursor: usize,
) -> Result<(CfdpHeader, &[u8], usize), Box<dyn std::error::Error>> {
    let slice = stream
        .get(cursor..)
        .ok_or("CFDP stream cursor out of bounds")?;
    let (header, header_len) = CfdpHeader::parse(slice)?;
    if header.large_file_flag {
        return Err(
            "unsupported CFDP PDU with large_file_flag=true (only 32-bit file sizes supported)"
                .into(),
        );
    }
    let data_len = usize::from(header.data_field_len);
    let trailer_len = if header.crc_flag { CRC_TRAILER_LEN } else { 0 };
    let total_len = header_len
        .checked_add(data_len)
        .and_then(|n| n.checked_add(trailer_len))
        .ok_or("CFDP PDU length overflow")?;
    if slice.len() < total_len {
        return Err(format!(
            "truncated CFDP PDU at byte {cursor}: need {total_len} byte(s), have {}",
            slice.len()
        )
        .into());
    }
    let data_end = header_len + data_len;
    let data_field = &slice[header_len..data_end];
    Ok((header, data_field, cursor + total_len))
}

fn read_directive(data_field: &[u8]) -> Result<CfdpDirective, Box<dyn std::error::Error>> {
    let Some(&code) = data_field.first() else {
        return Err("empty CFDP file directive data field".into());
    };
    Ok(CfdpDirective::try_from_u8(code)?)
}

fn copy_file_data_segment(
    file_buf: &mut [u8],
    expected_size: usize,
    fd: &FileDataPdu<'_>,
) -> Result<(), Box<dyn std::error::Error>> {
    let offset =
        usize::try_from(fd.offset).map_err(|_| "CFDP segment offset does not fit usize")?;
    let end = offset
        .checked_add(fd.data.len())
        .ok_or("CFDP segment offset + length overflow")?;
    if end > expected_size {
        return Err(format!(
            "CFDP File Data segment [{offset}..{end}] exceeds declared file size {expected_size}"
        )
        .into());
    }
    file_buf[offset..end].copy_from_slice(fd.data);
    Ok(())
}

fn verify_eof(
    has_metadata: bool,
    expected_size: usize,
    file_buf: &[u8],
    eof: &EofPdu,
) -> Result<u32, Box<dyn std::error::Error>> {
    if !has_metadata {
        return Err("CFDP EOF PDU arrived before Metadata PDU".into());
    }
    if eof.condition_code != CfdpConditionCode::NoError as u8 {
        return Err(format!(
            "CFDP EOF reported error condition {} ({})",
            eof.condition_code,
            condition_label(eof.condition_code)
        )
        .into());
    }
    let eof_size = usize::try_from(eof.file_size).map_err(|_| "CFDP EOF file size overflow")?;
    if eof_size != expected_size {
        return Err(format!(
            "CFDP file size mismatch: metadata declared {expected_size} byte(s), EOF declared {eof_size}"
        )
        .into());
    }
    let actual = cfdp_checksum(0, file_buf);
    if actual != eof.checksum {
        return Err(format!(
            "CFDP checksum mismatch: EOF expected 0x{:08x}, computed 0x{actual:08x}",
            eof.checksum
        )
        .into());
    }
    Ok(actual)
}

fn write_pdu_table_row<W: Write>(
    out: &mut W,
    index: usize,
    header: &CfdpHeader,
    data_field: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    let mode = mode_short(header.mode);
    let src = header.source_entity_id;
    let dst = header.destination_entity_id;
    let seq = header.transaction_seq_num;

    match header.pdu_type {
        CfdpPduType::FileData => {
            let fd = FileDataPdu::parse(data_field)?;
            writeln!(
                out,
                "{index:<5} {:<10} {mode:<6} {src:>6} {dst:>6} {seq:>6}  offset={} length={}",
                "FileData",
                fd.offset,
                fd.data.len()
            )?;
        }
        CfdpPduType::FileDirective => {
            let directive = read_directive(data_field)?;
            let dir_name = directive_name(directive);
            write!(
                out,
                "{index:<5} {dir_name:<10} {mode:<6} {src:>6} {dst:>6} {seq:>6}  "
            )?;
            write_directive_table_details(out, directive, data_field)?;
        }
    }
    Ok(())
}

fn write_directive_table_details<W: Write>(
    out: &mut W,
    directive: CfdpDirective,
    data_field: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    match directive {
        CfdpDirective::Metadata => {
            let meta = MetadataPdu::parse(data_field)?;
            let src_name = String::from_utf8_lossy(meta.source_filename);
            let dst_name = String::from_utf8_lossy(meta.destination_filename);
            writeln!(
                out,
                "file_size={} src=\"{src_name}\" dst=\"{dst_name}\" closure={} checksum_type={}",
                meta.file_size, meta.closure_requested, meta.checksum_type
            )?;
        }
        CfdpDirective::Eof => {
            let eof = EofPdu::parse(data_field)?;
            writeln!(
                out,
                "condition={} ({}) checksum=0x{:08x} file_size={}",
                eof.condition_code,
                condition_label(eof.condition_code),
                eof.checksum,
                eof.file_size
            )?;
        }
        CfdpDirective::Finished => {
            let fin = FinishedPdu::parse(data_field)?;
            writeln!(
                out,
                "condition={} ({}) delivery_incomplete={} file_status={}",
                fin.condition_code,
                condition_label(fin.condition_code),
                fin.delivery_code,
                fin.file_status
            )?;
        }
        CfdpDirective::Ack => {
            let ack = AckPdu::parse(data_field)?;
            writeln!(
                out,
                "ack_directive=0x{:02x} condition={} ({}) tx_status={}",
                ack.directive_code,
                ack.condition_code,
                condition_label(ack.condition_code),
                ack.transaction_status
            )?;
        }
        CfdpDirective::Nak => {
            let nak = NakPdu::parse(data_field)?;
            writeln!(
                out,
                "scope=[{}..{}] segments={}",
                nak.start_of_scope,
                nak.end_of_scope,
                nak.segment_count()
            )?;
        }
        CfdpDirective::KeepAlive => {
            writeln!(out, "length={}", data_field.len())?;
        }
    }
    Ok(())
}

fn write_pdu_json<W: Write>(
    out: &mut W,
    index: usize,
    header: &CfdpHeader,
    data_field: &[u8],
    map: &mut serde_json::Map<String, serde_json::Value>,
) -> Result<(), Box<dyn std::error::Error>> {
    map.clear();
    map.insert("index".to_owned(), serde_json::json!(index));
    map.insert(
        "pdu_type".to_owned(),
        serde_json::json!(match header.pdu_type {
            CfdpPduType::FileDirective => "FileDirective",
            CfdpPduType::FileData => "FileData",
        }),
    );
    map.insert(
        "mode".to_owned(),
        serde_json::json!(match header.mode {
            CfdpMode::Acknowledged => "Acknowledged",
            CfdpMode::Unacknowledged => "Unacknowledged",
        }),
    );
    map.insert(
        "source_entity_id".to_owned(),
        serde_json::json!(header.source_entity_id),
    );
    map.insert(
        "destination_entity_id".to_owned(),
        serde_json::json!(header.destination_entity_id),
    );
    map.insert(
        "transaction_seq_num".to_owned(),
        serde_json::json!(header.transaction_seq_num),
    );

    match header.pdu_type {
        CfdpPduType::FileData => {
            let fd = FileDataPdu::parse(data_field)?;
            map.insert("offset".to_owned(), serde_json::json!(fd.offset));
            map.insert("length".to_owned(), serde_json::json!(fd.data.len()));
        }
        CfdpPduType::FileDirective => {
            insert_directive_json(map, data_field)?;
        }
    }

    write!(out, "  ")?;
    serde_json::to_writer(out, map)?;
    Ok(())
}

fn insert_directive_json(
    map: &mut serde_json::Map<String, serde_json::Value>,
    data_field: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    let directive = read_directive(data_field)?;
    map.insert(
        "directive".to_owned(),
        serde_json::json!(directive_name(directive)),
    );
    match directive {
        CfdpDirective::Metadata => {
            let meta = MetadataPdu::parse(data_field)?;
            map.insert("file_size".to_owned(), serde_json::json!(meta.file_size));
            map.insert(
                "source_filename".to_owned(),
                serde_json::json!(String::from_utf8_lossy(meta.source_filename)),
            );
            map.insert(
                "destination_filename".to_owned(),
                serde_json::json!(String::from_utf8_lossy(meta.destination_filename)),
            );
            map.insert(
                "closure_requested".to_owned(),
                serde_json::json!(meta.closure_requested),
            );
            map.insert(
                "checksum_type".to_owned(),
                serde_json::json!(meta.checksum_type),
            );
        }
        CfdpDirective::Eof => {
            let eof = EofPdu::parse(data_field)?;
            map.insert(
                "condition_code".to_owned(),
                serde_json::json!(eof.condition_code),
            );
            map.insert(
                "condition".to_owned(),
                serde_json::json!(condition_label(eof.condition_code)),
            );
            map.insert(
                "checksum".to_owned(),
                serde_json::json!(format!("0x{:08x}", eof.checksum)),
            );
            map.insert("file_size".to_owned(), serde_json::json!(eof.file_size));
        }
        CfdpDirective::Finished => {
            let fin = FinishedPdu::parse(data_field)?;
            map.insert(
                "condition_code".to_owned(),
                serde_json::json!(fin.condition_code),
            );
            map.insert(
                "condition".to_owned(),
                serde_json::json!(condition_label(fin.condition_code)),
            );
            map.insert(
                "delivery_incomplete".to_owned(),
                serde_json::json!(fin.delivery_code),
            );
            map.insert("file_status".to_owned(), serde_json::json!(fin.file_status));
        }
        CfdpDirective::Ack => {
            let ack = AckPdu::parse(data_field)?;
            map.insert(
                "ack_directive".to_owned(),
                serde_json::json!(ack.directive_code),
            );
            map.insert(
                "condition_code".to_owned(),
                serde_json::json!(ack.condition_code),
            );
            map.insert(
                "transaction_status".to_owned(),
                serde_json::json!(ack.transaction_status),
            );
        }
        CfdpDirective::Nak => {
            let nak = NakPdu::parse(data_field)?;
            map.insert(
                "start_of_scope".to_owned(),
                serde_json::json!(nak.start_of_scope),
            );
            map.insert(
                "end_of_scope".to_owned(),
                serde_json::json!(nak.end_of_scope),
            );
            map.insert(
                "segments".to_owned(),
                serde_json::json!(nak.segment_count()),
            );
        }
        CfdpDirective::KeepAlive => {
            map.insert("length".to_owned(), serde_json::json!(data_field.len()));
        }
    }
    Ok(())
}

const fn min_wire_len(value: u64) -> u8 {
    let bytes = (64 - value.leading_zeros()).div_ceil(8);
    if bytes == 0 {
        1
    } else if bytes > 8 {
        8
    } else {
        #[allow(clippy::cast_possible_truncation)]
        let len = bytes as u8;
        len
    }
}

const fn mode_short(mode: CfdpMode) -> &'static str {
    match mode {
        CfdpMode::Acknowledged => "ACK",
        CfdpMode::Unacknowledged => "UNACK",
    }
}

const fn directive_name(directive: CfdpDirective) -> &'static str {
    match directive {
        CfdpDirective::Eof => "EOF",
        CfdpDirective::Finished => "Finished",
        CfdpDirective::Ack => "ACK",
        CfdpDirective::Metadata => "Metadata",
        CfdpDirective::Nak => "NAK",
        CfdpDirective::KeepAlive => "KeepAlive",
    }
}

const fn condition_label(code: u8) -> &'static str {
    match CfdpConditionCode::from_u8(code) {
        Some(CfdpConditionCode::NoError) => "NoError",
        Some(CfdpConditionCode::PositiveAckLimitReached) => "PositiveAckLimitReached",
        Some(CfdpConditionCode::KeepAliveLimitReached) => "KeepAliveLimitReached",
        Some(CfdpConditionCode::InvalidTransmissionMode) => "InvalidTransmissionMode",
        Some(CfdpConditionCode::FilestoreRejection) => "FilestoreRejection",
        Some(CfdpConditionCode::FileChecksumFailure) => "FileChecksumFailure",
        Some(CfdpConditionCode::FileSizeError) => "FileSizeError",
        Some(CfdpConditionCode::NakLimitReached) => "NakLimitReached",
        Some(CfdpConditionCode::InactivityDetected) => "InactivityDetected",
        Some(CfdpConditionCode::InvalidFileStructure) => "InvalidFileStructure",
        Some(CfdpConditionCode::CheckLimitReached) => "CheckLimitReached",
        Some(CfdpConditionCode::UnsupportedChecksumType) => "UnsupportedChecksumType",
        Some(CfdpConditionCode::SuspendRequestReceived) => "SuspendRequestReceived",
        Some(CfdpConditionCode::CancelRequestReceived) => "CancelRequestReceived",
        None => "Reserved",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("xtce_cli_cfdp_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn send_inspect_and_recv_round_trip_multi_chunk() {
        let dir = temp_dir("roundtrip");
        let src = dir.join("payload.bin");
        let pdu_path = dir.join("stream.cfdp");
        let dst = dir.join("received.bin");

        let mut payload = Vec::with_capacity(1000);
        for i in 0u32..1000 {
            payload.push(u8::try_from((i.wrapping_mul(37) ^ 0x5A) & 0xFF).unwrap());
        }
        std::fs::write(&src, &payload).unwrap();

        let sent = send_file(&src, &pdu_path, 128, 10, 20, 7, Some("obc_dump.bin")).unwrap();
        assert_eq!(sent.bytes, 1000);
        assert_eq!(sent.chunk_size, 128);
        // 1 Metadata + ceil(1000 / 128) = 8 FileData + 1 EOF = 10 PDUs.
        assert_eq!(sent.pdus, 10);
        assert_eq!(sent.checksum, cfdp_checksum(0, &payload));

        // Inspect table output.
        let mut table_out = Vec::new();
        inspect_file(&pdu_path, false, &mut table_out).unwrap();
        let table = String::from_utf8(table_out).unwrap();
        assert!(table.contains("Metadata"));
        assert!(table.contains("FileData"));
        assert!(table.contains("EOF"));
        assert!(table.contains("obc_dump.bin"));
        assert!(table.contains(&format!("0x{:08x}", sent.checksum)));
        assert!(table.contains("10 PDU(s)"));

        // Inspect JSON output.
        let mut json_out = Vec::new();
        inspect_file(&pdu_path, true, &mut json_out).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&json_out).unwrap();
        let arr = parsed.as_array().unwrap();
        assert_eq!(arr.len(), 10);
        assert_eq!(arr[0]["directive"], "Metadata");
        assert_eq!(arr[0]["destination_filename"], "obc_dump.bin");
        assert_eq!(arr[0]["source_entity_id"], 10);
        assert_eq!(arr[0]["destination_entity_id"], 20);
        assert_eq!(arr[0]["transaction_seq_num"], 7);
        assert_eq!(arr[1]["pdu_type"], "FileData");
        assert_eq!(arr[1]["offset"], 0);
        assert_eq!(arr[1]["length"], 128);
        assert_eq!(arr[8]["offset"], 896);
        assert_eq!(arr[8]["length"], 104);
        assert_eq!(arr[9]["directive"], "EOF");
        assert_eq!(arr[9]["checksum"], format!("0x{:08x}", sent.checksum));

        // Receive and verify exact byte-for-byte match.
        let received = recv_file(&pdu_path, &dst).unwrap();
        assert_eq!(received.bytes, 1000);
        assert_eq!(received.pdus, 10);
        assert_eq!(received.file_data_pdus, 8);
        assert_eq!(received.checksum, sent.checksum);
        assert_eq!(std::fs::read(&dst).unwrap(), payload);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn recv_rejects_corrupted_payload_byte() {
        let dir = temp_dir("corrupt");
        let src = dir.join("payload.bin");
        let pdu_path = dir.join("stream.cfdp");
        let dst = dir.join("received.bin");

        let payload = b"CCSDS 727.0-B-5 CFDP Class 1 integrity check payload!".repeat(8);
        std::fs::write(&src, &payload).unwrap();
        send_file(&src, &pdu_path, 64, 1, 2, 1, None).unwrap();

        let mut pdu_bytes = std::fs::read(&pdu_path).unwrap();
        // Flip a byte inside the first FileData PDU payload (well after Metadata + FileData header).
        let (meta_hdr, meta_hdr_len) = CfdpHeader::parse(&pdu_bytes).unwrap();
        let fd_start = meta_hdr_len + usize::from(meta_hdr.data_field_len);
        let (_, fd_hdr_len) = CfdpHeader::parse(&pdu_bytes[fd_start..]).unwrap();
        let payload_byte_idx = fd_start + fd_hdr_len + FileDataPdu::MIN_DATA_FIELD_LEN + 3;
        pdu_bytes[payload_byte_idx] ^= 0x01;
        std::fs::write(&pdu_path, &pdu_bytes).unwrap();

        let err = recv_file(&pdu_path, &dst).unwrap_err();
        assert!(err.to_string().contains("checksum mismatch"), "got: {err}");
        assert!(!dst.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
