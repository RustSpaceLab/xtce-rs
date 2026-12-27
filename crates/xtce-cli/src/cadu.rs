//! `xtce cadu` — encode, decode, and inspect CCSDS 131.0-B-5 interleaved RS(255,223) CADUs.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use clap::Subcommand;
use xtce_pus::{
    CADU_ASM, CADU_RS255_I5_LEN, CodingError, RS_I5_MSG_LEN, RS_K, RS_MAX_INTERLEAVE, RS_N,
    decode_cadu_interleaved, encode_cadu_interleaved,
};

/// Number of decoded payload bytes shown as hex preview in `xtce cadu inspect`.
const PREVIEW_BYTES: usize = 8;

/// Lowercase hexadecimal digit table for allocation-free hex encoding.
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Subcommands under `xtce cadu`.
#[derive(Subcommand)]
pub enum CaduCommand {
    /// Encode a payload file into concatenated CCSDS 131.0-B-5 RS(255,223) CADUs.
    Encode {
        /// Input file to encode (final block zero-padded to I * 223 bytes if needed).
        input: PathBuf,

        /// Output file for concatenated CADU frames.
        #[arg(long, short)]
        out: PathBuf,

        /// Reed-Solomon interleaving depth I (1..=5).
        #[arg(
            long,
            default_value_t = 1,
            value_parser = clap::value_parser!(u8).range(1..=5)
        )]
        interleave: u8,
    },

    /// Verify ASM, derandomize, and RS-decode concatenated CCSDS 131.0-B-5 CADUs.
    Decode {
        /// Input file containing concatenated CADUs.
        cadu_in: PathBuf,

        /// Output path for the decoded payload bytes.
        #[arg(long, short)]
        out: PathBuf,

        /// Reed-Solomon interleaving depth I (1..=5).
        #[arg(
            long,
            default_value_t = 1,
            value_parser = clap::value_parser!(u8).range(1..=5)
        )]
        interleave: u8,
    },

    /// Inspect every CADU (index, ASM status, RS corrected count / status, payload preview hex).
    Inspect {
        /// Input file containing concatenated CADUs.
        cadu_in: PathBuf,

        /// Reed-Solomon interleaving depth I (1..=5).
        #[arg(
            long,
            default_value_t = 1,
            value_parser = clap::value_parser!(u8).range(1..=5)
        )]
        interleave: u8,

        /// Emit a JSON array of inspected CADU objects instead of a table.
        #[arg(long)]
        json: bool,
    },
}

/// Summary returned by [`encode_file`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodeSummary {
    pub input_bytes: usize,
    pub padded_bytes: usize,
    pub cadus: usize,
    pub output_bytes: usize,
    pub interleave: usize,
}

/// Summary returned by [`decode_file`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeSummary {
    pub cadus: usize,
    pub output_bytes: usize,
    pub symbols_corrected: usize,
    pub interleave: usize,
}

/// Per-CADU inspection outcome produced by [`inspect_one_cadu`].
enum CaduInspectStatus {
    Ok {
        corrected: usize,
        preview_len: usize,
    },
    MissingAsm,
    Uncorrectable,
}

/// Dispatches a `xtce cadu` subcommand.
///
/// # Errors
///
/// Returns an error if arguments are invalid, I/O fails, framing is misaligned, an ASM is
/// missing, or any RS(255,223) codeword is uncorrectable.
pub fn run(command: &CaduCommand) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        CaduCommand::Encode {
            input,
            out,
            interleave,
        } => {
            let summary = encode_file(input, out, usize::from(*interleave))?;
            println!(
                "encoded {} byte(s) (+{} pad) into {} CADU(s) (I={}, {} byte(s)) -> {}",
                summary.input_bytes,
                summary.padded_bytes,
                summary.cadus,
                summary.interleave,
                summary.output_bytes,
                out.display()
            );
            Ok(())
        }
        CaduCommand::Decode {
            cadu_in,
            out,
            interleave,
        } => {
            let summary = decode_file(cadu_in, out, usize::from(*interleave))?;
            println!(
                "decoded {} CADU(s) (I={}, {} symbol(s) corrected, {} byte(s)) -> {}",
                summary.cadus,
                summary.interleave,
                summary.symbols_corrected,
                summary.output_bytes,
                out.display()
            );
            Ok(())
        }
        CaduCommand::Inspect {
            cadu_in,
            interleave,
            json,
        } => {
            let stdout = std::io::stdout();
            let mut out = BufWriter::new(stdout.lock());
            inspect_file(cadu_in, usize::from(*interleave), *json, &mut out)?;
            out.flush()?;
            Ok(())
        }
    }
}

/// Encodes `input` into concatenated CCSDS 131.0-B-5 CADUs (zero-padding the final block
/// to `interleave * RS_K` bytes) and writes them to `out`.
///
/// # Errors
///
/// Returns an error if `interleave` is outside `1..=5` or if I/O or encoding fails.
pub fn encode_file(
    input: &Path,
    out: &Path,
    interleave: usize,
) -> Result<EncodeSummary, Box<dyn std::error::Error>> {
    let (msg_len, cadu_len) = frame_sizes(interleave)?;
    let payload = std::fs::read(input)?;
    let file = File::create(out)?;
    let mut writer = BufWriter::new(file);

    let mut msg_buf = [0u8; RS_I5_MSG_LEN];
    let mut cadu_buf = [0u8; CADU_RS255_I5_LEN];
    let mut cadus = 0usize;
    let mut padded_bytes = 0usize;
    let mut output_bytes = 0usize;

    for chunk in payload.chunks(msg_len) {
        let written = encode_one_cadu(
            interleave,
            chunk,
            &mut msg_buf[..msg_len],
            &mut cadu_buf[..cadu_len],
        )?;
        writer.write_all(&cadu_buf[..written])?;
        padded_bytes += msg_len - chunk.len();
        output_bytes += written;
        cadus += 1;
    }

    writer.flush()?;

    Ok(EncodeSummary {
        input_bytes: payload.len(),
        padded_bytes,
        cadus,
        output_bytes,
        interleave,
    })
}

/// Decodes concatenated CCSDS 131.0-B-5 CADUs from `cadu_in` and writes the recovered payload
/// bytes to `out`.
///
/// # Errors
///
/// Returns an error if `interleave` is outside `1..=5`, if input length is not a multiple of
/// `4 + interleave * RS_N`, if any CADU has a missing ASM or uncorrectable RS codeword, or on
/// I/O failure.
pub fn decode_file(
    cadu_in: &Path,
    out: &Path,
    interleave: usize,
) -> Result<DecodeSummary, Box<dyn std::error::Error>> {
    let (msg_len, cadu_len) = frame_sizes(interleave)?;
    let stream = std::fs::read(cadu_in)?;
    validate_stream_alignment(stream.len(), cadu_len, interleave)?;

    let file = File::create(out)?;
    let mut writer = BufWriter::new(file);

    let mut msg_buf = [0u8; RS_I5_MSG_LEN];
    let mut cadus = 0usize;
    let mut symbols_corrected = 0usize;
    let mut output_bytes = 0usize;

    for (idx, chunk) in stream.chunks_exact(cadu_len).enumerate() {
        let corrected = decode_one_cadu(interleave, idx, chunk, &mut msg_buf[..msg_len])?;
        writer.write_all(&msg_buf[..msg_len])?;
        symbols_corrected += corrected;
        output_bytes += msg_len;
        cadus += 1;
    }

    writer.flush()?;

    Ok(DecodeSummary {
        cadus,
        output_bytes,
        symbols_corrected,
        interleave,
    })
}

/// Reads concatenated CADUs from `cadu_in` and writes a human-readable table or JSON array.
///
/// # Errors
///
/// Returns an error if `interleave` is outside `1..=5`, if input length is misaligned, or on
/// I/O failure.
pub fn inspect_file<W: Write>(
    cadu_in: &Path,
    interleave: usize,
    json: bool,
    out: &mut W,
) -> Result<(), Box<dyn std::error::Error>> {
    let stream = std::fs::read(cadu_in)?;
    inspect_bytes(&stream, interleave, json, out)
}

/// Inspects concatenated CADUs in `stream` and writes a human-readable table or JSON array.
///
/// # Errors
///
/// Returns an error if `interleave` is outside `1..=5`, if `stream.len()` is not a multiple of
/// `4 + interleave * RS_N`, or if writing fails.
pub fn inspect_bytes<W: Write>(
    stream: &[u8],
    interleave: usize,
    json: bool,
    out: &mut W,
) -> Result<(), Box<dyn std::error::Error>> {
    let (msg_len, cadu_len) = frame_sizes(interleave)?;
    validate_stream_alignment(stream.len(), cadu_len, interleave)?;

    let mut msg_buf = [0u8; RS_I5_MSG_LEN];
    let mut hex_buf = [0u8; PREVIEW_BYTES * 2];
    let mut total = 0usize;
    let mut ok_count = 0usize;
    let mut err_count = 0usize;
    let mut total_corrected = 0usize;

    if json {
        writeln!(out, "[")?;
    } else {
        writeln!(
            out,
            "{:<5} {:<7} {:<15} {:>10}  PREVIEW",
            "IDX", "ASM", "STATUS", "CORRECTED"
        )?;
    }

    for (index, chunk) in stream.chunks_exact(cadu_len).enumerate() {
        let status = inspect_one_cadu(interleave, chunk, &mut msg_buf[..msg_len], &mut hex_buf)?;
        match status {
            CaduInspectStatus::Ok { corrected, .. } => {
                ok_count += 1;
                total_corrected += corrected;
            }
            CaduInspectStatus::MissingAsm | CaduInspectStatus::Uncorrectable => {
                err_count += 1;
            }
        }

        if json {
            if index > 0 {
                writeln!(out, ",")?;
            }
            write_cadu_json(out, index, &status, &hex_buf)?;
        } else {
            write_cadu_table_row(out, index, &status, &hex_buf)?;
        }
        total += 1;
    }

    if json {
        if total > 0 {
            writeln!(out)?;
        }
        writeln!(out, "]")?;
    } else {
        writeln!(
            out,
            "\n{total} CADU(s), {ok_count} ok, {err_count} error(s), {total_corrected} symbol(s) corrected"
        )?;
    }

    Ok(())
}

fn frame_sizes(interleave: usize) -> Result<(usize, usize), Box<dyn std::error::Error>> {
    if interleave == 0 || interleave > RS_MAX_INTERLEAVE {
        return Err(
            format!("interleave must be in 1..={RS_MAX_INTERLEAVE}, got {interleave}").into(),
        );
    }
    let msg_len = interleave * RS_K;
    let cadu_len = CADU_ASM.len() + interleave * RS_N;
    Ok((msg_len, cadu_len))
}

fn validate_stream_alignment(
    stream_len: usize,
    cadu_len: usize,
    interleave: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    if stream_len % cadu_len != 0 {
        return Err(format!(
            "input length {stream_len} byte(s) is not a multiple of CADU length {cadu_len} (I={interleave})"
        )
        .into());
    }
    Ok(())
}

fn encode_one_cadu(
    interleave: usize,
    chunk: &[u8],
    msg_buf: &mut [u8],
    cadu_buf: &mut [u8],
) -> Result<usize, Box<dyn std::error::Error>> {
    let chunk_len = chunk.len();
    msg_buf[..chunk_len].copy_from_slice(chunk);
    if chunk_len < msg_buf.len() {
        msg_buf[chunk_len..].fill(0);
    }
    Ok(encode_cadu_interleaved(interleave, msg_buf, cadu_buf)?)
}

fn decode_one_cadu(
    interleave: usize,
    idx: usize,
    chunk: &[u8],
    msg_buf: &mut [u8],
) -> Result<usize, Box<dyn std::error::Error>> {
    decode_cadu_interleaved(interleave, chunk, msg_buf)
        .map_err(|err| format!("CADU #{idx} decode failed: {err}").into())
}

fn inspect_one_cadu(
    interleave: usize,
    chunk: &[u8],
    msg_buf: &mut [u8],
    hex_buf: &mut [u8; PREVIEW_BYTES * 2],
) -> Result<CaduInspectStatus, Box<dyn std::error::Error>> {
    if chunk.get(..CADU_ASM.len()) != Some(&CADU_ASM[..]) {
        return Ok(CaduInspectStatus::MissingAsm);
    }

    match decode_cadu_interleaved(interleave, chunk, msg_buf) {
        Ok(corrected) => {
            let preview_bytes = msg_buf.len().min(PREVIEW_BYTES);
            let preview_len = encode_hex_lower(&msg_buf[..preview_bytes], hex_buf);
            Ok(CaduInspectStatus::Ok {
                corrected,
                preview_len,
            })
        }
        Err(CodingError::Uncorrectable { .. }) => Ok(CaduInspectStatus::Uncorrectable),
        Err(CodingError::MissingSyncMarker) => Ok(CaduInspectStatus::MissingAsm),
        Err(err) => Err(err.into()),
    }
}

fn encode_hex_lower(bytes: &[u8], out: &mut [u8; PREVIEW_BYTES * 2]) -> usize {
    let mut written = 0usize;
    for &b in bytes {
        if written + 2 > out.len() {
            break;
        }
        out[written] = HEX_LOWER[usize::from(b >> 4)];
        out[written + 1] = HEX_LOWER[usize::from(b & 0x0F)];
        written += 2;
    }
    written
}

fn write_cadu_table_row<W: Write>(
    out: &mut W,
    index: usize,
    status: &CaduInspectStatus,
    hex_buf: &[u8; PREVIEW_BYTES * 2],
) -> Result<(), Box<dyn std::error::Error>> {
    match status {
        CaduInspectStatus::Ok {
            corrected,
            preview_len,
        } => {
            let preview = std::str::from_utf8(&hex_buf[..*preview_len]).unwrap_or("");
            writeln!(
                out,
                "{index:<5} {:<7} {:<15} {corrected:>10}  {preview}",
                "ok", "ok"
            )?;
        }
        CaduInspectStatus::MissingAsm => {
            writeln!(
                out,
                "{index:<5} {:<7} {:<15} {:>10}  -",
                "bad", "missing_asm", "-"
            )?;
        }
        CaduInspectStatus::Uncorrectable => {
            writeln!(
                out,
                "{index:<5} {:<7} {:<15} {:>10}  -",
                "ok", "uncorrectable", "-"
            )?;
        }
    }
    Ok(())
}

fn write_cadu_json<W: Write>(
    out: &mut W,
    index: usize,
    status: &CaduInspectStatus,
    hex_buf: &[u8; PREVIEW_BYTES * 2],
) -> Result<(), Box<dyn std::error::Error>> {
    match status {
        CaduInspectStatus::Ok {
            corrected,
            preview_len,
        } => {
            let preview = std::str::from_utf8(&hex_buf[..*preview_len]).unwrap_or("");
            write!(
                out,
                "  {{\"index\":{index},\"asm_ok\":true,\"status\":\"ok\",\"rs_corrected\":{corrected},\"payload_preview_hex\":\"{preview}\"}}"
            )?;
        }
        CaduInspectStatus::MissingAsm => {
            write!(
                out,
                "  {{\"index\":{index},\"asm_ok\":false,\"status\":\"missing_asm\",\"rs_corrected\":null,\"payload_preview_hex\":\"\"}}"
            )?;
        }
        CaduInspectStatus::Uncorrectable => {
            write!(
                out,
                "  {{\"index\":{index},\"asm_ok\":true,\"status\":\"uncorrectable\",\"rs_corrected\":null,\"payload_preview_hex\":\"\"}}"
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("xtce_cli_cadu_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_payload(len: usize, seed: u8) -> Vec<u8> {
        let mut data = Vec::with_capacity(len);
        for i in 0..len {
            let low = u8::try_from(i & 0xFF).unwrap();
            let high = u8::try_from((i >> 4) & 0xFF).unwrap();
            data.push(seed.wrapping_add(low.wrapping_mul(29)) ^ high);
        }
        data
    }

    #[test]
    fn i1_encode_inspect_decode_round_trip() {
        let dir = temp_dir("i1_roundtrip");
        let src = dir.join("payload.bin");
        let cadu_path = dir.join("stream.cadu");
        let dst = dir.join("decoded.bin");

        // Non-multiple of 223 to exercise zero-padding on final block.
        let payload = make_payload(300, 0x17);
        std::fs::write(&src, &payload).unwrap();

        let enc = encode_file(&src, &cadu_path, 1).unwrap();
        assert_eq!(enc.input_bytes, 300);
        assert_eq!(enc.cadus, 2);
        assert_eq!(enc.padded_bytes, 2 * RS_K - 300);
        assert_eq!(enc.output_bytes, 2 * (CADU_ASM.len() + RS_N));

        // Corrupt 10 bytes in CADU #0.
        let mut stream = std::fs::read(&cadu_path).unwrap();
        for i in 0..10 {
            stream[CADU_ASM.len() + 20 + i] ^= 0x55;
        }
        std::fs::write(&cadu_path, &stream).unwrap();

        // Inspect table.
        let mut table_out = Vec::new();
        inspect_file(&cadu_path, 1, false, &mut table_out).unwrap();
        let table = String::from_utf8(table_out).unwrap();
        assert!(table.contains("2 CADU(s), 2 ok, 0 error(s), 10 symbol(s) corrected"));

        // Inspect JSON.
        let mut json_out = Vec::new();
        inspect_file(&cadu_path, 1, true, &mut json_out).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&json_out).unwrap();
        let arr = parsed.as_array().unwrap();
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["asm_ok"], true);
        assert_eq!(arr[0]["status"], "ok");
        assert_eq!(arr[0]["rs_corrected"], 10);
        assert_eq!(arr[1]["rs_corrected"], 0);

        // Decode and verify payload + zero padding.
        let dec = decode_file(&cadu_path, &dst, 1).unwrap();
        assert_eq!(dec.cadus, 2);
        assert_eq!(dec.symbols_corrected, 10);
        assert_eq!(dec.output_bytes, 2 * RS_K);
        let recovered = std::fs::read(&dst).unwrap();
        assert_eq!(&recovered[..300], &payload[..]);
        assert!(recovered[300..].iter().all(|&b| b == 0));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn i5_encode_corrupt_80_byte_burst_inspect_and_decode() {
        let dir = temp_dir("i5_burst80");
        let src = dir.join("payload.bin");
        let cadu_path = dir.join("stream.cadu");
        let dst = dir.join("decoded.bin");

        // Exactly 2 full I=5 CADU blocks (2 * 1115 = 2230 bytes).
        let payload = make_payload(2 * RS_I5_MSG_LEN, 0xA3);
        std::fs::write(&src, &payload).unwrap();

        let enc = encode_file(&src, &cadu_path, 5).unwrap();
        assert_eq!(enc.cadus, 2);
        assert_eq!(enc.padded_bytes, 0);
        assert_eq!(enc.output_bytes, 2 * CADU_RS255_I5_LEN);

        // Inject an 80-byte contiguous burst error (640 bits!) into CADU #1.
        let mut stream = std::fs::read(&cadu_path).unwrap();
        let cadu1_body = CADU_RS255_I5_LEN + CADU_ASM.len();
        for i in 0u8..80 {
            stream[cadu1_body + 250 + usize::from(i)] ^= 0xA5u8 ^ i;
        }
        std::fs::write(&cadu_path, &stream).unwrap();

        // Inspect table.
        let mut table_out = Vec::new();
        inspect_file(&cadu_path, 5, false, &mut table_out).unwrap();
        let table = String::from_utf8(table_out).unwrap();
        assert!(table.contains("80"));
        assert!(table.contains("2 CADU(s), 2 ok, 0 error(s), 80 symbol(s) corrected"));

        // Inspect JSON.
        let mut json_out = Vec::new();
        inspect_file(&cadu_path, 5, true, &mut json_out).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&json_out).unwrap();
        let arr = parsed.as_array().unwrap();
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["asm_ok"], true);
        assert_eq!(arr[0]["status"], "ok");
        assert_eq!(arr[0]["rs_corrected"], 0);
        let mut expected_hex_buf = [0u8; PREVIEW_BYTES * 2];
        let hex_len = encode_hex_lower(&payload[..PREVIEW_BYTES], &mut expected_hex_buf);
        let expected_hex = std::str::from_utf8(&expected_hex_buf[..hex_len]).unwrap();
        assert_eq!(arr[0]["payload_preview_hex"], expected_hex);
        assert_eq!(arr[1]["asm_ok"], true);
        assert_eq!(arr[1]["status"], "ok");
        assert_eq!(arr[1]["rs_corrected"], 80);

        // Decode matches original byte-for-byte.
        let dec = decode_file(&cadu_path, &dst, 5).unwrap();
        assert_eq!(dec.cadus, 2);
        assert_eq!(dec.symbols_corrected, 80);
        assert_eq!(dec.output_bytes, payload.len());
        assert_eq!(std::fs::read(&dst).unwrap(), payload);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn inspect_reports_missing_asm_and_uncorrectable_burst81() {
        let dir = temp_dir("i5_errors");
        let src = dir.join("payload.bin");
        let cadu_path = dir.join("stream.cadu");
        let dst = dir.join("decoded.bin");

        let payload = make_payload(2 * RS_I5_MSG_LEN, 0x55);
        std::fs::write(&src, &payload).unwrap();
        encode_file(&src, &cadu_path, 5).unwrap();

        let mut stream = std::fs::read(&cadu_path).unwrap();
        // Corrupt ASM of CADU #0.
        stream[1] ^= 0x80;
        // Inject 81-byte contiguous burst into CADU #1.
        let cadu1_body = CADU_RS255_I5_LEN + CADU_ASM.len();
        for i in 0..81 {
            stream[cadu1_body + 100 + i] ^= 0x77;
        }
        std::fs::write(&cadu_path, &stream).unwrap();

        let mut json_out = Vec::new();
        inspect_file(&cadu_path, 5, true, &mut json_out).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&json_out).unwrap();
        let arr = parsed.as_array().unwrap();
        assert_eq!(arr[0]["asm_ok"], false);
        assert_eq!(arr[0]["status"], "missing_asm");
        assert!(arr[0]["rs_corrected"].is_null());
        assert_eq!(arr[1]["asm_ok"], true);
        assert_eq!(arr[1]["status"], "uncorrectable");
        assert!(arr[1]["rs_corrected"].is_null());

        assert!(decode_file(&cadu_path, &dst, 5).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
