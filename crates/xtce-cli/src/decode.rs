//! `xtce decode` — run a packet stream through a definition and print the values.

use std::io::{Read, Write};
use std::path::Path;
use std::time::Instant;

use xtce_decode::aos_frame::{
    AOS_FECF_LEN, AOS_MAX_VCID, AOS_MPDU_HEADER_LEN, AOS_OCF_LEN, AOS_PRIMARY_HEADER_LEN,
    AosFrameConfig, AosFrameReassembler,
};
use xtce_decode::tm_frame::{
    TM_FECF_LEN, TM_PRIMARY_HEADER_LEN, TmFrameConfig, TmFrameReassembler,
};
use xtce_decode::uslp_frame::{
    USLP_MAX_MAP_ID, USLP_MAX_VCID, USLP_MIN_PRIMARY_HEADER_LEN, UslpFrameConfig,
    UslpFrameReassembler, parse_stream_frame_len,
};
use xtce_decode::{DecodeError, Decoder, EngValue, PacketReader, RawValue};
use xtce_model::XtceDb;

/// How to render each packet.
#[derive(Clone, Copy, PartialEq, Eq, Debug, clap::ValueEnum)]
pub enum Format {
    /// One aligned line per parameter, grouped by packet.
    Table,
    /// One JSON object per packet, one packet per line.
    Jsonl,
    /// Comma-separated values (CSV) with packet, container, and parameter columns.
    Csv,
    /// Columnar Apache Parquet file for DuckDB, Polars, and PyArrow analytics (requires --out).
    Parquet,
    /// Nothing per packet; only the summary.
    Quiet,
}

/// Everything `xtce decode` was asked to do.
#[allow(clippy::struct_excessive_bools)]
pub struct Options<'a> {
    pub definition: &'a Path,
    pub packets: &'a Path,
    pub root: Option<&'a str>,
    pub skip_header_bytes: usize,
    pub limit: Option<usize>,
    pub only: &'a [String],
    pub format: Format,
    pub out: Option<&'a Path>,
    pub show_raw: bool,
    pub no_summary: bool,
    pub tm_frame_len: Option<usize>,
    pub tm_fecf: bool,
    pub tm_vcid: Option<u8>,
    pub aos_frame_len: Option<usize>,
    pub aos_insert_zone: usize,
    pub aos_ocf: bool,
    pub aos_fecf: bool,
    pub aos_vcid: Option<u8>,
    pub uslp: bool,
    pub uslp_insert_zone: usize,
    pub uslp_fecf: bool,
    pub uslp_vcid: Option<u8>,
    pub uslp_map_id: Option<u8>,
}

fn open_packet_source(packets: &Path) -> std::io::Result<Box<dyn Read>> {
    if packets.as_os_str() == "-" {
        Ok(Box::new(std::io::BufReader::new(std::io::stdin())))
    } else {
        let file = std::fs::File::open(packets)?;
        Ok(Box::new(std::io::BufReader::new(file)))
    }
}

const MAX_DEFINITION_BYTES: u64 = 256 * 1024 * 1024;

fn load_definition(definition: &Path) -> Result<XtceDb, Box<dyn std::error::Error>> {
    if definition.as_os_str() == "-" {
        let mut xml = String::new();
        std::io::stdin()
            .take(MAX_DEFINITION_BYTES)
            .read_to_string(&mut xml)?;
        Ok(XtceDb::from_xml(&xml)?)
    } else {
        Ok(XtceDb::from_path(definition)?)
    }
}

struct Summary {
    total: usize,
    decoded: usize,
    unrecognised: usize,
    failed: usize,
    trailing: usize,
    load_elapsed: std::time::Duration,
    decode_elapsed: std::time::Duration,
}

fn print_summary(out: &mut impl Write, summary: &Summary) -> std::io::Result<()> {
    writeln!(out)?;
    writeln!(
        out,
        "{} packet(s): {} decoded, {} not described, {} failed",
        summary.total, summary.decoded, summary.unrecognised, summary.failed
    )?;
    if summary.trailing > 0 {
        // Worth surfacing: the definition and the packets disagree about length, which
        // usually means a container is missing entries rather than that anything is corrupt.
        writeln!(
            out,
            "{} packet(s) had bits no entry claimed — the definition may be incomplete",
            summary.trailing
        )?;
    }
    writeln!(
        out,
        "load {:.2} ms, decode {:.2} ms ({:.1} packets/s)",
        summary.load_elapsed.as_secs_f64() * 1e3,
        summary.decode_elapsed.as_secs_f64() * 1e3,
        summary.decoded as f64 / summary.decode_elapsed.as_secs_f64().max(f64::MIN_POSITIVE),
    )
}

#[derive(Default)]
struct DecodeCounters {
    total: usize,
    decoded: usize,
    unrecognised: usize,
    failed: usize,
    trailing: usize,
}

fn validate_frame_options(options: &Options<'_>) -> Result<(), Box<dyn std::error::Error>> {
    if options.tm_frame_len.is_some() && options.aos_frame_len.is_some() {
        return Err("cannot specify both --tm-frame-len and --aos-frame-len".into());
    }
    if options.uslp && options.tm_frame_len.is_some() {
        return Err("cannot specify both --uslp and --tm-frame-len".into());
    }
    if options.uslp && options.aos_frame_len.is_some() {
        return Err("cannot specify both --uslp and --aos-frame-len".into());
    }
    validate_tm_options(options)?;
    validate_aos_options(options)?;
    validate_uslp_options(options)?;
    Ok(())
}

fn validate_tm_options(options: &Options<'_>) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(frame_len) = options.tm_frame_len {
        let min_len = TM_PRIMARY_HEADER_LEN + if options.tm_fecf { TM_FECF_LEN } else { 0 };
        if frame_len < min_len {
            return Err(format!("--tm-frame-len must be at least {min_len} bytes").into());
        }
        if let Some(vcid) = options.tm_vcid {
            if vcid > 7 {
                return Err(format!("--tm-vcid must be in 0..=7, got {vcid}").into());
            }
        }
    } else if options.tm_fecf || options.tm_vcid.is_some() {
        return Err("--tm-fecf and --tm-vcid require --tm-frame-len".into());
    }
    Ok(())
}

fn validate_aos_options(options: &Options<'_>) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(frame_len) = options.aos_frame_len {
        let trailer_len = (if options.aos_ocf { AOS_OCF_LEN } else { 0 })
            + (if options.aos_fecf { AOS_FECF_LEN } else { 0 });
        let min_len = AOS_PRIMARY_HEADER_LEN
            .saturating_add(options.aos_insert_zone)
            .saturating_add(AOS_MPDU_HEADER_LEN)
            .saturating_add(trailer_len);
        if frame_len < min_len {
            return Err(format!("--aos-frame-len must be at least {min_len} bytes").into());
        }
        if let Some(vcid) = options.aos_vcid {
            if vcid > AOS_MAX_VCID {
                return Err(format!("--aos-vcid must be in 0..=63, got {vcid}").into());
            }
        }
    } else if options.aos_insert_zone != 0
        || options.aos_ocf
        || options.aos_fecf
        || options.aos_vcid.is_some()
    {
        return Err(
            "--aos-insert-zone, --aos-ocf, --aos-fecf, and --aos-vcid require --aos-frame-len"
                .into(),
        );
    }
    Ok(())
}

fn validate_uslp_options(options: &Options<'_>) -> Result<(), Box<dyn std::error::Error>> {
    if options.uslp {
        if let Some(vcid) = options.uslp_vcid {
            if vcid > USLP_MAX_VCID {
                return Err(format!("--uslp-vcid must be in 0..=63, got {vcid}").into());
            }
        }
        if let Some(map_id) = options.uslp_map_id {
            if map_id > USLP_MAX_MAP_ID {
                return Err(format!("--uslp-map-id must be in 0..=15, got {map_id}").into());
            }
        }
    } else if options.uslp_insert_zone != 0
        || options.uslp_fecf
        || options.uslp_vcid.is_some()
        || options.uslp_map_id.is_some()
    {
        return Err(
            "--uslp-insert-zone, --uslp-fecf, --uslp-vcid, and --uslp-map-id require --uslp".into(),
        );
    }
    Ok(())
}

fn validate_output_options(options: &Options<'_>) -> Result<(), Box<dyn std::error::Error>> {
    if options.format == Format::Parquet {
        match options.out {
            Some(path) if path.as_os_str() != "-" => {}
            _ => {
                return Err(
                    "--format parquet requires --out <FILE> (Parquet footer metadata cannot be written to standard output)"
                        .into(),
                );
            }
        }
    }
    Ok(())
}

/// Decodes a stream and writes the result.
///
/// # Errors
///
/// Returns a message if the definition or stream cannot be read, if a `--param` selects
/// nothing the definition describes, if no root container can be chosen, or if the stream is
/// not well-framed. A packet that fails to *decode* is reported and counted, not fatal: one
/// malformed frame in a downlink should not end the run.
pub fn run(options: &Options<'_>) -> Result<(), Box<dyn std::error::Error>> {
    if options.definition.as_os_str() == "-" && options.packets.as_os_str() == "-" {
        return Err("cannot read both definition and packets from standard input".into());
    }
    validate_frame_options(options)?;
    validate_output_options(options)?;

    let load_start = Instant::now();
    let db = load_definition(options.definition)?;
    let load_elapsed = load_start.elapsed();

    check_only(&db, options.only)?;

    let decoder = match options.root {
        Some(name) => Decoder::with_root(&db, name)?,
        None => Decoder::new(&db)?,
    };

    let source = open_packet_source(options.packets)?;

    if options.format == Format::Parquet {
        let Some(out_path) = options.out else {
            return Err("--format parquet requires --out <FILE>".into());
        };
        let mut sink =
            crate::parquet_out::ParquetSink::create(out_path, &db, options.only, options.show_raw)?;
        let decode_start = Instant::now();
        let counters = decode_stream_to_sink(&decoder, source, &mut sink, options)?;
        let stats = sink.finish()?;
        let decode_elapsed = decode_start.elapsed();

        if !options.no_summary {
            let mut stderr = std::io::stderr().lock();
            writeln!(
                stderr,
                "wrote {} row(s) across {} column(s) ({} row group(s)) to {}",
                stats.rows,
                stats.columns,
                stats.row_groups,
                out_path.display()
            )?;
            print_summary(
                &mut stderr,
                &Summary {
                    total: counters.total,
                    decoded: counters.decoded,
                    unrecognised: counters.unrecognised,
                    failed: counters.failed,
                    trailing: counters.trailing,
                    load_elapsed,
                    decode_elapsed,
                },
            )?;
            stderr.flush()?;
        }

        if counters.failed > 0 {
            return Err(format!("{} packet(s) failed to decode", counters.failed).into());
        }
        return Ok(());
    }

    let writing_to_file = options.out.is_some_and(|path| path.as_os_str() != "-");
    let mut out: std::io::BufWriter<Box<dyn Write>> = match options.out {
        Some(path) if path.as_os_str() != "-" => {
            let file = std::fs::File::create(path)?;
            std::io::BufWriter::new(Box::new(file))
        }
        _ => std::io::BufWriter::new(Box::new(std::io::stdout())),
    };

    let decode_start = Instant::now();
    let counters = decode_stream(&decoder, source, &mut out, options)?;
    let decode_elapsed = decode_start.elapsed();

    if !options.no_summary {
        let summary = Summary {
            total: counters.total,
            decoded: counters.decoded,
            unrecognised: counters.unrecognised,
            failed: counters.failed,
            trailing: counters.trailing,
            load_elapsed,
            decode_elapsed,
        };
        if writing_to_file {
            let mut stderr = std::io::stderr().lock();
            print_summary(&mut stderr, &summary)?;
            stderr.flush()?;
        } else {
            print_summary(&mut out, &summary)?;
        }
    }
    out.flush()?;

    if counters.failed > 0 {
        return Err(format!("{} packet(s) failed to decode", counters.failed).into());
    }
    Ok(())
}

trait PacketSink {
    fn write_header(&mut self, options: &Options<'_>) -> Result<(), Box<dyn std::error::Error>>;
    fn on_packet(
        &mut self,
        index: usize,
        packet: &xtce_decode::DecodedPacket<'_, '_>,
        options: &Options<'_>,
    ) -> Result<(), Box<dyn std::error::Error>>;
    fn on_unrecognised(
        &mut self,
        index: usize,
        container: &str,
        options: &Options<'_>,
    ) -> Result<(), Box<dyn std::error::Error>>;
    fn on_error(
        &mut self,
        index: usize,
        error: &DecodeError,
        options: &Options<'_>,
    ) -> Result<(), Box<dyn std::error::Error>>;
}

struct TextSink<'a, W: Write>(&'a mut W);

impl<W: Write> PacketSink for TextSink<'_, W> {
    fn write_header(&mut self, options: &Options<'_>) -> Result<(), Box<dyn std::error::Error>> {
        if options.format == Format::Csv {
            if options.show_raw {
                writeln!(self.0, "packet,container,parameter,eng,raw")?;
            } else {
                writeln!(self.0, "packet,container,parameter,eng")?;
            }
        }
        Ok(())
    }

    fn on_packet(
        &mut self,
        index: usize,
        packet: &xtce_decode::DecodedPacket<'_, '_>,
        options: &Options<'_>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        match options.format {
            Format::Table => write_table(self.0, index, packet, options)?,
            Format::Jsonl => write_jsonl(self.0, index, packet, options)?,
            Format::Csv => write_csv(self.0, index, packet, options)?,
            Format::Parquet | Format::Quiet => {}
        }
        Ok(())
    }

    fn on_unrecognised(
        &mut self,
        index: usize,
        container: &str,
        options: &Options<'_>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        if options.format == Format::Table {
            writeln!(
                self.0,
                "packet {index}: not described by this definition (no inheritor of {container} matches)"
            )?;
        } else if options.format != Format::Quiet {
            eprintln!(
                "packet {index}: not described by this definition (no inheritor of {container} matches)"
            );
        }
        Ok(())
    }

    fn on_error(
        &mut self,
        index: usize,
        error: &DecodeError,
        options: &Options<'_>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        if options.format == Format::Table {
            writeln!(self.0, "packet {index}: {error}")?;
        } else {
            eprintln!("packet {index}: {error}");
        }
        Ok(())
    }
}

impl<W: Write + Send> PacketSink for crate::parquet_out::ParquetSink<W> {
    fn write_header(&mut self, _options: &Options<'_>) -> Result<(), Box<dyn std::error::Error>> {
        Ok(())
    }

    fn on_packet(
        &mut self,
        index: usize,
        packet: &xtce_decode::DecodedPacket<'_, '_>,
        _options: &Options<'_>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let idx = u64::try_from(index).unwrap_or(u64::MAX);
        self.push_packet(idx, packet)
    }

    fn on_unrecognised(
        &mut self,
        index: usize,
        container: &str,
        _options: &Options<'_>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        eprintln!(
            "packet {index}: not described by this definition (no inheritor of {container} matches)"
        );
        Ok(())
    }

    fn on_error(
        &mut self,
        index: usize,
        error: &DecodeError,
        _options: &Options<'_>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        eprintln!("packet {index}: {error}");
        Ok(())
    }
}

fn decode_stream<R: Read, W: Write>(
    decoder: &Decoder<'_>,
    source: R,
    out: &mut W,
    options: &Options<'_>,
) -> Result<DecodeCounters, Box<dyn std::error::Error>> {
    let mut sink = TextSink(out);
    decode_stream_to_sink(decoder, source, &mut sink, options)
}

fn decode_stream_to_sink<R: Read, S: PacketSink>(
    decoder: &Decoder<'_>,
    source: R,
    sink: &mut S,
    options: &Options<'_>,
) -> Result<DecodeCounters, Box<dyn std::error::Error>> {
    validate_frame_options(options)?;
    sink.write_header(options)?;

    if let Some(frame_len) = options.tm_frame_len {
        decode_tm_frames(decoder, source, sink, options, frame_len)
    } else if let Some(frame_len) = options.aos_frame_len {
        decode_aos_frames(decoder, source, sink, options, frame_len)
    } else if options.uslp {
        decode_uslp_frames(decoder, source, sink, options)
    } else {
        decode_raw_packets(decoder, source, sink, options)
    }
}

fn decode_raw_packets<R: Read, S: PacketSink>(
    decoder: &Decoder<'_>,
    source: R,
    sink: &mut S,
    options: &Options<'_>,
) -> Result<DecodeCounters, Box<dyn std::error::Error>> {
    let mut reader = PacketReader::new(source, options.skip_header_bytes);
    let mut counters = DecodeCounters::default();
    while let Some(framed) = reader.next_packet()? {
        if options.limit.is_some_and(|limit| counters.total >= limit) {
            break;
        }
        process_packet(decoder, framed.bytes(), sink, options, &mut counters)?;
    }
    Ok(counters)
}

fn decode_tm_frames<R: Read, S: PacketSink>(
    decoder: &Decoder<'_>,
    mut source: R,
    sink: &mut S,
    options: &Options<'_>,
    frame_len: usize,
) -> Result<DecodeCounters, Box<dyn std::error::Error>> {
    let mut reassembler = TmFrameReassembler::new(TmFrameConfig {
        frame_length: frame_len,
        has_fecf: options.tm_fecf,
        virtual_channel: options.tm_vcid,
    });
    let mut frame_buf = vec![0u8; frame_len];
    let mut counters = DecodeCounters::default();
    let mut sink_error: Option<Box<dyn std::error::Error>> = None;

    loop {
        if options.limit.is_some_and(|limit| counters.total >= limit) {
            break;
        }
        if !read_next_frame(&mut source, options.skip_header_bytes, &mut frame_buf, "TM")? {
            break;
        }
        reassembler.push_frame_with(&frame_buf, |packet_bytes| {
            if sink_error.is_some() || options.limit.is_some_and(|limit| counters.total >= limit) {
                return;
            }
            if let Err(err) = process_packet(decoder, packet_bytes, sink, options, &mut counters) {
                sink_error = Some(err);
            }
        })?;
        if let Some(err) = sink_error {
            return Err(err);
        }
    }
    Ok(counters)
}

fn decode_aos_frames<R: Read, S: PacketSink>(
    decoder: &Decoder<'_>,
    mut source: R,
    sink: &mut S,
    options: &Options<'_>,
    frame_len: usize,
) -> Result<DecodeCounters, Box<dyn std::error::Error>> {
    let mut reassembler = AosFrameReassembler::new(AosFrameConfig {
        frame_length: frame_len,
        insert_zone_length: options.aos_insert_zone,
        has_ocf: options.aos_ocf,
        has_fecf: options.aos_fecf,
        virtual_channel: options.aos_vcid,
    });
    let mut frame_buf = vec![0u8; frame_len];
    let mut counters = DecodeCounters::default();
    let mut sink_error: Option<Box<dyn std::error::Error>> = None;

    loop {
        if options.limit.is_some_and(|limit| counters.total >= limit) {
            break;
        }
        if !read_next_frame(
            &mut source,
            options.skip_header_bytes,
            &mut frame_buf,
            "AOS",
        )? {
            break;
        }
        reassembler.push_frame_with(&frame_buf, |packet_bytes| {
            if sink_error.is_some() || options.limit.is_some_and(|limit| counters.total >= limit) {
                return;
            }
            if let Err(err) = process_packet(decoder, packet_bytes, sink, options, &mut counters) {
                sink_error = Some(err);
            }
        })?;
        if let Some(err) = sink_error {
            return Err(err);
        }
    }
    Ok(counters)
}

fn decode_uslp_frames<R: Read, S: PacketSink>(
    decoder: &Decoder<'_>,
    mut source: R,
    sink: &mut S,
    options: &Options<'_>,
) -> Result<DecodeCounters, Box<dyn std::error::Error>> {
    let mut reassembler = UslpFrameReassembler::new(UslpFrameConfig {
        insert_zone_length: options.uslp_insert_zone,
        has_fecf: options.uslp_fecf,
        virtual_channel: options.uslp_vcid,
        map_id: options.uslp_map_id,
    })?;
    let mut frame_buf = vec![0u8; USLP_MIN_PRIMARY_HEADER_LEN];
    let mut skip_buf = [0u8; 64];
    let mut counters = DecodeCounters::default();
    let mut sink_error: Option<Box<dyn std::error::Error>> = None;

    loop {
        if options.limit.is_some_and(|limit| counters.total >= limit) {
            break;
        }
        let Some(frame_len) = read_next_uslp_frame(
            &mut source,
            options.skip_header_bytes,
            &mut frame_buf,
            &mut skip_buf,
        )?
        else {
            break;
        };
        let Some(frame) = frame_buf.get(..frame_len) else {
            return Err("internal USLP frame buffer size error".into());
        };
        reassembler.push_frame_with(frame, |packet_bytes| {
            if sink_error.is_some() || options.limit.is_some_and(|limit| counters.total >= limit) {
                return;
            }
            if let Err(err) = process_packet(decoder, packet_bytes, sink, options, &mut counters) {
                sink_error = Some(err);
            }
        })?;
        if let Some(err) = sink_error {
            return Err(err);
        }
    }
    Ok(counters)
}

fn read_next_uslp_frame<R: Read>(
    source: &mut R,
    skip_header_bytes: usize,
    frame_buf: &mut Vec<u8>,
    skip_buf: &mut [u8; 64],
) -> Result<Option<usize>, Box<dyn std::error::Error>> {
    if !skip_stream_bytes(source, skip_header_bytes, skip_buf)? {
        return Ok(None);
    }
    if frame_buf.len() < USLP_MIN_PRIMARY_HEADER_LEN {
        frame_buf.resize(USLP_MIN_PRIMARY_HEADER_LEN, 0);
    }
    let Some(header_prefix) = frame_buf.get_mut(..USLP_MIN_PRIMARY_HEADER_LEN) else {
        return Ok(None);
    };
    if !read_exact_or_eof(source, header_prefix, "USLP")? {
        return Ok(None);
    }
    let frame_len = parse_stream_frame_len(header_prefix)?;
    if frame_buf.len() < frame_len {
        frame_buf.resize(frame_len, 0);
    }
    let Some(rest) = frame_buf.get_mut(USLP_MIN_PRIMARY_HEADER_LEN..frame_len) else {
        return Err("internal USLP frame buffer resize error".into());
    };
    read_exact_required(source, rest, frame_len, USLP_MIN_PRIMARY_HEADER_LEN, "USLP")?;
    Ok(Some(frame_len))
}

fn skip_stream_bytes<R: Read>(
    source: &mut R,
    skip_header_bytes: usize,
    skip_buf: &mut [u8; 64],
) -> Result<bool, Box<dyn std::error::Error>> {
    let mut skipped = 0usize;
    while skipped < skip_header_bytes {
        let to_read = (skip_header_bytes - skipped).min(skip_buf.len());
        let Some(slice) = skip_buf.get_mut(..to_read) else {
            return Ok(false);
        };
        match source.read(slice) {
            Ok(0) => return Ok(false),
            Ok(n) => skipped += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err.into()),
        }
    }
    Ok(true)
}

fn truncated_frame_error(
    label: &str,
    expected: usize,
    actual: usize,
) -> Box<dyn std::error::Error> {
    format!("truncated {label} transfer frame: expected {expected} byte(s), got {actual}").into()
}

fn read_exact_or_eof<R: Read>(
    source: &mut R,
    buf: &mut [u8],
    label: &str,
) -> Result<bool, Box<dyn std::error::Error>> {
    let mut read = 0usize;
    while read < buf.len() {
        let Some(slice) = buf.get_mut(read..) else {
            break;
        };
        match source.read(slice) {
            Ok(0) => break,
            Ok(n) => read += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err.into()),
        }
    }
    if !buf.is_empty() && read == 0 {
        return Ok(false);
    }
    if read < buf.len() {
        return Err(truncated_frame_error(label, buf.len(), read));
    }
    Ok(true)
}

fn read_exact_required<R: Read>(
    source: &mut R,
    buf: &mut [u8],
    total_expected: usize,
    already_read: usize,
    label: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut read = 0usize;
    while read < buf.len() {
        let Some(slice) = buf.get_mut(read..) else {
            break;
        };
        match source.read(slice) {
            Ok(0) => break,
            Ok(n) => read += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err.into()),
        }
    }
    if read < buf.len() {
        return Err(truncated_frame_error(
            label,
            total_expected,
            already_read + read,
        ));
    }
    Ok(())
}

fn read_next_frame<R: Read>(
    source: &mut R,
    skip_header_bytes: usize,
    frame_buf: &mut [u8],
    label: &str,
) -> Result<bool, Box<dyn std::error::Error>> {
    let mut skip_buf = [0u8; 64];
    if !skip_stream_bytes(source, skip_header_bytes, &mut skip_buf)? {
        return Ok(false);
    }
    read_exact_or_eof(source, frame_buf, label)
}

fn process_packet<S: PacketSink>(
    decoder: &Decoder<'_>,
    bytes: &[u8],
    sink: &mut S,
    options: &Options<'_>,
    counters: &mut DecodeCounters,
) -> Result<(), Box<dyn std::error::Error>> {
    let index = counters.total;
    counters.total += 1;

    match decoder.decode(bytes) {
        Ok(packet) => {
            counters.decoded += 1;
            if packet.trailing_bits() != 0 {
                counters.trailing += 1;
            }
            sink.on_packet(index, &packet, options)?;
        }
        Err(DecodeError::UnrecognizedPacket { container, .. }) => {
            counters.unrecognised += 1;
            sink.on_unrecognised(index, &container, options)?;
        }
        Err(error) => {
            counters.failed += 1;
            sink.on_error(index, &error, options)?;
        }
    }
    Ok(())
}

/// Whether `--param` asked for this parameter. No `--param` at all means all of them.
pub(crate) fn wanted(only: &[String], name: &str) -> bool {
    only.is_empty() || only.iter().any(|pattern| glob_matches(pattern, name))
}

/// Matches one `--param` pattern against a parameter name.
///
/// `*` stands for any run of characters, including none. Everything else must match exactly,
/// and case matters, because XTCE names do. A pattern with no `*` is a plain equality test,
/// which is what `--param` has always meant.
fn glob_matches(pattern: &str, name: &str) -> bool {
    let mut segments = pattern.split('*');
    // `split` yields at least one segment for any input, so the prefix is always there.
    let prefix = segments.next().unwrap_or(pattern);
    let Some(mut rest) = name.strip_prefix(prefix) else {
        return false;
    };
    let Some(suffix) = segments.next_back() else {
        // No `*` in the pattern: the prefix had to have been the whole name.
        return rest.is_empty();
    };
    for middle in segments {
        let Some(at) = rest.find(middle) else {
            return false;
        };
        // Consume what this segment matched, so two `*` segments cannot claim the same
        // characters. Leftmost is the right choice: it leaves the most room for the rest.
        rest = &rest[at + middle.len()..];
    }
    // `ends_with` is what keeps the prefix and the suffix from overlapping: whatever the
    // prefix took is no longer in `rest` to be taken again.
    rest.ends_with(suffix)
}

/// Rejects a `--param` that selects nothing, before the stream is read.
///
/// Without this a mistyped name printed every packet header, no values at all, and exited 0
/// — the same output as a definition that genuinely never carries that parameter. On a
/// database with thousands of parameters that is an expensive thing to have to spot by eye.
fn check_only(db: &XtceDb, only: &[String]) -> Result<(), String> {
    if only.is_empty() {
        return Ok(());
    }

    let names: Vec<&str> = db
        .parameters()
        .iter()
        .map(|parameter| db.name(parameter.name))
        .collect();
    let unmatched: Vec<&str> = only
        .iter()
        .filter(|pattern| !names.iter().any(|name| glob_matches(pattern, name)))
        .map(String::as_str)
        .collect();
    if unmatched.is_empty() {
        return Ok(());
    }

    let mut message = format!(
        "{} of {} --param value(s) match no parameter in this definition, which describes {}:",
        unmatched.len(),
        only.len(),
        names.len()
    );
    for pattern in unmatched {
        message.push_str("\n  ");
        message.push_str(pattern);
        if let Some(suggestion) = suggest(pattern, &names) {
            message.push_str("  — did you mean ");
            message.push_str(suggestion);
            message.push('?');
        }
    }
    Err(message)
}

/// The nearest parameter name to a pattern that matched nothing, when one is near enough to
/// be worth printing.
///
/// A pattern containing `*` gets no suggestion: there the useful answer is that the glob was
/// too narrow, not that some one name was almost right.
fn suggest<'a>(pattern: &str, names: &[&'a str]) -> Option<&'a str> {
    if pattern.contains('*') {
        return None;
    }
    // Case is the mistake often enough — and XTCE names are case-sensitive — to be worth
    // ruling out before spending anything on edit distance.
    if let Some(name) = names
        .iter()
        .copied()
        .find(|name| name.eq_ignore_ascii_case(pattern))
    {
        return Some(name);
    }
    // Scale the budget with the pattern: one wrong character in three is a typo, but four
    // wrong characters in twelve is a different name.
    let budget = (pattern.chars().count() / 3).clamp(1, 3);
    names
        .iter()
        .copied()
        .map(|name| (edit_distance(pattern, name), name))
        .filter(|(distance, _)| *distance <= budget)
        .min_by_key(|(distance, name)| (*distance, name.len()))
        .map(|(_, name)| name)
}

/// Optimal string alignment distance, on the error path only, to suggest a name.
///
/// Levenshtein, plus swapping two adjacent characters as a single edit rather than two,
/// because on a keyboard that is one slip and one of the commonest ways to mistype a name.
fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    // Three rolling rows: a transposition reaches back two rows, so one previous row is not
    // enough.
    let mut two_back = vec![0usize; b.len() + 1];
    let mut previous: Vec<usize> = (0..=b.len()).collect();
    let mut current = vec![0usize; b.len() + 1];
    for i in 1..=a.len() {
        current[0] = i;
        for j in 1..=b.len() {
            let substitute = previous[j - 1] + usize::from(a[i - 1] != b[j - 1]);
            let mut best = substitute.min(previous[j] + 1).min(current[j - 1] + 1);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                best = best.min(two_back[j - 2] + 1);
            }
            current[j] = best;
        }
        std::mem::swap(&mut two_back, &mut previous);
        std::mem::swap(&mut previous, &mut current);
    }
    previous[b.len()]
}

fn write_table(
    out: &mut impl Write,
    index: usize,
    packet: &xtce_decode::DecodedPacket<'_, '_>,
    options: &Options<'_>,
) -> std::io::Result<()> {
    let db = packet.db();
    let container = db
        .container(packet.container())
        .map_or("?", |container| db.name(container.name));
    writeln!(
        out,
        "--- packet {index}  {container}  {} bit(s), {} parameter(s)",
        packet.bits_consumed(),
        packet.len()
    )?;
    for (name, value) in packet.iter_named() {
        if !wanted(options.only, name) {
            continue;
        }
        if options.show_raw {
            writeln!(out, "  {name:<32} {:<24} raw {}", value.eng, value.raw)?;
        } else {
            writeln!(out, "  {name:<32} {}", value.eng)?;
        }
    }
    Ok(())
}

fn write_jsonl(
    out: &mut impl Write,
    index: usize,
    packet: &xtce_decode::DecodedPacket<'_, '_>,
    options: &Options<'_>,
) -> std::io::Result<()> {
    write!(out, r#"{{"packet":{index},"values":{{"#)?;
    let mut first = true;
    for (name, value) in packet.iter_named() {
        if !wanted(options.only, name) {
            continue;
        }
        if !first {
            write!(out, ",")?;
        }
        first = false;
        write!(out, "\"")?;
        write_json_string(out, name)?;
        write!(out, "\":")?;
        if options.show_raw {
            write!(out, "{{\"eng\":")?;
            write_eng(out, &value.eng)?;
            write!(out, ",\"raw\":")?;
            write_raw(out, &value.raw)?;
            write!(out, "}}")?;
        } else {
            write_eng(out, &value.eng)?;
        }
    }
    writeln!(out, "}}}}")
}

fn write_eng(out: &mut impl Write, value: &EngValue<'_, '_>) -> std::io::Result<()> {
    match value {
        EngValue::Unsigned(number) => write!(out, "{number}"),
        EngValue::Signed(number) => write!(out, "{number}"),
        EngValue::Float(number) => write_json_float(out, *number),
        EngValue::Bool(flag) => write!(out, "{flag}"),
        EngValue::Label(text) => write_quoted(out, text),
        EngValue::Text(text) => write_quoted(out, text),
        EngValue::Bytes(bytes) => write_hex(out, bytes),
    }
}

fn write_raw(out: &mut impl Write, value: &RawValue<'_>) -> std::io::Result<()> {
    match value {
        RawValue::Unsigned(number) => write!(out, "{number}"),
        RawValue::Signed(number) => write!(out, "{number}"),
        RawValue::Float(number) => write_json_float(out, *number),
        RawValue::Bytes(bytes) => write_hex(out, bytes),
    }
}

/// JSON has no literal for NaN or infinity, so those become `null` rather than invalid JSON.
fn write_json_float(out: &mut impl Write, value: f64) -> std::io::Result<()> {
    if value.is_finite() {
        write!(out, "{value}")
    } else {
        write!(out, "null")
    }
}

fn write_hex(out: &mut impl Write, bytes: &[u8]) -> std::io::Result<()> {
    write!(out, "\"")?;
    for byte in bytes {
        write!(out, "{byte:02x}")?;
    }
    write!(out, "\"")
}

fn write_quoted(out: &mut impl Write, text: &str) -> std::io::Result<()> {
    write!(out, "\"")?;
    write_json_string(out, text)?;
    write!(out, "\"")
}

fn write_json_string(out: &mut impl Write, text: &str) -> std::io::Result<()> {
    for ch in text.chars() {
        match ch {
            '"' => write!(out, "\\\"")?,
            '\\' => write!(out, "\\\\")?,
            '\n' => write!(out, "\\n")?,
            '\r' => write!(out, "\\r")?,
            '\t' => write!(out, "\\t")?,
            control if control < ' ' => write!(out, "\\u{:04x}", control as u32)?,
            other => write!(out, "{other}")?,
        }
    }
    Ok(())
}

fn write_csv(
    out: &mut impl Write,
    index: usize,
    packet: &xtce_decode::DecodedPacket<'_, '_>,
    options: &Options<'_>,
) -> std::io::Result<()> {
    let db = packet.db();
    let container = db
        .container(packet.container())
        .map_or("?", |container| db.name(container.name));
    for (name, value) in packet.iter_named() {
        if !wanted(options.only, name) {
            continue;
        }
        write!(out, "{index},")?;
        write_csv_string(out, container)?;
        write!(out, ",")?;
        write_csv_string(out, name)?;
        write!(out, ",")?;
        write_csv_eng(out, &value.eng)?;
        if options.show_raw {
            write!(out, ",")?;
            write_csv_raw(out, &value.raw)?;
        }
        writeln!(out)?;
    }
    Ok(())
}

fn write_csv_eng(out: &mut impl Write, value: &EngValue<'_, '_>) -> std::io::Result<()> {
    match value {
        EngValue::Unsigned(number) => write!(out, "{number}"),
        EngValue::Signed(number) => write!(out, "{number}"),
        EngValue::Float(number) => write_csv_float(out, *number),
        EngValue::Bool(flag) => write!(out, "{flag}"),
        EngValue::Label(text) => write_csv_string(out, text),
        EngValue::Text(text) => write_csv_string(out, text.as_ref()),
        EngValue::Bytes(bytes) => write_hex_raw(out, bytes),
    }
}

fn write_csv_raw(out: &mut impl Write, value: &RawValue<'_>) -> std::io::Result<()> {
    match value {
        RawValue::Unsigned(number) => write!(out, "{number}"),
        RawValue::Signed(number) => write!(out, "{number}"),
        RawValue::Float(number) => write_csv_float(out, *number),
        RawValue::Bytes(bytes) => write_hex_raw(out, bytes),
    }
}

fn write_csv_float(out: &mut impl Write, value: f64) -> std::io::Result<()> {
    if value.is_nan() {
        write!(out, "NaN")
    } else if value.is_infinite() {
        if value.is_sign_positive() {
            write!(out, "Infinity")
        } else {
            write!(out, "-Infinity")
        }
    } else {
        write!(out, "{value}")
    }
}

fn write_hex_raw(out: &mut impl Write, bytes: &[u8]) -> std::io::Result<()> {
    for byte in bytes {
        write!(out, "{byte:02x}")?;
    }
    Ok(())
}

fn write_csv_string(out: &mut impl Write, text: &str) -> std::io::Result<()> {
    if text.contains([',', '"', '\n', '\r']) {
        out.write_all(b"\"")?;
        let bytes = text.as_bytes();
        let mut last = 0;
        for (i, &b) in bytes.iter().enumerate() {
            if b == b'"' {
                out.write_all(&bytes[last..=i])?;
                out.write_all(b"\"")?;
                last = i + 1;
            }
        }
        out.write_all(&bytes[last..])?;
        out.write_all(b"\"")
    } else {
        out.write_all(text.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::{check_only, edit_distance, glob_matches, suggest, wanted};
    use xtce_model::XtceDb;

    /// Three names, two of them sharing a prefix, so a glob has something to select between.
    const DEFINITION: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<xtce:SpaceSystem name="TestSystem" xmlns:xtce="http://www.omg.org/spec/XTCE/20180204">
  <xtce:TelemetryMetaData>
    <xtce:ParameterTypeSet>
      <xtce:IntegerParameterType name="UINT32" signed="false">
        <xtce:IntegerDataEncoding sizeInBits="32" encoding="unsigned"/>
      </xtce:IntegerParameterType>
    </xtce:ParameterTypeSet>
    <xtce:ParameterSet>
      <xtce:Parameter name="ADGPSPOSX" parameterTypeRef="UINT32"/>
      <xtce:Parameter name="ADGPSPOSY" parameterTypeRef="UINT32"/>
      <xtce:Parameter name="USEC" parameterTypeRef="UINT32"/>
    </xtce:ParameterSet>
    <xtce:ContainerSet>
      <xtce:SequenceContainer name="PKT">
        <xtce:EntryList>
          <xtce:ParameterRefEntry parameterRef="ADGPSPOSX"/>
        </xtce:EntryList>
      </xtce:SequenceContainer>
    </xtce:ContainerSet>
  </xtce:TelemetryMetaData>
</xtce:SpaceSystem>
"#;

    fn db() -> XtceDb {
        XtceDb::from_xml(DEFINITION).expect("the test definition parses")
    }

    fn only(patterns: &[&str]) -> Vec<String> {
        patterns
            .iter()
            .map(|pattern| (*pattern).to_owned())
            .collect()
    }

    #[test]
    fn a_pattern_without_a_star_is_an_equality_test() {
        assert!(glob_matches("USEC", "USEC"));
        assert!(!glob_matches("USE", "USEC"));
        assert!(!glob_matches("USECS", "USEC"));
        // XTCE names are case-sensitive, and so is the match.
        assert!(!glob_matches("usec", "USEC"));
    }

    #[test]
    fn a_star_stands_for_any_run_of_characters() {
        assert!(glob_matches("ADGPS*", "ADGPSPOSX"));
        assert!(glob_matches("*POSX", "ADGPSPOSX"));
        assert!(glob_matches("AD*POS*", "ADGPSPOSX"));
        assert!(glob_matches("AD*X", "ADGPSPOSX"));
        assert!(glob_matches("*", "ADGPSPOSX"));
        assert!(!glob_matches("ADGPS*", "USEC"));
        assert!(!glob_matches("*POSZ", "ADGPSPOSX"));
    }

    #[test]
    fn a_star_may_stand_for_nothing() {
        assert!(glob_matches("USEC*", "USEC"));
        assert!(glob_matches("*USEC", "USEC"));
        assert!(glob_matches("US*EC", "USEC"));
    }

    #[test]
    fn two_segments_cannot_claim_the_same_characters() {
        // "B" would be matched twice over if the two ends were allowed to overlap.
        assert!(!glob_matches("AB*BC", "ABC"));
        assert!(glob_matches("AB*BC", "ABBC"));
        assert!(!glob_matches("A*A", "A"));
        assert!(glob_matches("A*A", "AA"));

        // The same, for the segments between the stars: "GPSPOSX" holds two S's, not three.
        assert!(glob_matches("AD*S*S*X", "ADGPSPOSX"));
        assert!(!glob_matches("AD*S*S*S*X", "ADGPSPOSX"));
    }

    #[test]
    fn a_segment_between_stars_has_to_be_there() {
        assert!(glob_matches("AD*POS*X", "ADGPSPOSX"));
        assert!(!glob_matches("AD*ZZZ*X", "ADGPSPOSX"));
        // In order, too: POS comes after GPS, not before it.
        assert!(!glob_matches("AD*POS*GPS*X", "ADGPSPOSX"));
    }

    #[test]
    fn no_param_at_all_selects_everything() {
        assert!(wanted(&[], "USEC"));
        assert!(wanted(&[], "ADGPSPOSX"));
    }

    #[test]
    fn param_selects_only_what_it_names() {
        let selection = only(&["USEC"]);
        assert!(wanted(&selection, "USEC"));
        assert!(!wanted(&selection, "ADGPSPOSX"));

        let selection = only(&["USEC", "ADGPSPOSY"]);
        assert!(wanted(&selection, "USEC"));
        assert!(wanted(&selection, "ADGPSPOSY"));
        assert!(!wanted(&selection, "ADGPSPOSX"));
    }

    #[test]
    fn param_selects_by_glob() {
        let selection = only(&["ADGPS*"]);
        assert!(wanted(&selection, "ADGPSPOSX"));
        assert!(wanted(&selection, "ADGPSPOSY"));
        assert!(!wanted(&selection, "USEC"));
    }

    #[test]
    fn a_name_the_definition_describes_is_accepted() {
        assert!(check_only(&db(), &only(&["USEC"])).is_ok());
        assert!(check_only(&db(), &only(&["USEC", "ADGPSPOSX"])).is_ok());
        assert!(check_only(&db(), &only(&["ADGPS*"])).is_ok());
        assert!(check_only(&db(), &[]).is_ok());
    }

    #[test]
    fn a_name_the_definition_does_not_describe_is_rejected() {
        let error = check_only(&db(), &only(&["ADGPSPOZX"]))
            .expect_err("a mistyped name has to be an error, not an empty report");
        assert!(error.contains("ADGPSPOZX"), "{error}");
        // The whole point of failing is to say what was probably meant.
        assert!(error.contains("ADGPSPOSX"), "{error}");
    }

    #[test]
    fn a_glob_matching_nothing_is_rejected_too() {
        let error = check_only(&db(), &only(&["ADGPZ*"]))
            .expect_err("a glob that selects nothing is as useless as a mistyped name");
        assert!(error.contains("ADGPZ*"), "{error}");
    }

    #[test]
    fn every_unmatched_param_is_reported_at_once() {
        let error = check_only(&db(), &only(&["USEC", "NOPE", "ALSO_NOPE"]))
            .expect_err("two of the three match nothing");
        assert!(error.contains("NOPE"), "{error}");
        assert!(error.contains("ALSO_NOPE"), "{error}");
        assert!(error.contains("2 of 3"), "{error}");
    }

    #[test]
    fn wrong_case_is_suggested_before_anything_else() {
        let names = ["ADGPSPOSX", "ADGPSPOSY", "USEC"];
        assert_eq!(suggest("usec", &names), Some("USEC"));
        assert_eq!(suggest("Usec", &names), Some("USEC"));
    }

    #[test]
    fn a_near_miss_is_suggested_and_a_far_one_is_not() {
        let names = ["ADGPSPOSX", "ADGPSPOSY", "USEC"];
        assert_eq!(suggest("ADGPSPOZX", &names), Some("ADGPSPOSX"));
        assert_eq!(suggest("UESC", &names), Some("USEC"));
        assert_eq!(suggest("TOTALLY_UNRELATED", &names), None);
        // A glob is not a misspelling of any one name, so it gets no suggestion.
        assert_eq!(suggest("ADGPZ*", &names), None);
    }

    #[test]
    fn edit_distance_counts_single_character_changes() {
        assert_eq!(edit_distance("", ""), 0);
        assert_eq!(edit_distance("USEC", "USEC"), 0);
        assert_eq!(edit_distance("USEC", ""), 4);
        assert_eq!(edit_distance("", "USEC"), 4);
        // One substitution, one deletion, one insertion.
        assert_eq!(edit_distance("USEC", "USEK"), 1);
        assert_eq!(edit_distance("USEC", "USC"), 1);
        assert_eq!(edit_distance("USEC", "USECX"), 1);
        assert_eq!(edit_distance("USEC", "SUEC"), 1);
    }

    #[test]
    fn a_transposition_is_one_edit_not_two() {
        // The distinction that lets a swapped pair still be suggested on a short name.
        assert_eq!(edit_distance("USEC", "UESC"), 1);
        assert_eq!(edit_distance("ADGPSPOSX", "ADGPSPSOX"), 1);
        // Two characters apart is still two edits: only *adjacent* swaps are one.
        assert_eq!(edit_distance("ABCD", "CBAD"), 2);
    }

    #[test]
    fn csv_string_escapes_only_when_needed() {
        let mut out = Vec::new();
        super::write_csv_string(&mut out, "plain_identifier").unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "plain_identifier");

        let mut out = Vec::new();
        super::write_csv_string(&mut out, "comma, separated").unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "\"comma, separated\"");

        let mut out = Vec::new();
        super::write_csv_string(&mut out, "contains \"quotes\" inside").unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "\"contains \"\"quotes\"\" inside\""
        );

        let mut out = Vec::new();
        super::write_csv_string(&mut out, "line1\nline2").unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "\"line1\nline2\"");
    }

    #[test]
    fn csv_float_formats_special_values() {
        let mut out = Vec::new();
        super::write_csv_float(&mut out, 42.5).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "42.5");

        let mut out = Vec::new();
        super::write_csv_float(&mut out, f64::NAN).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "NaN");

        let mut out = Vec::new();
        super::write_csv_float(&mut out, f64::INFINITY).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "Infinity");

        let mut out = Vec::new();
        super::write_csv_float(&mut out, f64::NEG_INFINITY).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "-Infinity");
    }

    #[test]
    fn csv_formatting_writes_headers_and_rows() {
        let db = db();
        let decoder = xtce_decode::Decoder::new(&db).expect("decoder creates");
        let data = [0x00, 0x00, 0x00, 0x2A];
        let mut packet = decoder.new_packet(&data);
        decoder.decode_into(&mut packet, &data).expect("decodes");

        let mut out = Vec::new();
        let options = super::Options {
            definition: std::path::Path::new("dummy.xml"),
            packets: std::path::Path::new("dummy.bin"),
            root: None,
            skip_header_bytes: 0,
            limit: None,
            only: &[],
            format: super::Format::Csv,
            out: None,
            show_raw: false,
            no_summary: false,
            tm_frame_len: None,
            tm_fecf: false,
            tm_vcid: None,
            aos_frame_len: None,
            aos_insert_zone: 0,
            aos_ocf: false,
            aos_fecf: false,
            aos_vcid: None,
            uslp: false,
            uslp_insert_zone: 0,
            uslp_fecf: false,
            uslp_vcid: None,
            uslp_map_id: None,
        };

        super::write_csv(&mut out, 0, &packet, &options).expect("writes csv");
        let text = String::from_utf8(out).expect("utf8");
        assert_eq!(text, "0,PKT,ADGPSPOSX,42\n");

        let mut out = Vec::new();
        let options_raw = super::Options {
            show_raw: true,
            ..options
        };
        super::write_csv(&mut out, 0, &packet, &options_raw).expect("writes csv raw");
        let text_raw = String::from_utf8(out).expect("utf8");
        assert_eq!(text_raw, "0,PKT,ADGPSPOSX,42,42\n");
    }

    #[test]
    fn print_summary_writes_formatted_counts() {
        let mut out = Vec::new();
        let summary = super::Summary {
            total: 10,
            decoded: 8,
            unrecognised: 1,
            failed: 1,
            trailing: 2,
            load_elapsed: std::time::Duration::from_millis(5),
            decode_elapsed: std::time::Duration::from_millis(15),
        };
        super::print_summary(&mut out, &summary).expect("prints summary");
        let text = String::from_utf8(out).expect("utf8");
        assert!(text.contains("10 packet(s): 8 decoded, 1 not described, 1 failed"));
        assert!(text.contains("2 packet(s) had bits no entry claimed"));
    }

    #[test]
    fn run_rejects_stdin_conflict_for_definition_and_packets() {
        let options = super::Options {
            definition: std::path::Path::new("-"),
            packets: std::path::Path::new("-"),
            root: None,
            skip_header_bytes: 0,
            limit: None,
            only: &[],
            format: super::Format::Quiet,
            out: None,
            show_raw: false,
            no_summary: true,
            tm_frame_len: None,
            tm_fecf: false,
            tm_vcid: None,
            aos_frame_len: None,
            aos_insert_zone: 0,
            aos_ocf: false,
            aos_fecf: false,
            aos_vcid: None,
            uslp: false,
            uslp_insert_zone: 0,
            uslp_fecf: false,
            uslp_vcid: None,
            uslp_map_id: None,
        };
        let result = super::run(&options);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(
            err.to_string(),
            "cannot read both definition and packets from standard input"
        );
    }

    #[test]
    fn parquet_format_requires_file_output_path() {
        let missing_out = super::Options {
            definition: std::path::Path::new("dummy.xml"),
            packets: std::path::Path::new("dummy.bin"),
            root: None,
            skip_header_bytes: 0,
            limit: None,
            only: &[],
            format: super::Format::Parquet,
            out: None,
            show_raw: false,
            no_summary: true,
            tm_frame_len: None,
            tm_fecf: false,
            tm_vcid: None,
            aos_frame_len: None,
            aos_insert_zone: 0,
            aos_ocf: false,
            aos_fecf: false,
            aos_vcid: None,
            uslp: false,
            uslp_insert_zone: 0,
            uslp_fecf: false,
            uslp_vcid: None,
            uslp_map_id: None,
        };
        let err = super::run(&missing_out).expect_err("parquet without --out must fail");
        assert!(err.to_string().contains("--out"), "{err}");

        let stdout_out = super::Options {
            out: Some(std::path::Path::new("-")),
            ..missing_out
        };
        let err = super::run(&stdout_out).expect_err("parquet with --out - must fail");
        assert!(err.to_string().contains("--out"), "{err}");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn decodes_space_packet_fragmented_across_two_tm_transfer_frames() {
        const TM_XTCE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<xtce:SpaceSystem name="TmMission" xmlns:xtce="http://www.omg.org/spec/XTCE/20180204">
  <xtce:TelemetryMetaData>
    <xtce:ParameterTypeSet>
      <xtce:IntegerParameterType name="U16" signed="false">
        <xtce:IntegerDataEncoding sizeInBits="16" encoding="unsigned"/>
      </xtce:IntegerParameterType>
      <xtce:IntegerParameterType name="U32" signed="false">
        <xtce:IntegerDataEncoding sizeInBits="32" encoding="unsigned"/>
      </xtce:IntegerParameterType>
    </xtce:ParameterTypeSet>
    <xtce:ParameterSet>
      <xtce:Parameter name="CCSDS_ID" parameterTypeRef="U16"/>
      <xtce:Parameter name="CCSDS_SEQ" parameterTypeRef="U16"/>
      <xtce:Parameter name="CCSDS_LEN" parameterTypeRef="U16"/>
      <xtce:Parameter name="TEMP_RAW" parameterTypeRef="U32"/>
      <xtce:Parameter name="VOLT_RAW" parameterTypeRef="U32"/>
    </xtce:ParameterSet>
    <xtce:ContainerSet>
      <xtce:SequenceContainer name="CCSDSPacket">
        <xtce:EntryList>
          <xtce:ParameterRefEntry parameterRef="CCSDS_ID"/>
          <xtce:ParameterRefEntry parameterRef="CCSDS_SEQ"/>
          <xtce:ParameterRefEntry parameterRef="CCSDS_LEN"/>
          <xtce:ParameterRefEntry parameterRef="TEMP_RAW"/>
          <xtce:ParameterRefEntry parameterRef="VOLT_RAW"/>
        </xtce:EntryList>
      </xtce:SequenceContainer>
    </xtce:ContainerSet>
  </xtce:TelemetryMetaData>
</xtce:SpaceSystem>
"#;

        let db = XtceDb::from_xml(TM_XTCE).expect("valid XTCE definition");
        let decoder = xtce_decode::Decoder::new(&db).expect("decoder builds");

        // Build one 14-byte CCSDS Space Packet: 6-byte header + two 32-bit telemetry values.
        let mut space_pkt = Vec::with_capacity(14);
        space_pkt.extend_from_slice(&0x002Au16.to_be_bytes()); // APID 42
        space_pkt.extend_from_slice(&0xC001u16.to_be_bytes()); // seq flags 3, seq count 1
        space_pkt.extend_from_slice(&7u16.to_be_bytes()); // data field length - 1 = 7 (8 bytes)
        space_pkt.extend_from_slice(&0x0000_1234u32.to_be_bytes()); // TEMP_RAW = 4660
        space_pkt.extend_from_slice(&0x0000_5678u32.to_be_bytes()); // VOLT_RAW = 22136
        assert_eq!(space_pkt.len(), 14);

        // Helper to assemble a 16-byte TM Transfer Frame with 8-byte data field and 2-byte FECF.
        let build_tm_frame = |vcid: u8, vc_fc: u8, fhp: u16, data_field: &[u8]| -> Vec<u8> {
            assert_eq!(data_field.len(), 8);
            let mut frame = Vec::with_capacity(16);
            let word0 = (0x015u16 << 4) | (u16::from(vcid & 0x07) << 1);
            frame.extend_from_slice(&word0.to_be_bytes());
            frame.push(vc_fc);
            frame.push(vc_fc);
            frame.push(0x18 | ((fhp >> 8) as u8 & 0x07));
            frame.push((fhp & 0xFF) as u8);
            frame.extend_from_slice(data_field);
            let crc = xtce_decode::tm_frame::crc16_ccitt(&frame);
            frame.extend_from_slice(&crc.to_be_bytes());
            frame
        };

        // Frame 1 (VC 2): first 8 bytes of the Space Packet (FHP = 0).
        let frame1 = build_tm_frame(2, 0, 0, &space_pkt[0..8]);
        // Distractor frame on VC 1 (should be ignored by --tm-vcid 2).
        let other_vc_frame = build_tm_frame(1, 0, 0, &[0xFF; 8]);
        // Interleaved OID idle frame on VC 2, followed by Frame 2 (VC 2) carrying the
        // remaining 6 bytes of the Space Packet plus 2 trailing bytes starting an idle packet at FHP = 6.
        let mut df2 = Vec::with_capacity(8);
        df2.extend_from_slice(&space_pkt[8..14]);
        df2.extend_from_slice(&[0x07, 0xFF]);
        let oid_frame = build_tm_frame(2, 1, xtce_decode::tm_frame::FHP_ONLY_IDLE_DATA, &[0xAA; 8]);
        let frame2 = build_tm_frame(2, 2, 6, &df2);

        let mut stream = Vec::new();
        stream.extend_from_slice(&frame1);
        stream.extend_from_slice(&other_vc_frame);
        stream.extend_from_slice(&oid_frame);
        stream.extend_from_slice(&frame2);

        let options = super::Options {
            definition: std::path::Path::new("dummy.xml"),
            packets: std::path::Path::new("dummy.bin"),
            root: None,
            skip_header_bytes: 0,
            limit: None,
            only: &[],
            format: super::Format::Jsonl,
            out: None,
            show_raw: false,
            no_summary: true,
            tm_frame_len: Some(16),
            tm_fecf: true,
            tm_vcid: Some(2),
            aos_frame_len: None,
            aos_insert_zone: 0,
            aos_ocf: false,
            aos_fecf: false,
            aos_vcid: None,
            uslp: false,
            uslp_insert_zone: 0,
            uslp_fecf: false,
            uslp_vcid: None,
            uslp_map_id: None,
        };

        let mut out = Vec::new();
        let counters =
            super::decode_stream(&decoder, std::io::Cursor::new(stream), &mut out, &options)
                .expect("TM frame stream decodes end-to-end");

        assert_eq!(counters.total, 1);
        assert_eq!(counters.decoded, 1);
        assert_eq!(counters.failed, 0);
        assert_eq!(counters.unrecognised, 0);

        let jsonl = String::from_utf8(out).expect("utf8 jsonl");
        assert_eq!(
            jsonl,
            "{\"packet\":0,\"values\":{\"CCSDS_ID\":42,\"CCSDS_SEQ\":49153,\"CCSDS_LEN\":7,\"TEMP_RAW\":4660,\"VOLT_RAW\":22136}}\n"
        );
    }

    #[test]
    fn validates_tm_frame_cli_options() {
        let base = super::Options {
            definition: std::path::Path::new("dummy.xml"),
            packets: std::path::Path::new("dummy.bin"),
            root: None,
            skip_header_bytes: 0,
            limit: None,
            only: &[],
            format: super::Format::Quiet,
            out: None,
            show_raw: false,
            no_summary: true,
            tm_frame_len: None,
            tm_fecf: true,
            tm_vcid: None,
            aos_frame_len: None,
            aos_insert_zone: 0,
            aos_ocf: false,
            aos_fecf: false,
            aos_vcid: None,
            uslp: false,
            uslp_insert_zone: 0,
            uslp_fecf: false,
            uslp_vcid: None,
            uslp_map_id: None,
        };
        assert!(super::validate_tm_options(&base).is_err());

        let too_short = super::Options {
            tm_frame_len: Some(7),
            tm_fecf: true,
            ..base
        };
        assert!(super::validate_tm_options(&too_short).is_err());

        let bad_vcid = super::Options {
            tm_frame_len: Some(16),
            tm_fecf: false,
            tm_vcid: Some(8),
            ..base
        };
        assert!(super::validate_tm_options(&bad_vcid).is_err());
    }

    #[test]
    fn validates_aos_frame_cli_options() {
        let base = super::Options {
            definition: std::path::Path::new("dummy.xml"),
            packets: std::path::Path::new("dummy.bin"),
            root: None,
            skip_header_bytes: 0,
            limit: None,
            only: &[],
            format: super::Format::Quiet,
            out: None,
            show_raw: false,
            no_summary: true,
            tm_frame_len: None,
            tm_fecf: false,
            tm_vcid: None,
            aos_frame_len: None,
            aos_insert_zone: 0,
            aos_ocf: false,
            aos_fecf: false,
            aos_vcid: None,
            uslp: false,
            uslp_insert_zone: 0,
            uslp_fecf: false,
            uslp_vcid: None,
            uslp_map_id: None,
        };

        // AOS modifier flags without --aos-frame-len.
        let orphan_ocf = super::Options {
            aos_ocf: true,
            ..base
        };
        assert!(super::validate_frame_options(&orphan_ocf).is_err());

        // Reject simultaneous TM and AOS frame flags.
        let conflict = super::Options {
            tm_frame_len: Some(32),
            aos_frame_len: Some(32),
            ..base
        };
        let err = super::validate_frame_options(&conflict)
            .expect_err("cannot specify both TM and AOS frame length");
        assert!(err.to_string().contains("--tm-frame-len"));
        assert!(err.to_string().contains("--aos-frame-len"));

        // Too short for primary header (6) + insert zone (4) + M_PDU header (2) + OCF (4) + FECF (2) = 18.
        let too_short = super::Options {
            aos_frame_len: Some(17),
            aos_insert_zone: 4,
            aos_ocf: true,
            aos_fecf: true,
            ..base
        };
        assert!(super::validate_frame_options(&too_short).is_err());

        // VCID > 63 rejected.
        let bad_vcid = super::Options {
            aos_frame_len: Some(32),
            aos_vcid: Some(64),
            ..base
        };
        assert!(super::validate_frame_options(&bad_vcid).is_err());

        // Valid AOS config passes.
        let valid = super::Options {
            aos_frame_len: Some(32),
            aos_insert_zone: 4,
            aos_ocf: true,
            aos_fecf: true,
            aos_vcid: Some(63),
            ..base
        };
        assert!(super::validate_frame_options(&valid).is_ok());
    }

    /// Builds a 24-byte AOS Transfer Frame (6 primary + 2 insert + 2 M_PDU + 8 zone + 4 OCF + 2 FECF).
    fn build_test_aos_frame(vcid: u8, vc_fc: u32, fhp: u16, packet_zone: &[u8]) -> Vec<u8> {
        assert_eq!(packet_zone.len(), 8);
        let mut frame = Vec::with_capacity(24);
        let word0 = (1u16 << 14) | (0x42u16 << 6) | u16::from(vcid & 0x3F);
        frame.extend_from_slice(&word0.to_be_bytes());
        frame.extend_from_slice(&vc_fc.to_be_bytes()[1..4]);
        frame.push(0x00);
        frame.extend_from_slice(&[0xAA, 0xBB]);
        frame.extend_from_slice(&(fhp & 0x07FF).to_be_bytes());
        frame.extend_from_slice(packet_zone);
        frame.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]);
        let crc = xtce_decode::tm_frame::crc16_ccitt(&frame);
        frame.extend_from_slice(&crc.to_be_bytes());
        assert_eq!(frame.len(), 24);
        frame
    }

    #[test]
    fn decodes_space_packet_fragmented_across_two_aos_transfer_frames() {
        const AOS_XTCE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<xtce:SpaceSystem name="AosMission" xmlns:xtce="http://www.omg.org/spec/XTCE/20180204">
  <xtce:TelemetryMetaData>
    <xtce:ParameterTypeSet>
      <xtce:IntegerParameterType name="U16" signed="false">
        <xtce:IntegerDataEncoding sizeInBits="16" encoding="unsigned"/>
      </xtce:IntegerParameterType>
      <xtce:IntegerParameterType name="U32" signed="false">
        <xtce:IntegerDataEncoding sizeInBits="32" encoding="unsigned"/>
      </xtce:IntegerParameterType>
    </xtce:ParameterTypeSet>
    <xtce:ParameterSet>
      <xtce:Parameter name="CCSDS_ID" parameterTypeRef="U16"/>
      <xtce:Parameter name="CCSDS_SEQ" parameterTypeRef="U16"/>
      <xtce:Parameter name="CCSDS_LEN" parameterTypeRef="U16"/>
      <xtce:Parameter name="TEMP_RAW" parameterTypeRef="U32"/>
      <xtce:Parameter name="VOLT_RAW" parameterTypeRef="U32"/>
    </xtce:ParameterSet>
    <xtce:ContainerSet>
      <xtce:SequenceContainer name="CCSDSPacket">
        <xtce:EntryList>
          <xtce:ParameterRefEntry parameterRef="CCSDS_ID"/>
          <xtce:ParameterRefEntry parameterRef="CCSDS_SEQ"/>
          <xtce:ParameterRefEntry parameterRef="CCSDS_LEN"/>
          <xtce:ParameterRefEntry parameterRef="TEMP_RAW"/>
          <xtce:ParameterRefEntry parameterRef="VOLT_RAW"/>
        </xtce:EntryList>
      </xtce:SequenceContainer>
    </xtce:ContainerSet>
  </xtce:TelemetryMetaData>
</xtce:SpaceSystem>
"#;

        let db = XtceDb::from_xml(AOS_XTCE).expect("valid XTCE definition");
        let decoder = xtce_decode::Decoder::new(&db).expect("decoder builds");

        // Build one 14-byte CCSDS Space Packet: 6-byte header + two 32-bit telemetry values.
        let mut space_pkt = Vec::with_capacity(14);
        space_pkt.extend_from_slice(&0x002Au16.to_be_bytes());
        space_pkt.extend_from_slice(&0xC001u16.to_be_bytes());
        space_pkt.extend_from_slice(&7u16.to_be_bytes());
        space_pkt.extend_from_slice(&0x0000_1234u32.to_be_bytes());
        space_pkt.extend_from_slice(&0x0000_5678u32.to_be_bytes());
        assert_eq!(space_pkt.len(), 14);

        let frame1 = build_test_aos_frame(42, 0, 0, &space_pkt[0..8]);
        let other_vc = build_test_aos_frame(11, 0, 0, &[0xFF; 8]);
        let oid_frame =
            build_test_aos_frame(42, 1, xtce_decode::tm_frame::FHP_ONLY_IDLE_DATA, &[0xEE; 8]);
        let mut pz2 = Vec::with_capacity(8);
        pz2.extend_from_slice(&space_pkt[8..14]);
        pz2.extend_from_slice(&[0x07, 0xFF]);
        let frame2 = build_test_aos_frame(42, 2, 6, &pz2);

        let mut stream = Vec::new();
        stream.extend_from_slice(&frame1);
        stream.extend_from_slice(&other_vc);
        stream.extend_from_slice(&oid_frame);
        stream.extend_from_slice(&frame2);

        let options = super::Options {
            definition: std::path::Path::new("dummy.xml"),
            packets: std::path::Path::new("dummy.bin"),
            root: None,
            skip_header_bytes: 0,
            limit: None,
            only: &[],
            format: super::Format::Jsonl,
            out: None,
            show_raw: false,
            no_summary: true,
            tm_frame_len: None,
            tm_fecf: false,
            tm_vcid: None,
            aos_frame_len: Some(24),
            aos_insert_zone: 2,
            aos_ocf: true,
            aos_fecf: true,
            aos_vcid: Some(42),
            uslp: false,
            uslp_insert_zone: 0,
            uslp_fecf: false,
            uslp_vcid: None,
            uslp_map_id: None,
        };

        let mut out = Vec::new();
        let counters =
            super::decode_stream(&decoder, std::io::Cursor::new(stream), &mut out, &options)
                .expect("AOS frame stream decodes end-to-end");

        assert_eq!(counters.total, 1);
        assert_eq!(counters.decoded, 1);
        assert_eq!(counters.failed, 0);
        assert_eq!(counters.unrecognised, 0);

        let jsonl = String::from_utf8(out).expect("utf8 jsonl");
        assert_eq!(
            jsonl,
            "{\"packet\":0,\"values\":{\"CCSDS_ID\":42,\"CCSDS_SEQ\":49153,\"CCSDS_LEN\":7,\"TEMP_RAW\":4660,\"VOLT_RAW\":22136}}\n"
        );
    }

    #[test]
    fn validates_uslp_frame_cli_options() {
        let base = super::Options {
            definition: std::path::Path::new("dummy.xml"),
            packets: std::path::Path::new("dummy.bin"),
            root: None,
            skip_header_bytes: 0,
            limit: None,
            only: &[],
            format: super::Format::Quiet,
            out: None,
            show_raw: false,
            no_summary: true,
            tm_frame_len: None,
            tm_fecf: false,
            tm_vcid: None,
            aos_frame_len: None,
            aos_insert_zone: 0,
            aos_ocf: false,
            aos_fecf: false,
            aos_vcid: None,
            uslp: false,
            uslp_insert_zone: 0,
            uslp_fecf: false,
            uslp_vcid: None,
            uslp_map_id: None,
        };

        let orphan_fecf = super::Options {
            uslp_fecf: true,
            ..base
        };
        assert!(super::validate_frame_options(&orphan_fecf).is_err());

        let conflict_tm = super::Options {
            tm_frame_len: Some(32),
            uslp: true,
            ..base
        };
        assert!(super::validate_frame_options(&conflict_tm).is_err());

        let conflict_aos = super::Options {
            aos_frame_len: Some(32),
            uslp: true,
            ..base
        };
        assert!(super::validate_frame_options(&conflict_aos).is_err());

        let bad_vcid = super::Options {
            uslp: true,
            uslp_vcid: Some(64),
            ..base
        };
        assert!(super::validate_frame_options(&bad_vcid).is_err());

        let bad_map = super::Options {
            uslp: true,
            uslp_map_id: Some(16),
            ..base
        };
        assert!(super::validate_frame_options(&bad_map).is_err());

        let valid = super::Options {
            uslp: true,
            uslp_insert_zone: 2,
            uslp_fecf: true,
            uslp_vcid: Some(63),
            uslp_map_id: Some(15),
            ..base
        };
        assert!(super::validate_frame_options(&valid).is_ok());
    }

    fn build_test_uslp_frame(
        vcid: u8,
        map_id: u8,
        vcf_count: u16,
        fhp: u16,
        tfdz: &[u8],
    ) -> Vec<u8> {
        let mut frame = Vec::new();
        let word0 = (u32::from(xtce_decode::uslp_frame::USLP_VERSION) << 28)
            | (0x0123u32 << 12)
            | (u32::from(vcid & 0x3F) << 5)
            | (u32::from(map_id & 0x0F) << 1);
        frame.extend_from_slice(&word0.to_be_bytes());
        frame.extend_from_slice(&[0, 0]);
        // OCF present (bit 3) + 2-byte VCF count.
        frame.push(0x08 | 0x02);
        frame.extend_from_slice(&vcf_count.to_be_bytes());
        // 2-byte Insert Zone.
        frame.extend_from_slice(&[0xAA, 0xBB]);
        // TFDF header: construction rule 0b000, protocol id 0, 16-bit FHP.
        frame.push(0x00);
        frame.extend_from_slice(&fhp.to_be_bytes());
        frame.extend_from_slice(tfdz);
        // 4-byte OCF.
        frame.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]);

        let total_len = frame.len() + xtce_decode::uslp_frame::USLP_FECF_LEN;
        let [len_hi, len_lo] = u16::try_from(total_len - 1)
            .expect("test frame fits in u16")
            .to_be_bytes();
        frame[4] = len_hi;
        frame[5] = len_lo;

        let crc = xtce_decode::tm_frame::crc16_ccitt(&frame);
        frame.extend_from_slice(&crc.to_be_bytes());
        frame
    }

    #[test]
    fn decodes_space_packet_fragmented_across_two_uslp_transfer_frames() {
        const USLP_XTCE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<xtce:SpaceSystem name="UslpMission" xmlns:xtce="http://www.omg.org/spec/XTCE/20180204">
  <xtce:TelemetryMetaData>
    <xtce:ParameterTypeSet>
      <xtce:IntegerParameterType name="U16" signed="false">
        <xtce:IntegerDataEncoding sizeInBits="16" encoding="unsigned"/>
      </xtce:IntegerParameterType>
      <xtce:IntegerParameterType name="U32" signed="false">
        <xtce:IntegerDataEncoding sizeInBits="32" encoding="unsigned"/>
      </xtce:IntegerParameterType>
    </xtce:ParameterTypeSet>
    <xtce:ParameterSet>
      <xtce:Parameter name="CCSDS_ID" parameterTypeRef="U16"/>
      <xtce:Parameter name="CCSDS_SEQ" parameterTypeRef="U16"/>
      <xtce:Parameter name="CCSDS_LEN" parameterTypeRef="U16"/>
      <xtce:Parameter name="TEMP_RAW" parameterTypeRef="U32"/>
      <xtce:Parameter name="VOLT_RAW" parameterTypeRef="U32"/>
    </xtce:ParameterSet>
    <xtce:ContainerSet>
      <xtce:SequenceContainer name="CCSDSPacket">
        <xtce:EntryList>
          <xtce:ParameterRefEntry parameterRef="CCSDS_ID"/>
          <xtce:ParameterRefEntry parameterRef="CCSDS_SEQ"/>
          <xtce:ParameterRefEntry parameterRef="CCSDS_LEN"/>
          <xtce:ParameterRefEntry parameterRef="TEMP_RAW"/>
          <xtce:ParameterRefEntry parameterRef="VOLT_RAW"/>
        </xtce:EntryList>
      </xtce:SequenceContainer>
    </xtce:ContainerSet>
  </xtce:TelemetryMetaData>
</xtce:SpaceSystem>
"#;

        let db = XtceDb::from_xml(USLP_XTCE).expect("valid XTCE definition");
        let decoder = xtce_decode::Decoder::new(&db).expect("decoder builds");

        let mut space_pkt = Vec::with_capacity(14);
        space_pkt.extend_from_slice(&0x002Au16.to_be_bytes());
        space_pkt.extend_from_slice(&0xC001u16.to_be_bytes());
        space_pkt.extend_from_slice(&7u16.to_be_bytes());
        space_pkt.extend_from_slice(&0x0000_1234u32.to_be_bytes());
        space_pkt.extend_from_slice(&0x0000_5678u32.to_be_bytes());

        let frame1 = build_test_uslp_frame(42, 7, 1, 0, &space_pkt[0..8]);
        let wrong_vc = build_test_uslp_frame(11, 7, 0, 0, &[0xFF; 6]);
        let wrong_map = build_test_uslp_frame(42, 8, 0, 0, &[0xEE; 6]);
        let idle =
            build_test_uslp_frame(42, 7, 2, xtce_decode::uslp_frame::USLP_FHP_IDLE, &[0xDD; 5]);
        let frame2 = build_test_uslp_frame(
            42,
            7,
            3,
            xtce_decode::uslp_frame::USLP_FHP_NO_HEADER,
            &space_pkt[8..14],
        );

        let mut stream = Vec::new();
        stream.extend_from_slice(&frame1);
        stream.extend_from_slice(&wrong_vc);
        stream.extend_from_slice(&wrong_map);
        stream.extend_from_slice(&idle);
        stream.extend_from_slice(&frame2);

        let options = super::Options {
            definition: std::path::Path::new("dummy.xml"),
            packets: std::path::Path::new("dummy.bin"),
            root: None,
            skip_header_bytes: 0,
            limit: None,
            only: &[],
            format: super::Format::Jsonl,
            out: None,
            show_raw: false,
            no_summary: true,
            tm_frame_len: None,
            tm_fecf: false,
            tm_vcid: None,
            aos_frame_len: None,
            aos_insert_zone: 0,
            aos_ocf: false,
            aos_fecf: false,
            aos_vcid: None,
            uslp: true,
            uslp_insert_zone: 2,
            uslp_fecf: true,
            uslp_vcid: Some(42),
            uslp_map_id: Some(7),
        };

        let mut out = Vec::new();
        let counters =
            super::decode_stream(&decoder, std::io::Cursor::new(stream), &mut out, &options)
                .expect("USLP frame stream decodes end-to-end");

        assert_eq!(counters.total, 1);
        assert_eq!(counters.decoded, 1);
        assert_eq!(counters.failed, 0);
        assert_eq!(counters.unrecognised, 0);

        let jsonl = String::from_utf8(out).expect("utf8 jsonl");
        assert_eq!(
            jsonl,
            "{\"packet\":0,\"values\":{\"CCSDS_ID\":42,\"CCSDS_SEQ\":49153,\"CCSDS_LEN\":7,\"TEMP_RAW\":4660,\"VOLT_RAW\":22136}}\n"
        );
    }
}
