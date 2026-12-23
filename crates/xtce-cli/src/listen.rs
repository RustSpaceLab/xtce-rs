//! `xtce listen` — live UDP CCSDS telemetry bridge to JSONL stdout and RFC 6455 WebSocket.
//!
//! Receives CCSDS Space Packet datagrams over UDP, frames them with [`PacketIter`], decodes
//! each packet with [`Decoder::decode_into`], verifies ECSS PUS-C CRC-16-CCITT, formats
//! compact JSONL (including ISO-8601 UTC strings for `AbsoluteTime` parameters), and
//! broadcasts RFC 6455 text frames to all connected WebSocket clients.

use std::fmt::Write as _;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use xtce_decode::{DecodedPacket, Decoder, EngValue, PacketIter};
use xtce_model::{TypeKind, XtceDb};

/// RFC 6455 §1.3 WebSocket handshake GUID.
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Maximum UDP datagram payload size (IPv4/IPv6 standard UDP limit).
const MAX_UDP_DATAGRAM_BYTES: usize = 65_536;

/// Maximum bytes read from a client's HTTP WebSocket upgrade request.
const MAX_WS_HANDSHAKE_BYTES: usize = 4_096;

/// Configuration for `xtce listen`.
pub struct Options<'a> {
    pub definition: &'a Path,
    pub udp: &'a str,
    pub ws: Option<&'a str>,
    pub root: Option<&'a str>,
    pub skip_header_bytes: usize,
    pub limit: Option<usize>,
    pub quiet: bool,
}

/// Counters returned by [`serve_bridge`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BridgeStats {
    pub datagrams: usize,
    pub packets: usize,
    pub crc_valid: usize,
    pub crc_invalid: usize,
    pub decode_errors: usize,
}

/// Shared handle used to broadcast pre-encoded RFC 6455 frames to connected WebSocket clients.
#[derive(Clone, Default)]
pub struct WsHub {
    clients: Arc<Mutex<Vec<TcpStream>>>,
}

impl WsHub {
    /// Broadcasts an already-framed RFC 6455 message to every active client, pruning any
    /// client whose socket errors or disconnects.
    pub fn broadcast(&self, frame: &[u8]) {
        if let Ok(mut clients) = self.clients.lock() {
            clients.retain_mut(|stream| stream.write_all(frame).is_ok());
        }
    }
}

/// Background RFC 6455 WebSocket acceptor backed by `std::net::TcpListener`.
///
/// Dropping this handle signals the acceptor loop to exit and joins the thread cleanly.
pub struct WsServer {
    hub: WsHub,
    shutdown: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

impl WsServer {
    /// Starts accepting WebSocket clients on an already-bound `listener`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if switching the listener to non-blocking mode fails.
    pub fn start(listener: TcpListener) -> std::io::Result<Self> {
        listener.set_nonblocking(true)?;
        let hub = WsHub::default();
        let clients = Arc::clone(&hub.clients);
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_flag = Arc::clone(&shutdown);

        let accept_thread = std::thread::spawn(move || {
            accept_loop(&listener, &clients, &shutdown_flag);
        });

        Ok(Self {
            hub,
            shutdown,
            accept_thread: Some(accept_thread),
        })
    }

    /// Returns a cloneable broadcast hub for connected clients.
    #[must_use]
    pub fn hub(&self) -> WsHub {
        self.hub.clone()
    }
}

impl Drop for WsServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

/// Executes `xtce listen` with an already-loaded [`XtceDb`].
///
/// # Errors
///
/// Returns an error if the root container cannot be resolved, if binding the UDP or optional
/// WebSocket TCP listener fails, or if socket/stdout I/O fails.
pub fn run_with_db(db: &XtceDb, options: &Options<'_>) -> Result<(), Box<dyn std::error::Error>> {
    let decoder = match options.root {
        Some(name) => Decoder::with_root(db, name)?,
        None => Decoder::new(db)?,
    };

    let udp_socket = UdpSocket::bind(options.udp)?;
    let udp_local = udp_socket.local_addr()?;

    let ws_server = match options.ws {
        Some(ws_addr) => {
            let listener = TcpListener::bind(ws_addr)?;
            let ws_local = listener.local_addr()?;
            eprintln!("xtce listen: WebSocket server listening on ws://{ws_local}");
            Some(WsServer::start(listener)?)
        }
        None => None,
    };
    let ws_hub = ws_server.as_ref().map(WsServer::hub);

    eprintln!(
        "xtce listen: receiving CCSDS UDP datagrams on {udp_local} (definition: {})",
        options.definition.display()
    );

    let stdout = std::io::stdout();
    let mut locked = (!options.quiet).then(|| std::io::BufWriter::new(stdout.lock()));

    let stats = serve_bridge(
        &decoder,
        &udp_socket,
        ws_hub.as_ref(),
        options.skip_header_bytes,
        options.limit,
        locked.as_mut(),
    )?;

    eprintln!(
        "xtce listen: stopped after {} datagram(s), {} packet(s) decoded ({} crc_ok, {} crc_err, {} decode_err)",
        stats.datagrams, stats.packets, stats.crc_valid, stats.crc_invalid, stats.decode_errors
    );
    Ok(())
}

/// Runs the live UDP-to-JSONL/WebSocket bridge loop on an already-bound [`UdpSocket`].
///
/// Stops cleanly after receiving `limit` UDP datagrams when `limit` is `Some`.
///
/// # Errors
///
/// Returns an error if UDP reception or writing to `out` fails.
pub fn serve_bridge<W: Write + ?Sized>(
    decoder: &Decoder<'_>,
    socket: &UdpSocket,
    ws_hub: Option<&WsHub>,
    skip_header_bytes: usize,
    limit: Option<usize>,
    mut out: Option<&mut W>,
) -> Result<BridgeStats, Box<dyn std::error::Error>> {
    let mut rx_buf = vec![0u8; MAX_UDP_DATAGRAM_BYTES];
    let mut json_buf = String::with_capacity(1_024);
    let mut ws_frame_buf = Vec::with_capacity(1_040);
    let mut stats = BridgeStats::default();

    while limit.is_none_or(|max| stats.datagrams < max) {
        let (n, _peer) = socket.recv_from(&mut rx_buf)?;
        stats.datagrams += 1;
        process_datagram(
            decoder,
            &rx_buf[..n],
            skip_header_bytes,
            &mut stats,
            &mut json_buf,
            &mut ws_frame_buf,
            out.as_deref_mut(),
            ws_hub,
        )?;
    }

    if let Some(writer) = out {
        writer.flush()?;
    }
    Ok(stats)
}

#[allow(clippy::too_many_arguments)]
fn process_datagram<W: Write + ?Sized>(
    decoder: &Decoder<'_>,
    datagram: &[u8],
    skip_header_bytes: usize,
    stats: &mut BridgeStats,
    json_buf: &mut String,
    ws_frame_buf: &mut Vec<u8>,
    mut out: Option<&mut W>,
    ws_hub: Option<&WsHub>,
) -> std::io::Result<()> {
    let mut packet = decoder.new_packet(datagram);
    for framed in PacketIter::new(datagram, skip_header_bytes) {
        let Ok(space_pkt) = framed else {
            stats.decode_errors += 1;
            break;
        };
        let bytes = space_pkt.bytes();
        if decoder.decode_into(&mut packet, bytes).is_ok() {
            let crc_ok = xtce_pus::verify_crc16_ccitt(bytes);
            if crc_ok {
                stats.crc_valid += 1;
            } else {
                stats.crc_invalid += 1;
            }

            format_packet_json(&packet, stats.packets, crc_ok, json_buf);
            stats.packets += 1;
            emit_packet_outputs(json_buf, ws_frame_buf, out.as_deref_mut(), ws_hub)?;
        } else {
            stats.decode_errors += 1;
        }
    }
    Ok(())
}

fn emit_packet_outputs<W: Write + ?Sized>(
    json_buf: &mut String,
    ws_frame_buf: &mut Vec<u8>,
    out: Option<&mut W>,
    ws_hub: Option<&WsHub>,
) -> std::io::Result<()> {
    if let Some(hub) = ws_hub {
        encode_ws_text_frame(json_buf.as_bytes(), ws_frame_buf);
        hub.broadcast(ws_frame_buf);
    }
    if let Some(writer) = out {
        json_buf.push('\n');
        writer.write_all(json_buf.as_bytes())?;
        writer.flush()?;
    }
    Ok(())
}

/// Formats one decoded packet as a compact single-line JSON object into `out`.
///
/// Clears `out` before writing and reuses its allocation across packets. Any parameter whose
/// XTCE type is `AbsoluteTime` with a declared `<Epoch>` also emits a `<NAME>_utc` field
/// formatted as ISO-8601 UTC (`"YYYY-MM-DDTHH:MM:SS.mmmZ"`).
pub fn format_packet_json(
    packet: &DecodedPacket<'_, '_>,
    index: usize,
    crc_ok: bool,
    out: &mut String,
) {
    out.clear();
    let db = packet.db();
    let container = db
        .container(packet.container())
        .map_or("?", |c| db.name(c.name));

    let _ = write!(out, r#"{{"packet":{index},"container":""#);
    push_json_escaped(out, container);
    let _ = write!(out, r#"","crc_ok":{crc_ok},"values":{{"#);

    let mut first = true;
    for (name, value) in packet.iter_named() {
        if !first {
            out.push(',');
        }
        first = false;
        out.push('"');
        push_json_escaped(out, name);
        out.push_str("\":");
        push_eng_json(out, &value.eng);
        append_utc_field(db, value.parameter, name, &value.eng, out);
    }

    out.push_str("}}");
}

fn append_utc_field(
    db: &XtceDb,
    parameter: xtce_model::ParamId,
    name: &str,
    eng: &EngValue<'_, '_>,
    out: &mut String,
) {
    let Some(ty) = db.type_of(parameter) else {
        return;
    };
    let TypeKind::AbsoluteTime {
        epoch: Some(epoch_id),
        ..
    } = ty.kind
    else {
        return;
    };
    let Some(secs) = eng.as_f64() else {
        return;
    };
    let checkpoint = out.len();
    out.push_str(",\"");
    push_json_escaped(out, name);
    out.push_str("_utc\":\"");
    if xtce_decode::time::write_absolute_time_utc(out, db.name(epoch_id), secs) {
        out.push('"');
    } else {
        out.truncate(checkpoint);
    }
}

fn push_eng_json(out: &mut String, value: &EngValue<'_, '_>) {
    match value {
        EngValue::Unsigned(n) => {
            let _ = write!(out, "{n}");
        }
        EngValue::Signed(n) => {
            let _ = write!(out, "{n}");
        }
        EngValue::Float(n) => {
            if n.is_finite() {
                let _ = write!(out, "{n}");
            } else {
                out.push_str("null");
            }
        }
        EngValue::Bool(flag) => {
            out.push_str(if *flag { "true" } else { "false" });
        }
        EngValue::Label(text) => {
            out.push('"');
            push_json_escaped(out, text);
            out.push('"');
        }
        EngValue::Text(text) => {
            out.push('"');
            push_json_escaped(out, text);
            out.push('"');
        }
        EngValue::Bytes(bytes) => {
            out.push('"');
            for &byte in bytes.as_ref() {
                let _ = write!(out, "{byte:02x}");
            }
            out.push('"');
        }
    }
}

fn push_json_escaped(out: &mut String, text: &str) {
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ctrl if ctrl < ' ' => {
                let _ = write!(out, "\\u{:04x}", u32::from(ctrl));
            }
            other => out.push(other),
        }
    }
}

/// Encodes `payload` into an unmasked RFC 6455 server-to-client text frame (`FIN=1, opcode=0x1`),
/// reusing `out`'s existing capacity.
pub fn encode_ws_text_frame(payload: &[u8], out: &mut Vec<u8>) {
    out.clear();
    out.push(0x81);
    let len = payload.len();
    if let Some(short) = u8::try_from(len).ok().filter(|&v| v < 126) {
        out.push(short);
    } else if let Ok(medium) = u16::try_from(len) {
        out.push(126);
        out.extend_from_slice(&medium.to_be_bytes());
    } else {
        out.push(127);
        let wide = u64::try_from(len).unwrap_or(u64::MAX);
        out.extend_from_slice(&wide.to_be_bytes());
    }
    out.extend_from_slice(payload);
}

/// Computes the RFC 6455 §1.3 `Sec-WebSocket-Accept` header value for a client's
/// `Sec-WebSocket-Key`.
#[must_use]
pub fn compute_ws_accept_key(client_key: &str) -> String {
    let trimmed = client_key.trim();
    let mut combined = String::with_capacity(trimmed.len() + WS_GUID.len());
    combined.push_str(trimmed);
    combined.push_str(WS_GUID);
    let digest = sha1(combined.as_bytes());
    base64_encode(&digest)
}

fn accept_loop(listener: &TcpListener, clients: &Mutex<Vec<TcpStream>>, shutdown: &AtomicBool) {
    while !shutdown.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _peer)) => {
                handle_ws_upgrade(stream, clients);
            }
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => break,
        }
    }
}

fn handle_ws_upgrade(mut stream: TcpStream, clients: &Mutex<Vec<TcpStream>>) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));

    let mut req_buf = [0u8; MAX_WS_HANDSHAKE_BYTES];
    let mut total = 0usize;
    while total < req_buf.len() {
        match stream.read(&mut req_buf[total..]) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                total += n;
                if req_buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
        }
    }

    let Ok(request_text) = core::str::from_utf8(&req_buf[..total]) else {
        let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
        return;
    };

    let Some(client_key) = extract_ws_key(request_text) else {
        let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
        return;
    };

    let accept = compute_ws_accept_key(client_key);
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    );

    // Hold the client list lock across writing the 101 response and registering the socket so
    // any broadcast triggered immediately after the client receives 101 is guaranteed to see it.
    let Ok(mut guard) = clients.lock() else {
        return;
    };
    if stream.write_all(response.as_bytes()).is_ok() && stream.flush().is_ok() {
        guard.push(stream);
    }
}

fn extract_ws_key(http_request: &str) -> Option<&str> {
    for line in http_request.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("sec-websocket-key") {
            continue;
        }
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    None
}

/// Pure-Rust FIPS 180-4 SHA-1 used exclusively for the RFC 6455 `Sec-WebSocket-Accept` handshake.
fn sha1(input: &[u8]) -> [u8; 20] {
    let mut state: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];

    let mut chunks = input.chunks_exact(64);
    for block in &mut chunks {
        sha1_compress(&mut state, block);
    }

    let rem = chunks.remainder();
    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;

    let tail_len = if rem.len() < 56 { 64 } else { 128 };
    let bit_len = u64::try_from(input.len())
        .unwrap_or(u64::MAX)
        .wrapping_mul(8);
    tail[tail_len - 8..tail_len].copy_from_slice(&bit_len.to_be_bytes());

    sha1_compress(&mut state, &tail[..64]);
    if tail_len == 128 {
        sha1_compress(&mut state, &tail[64..128]);
    }

    let mut digest = [0u8; 20];
    for (i, word) in state.iter().enumerate() {
        digest[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    digest
}

fn sha1_compress(state: &mut [u32; 5], block: &[u8]) {
    let mut words = [0u32; 80];
    for (idx, chunk) in block.chunks_exact(4).take(16).enumerate() {
        words[idx] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    for idx in 16..80 {
        words[idx] =
            (words[idx - 3] ^ words[idx - 8] ^ words[idx - 14] ^ words[idx - 16]).rotate_left(1);
    }

    let [mut h0, mut h1, mut h2, mut h3, mut h4] = *state;
    for (round, &word) in words.iter().enumerate() {
        let (mixed, constant) = match round {
            0..=19 => ((h1 & h2) | ((!h1) & h3), 0x5A82_7999u32),
            20..=39 => (h1 ^ h2 ^ h3, 0x6ED9_EBA1u32),
            40..=59 => ((h1 & h2) | (h1 & h3) | (h2 & h3), 0x8F1B_BCDC),
            _ => (h1 ^ h2 ^ h3, 0xCA62_C1D6),
        };
        let temp = h0
            .rotate_left(5)
            .wrapping_add(mixed)
            .wrapping_add(h4)
            .wrapping_add(constant)
            .wrapping_add(word);
        h4 = h3;
        h3 = h2;
        h2 = h1.rotate_left(30);
        h1 = h0;
        h0 = temp;
    }

    state[0] = state[0].wrapping_add(h0);
    state[1] = state[1].wrapping_add(h1);
    state[2] = state[2].wrapping_add(h2);
    state[3] = state[3].wrapping_add(h3);
    state[4] = state[4].wrapping_add(h4);
}

/// Standard RFC 4648 Base64 encoder with `=` padding.
fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut chunks = input.chunks_exact(3);

    for chunk in &mut chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(char::from(TABLE[((n >> 18) & 0x3F) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 0x3F) as usize]));
        out.push(char::from(TABLE[((n >> 6) & 0x3F) as usize]));
        out.push(char::from(TABLE[(n & 0x3F) as usize]));
    }

    match chunks.remainder() {
        [b0] => {
            let n = u32::from(*b0) << 16;
            out.push(char::from(TABLE[((n >> 18) & 0x3F) as usize]));
            out.push(char::from(TABLE[((n >> 12) & 0x3F) as usize]));
            out.push('=');
            out.push('=');
        }
        [b0, b1] => {
            let n = (u32::from(*b0) << 16) | (u32::from(*b1) << 8);
            out.push(char::from(TABLE[((n >> 18) & 0x3F) as usize]));
            out.push(char::from(TABLE[((n >> 12) & 0x3F) as usize]));
            out.push(char::from(TABLE[((n >> 6) & 0x3F) as usize]));
            out.push('=');
        }
        _ => {}
    }

    out
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream, UdpSocket};
    use std::time::Duration;

    use xtce_decode::Decoder;
    use xtce_model::XtceDb;

    use super::{WsServer, compute_ws_accept_key, encode_ws_text_frame, serve_bridge};

    const TEST_XTCE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<xtce:SpaceSystem name="LiveBridgeTest" xmlns:xtce="http://www.omg.org/spec/XTCE/20180204">
  <xtce:TelemetryMetaData>
    <xtce:ParameterTypeSet>
      <xtce:IntegerParameterType name="U16_T" signed="false">
        <xtce:IntegerDataEncoding sizeInBits="16" encoding="unsigned"/>
      </xtce:IntegerParameterType>
      <xtce:AbsoluteTimeParameterType name="OBC_UNIX_TIME_T">
        <xtce:Encoding units="seconds">
          <xtce:IntegerDataEncoding sizeInBits="32" encoding="unsigned"/>
        </xtce:Encoding>
        <xtce:ReferenceTime>
          <xtce:Epoch>UNIX</xtce:Epoch>
        </xtce:ReferenceTime>
      </xtce:AbsoluteTimeParameterType>
      <xtce:IntegerParameterType name="TEMP_T" signed="true">
        <xtce:IntegerDataEncoding sizeInBits="16" encoding="twosComplement">
          <xtce:DefaultCalibrator>
            <xtce:PolynomialCalibrator>
              <xtce:Term exponent="0" coefficient="0.0"/>
              <xtce:Term exponent="1" coefficient="0.1"/>
            </xtce:PolynomialCalibrator>
          </xtce:DefaultCalibrator>
        </xtce:IntegerDataEncoding>
      </xtce:IntegerParameterType>
    </xtce:ParameterTypeSet>
    <xtce:ParameterSet>
      <xtce:Parameter name="CCSDS_HDR0" parameterTypeRef="U16_T"/>
      <xtce:Parameter name="CCSDS_SEQ" parameterTypeRef="U16_T"/>
      <xtce:Parameter name="CCSDS_LEN" parameterTypeRef="U16_T"/>
      <xtce:Parameter name="OBC_TIME" parameterTypeRef="OBC_UNIX_TIME_T"/>
      <xtce:Parameter name="OBC_TEMP" parameterTypeRef="TEMP_T"/>
      <xtce:Parameter name="PEC_CRC" parameterTypeRef="U16_T"/>
    </xtce:ParameterSet>
    <xtce:ContainerSet>
      <xtce:SequenceContainer name="CCSDSPacket">
        <xtce:EntryList>
          <xtce:ParameterRefEntry parameterRef="CCSDS_HDR0"/>
          <xtce:ParameterRefEntry parameterRef="CCSDS_SEQ"/>
          <xtce:ParameterRefEntry parameterRef="CCSDS_LEN"/>
          <xtce:ParameterRefEntry parameterRef="OBC_TIME"/>
          <xtce:ParameterRefEntry parameterRef="OBC_TEMP"/>
          <xtce:ParameterRefEntry parameterRef="PEC_CRC"/>
        </xtce:EntryList>
      </xtce:SequenceContainer>
    </xtce:ContainerSet>
  </xtce:TelemetryMetaData>
</xtce:SpaceSystem>
"#;

    #[test]
    fn rfc6455_section_1_3_accept_key_vector() {
        assert_eq!(
            compute_ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn encodes_rfc6455_text_frames_across_length_tiers() {
        let mut buf = Vec::new();
        encode_ws_text_frame(b"hello", &mut buf);
        assert_eq!(buf, b"\x81\x05hello");

        let payload_200 = vec![b'a'; 200];
        encode_ws_text_frame(&payload_200, &mut buf);
        assert_eq!(buf[0], 0x81);
        assert_eq!(buf[1], 126);
        assert_eq!(u16::from_be_bytes([buf[2], buf[3]]), 200);
        assert_eq!(&buf[4..], payload_200.as_slice());
    }

    fn read_ws_text_frame(stream: &mut TcpStream) -> String {
        let mut header = [0u8; 2];
        stream.read_exact(&mut header).unwrap();
        assert_eq!(header[0], 0x81, "expected FIN=1 text frame");
        assert_eq!(header[1] & 0x80, 0, "server frames must be unmasked");

        let len: usize = match header[1] & 0x7F {
            126 => {
                let mut ext = [0u8; 2];
                stream.read_exact(&mut ext).unwrap();
                usize::from(u16::from_be_bytes(ext))
            }
            127 => {
                let mut ext = [0u8; 8];
                stream.read_exact(&mut ext).unwrap();
                usize::try_from(u64::from_be_bytes(ext)).unwrap()
            }
            short => usize::from(short),
        };

        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).unwrap();
        String::from_utf8(payload).unwrap()
    }

    #[test]
    fn end_to_end_udp_bridge_emits_jsonl_and_websocket_text_frame() {
        let db = XtceDb::from_xml(TEST_XTCE).unwrap();
        let decoder = Decoder::new(&db).unwrap();

        let udp_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_addr = udp_socket.local_addr().unwrap();

        let tcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let ws_addr = tcp_listener.local_addr().unwrap();
        let ws_server = WsServer::start(tcp_listener).unwrap();
        let ws_hub = ws_server.hub();

        // Build a 14-byte CCSDS packet: 6B primary header + 4B Unix timestamp + 2B temp + 2B CRC.
        // CCSDS data length C = (8 user data bytes) - 1 = 7.
        // 1_709_210_096 = 2024-02-29T12:34:56.000Z, temp raw 235 -> 23.5 degC.
        let mut frame = [0u8; 14];
        frame[0..2].copy_from_slice(&0x0810u16.to_be_bytes());
        frame[2..4].copy_from_slice(&0xC001u16.to_be_bytes());
        frame[4..6].copy_from_slice(&7u16.to_be_bytes());
        frame[6..10].copy_from_slice(&1_709_210_096u32.to_be_bytes());
        frame[10..12].copy_from_slice(&235i16.to_be_bytes());
        let crc = xtce_pus::crc16_ccitt(&frame[..12]);
        frame[12..14].copy_from_slice(&crc.to_be_bytes());

        let mut jsonl_out = Vec::<u8>::new();
        let ws_payload = std::thread::scope(|scope| {
            let server_handle = scope.spawn(|| {
                serve_bridge(
                    &decoder,
                    &udp_socket,
                    Some(&ws_hub),
                    0,
                    Some(1),
                    Some(&mut jsonl_out),
                )
                .unwrap()
            });

            // 1. Connect WebSocket client and verify RFC 6455 HTTP 101 handshake.
            let mut client = TcpStream::connect(ws_addr).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            client
                .write_all(
                    b"GET / HTTP/1.1\r\n\
                      Host: 127.0.0.1\r\n\
                      Upgrade: websocket\r\n\
                      Connection: Upgrade\r\n\
                      Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                      Sec-WebSocket-Version: 13\r\n\r\n",
                )
                .unwrap();

            let mut resp = Vec::new();
            let mut byte = [0u8; 1];
            while !resp.ends_with(b"\r\n\r\n") {
                client.read_exact(&mut byte).unwrap();
                resp.push(byte[0]);
            }
            let resp_text = String::from_utf8(resp).unwrap();
            assert!(resp_text.starts_with("HTTP/1.1 101 Switching Protocols\r\n"));
            assert!(resp_text.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"));

            // 2. Transmit the CCSDS UDP datagram.
            let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
            sender.send_to(&frame, udp_addr).unwrap();

            // 3. Receive the broadcasted RFC 6455 text frame.
            let ws_text = read_ws_text_frame(&mut client);

            let stats = server_handle.join().unwrap();
            assert_eq!(stats.datagrams, 1);
            assert_eq!(stats.packets, 1);
            assert_eq!(stats.crc_valid, 1);
            assert_eq!(stats.crc_invalid, 0);
            assert_eq!(stats.decode_errors, 0);

            ws_text
        });

        drop(ws_server);

        let jsonl_str = String::from_utf8(jsonl_out).unwrap();
        assert_eq!(jsonl_str.trim_end(), ws_payload);

        let parsed: serde_json::Value = serde_json::from_str(&ws_payload).unwrap();
        assert_eq!(parsed["packet"], 0);
        assert_eq!(parsed["container"], "CCSDSPacket");
        assert_eq!(parsed["crc_ok"], true);
        assert_eq!(parsed["values"]["OBC_TIME"], 1_709_210_096);
        assert_eq!(parsed["values"]["OBC_TIME_utc"], "2024-02-29T12:34:56.000Z");
        let temp = parsed["values"]["OBC_TEMP"].as_f64().unwrap();
        assert!((temp - 23.5).abs() < 1e-9);
    }
}
