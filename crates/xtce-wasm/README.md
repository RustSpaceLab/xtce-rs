# `xtce-wasm`

Zero-bindgen client-side WebAssembly (`wasm32-unknown-unknown`) XTCE 1.2, CCSDS 132.0-B-3 TM Transfer Frame reassembler, and ECSS-E-ST-70-41C (PUS-C) telemetry, Wireshark `.pcap` decoder, and closed-loop `#![no_std]` HIL OBC Telecommand & SipHash-2-4 cryptographic builder.

## Build

```bash
rustup target add wasm32-unknown-unknown
cargo build -p xtce-wasm --target wasm32-unknown-unknown --release
```

## Exported WebAssembly C-ABI Functions

- `wasm_alloc(len: usize) -> *mut u8`
- `wasm_free(ptr: *mut u8, len: usize)`
- `wasm_result_ptr() -> *const u8`
- `wasm_result_len() -> usize`
- `wasm_inspect_xtce(xml_ptr: *const u8, xml_len: usize) -> i32`
- `wasm_decode_xtce_and_packets(xml_ptr: *const u8, xml_len: usize, pkt_ptr: *const u8, pkt_len: usize, max_packets: usize) -> i32`
  - Decodes raw CCSDS Space Packet streams or Wireshark `.pcap` captures against an XTCE 1.2 XML definition, reporting per-parameter `<DefaultAlarm>` severity (`"alarm"`), `<ValidRangeSet>` validity (`"valid_range"`), and per-packet `"max_alarm"`.
- `wasm_decode_tm_frames(xml_ptr: *const u8, xml_len: usize, frames_ptr: *const u8, frames_len: usize, frame_length: usize, has_fecf: u32, vcid_filter: i32, max_packets: usize) -> i32`
  - Reassembles fixed-length CCSDS 132.0-B-3 TM Transfer Frames (with optional 2-byte CRC-16-CCITT FECF verification and Virtual Channel filtering via `vcid_filter < 0` for all or `0..=7`) into CCSDS 133.0-B-2 Space Packets in linear memory and decodes them against the XTCE database, returning `frames_processed`, `fecf_errors`, `vcid_counts`, `packets_reassembled`, and decoded `packets` (with `alarm`, `valid_range`, and `max_alarm`).
- `wasm_decode_aos_frames(xml_ptr: *const u8, xml_len: usize, frames_ptr: *const u8, frames_len: usize, frame_length: usize, insert_zone_len: usize, has_ocf: u32, has_fecf: u32, vcid_filter: i32, max_packets: usize) -> i32`
  - Reassembles fixed-length CCSDS 732.0-B-4 AOS Transfer Frames (`M_PDU` service with configurable Insert Zone length, optional 4-byte OCF, optional 2-byte CRC-16-CCITT FECF verification, and 6-bit Virtual Channel filtering via `vcid_filter < 0` for all or `0..=63`) into CCSDS 133.0-B-2 Space Packets in linear memory and decodes them against the XTCE database, returning `insert_zone_len`, `has_ocf`, `has_fecf`, `frames_processed`, `fecf_errors`, `vcid_counts`, `packets_reassembled`, and decoded `packets` (with `alarm`, `valid_range`, and `max_alarm`).
- `wasm_decode_uslp_frames(xml_ptr: *const u8, xml_len: usize, frames_ptr: *const u8, frames_len: usize, insert_zone_len: usize, has_fecf: u32, vcid_filter: i32, map_filter: i32, max_packets: usize) -> i32`
  - Reassembles CCSDS 732.1-B-2 USLP Transfer Frames (`TFDF` rule `0b000` Packets Spanning Multiple Frames, configurable Insert Zone length, optional 4-byte OCF per header flag, optional 2-byte CRC-16-CCITT FECF verification, 6-bit Virtual Channel filtering via `vcid_filter < 0` for all or `0..=63`, and 4-bit MAP ID filtering via `map_filter < 0` for all or `0..=15`) into CCSDS 133.0-B-2 Space Packets in linear memory and decodes them against the XTCE database, returning `insert_zone_len`, `has_fecf`, `vcid_filter`, `map_filter`, `frames_processed`, `fecf_errors`, `frame_errors`, `vcid_counts`, `map_counts`, `packets_reassembled`, and decoded `packets`.
- `wasm_generate_pus_stream(scenario_id: u32, packet_count: usize, seed: u64, as_pcap: u32) -> i32`
- `wasm_generate_tm_frames(scenario_id: u32, packet_count: usize, frame_len: usize, vcid: u8, corrupt_frame_idx: i32) -> i32`
  - Generates fixed-length CCSDS 132.0-B-3 TM Transfer Frames (`frame_len` in `16..=2048`, `vcid` in `0..=7`) packing and fragmenting the deterministic ECSS PUS-C telemetry stream, complete with 6-byte Primary Headers (`ocf_flag = 1`, exact 11-bit First Header Pointer, and trailing CCSDS Idle Packet `APID = 0x07FF`), 4-byte COP-1 `Clcw` OCFs, and 2-byte CRC-16-CCITT FECFs. Set `corrupt_frame_idx >= 0` to flip the final byte of that 0-based frame for FECF error injection.
- `wasm_generate_aos_frames(scenario_id: u32, packet_count: usize, frame_len: usize, vcid: u8, corrupt_frame_idx: i32) -> i32`
  - Generates fixed-length CCSDS 732.0-B-4 AOS Transfer Frames (`M_PDU` service, `frame_len` in `22..=2048`, `vcid` in `0..=63`) packing and fragmenting the deterministic ECSS PUS-C telemetry stream, complete with 6-byte AOS Primary Headers (`version = 1`, 8-bit masked `scid = 0x0123`, 24-bit `vc_fc`), 4-byte Insert Zone (`[0xA0, 0x50, 0x00, vc_fc]`), 2-byte `M_PDU` Header (exact 11-bit First Header Pointer, trailing CCSDS Idle Packet `APID = 0x07FF`), 4-byte COP-1 `Clcw` OCF, and 2-byte CRC-16-CCITT FECF. Set `corrupt_frame_idx >= 0` to flip the final byte of that 0-based frame for FECF error injection.
- `wasm_encode_pus_tc_and_hil(apid: u16, seq_count: u16, service: u8, subtype: u8, source_id: u16, app_data_ptr: *const u8, app_data_len: usize, corrupt_crc: u32, sign_auth: u32, counter: u32) -> i32`
- `wasm_encode_cltu_and_tc(scid: u16, vcid: u8, seq: u8, pus_tc_ptr: *const u8, pus_tc_len: usize) -> i32`
  - Wraps a raw ECSS PUS-C Telecommand in a CCSDS 232.0-B-4 TC Transfer Frame (with CRC-16-CCITT FECF) and a CCSDS 231.0-B-4 CLTU with BCH(63,56) codeblocks, verifies round-trip decoding via `decode_cltu`, encodes a nominal 4-byte COP-1 `Clcw`, and returns JSON with `tc_frame_hex`, `tc_frame_len`, `cltu_hex`, `cltu_len`, `codeblocks`, `clcw_nominal_hex`, and `cltu_decoded_ok`.
- `wasm_simulate_cfdp_transfer(file_size: usize, chunk_size: usize, corrupt_byte: i32) -> i32`
  - Simulates an end-to-end `#![no_std]` CCSDS 727.0-B-5 CFDP Class 1 file transfer (`MetadataPdu -> FileDataPdu chunks -> EofPdu`) in memory via `xtce_pus::CfdpReceiver<4096>`, verifying the 32-bit modular CCSDS checksum (with optional byte corruption via `corrupt_byte >= 0`).
- `wasm_simulate_cfdp_class2(file_size: usize, chunk_size: usize, drop_chunk_idx: i32) -> i32`
  - Simulates an end-to-end `#![no_std]` CCSDS 727.0-B-5 CFDP Class 2 (acknowledged) file transfer via `xtce_pus::CfdpClass2Receiver<4096, 32>` and `xtce_pus::CfdpClass2Sender`: streams `MetadataPdu -> FileDataPdu chunks -> EofPdu` (optionally dropping 0-based chunk `drop_chunk_idx >= 0` on the first pass), executes `ACK(EOF)`, `NAK` gap detection, targeted retransmission via `CfdpClass2Sender::retransmit_gap`, modular 32-bit checksum verification, `FinishedPdu`, and `ACK(Finished)` closure. Returns JSON with `file_size`, `chunk_size`, `dropped_chunk`, `nak_gaps`, `retransmitted_bytes`, `checksum_hex`, `status` (`"COMPLETE_ACKED"`), and `events`.
- `wasm_simulate_sdls_frame(spi: u16, seq: u32, encrypt: u32, tamper_byte: i32) -> i32`
  - Simulates CCSDS 355.0-B-2 SDLS (AES-128-GCM) protection and verification over a real ECSS PUS-C `TC[17,1]` Are-You-Alive packet via `xtce_pus::SdlsSecurityAssociation` using the 6-byte CCSDS primary header as AAD and the remaining packet bytes as payload. `seq` is clamped to `0..=64`; set `encrypt != 0` for `AEAD_ENCRYPT` (`AuthenticatedEncryption`) or `0` for `AUTH_ONLY` (`AuthenticationOnly`), and `tamper_byte >= 0` to flip one byte in transit (`^= 0xFF`). Returns JSON with `spi`, `seq`, `mode`, `plaintext_len`, `secured_len`, `plaintext_hex`, `secured_hex`, `tag_hex`, `verified`, and `status` (`"AUTH_OK"` or `"AUTH_FAILED"`).
- `wasm_simulate_cop1_link(loss_frame_idx: i32, force_lockout: u32) -> i32`
  - Simulates a 5-frame Ground **FOP-1** ↔ Spacecraft **FARM-1** CCSDS 232.1-B-2 COP-1 session (`vcid = 1`, `PW = NW = 10`, `K = 5`, `retransmit_limit = 3`, `Fop1State<8>`) with real `Clcw` encoding. Supports nominal delivery (`loss_frame_idx < 0`, `force_lockout == 0`, status `"NOMINAL_OK"`), single-frame drop with Go-Back-N retransmission recovery (`loss_frame_idx >= 0` clamped into `0..5`, status `"RECOVERED_VIA_GOBACKN"`), and forced out-of-window lockout (`N(S) = 50`) with Type-BC `Unlock` recovery (`force_lockout != 0`, status `"RECOVERED_FROM_LOCKOUT"`). Returns JSON with `status`, `frames_sent`, `retransmissions`, `final_vr`, `final_clcw_hex`, `lockout_triggered`, and `events`.
- `wasm_simulate_cadu_rs255_223(byte_errors: u32) -> i32`
  - Simulates CCSDS 131.0-B-5 CADU framing (`0x1ACFFC1D` ASM), §10 pseudo-randomizer, and §4 Reed-Solomon RS(255,223) forward error correction over a 223-byte transfer frame payload carrying a real encoded ECSS PUS-C `TM[3,25]` housekeeping packet. Deterministically flips `byte_errors.min(32)` distinct bytes inside `cadu[4..259]` and verifies correction (`0..=16` errors -> `"CORRECTED_OK"`, `17..=32` errors -> `"UNCORRECTABLE"`). Returns JSON with `cadu_len`, `asm_hex`, `injected_errors`, `corrected_errors`, `recovered`, `payload_exact_match`, and `status`.
- `wasm_simulate_cadu_interleaved_i5(burst_bytes: u32) -> i32`
  - Simulates CCSDS 131.0-B-5 §4.4 `I = 5` interleaved Reed-Solomon RS(255,223) CADU framing over a deterministic 1,115-byte payload (`RS_I5_MSG_LEN`) encoded into a 1,279-byte CADU (`CADU_RS255_I5_LEN`). Corrupts `burst_bytes.min(128)` consecutive bytes starting at offset `40` inside the randomized codeblock (`cadu[4 + 40 ..]`) and verifies correction via `decode_cadu_interleaved` (`0..=80` consecutive bytes -> `"CORRECTED_OK"`, `81..=128` -> `"UNCORRECTABLE"`). Returns JSON with `interleave`, `cadu_len`, `payload_len`, `burst_bytes`, `corrected_symbols`, `recovered`, `payload_exact_match`, and `status`.

