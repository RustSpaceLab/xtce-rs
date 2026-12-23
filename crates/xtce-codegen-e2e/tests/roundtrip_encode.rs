//! Bidirectional `#![no_std]` static decode -> encode round-trip tests.
//!
//! Proves that decoding real satellite telemetry (NASA JPSS-1, CTIM), ECSS-E-ST-70-41C
//! (PUS-C) packets, telecommands with `<FixedValueEntry>`, little-endian fields, and
//! edge-case numeric representations with generated code and re-encoding via
//! `packet.encode(&mut buf)` reproduces the original wire bytes bit-for-bit.

use std::path::{Path, PathBuf};

use xtce_codegen_e2e::{
    byte_order, commands, ctim, ecss_pus, idex, jpss, mil_1750a, numeric_edges, suda,
};
use xtce_decode::PacketIter;
use xtce_pus::{
    AckFlags, MAX_HIL_FRAME_LEN, ObcHousekeeping, PusResponder, TcParams, encode_tc,
    verify_crc16_ccitt,
};

fn testdata(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/spp")
        .join(relative)
}

#[test]
fn jpss1_real_satellite_packets_roundtrip_bit_for_bit() {
    let stream = std::fs::read(testdata("jpss/J01_G011_LZ_2021-04-09T00-00-00Z_V01.DAT1"))
        .expect("JPSS-1 packet stream is present");
    let mut out = [0u8; 256];
    let mut count = 0usize;

    for (index, framed) in PacketIter::new(&stream, 0).enumerate() {
        let original = framed.expect("well framed JPSS-1 packet").bytes();
        let decoded = jpss::decode(original)
            .unwrap_or_else(|e| panic!("JPSS-1 packet {index} decode failed: {e}"));

        let expected_len = decoded
            .encoded_len()
            .expect("JPSS-1 container has fixed byte length");
        assert_eq!(expected_len, jpss::JpssAttEphem::BYTE_LEN);
        assert_eq!(expected_len, original.len());

        // Poison the output buffer first to guarantee encode zero-initialises properly.
        out.fill(0xAA);
        let written = decoded
            .encode(&mut out)
            .unwrap_or_else(|e| panic!("JPSS-1 packet {index} encode failed: {e}"));
        assert_eq!(written, expected_len);
        assert_eq!(
            &out[..written],
            original,
            "JPSS-1 packet {index} did not round-trip bit-for-bit"
        );
        count += 1;
    }

    assert_eq!(count, 7200, "all 7200 JPSS-1 packets should round-trip");
}

#[test]
fn ecss_pus_c_packets_roundtrip_bit_for_bit() {
    let mut responder = PusResponder::new(0x010, 0x0001);
    responder.tick_second();

    let mut frames: Vec<Vec<u8>> = Vec::new();
    let mut tc_buf = [0u8; 64];
    let mut tm_frames = [[0u8; MAX_HIL_FRAME_LEN]; 4];
    let mut tm_lens = [0usize; 4];

    // 1. TC[17,1] Are-You-Alive -> TM[1,1], TM[17,2], TM[1,7]
    let tc_len = encode_tc(
        &TcParams {
            apid: 0x010,
            sequence_count: 1,
            ack: AckFlags::ACCEPT_AND_COMPLETE,
            service: 17,
            subtype: 1,
            source_id: 0x0042,
        },
        &[],
        &mut tc_buf,
    )
    .expect("TC[17,1]");
    let count = responder
        .process_telecommand(&tc_buf[..tc_len], &mut tm_frames, &mut tm_lens)
        .expect("HIL ST[17]");
    for i in 0..count {
        frames.push(tm_frames[i][..tm_lens[i]].to_vec());
    }

    // 2. TC[3,27] One-shot OBC Housekeeping -> TM[1,1], TM[3,25], TM[1,7]
    let sid = ObcHousekeeping::SID.to_be_bytes();
    let tc_len = encode_tc(
        &TcParams {
            apid: 0x010,
            sequence_count: 2,
            ack: AckFlags::ACCEPT_AND_COMPLETE,
            service: 3,
            subtype: 27,
            source_id: 0x0042,
        },
        &sid,
        &mut tc_buf,
    )
    .expect("TC[3,27]");
    let count = responder
        .process_telecommand(&tc_buf[..tc_len], &mut tm_frames, &mut tm_lens)
        .expect("HIL ST[03]");
    for i in 0..count {
        frames.push(tm_frames[i][..tm_lens[i]].to_vec());
    }

    // 3. TC[11,4] Insert Scheduled Activity -> TM[1,1], TM[11,13], TM[1,7]
    let tc_len = encode_tc(
        &TcParams {
            apid: 0x010,
            sequence_count: 3,
            ack: AckFlags::ACCEPT_AND_COMPLETE,
            service: 11,
            subtype: 4,
            source_id: 0x0042,
        },
        &100u32.to_be_bytes(),
        &mut tc_buf,
    )
    .expect("TC[11,4]");
    let count = responder
        .process_telecommand(&tc_buf[..tc_len], &mut tm_frames, &mut tm_lens)
        .expect("HIL ST[11]");
    for i in 0..count {
        frames.push(tm_frames[i][..tm_lens[i]].to_vec());
    }

    // 4. TC[6,9] Memory Check -> TM[1,1], TM[6,10], TM[1,7]
    let mut mem_req = [0u8; 7];
    mem_req[0] = 1;
    mem_req[1..5].copy_from_slice(&0u32.to_be_bytes());
    mem_req[5..7].copy_from_slice(&8u16.to_be_bytes());
    let tc_len = encode_tc(
        &TcParams {
            apid: 0x010,
            sequence_count: 4,
            ack: AckFlags::ACCEPT_AND_COMPLETE,
            service: 6,
            subtype: 9,
            source_id: 0x0042,
        },
        &mem_req,
        &mut tc_buf,
    )
    .expect("TC[6,9]");
    let count = responder
        .process_telecommand(&tc_buf[..tc_len], &mut tm_frames, &mut tm_lens)
        .expect("HIL ST[06]");
    for i in 0..count {
        frames.push(tm_frames[i][..tm_lens[i]].to_vec());
    }

    // 5. Corrupted TC -> TM[1,2] AcceptanceFailure + TM[5,2] EventLowAnomaly
    let mut bad_tc = tc_buf[..tc_len].to_vec();
    let last = bad_tc.len() - 1;
    bad_tc[last] ^= 0xFF;
    let count = responder
        .process_telecommand(&bad_tc, &mut tm_frames, &mut tm_lens)
        .expect("HIL bad CRC");
    for i in 0..count {
        frames.push(tm_frames[i][..tm_lens[i]].to_vec());
    }

    assert!(frames.len() >= 12, "expected at least 12 PUS-C frames");

    let mut out = [0u8; 256];
    let mut seen_hk = false;
    let mut seen_alive = false;
    let mut seen_fail = false;

    for (index, original) in frames.iter().enumerate() {
        let decoded = ecss_pus::decode(original)
            .unwrap_or_else(|e| panic!("PUS-C frame {index} decode failed: {e}"));
        match decoded {
            ecss_pus::Packet::Tm325Obchousekeeping(_) => seen_hk = true,
            ecss_pus::Packet::Tm172Areyoualivereport(_) => seen_alive = true,
            ecss_pus::Packet::Tm12Acceptfailure(_) => seen_fail = true,
            _ => {}
        }

        let expected_len = decoded
            .encoded_len()
            .expect("PUS-C container has fixed layout");
        assert_eq!(expected_len, original.len());

        out.fill(0x55);
        let written = decoded
            .encode(&mut out)
            .unwrap_or_else(|e| panic!("PUS-C frame {index} encode failed: {e}"));
        assert_eq!(written, original.len());
        assert_eq!(
            &out[..written],
            original.as_slice(),
            "PUS-C frame {index} ({}) did not round-trip bit-for-bit",
            decoded.container_name()
        );
        assert!(
            verify_crc16_ccitt(&out[..written]),
            "re-encoded PUS-C frame {index} must retain a valid CRC-16-CCITT"
        );
    }

    assert!(seen_hk && seen_alive && seen_fail);
}

#[test]
fn ctim_real_satellite_packets_roundtrip_bit_for_bit() {
    let db = xtce_model::XtceDb::from_path(testdata("ctim/ctim_xtce_v1.xml"))
        .expect("CTIM definition loads");
    let decoder =
        xtce_decode::Decoder::with_root(&db, "CCSDSTelemetryPacket").expect("CTIM decoder");
    let stream = std::fs::read(testdata("ctim/ccsds_2021_155_14_39_51"))
        .expect("CTIM packet stream is present");
    let mut out = [0u8; 4096];
    let mut count = 0usize;

    for (index, framed) in PacketIter::new(&stream, 0).enumerate() {
        let original = framed.expect("well framed CTIM packet").bytes();
        let decoded = ctim::decode(original)
            .unwrap_or_else(|e| panic!("CTIM packet {index} decode failed: {e}"));
        let expected_len = decoded.encoded_len().expect("CTIM container is fixed");

        out[..expected_len].fill(0xCC);
        let written = decoded
            .encode(&mut out)
            .unwrap_or_else(|e| panic!("CTIM packet {index} encode failed: {e}"));
        assert_eq!(written, expected_len);

        // Some CTIM containers (e.g. APID_1_Packet, 901 bits) do not end on a byte boundary;
        // verify every defined bit reproduces the original packet bit-for-bit and any trailing
        // undefined padding bits are zeroed.
        let bits = decoder
            .decode(original)
            .expect("interpreted decode")
            .bits_consumed();
        let full_bytes = bits / 8;
        assert_eq!(
            &out[..full_bytes],
            &original[..full_bytes],
            "CTIM packet {index} ({}) full bytes did not round-trip bit-for-bit",
            decoded.container_name()
        );
        let rem_bits = bits % 8;
        if rem_bits > 0 {
            let mask = !((1u8 << (8 - rem_bits)) - 1);
            assert_eq!(
                out[full_bytes],
                original[full_bytes] & mask,
                "CTIM packet {index} ({}) partial final byte did not round-trip bit-for-bit",
                decoded.container_name()
            );
        }
        count += 1;
    }

    assert_eq!(count, 1499);
}

#[test]
fn ctim_string_containers_roundtrip_bit_for_bit() {
    let mut out = [0u8; 4096];
    for apid in [6u16, 10, 28] {
        let payload = 2048usize;
        let mut packet = vec![0u8; 6 + payload];
        let first = 0x0800u16 | (apid & 0x07FF);
        packet[0] = (first >> 8) as u8;
        packet[1] = (first & 0xFF) as u8;
        packet[2] = 0xC0;
        let count = (payload - 1) as u16;
        packet[4] = (count >> 8) as u8;
        packet[5] = (count & 0xFF) as u8;
        for (index, byte) in packet.iter_mut().enumerate().skip(6) {
            *byte = b' ' + (index % 95) as u8;
        }

        let decoded = ctim::decode(&packet).expect("string container decodes");
        let expected_len = decoded.encoded_len().expect("fixed container");
        out[..expected_len].fill(0xAA);
        let written = decoded.encode(&mut out).expect("string container encodes");
        assert_eq!(written, expected_len);
        assert_eq!(
            &out[..written],
            &packet[..written],
            "CTIM string container APID {apid} did not round-trip bit-for-bit"
        );
    }
}

#[test]
fn byte_order_stream_roundtrips_bit_for_bit() {
    let stream =
        std::fs::read(testdata("byte_order_stream.bin")).expect("byte_order stream is present");
    let mut out = [0u8; 256];
    let mut count = 0usize;

    for (index, framed) in PacketIter::new(&stream, 0).enumerate() {
        let original = framed.expect("well framed").bytes();
        let Ok(decoded) = byte_order::decode(original) else {
            continue;
        };
        let expected_len = decoded.encoded_len().expect("fixed layout");
        out.fill(0xEE);
        let written = decoded
            .encode(&mut out)
            .unwrap_or_else(|e| panic!("byte_order packet {index} encode failed: {e}"));
        assert_eq!(written, expected_len);
        assert_eq!(
            &out[..written],
            &original[..written],
            "byte_order packet {index} did not round-trip bit-for-bit"
        );
        count += 1;
    }

    assert_eq!(count, 384);
}

#[test]
fn telecommands_write_fixed_value_entries_on_encode() {
    let set_mode = commands::Setmodecontainer {
        seq_count: 0x1234,
        opcode: 1,
        power: 0,
        mode: 0x05,
    };
    let mut buf = [0xFFu8; 32];
    let written = set_mode.encode(&mut buf).expect("SetMode encodes");
    assert_eq!(written, commands::Setmodecontainer::BYTE_LEN);
    // Base container SYNC fixed value (32 bits at bit 0): 0x1A CF FC 1D
    assert_eq!(&buf[0..4], &[0x1A, 0xCF, 0xFC, 0x1D]);
    assert_eq!(&buf[4..6], &[0x12, 0x34]);
    assert_eq!(buf[6], 1);
    assert_eq!(buf[7], 0);
    // SetModeContainer SPARE fixed value (4 bits = 0xA at bit 64) + MODE (4 bits = 0x5 at bit 68)
    assert_eq!(buf[8], 0xA5);

    let decoded = commands::decode(&buf[..written]).expect("re-decodes");
    assert_eq!(decoded, commands::Packet::Setmodecontainer(set_mode));

    let set_gain = commands::Setgaincontainer {
        seq_count: 0x5678,
        opcode: 2,
        power: 1,
        channel: 3,
        gain: 2.5,
        trim: -42,
    };
    let written = set_gain.encode(&mut buf).expect("SetGain encodes");
    assert_eq!(written, commands::Setgaincontainer::BYTE_LEN);
    assert_eq!(&buf[0..4], &[0x1A, 0xCF, 0xFC, 0x1D]);
    // TRAILER fixed value (16 bits = 0xBEEF at end of container)
    assert_eq!(&buf[written - 2..written], &[0xBE, 0xEF]);
    let decoded = commands::decode(&buf[..written]).expect("re-decodes");
    assert_eq!(decoded, commands::Packet::Setgaincontainer(set_gain));
}

#[test]
fn numeric_edges_and_mil_1750a_roundtrip_values() {
    const BYTES: usize = 80;
    let mut state = 0x2545_F491_4F6C_DD1Du64;
    let mut out = [0u8; BYTES];

    for round in 0..512usize {
        let mut packet = [0u8; BYTES];
        for chunk in packet.chunks_mut(8) {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            let bytes = state.wrapping_mul(0x2545_F491_4F6C_DD1D).to_be_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        let decoded = numeric_edges::decode(&packet).expect("decodes");
        let n = decoded.encode(&mut out).expect("encodes");
        assert_eq!(n, numeric_edges::Numericedges::BYTE_LEN);
        let redecoded = numeric_edges::decode(&out[..n]).expect("re-decodes");

        let mut lhs = Vec::new();
        let mut rhs = Vec::new();
        decoded.for_each_value(|name, raw, _| lhs.push((name, raw)));
        redecoded.for_each_value(|name, raw, _| rhs.push((name, raw)));
        assert_eq!(lhs.len(), rhs.len());
        for ((ln, lv), (rn, rv)) in lhs.iter().zip(rhs.iter()) {
            assert_eq!(ln, rn);
            match (lv, rv) {
                (numeric_edges::Value::Float(a), numeric_edges::Value::Float(b)) => {
                    if a.is_nan() {
                        assert!(b.is_nan(), "round {round} {ln}: NaN lost");
                    } else {
                        assert_eq!(
                            a.to_bits(),
                            b.to_bits(),
                            "round {round} {ln}: float bits differ ({a} vs {b})"
                        );
                    }
                }
                _ => assert_eq!(lv, rv, "round {round} {ln}: value differs"),
            }
        }
    }

    let mil_stream =
        std::fs::read(testdata("mil_1750a_stream.bin")).expect("mil_1750a stream is present");
    let mut mil_out = [0u8; 64];
    let mut mil_count = 0usize;
    for (index, framed) in PacketIter::new(&mil_stream, 0).enumerate() {
        let original = framed.expect("well framed").bytes();
        let Ok(decoded) = mil_1750a::decode(original) else {
            continue;
        };
        let n = decoded
            .encode(&mut mil_out)
            .unwrap_or_else(|e| panic!("mil_1750a packet {index} encode failed: {e}"));
        let redecoded = mil_1750a::decode(&mil_out[..n]).expect("re-decodes");
        let mut lhs = Vec::new();
        let mut rhs = Vec::new();
        decoded.for_each_value(|name, raw, _| lhs.push((name, raw)));
        redecoded.for_each_value(|name, raw, _| rhs.push((name, raw)));
        assert_eq!(lhs.len(), rhs.len());
        for ((ln, lv), (rn, rv)) in lhs.iter().zip(rhs.iter()) {
            assert_eq!(ln, rn);
            match (lv, rv) {
                (mil_1750a::Value::Float(a), mil_1750a::Value::Float(b)) => {
                    if a.is_nan() {
                        assert!(b.is_nan(), "mil_1750a packet {index} {ln}: NaN lost");
                    } else {
                        assert_eq!(
                            a.to_bits(),
                            b.to_bits(),
                            "mil_1750a packet {index} {ln}: float bits differ ({a} vs {b})"
                        );
                    }
                }
                _ => assert_eq!(lv, rv, "mil_1750a packet {index} {ln}: value differs"),
            }
        }
        mil_count += 1;
    }
    assert_eq!(mil_count, 384);
}

#[test]
fn dynamic_containers_report_none_and_dynamic_container_error() {
    let mut buf = [0u8; 4096];

    let idex_stream =
        std::fs::read(testdata("idex/sciData_2023_052_14_45_05")).expect("idex stream");
    let mut idex_dynamic = 0usize;
    let mut idex_fixed = 0usize;
    for framed in PacketIter::new(&idex_stream, 0) {
        let original = framed.expect("well framed").bytes();
        let decoded = idex::decode(original).expect("idex decodes");
        if let Some(len) = decoded.encoded_len() {
            let written = decoded.encode(&mut buf).expect("fixed idex encodes");
            assert_eq!(written, len);
            assert_eq!(&buf[..written], &original[..written]);
            idex_fixed += 1;
        } else {
            assert!(matches!(
                decoded.encode(&mut buf),
                Err(idex::EncodeError::DynamicContainer { .. })
            ));
            idex_dynamic += 1;
        }
    }
    assert!(idex_dynamic > 0, "expected dynamic IDEX packets");
    assert!(idex_fixed > 0, "expected fixed IDEX packets");

    let suda_stream =
        std::fs::read(testdata("suda/sciData_2022_130_17_41_53.spl")).expect("suda stream");
    let mut suda_dynamic = 0usize;
    for framed in PacketIter::new(&suda_stream, 4) {
        let original = framed.expect("well framed").bytes();
        let decoded = suda::decode(original).expect("suda decodes");
        if let Some(len) = decoded.encoded_len() {
            let written = decoded.encode(&mut buf).expect("fixed suda encodes");
            assert_eq!(written, len);
            assert_eq!(&buf[..written], &original[..written]);
        } else {
            assert!(matches!(
                decoded.encode(&mut buf),
                Err(suda::EncodeError::DynamicContainer { .. })
            ));
            suda_dynamic += 1;
        }
    }
    assert!(suda_dynamic > 0, "expected dynamic SUDA packets");
}

#[test]
fn encode_errors_report_buffer_too_short_and_value_out_of_range() {
    let pkt = jpss::JpssAttEphem::default();
    let mut tiny = [0u8; 10];
    let err = pkt.encode(&mut tiny).expect_err("buffer too short");
    assert_eq!(
        err,
        jpss::EncodeError::BufferTooShort {
            needed: jpss::JpssAttEphem::BYTE_LEN,
            got: 10,
        }
    );
    assert!(err.to_string().contains("10"));

    // VERSION is 3 bits (max 7), so 8 must return ValueOutOfRange.
    let bad = jpss::JpssAttEphem {
        version: 8,
        ..jpss::JpssAttEphem::default()
    };
    let mut buf = [0u8; 128];
    let err = bad.encode(&mut buf).expect_err("out of range");
    assert_eq!(err, jpss::EncodeError::ValueOutOfRange { field: "VERSION" });
    assert!(err.to_string().contains("VERSION"));
}
