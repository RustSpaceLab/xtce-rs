#![no_main]

use libfuzzer_sys::fuzz_target;
use xtce_decode::aos_frame::{AosFrameConfig, AosFrameHeader, AosFrameReassembler};

fuzz_target!(|data: &[u8]| {
    if let Ok(header) = AosFrameHeader::parse(data) {
        let _ = header.is_only_idle_data();
        let _ = header.has_no_packet_start();
    }

    let flags = data.first().copied().unwrap_or(0);
    let insert_zone_len = usize::from(data.get(1).copied().unwrap_or(0) & 0x0F);
    let vc_filter = match flags % 8 {
        0 => None,
        1 => Some(64), // Exercise InvalidVirtualChannel error path.
        _ => Some(flags & 0x3F),
    };

    let frame_lengths = [data.len(), 8, 12, 32, 64, 223];
    let insert_zones = [0usize, insert_zone_len];

    for &frame_length in &frame_lengths {
        for &insert_zone_length in &insert_zones {
            for has_ocf in [false, true] {
                for has_fecf in [false, true] {
                    for virtual_channel in [None, vc_filter] {
                        let mut reassembler = AosFrameReassembler::new(AosFrameConfig {
                            frame_length,
                            insert_zone_length,
                            has_ocf,
                            has_fecf,
                            virtual_channel,
                        });

                        let _ = reassembler.config();
                        let _ = reassembler.push_frame_with(data, |_pkt| {});
                        let _ = reassembler.has_partial_packet();

                        if frame_length > 0 && frame_length < data.len() {
                            reassembler.reset();
                            for chunk in data.chunks_exact(frame_length) {
                                let _ = reassembler.push_frame_with(chunk, |_pkt| {});
                            }
                            let _ = reassembler.has_partial_packet();
                        }
                    }
                }
            }
        }
    }
});
