#![no_main]

use libfuzzer_sys::fuzz_target;
use xtce_decode::uslp_frame::{
    UslpFrameConfig, UslpFrameHeader, UslpFrameReassembler, UslpTfdfHeader, parse_stream_frame_len,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(header) = UslpFrameHeader::parse(data) {
        let _ = header.header_len();
        let _ = header.total_frame_len();
    }

    if let Ok(tfdf) = UslpTfdfHeader::parse(data) {
        let _ = tfdf.header_len();
    }

    let _ = parse_stream_frame_len(data);

    let b0 = data.first().copied().unwrap_or(0);
    let b1 = data.get(1).copied().unwrap_or(0);
    let insert_zone_len = usize::from(b1 & 0x0F);

    let vc_filter = match b0 % 6 {
        0 => None,
        1 => Some(64), // Exercise InvalidVirtualChannel error path.
        _ => Some(b0 & 0x3F),
    };
    let map_filter = match b1 % 6 {
        0 => None,
        1 => Some(16), // Exercise InvalidMapId error path.
        _ => Some(b1 & 0x0F),
    };

    for insert_zone_length in [0usize, insert_zone_len] {
        for has_fecf in [false, true] {
            for virtual_channel in [None, vc_filter] {
                for map_id in [None, map_filter] {
                    let config = UslpFrameConfig {
                        insert_zone_length,
                        has_fecf,
                        virtual_channel,
                        map_id,
                    };
                    let Ok(mut reassembler) = UslpFrameReassembler::new(config) else {
                        continue;
                    };

                    let _ = reassembler.config();
                    let _ = reassembler.push_frame_with(data, |_pkt| {});
                    let _ = reassembler.has_partial_packet();

                    reassembler.reset();
                    let _ = reassembler.push_stream_with(data, |_pkt| {});
                    let _ = reassembler.has_partial_packet();
                }
            }
        }
    }
});
