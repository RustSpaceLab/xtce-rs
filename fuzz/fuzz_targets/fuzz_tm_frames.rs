#![no_main]

use libfuzzer_sys::fuzz_target;
use xtce_decode::{
    ccsds::PacketIter,
    time::absolute_time_to_utc,
    tm_frame::{TmFrameConfig, TmFrameHeader, TmFrameReassembler, verify_fecf},
};

fuzz_target!(|data: &[u8]| {
    let _ = TmFrameHeader::parse(data);
    let _ = verify_fecf(data);

    let frame_lengths = [data.len(), 6, 8, 12, 32, 64, 223, 1115];
    let vc_filter = data.first().map(|&b| match b % 10 {
        0 => None,
        n => Some(n - 1),
    });

    for &frame_len in &frame_lengths {
        for has_fecf in [false, true] {
            for virtual_channel in [None, vc_filter.flatten()] {
                let mut reassembler = TmFrameReassembler::new(TmFrameConfig {
                    frame_length: frame_len,
                    has_fecf,
                    virtual_channel,
                });

                let _ = reassembler.push_frame_with(data, |_pkt| {});

                if frame_len > 0 && data.len() >= frame_len {
                    reassembler.reset();
                    for chunk in data.chunks_exact(frame_len) {
                        let _ = reassembler.push_frame_with(chunk, |_pkt| {});
                    }
                }
            }
        }
    }

    for item in PacketIter::new(data, 0) {
        if item.is_err() {
            break;
        }
    }

    if data.len() >= 8 {
        let mut secs_bytes = [0u8; 8];
        secs_bytes.copy_from_slice(&data[..8]);
        let secs = f64::from_le_bytes(secs_bytes);
        if let Ok(epoch) = std::str::from_utf8(&data[8..]) {
            let _ = absolute_time_to_utc(epoch, secs);
        }
    }
});
