#![no_main]

use libfuzzer_sys::fuzz_target;
use xtce_pus::{
    Clcw, MAX_HIL_FRAME_LEN, PusPacket, PusResponder, TcFrameHeader, TcTransferFrame,
    bch63_56_decode, decode_cltu,
};

fuzz_target!(|data: &[u8]| {
    let _ = PusPacket::parse(data);

    let mut responder = PusResponder::new(0x010, 0x0001);
    let mut out_frames = [[0u8; MAX_HIL_FRAME_LEN]; 4];
    let mut out_lens = [0usize; 4];
    let _ = responder.process_telecommand(data, &mut out_frames, &mut out_lens);

    let _ = TcFrameHeader::parse(data);
    let _ = TcTransferFrame::parse(data, false);
    let _ = TcTransferFrame::parse(data, true);

    let mut cltu_out = vec![0u8; data.len().saturating_add(16)];
    let _ = decode_cltu(data, &mut cltu_out);

    if data.len() >= 8 {
        let mut block = [
            data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
        ];
        let _ = bch63_56_decode(&mut block);
    }

    if data.len() >= 4 {
        let _ = Clcw::parse([data[0], data[1], data[2], data[3]]);
    }
});
