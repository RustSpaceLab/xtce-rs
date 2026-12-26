#![no_main]

use libfuzzer_sys::fuzz_target;
use xtce_pus::cfdp::{
    AckPdu, CFDP_MAX_HEADER_LEN, CfdpHeader, CfdpPduType, CfdpReceiver, EofPdu, FileDataPdu,
    FinishedPdu, MetadataPdu, NakPdu, cfdp_checksum,
};

const MAX_RECEIVER_FILE_BYTES: usize = 512;
const MAX_STREAM_PDUS: usize = 16;

fn exercise_directive(body: &[u8], receiver: &mut CfdpReceiver<MAX_RECEIVER_FILE_BYTES>) {
    if let Ok(meta) = MetadataPdu::parse(body) {
        let _ = receiver.ingest_metadata(&meta);
    }
    if let Ok(eof) = EofPdu::parse(body) {
        let _ = receiver.finalize_eof(&eof);
    }
    let _ = FinishedPdu::parse(body);
    let _ = AckPdu::parse(body);
    if let Ok(nak) = NakPdu::parse(body) {
        let count = nak.segment_count().min(16);
        for idx in 0..count {
            let _ = nak.segment(idx);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    // Parse raw input directly as header and as every PDU body type.
    if let Ok((header, hdr_len)) = CfdpHeader::parse(data) {
        let _ = header.wire_len();
        let mut hdr_buf = [0u8; CFDP_MAX_HEADER_LEN];
        let _ = header.encode(header.data_field_len, &mut hdr_buf);

        if let Some(body) = data.get(hdr_len..) {
            let mut single_rx = CfdpReceiver::<MAX_RECEIVER_FILE_BYTES>::new();
            match header.pdu_type {
                CfdpPduType::FileData => {
                    if let Ok(fd) = FileDataPdu::parse(body) {
                        let _ = single_rx.ingest_file_data(&fd);
                    }
                }
                CfdpPduType::FileDirective => {
                    exercise_directive(body, &mut single_rx);
                }
            }
        }
    }

    let mut direct_rx = CfdpReceiver::<MAX_RECEIVER_FILE_BYTES>::new();
    // Exercise MissingMetadata paths before attempting metadata ingestion.
    if let Ok(fd) = FileDataPdu::parse(data) {
        let _ = direct_rx.ingest_file_data(&fd);
    }
    if let Ok(eof) = EofPdu::parse(data) {
        let _ = direct_rx.finalize_eof(&eof);
    }
    exercise_directive(data, &mut direct_rx);
    if let Ok(fd) = FileDataPdu::parse(data) {
        let _ = direct_rx.ingest_file_data(&fd);
    }
    let _ = direct_rx.file_bytes();
    let _ = direct_rx.computed_checksum();
    direct_rx.reset();

    // Exercise checksum calculation with arbitrary byte alignment.
    let offset = data
        .get(..4)
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
        .map_or(0, u32::from_be_bytes);
    let _ = cfdp_checksum(offset, data);

    // Feed a sequence of length-prefixed PDUs from `data` into a single CfdpReceiver<512>
    // so multi-step transactions (Metadata -> FileData* -> EOF) are exercised together.
    let mut stream_rx = CfdpReceiver::<MAX_RECEIVER_FILE_BYTES>::new();
    let mut rest = data;
    for _ in 0..MAX_STREAM_PDUS {
        let Some((&len_byte, after_len)) = rest.split_first() else {
            break;
        };
        let chunk_len = usize::from(len_byte);
        let Some((chunk, next)) = after_len.split_at_checked(chunk_len) else {
            break;
        };
        rest = next;

        if let Ok((hdr, hdr_len)) = CfdpHeader::parse(chunk) {
            if let Some(body) = chunk.get(hdr_len..) {
                let data_len = usize::from(hdr.data_field_len).min(body.len());
                if let Some(field) = body.get(..data_len) {
                    match hdr.pdu_type {
                        CfdpPduType::FileData => {
                            if let Ok(fd) = FileDataPdu::parse(field) {
                                let _ = stream_rx.ingest_file_data(&fd);
                            }
                        }
                        CfdpPduType::FileDirective => {
                            exercise_directive(field, &mut stream_rx);
                        }
                    }
                }
            }
        } else {
            exercise_directive(chunk, &mut stream_rx);
            if let Ok(fd) = FileDataPdu::parse(chunk) {
                let _ = stream_rx.ingest_file_data(&fd);
            }
        }
    }

    let _ = stream_rx.file_bytes();
    let _ = stream_rx.computed_checksum();
});
