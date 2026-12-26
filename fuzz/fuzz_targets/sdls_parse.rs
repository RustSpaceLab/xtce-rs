#![no_main]

use libfuzzer_sys::fuzz_target;
use xtce_pus::sdls::{
    SDLS_HEADER_LEN, SDLS_IV_SALT_LEN, SDLS_KEY_LEN, SDLS_OVERHEAD_LEN, SdlsSecurityAssociation,
    SdlsSecurityHeader, SdlsServiceType,
};

const TEST_KEY: [u8; SDLS_KEY_LEN] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
];
const TEST_IV_SALT: [u8; SDLS_IV_SALT_LEN] = [0xDE, 0xAD, 0xBE, 0xEF];
const TEST_SPI: u16 = 0x0001;
const MAX_ROUNDTRIP_PAYLOAD: usize = 256;

fuzz_target!(|data: &[u8]| {
    let parsed_header = SdlsSecurityHeader::parse(data);
    if let Ok(header) = parsed_header {
        let _ = header.sequence_number();
        let mut hdr_buf = [0u8; SDLS_HEADER_LEN];
        let _ = header.encode(&mut hdr_buf);
    }

    let dynamic_spi = parsed_header.map_or(TEST_SPI, |header| header.spi);
    let aad_len = usize::from(data.first().copied().unwrap_or(0)).min(data.len());
    let aad = data.get(..aad_len).unwrap_or(&[]);
    let secured = data.get(aad_len..).unwrap_or(&[]);

    let mut out = vec![0u8; data.len().saturating_sub(SDLS_OVERHEAD_LEN)];

    for service_type in [
        SdlsServiceType::AuthenticatedEncryption,
        SdlsServiceType::AuthenticationOnly,
    ] {
        // Test with fixed SPI (exercises UnknownSpi and matching SPI paths).
        let mut fixed_sa =
            SdlsSecurityAssociation::new(TEST_SPI, service_type, TEST_KEY, TEST_IV_SALT);
        let _ = fixed_sa.process_security(&[], data, &mut out);
        let _ = fixed_sa.process_security(aad, secured, &mut out);

        // Test with header-derived SPI so fuzzing reaches replay window and tag verification.
        let mut matched_sa =
            SdlsSecurityAssociation::new(dynamic_spi, service_type, TEST_KEY, TEST_IV_SALT);
        let _ = matched_sa.process_security(&[], data, &mut out);
        let _ = matched_sa.process_security(aad, secured, &mut out);

        // Exercise apply_security -> process_security round-trip and tamper/replay paths.
        if !data.is_empty() {
            let payload_len = data.len().min(MAX_ROUNDTRIP_PAYLOAD);
            if let Some(payload) = data.get(..payload_len) {
                let mut tx_sa =
                    SdlsSecurityAssociation::new(TEST_SPI, service_type, TEST_KEY, TEST_IV_SALT);
                let mut secured_buf = [0u8; MAX_ROUNDTRIP_PAYLOAD + SDLS_OVERHEAD_LEN];
                if let Ok(written) = tx_sa.apply_security(aad, payload, &mut secured_buf) {
                    if let Some(frame) = secured_buf.get_mut(..written) {
                        let mut rx_sa = SdlsSecurityAssociation::new(
                            TEST_SPI,
                            service_type,
                            TEST_KEY,
                            TEST_IV_SALT,
                        );
                        let mut plain_buf = [0u8; MAX_ROUNDTRIP_PAYLOAD];
                        let _ = rx_sa.process_security(aad, frame, &mut plain_buf);
                        // Replayed frame must be rejected.
                        let _ = rx_sa.process_security(aad, frame, &mut plain_buf);

                        // Mutated frame must fail authentication without poisoning replay window.
                        if let Some(last) = frame.last_mut() {
                            *last ^= 0x01;
                        }
                        let _ = rx_sa.process_security(aad, frame, &mut plain_buf);
                    }
                }
            }
        }
    }
});
