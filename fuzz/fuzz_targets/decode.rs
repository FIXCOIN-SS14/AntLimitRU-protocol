#![no_main]
use alru_protocol::{decode_versions, Packet};
use libfuzzer_sys::fuzz_target;

// Decoding must never panic, and what decodes must re-encode to the same bytes.
fuzz_target!(|data: &[u8]| {
    let _ = decode_versions(data);
    if let Ok((packet, used)) = Packet::decode(data) {
        assert_eq!(packet.encode().unwrap(), data[..used]);
    }
});
