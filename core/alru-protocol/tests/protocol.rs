//! Wire format tests for ALWP v1.

use alru_protocol::*;

fn sample(len: usize) -> Packet {
    Packet {
        message_type: MessageType::Data,
        flags: Flags::default(),
        session_id: 0x0102_0304_0506_0708,
        sequence: 9,
        payload: vec![0xAB; len],
        tag: [7; TAG_LEN],
    }
}

#[test]
fn round_trip_at_limits() {
    for len in [0, 1, MAX_PAYLOAD_LEN] {
        let p = sample(len);
        let b = p.encode().unwrap();
        assert_eq!(Packet::decode(&b).unwrap(), (p, b.len()));
    }
}

#[test]
fn wire_layout_is_stable() {
    let b = sample(2).encode().unwrap();
    assert_eq!(&b[..8], b"ALWP\x01\x05\x00\x00");
    assert_eq!(&b[8..16], &[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(&b[16..26], &[0, 0, 0, 0, 0, 0, 0, 9, 0, 2]);
    assert_eq!(b.len(), HEADER_LEN + 2 + TAG_LEN);
}

#[test]
fn every_truncation_is_incomplete() {
    let b = sample(5).encode().unwrap();
    for n in 0..b.len() {
        assert!(matches!(
            Packet::decode(&b[..n]),
            Err(DecodeError::Incomplete { .. })
        ));
    }
}

#[test]
fn stream_of_two_packets() {
    let mut b = sample(1).encode().unwrap();
    let first = b.len();
    b.extend(sample(3).encode().unwrap());
    assert_eq!(Packet::decode(&b).unwrap().1, first);
    assert_eq!(Packet::decode(&b[first..]).unwrap().0, sample(3));
}

#[test]
fn rejects_invalid_fields() {
    let good = sample(0).encode().unwrap();
    let with = |i: usize, v: u8| {
        let mut b = good.clone();
        b[i] = v;
        Packet::decode(&b).unwrap_err()
    };
    assert_eq!(with(0, b'X'), DecodeError::BadMagic);
    assert_eq!(with(4, 2), DecodeError::UnsupportedVersion(2));
    assert_eq!(with(5, 0), DecodeError::UnknownType(0));
    assert_eq!(with(7, 1), DecodeError::ReservedFlags(1));
    assert_eq!(with(24, 0xFF), DecodeError::PayloadTooLarge(0xFF00));
    assert!(sample(MAX_PAYLOAD_LEN + 1).encode().is_err());
}

#[test]
fn random_input_never_panics() {
    let mut x = 0x2545_F491_4F6C_DD1D_u64;
    for _ in 0..20_000 {
        let mut b = sample(8).encode().unwrap();
        for _ in 0..4 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let i = (x as usize) % b.len();
            b[i] = (x >> 32) as u8;
        }
        let _ = Packet::decode(&b[..(x as usize) % (b.len() + 1)]);
        let _ = decode_versions(&b[26..]);
    }
}

#[test]
fn replay_window() {
    let mut w = ReplayWindow::default();
    assert!(w.accept(100));
    assert!(!w.accept(100));
    assert!(w.accept(99));
    assert!(!w.accept(99));
    assert!(w.accept(37));
    assert!(!w.accept(36));
    assert!(w.accept(1000));
    assert!(!w.accept(100));
    assert!(w.accept(u64::MAX));
    assert!(!w.accept(u64::MAX));
}

#[test]
fn version_negotiation() {
    assert_eq!(negotiate(&[1, 2], &[2, 3]), Some(2));
    assert_eq!(negotiate(&[1], &[2]), None);
    let p = encode_versions(SUPPORTED_VERSIONS).unwrap();
    assert_eq!(decode_versions(&p).unwrap(), SUPPORTED_VERSIONS);
    assert!(decode_versions(&[2, 1]).is_err());
    assert!(encode_versions(&[]).is_err());
}
