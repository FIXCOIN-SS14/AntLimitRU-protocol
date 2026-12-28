//! ALWP (AntiLimitRU Wire Protocol), version 1: framing and validation.
//!
//! ALWP has no encryption of its own: it must run inside an authenticated,
//! encrypted, ordered stream (TLS 1.3).
//! See `docs/en/ALWP.md`.

mod error;
mod packet;
mod version;

pub use error::{DecodeError, EncodeError, ErrorCode};
pub use packet::{Flags, MessageType, Packet, HEADER_LEN, MAGIC, MAX_CONTROL_LEN, MAX_PAYLOAD_LEN};
pub use version::{decode_versions, encode_versions, negotiate, SUPPORTED_VERSIONS, VERSION};
