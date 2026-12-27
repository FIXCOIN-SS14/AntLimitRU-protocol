//! ALWP (AntiLimitRU Wire Protocol), version 1: framing and validation.
//!
//! This crate provides **no encryption or authentication**. It only carries
//! the 16-byte tag field that a secure layer will fill and verify.
//! See `docs/en/ALWP.md`.

mod error;
mod packet;
mod replay;
mod version;

pub use error::{DecodeError, EncodeError, ErrorCode};
pub use packet::{Flags, MessageType, Packet, HEADER_LEN, MAGIC, MAX_PAYLOAD_LEN, TAG_LEN};
pub use replay::{ReplayWindow, WINDOW_SIZE};
pub use version::{decode_versions, encode_versions, negotiate, SUPPORTED_VERSIONS, VERSION};
