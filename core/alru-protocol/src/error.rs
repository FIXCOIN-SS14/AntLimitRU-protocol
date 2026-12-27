use core::fmt;

/// Reason a byte sequence was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// More bytes are needed; `needed` is the minimum total length.
    Incomplete {
        /// Minimum number of bytes required.
        needed: usize,
    },
    /// Magic identifier mismatch.
    BadMagic,
    /// Protocol version is not supported.
    UnsupportedVersion(u8),
    /// Unknown message type.
    UnknownType(u8),
    /// Reserved flag bits are set.
    ReservedFlags(u16),
    /// Declared payload length exceeds the limit.
    PayloadTooLarge(usize),
    /// Payload contents are malformed.
    MalformedPayload,
}

/// Reason a packet could not be serialized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodeError {
    /// Payload exceeds [`crate::MAX_PAYLOAD_LEN`].
    PayloadTooLarge(usize),
}

/// Code carried in the payload of an `Error` message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum ErrorCode {
    /// Peer sent an invalid packet.
    Malformed = 1,
    /// No common protocol version.
    Version = 2,
    /// Authentication failed.
    Auth = 3,
    /// Unexpected message for the session state.
    State = 4,
    /// Internal failure.
    Internal = 5,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ALWP decode error: {self:?}")
    }
}
impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ALWP encode error: {self:?}")
    }
}
impl std::error::Error for DecodeError {}
impl std::error::Error for EncodeError {}
