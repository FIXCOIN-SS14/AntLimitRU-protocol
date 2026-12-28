use crate::{DecodeError, EncodeError, VERSION};

/// Magic identifier at the start of every packet.
pub const MAGIC: [u8; 4] = *b"ALWP";
/// Fixed header length in bytes.
pub const HEADER_LEN: usize = 26;
/// Largest allowed payload in bytes.
pub const MAX_PAYLOAD_LEN: usize = 16 * 1024;
/// Largest allowed `Ping` or `Pong` payload.
pub const MAX_CONTROL_LEN: usize = 64;

/// Kind of message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MessageType {
    /// Client offers versions.
    Hello = 1,
    /// Server selects a version and session.
    HelloAck = 2,
    /// Tunnelled data.
    Data = 3,
    /// Health check request.
    Ping = 4,
    /// Health check reply.
    Pong = 5,
    /// Session termination.
    Close = 6,
    /// Error report.
    Error = 7,
}

impl TryFrom<u8> for MessageType {
    type Error = DecodeError;
    fn try_from(v: u8) -> Result<Self, DecodeError> {
        use MessageType::*;
        Ok(match v {
            1 => Hello,
            2 => HelloAck,
            3 => Data,
            4 => Ping,
            5 => Pong,
            6 => Close,
            7 => Error,
            other => return Err(DecodeError::UnknownType(other)),
        })
    }
}

impl MessageType {
    /// Whether a payload of `len` bytes is allowed for this type.
    pub fn allows_length(self, len: usize) -> bool {
        match self {
            Self::Hello => (2..=17).contains(&len),
            Self::HelloAck => len == 1,
            Self::Data => len <= MAX_PAYLOAD_LEN,
            Self::Ping | Self::Pong => len <= MAX_CONTROL_LEN,
            Self::Close => len == 0,
            Self::Error => len == 2,
        }
    }
}

/// Header flags. All bits are reserved in version 1.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Flags(pub u16);

/// One ALWP packet. All integers are big-endian on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    /// Message type.
    pub message_type: MessageType,
    /// Flags, must be zero in version 1.
    pub flags: Flags,
    /// Session identifier, zero before assignment.
    pub session_id: u64,
    /// Per-direction sequence number.
    pub sequence: u64,
    /// Message payload.
    pub payload: Vec<u8>,
}

impl Packet {
    /// Serialized header. Fails if the payload length is not allowed for the type.
    pub fn header(&self) -> Result<[u8; HEADER_LEN], EncodeError> {
        let len = self.payload.len();
        if !self.message_type.allows_length(len) {
            return Err(EncodeError::BadLength(len));
        }
        let mut h = [0u8; HEADER_LEN];
        h[0..4].copy_from_slice(&MAGIC);
        h[4] = VERSION;
        h[5] = self.message_type as u8;
        h[6..8].copy_from_slice(&self.flags.0.to_be_bytes());
        h[8..16].copy_from_slice(&self.session_id.to_be_bytes());
        h[16..24].copy_from_slice(&self.sequence.to_be_bytes());
        h[24..26].copy_from_slice(&(len as u16).to_be_bytes());
        Ok(h)
    }

    /// Serialize as header and payload.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut out = self.header()?.to_vec();
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// Parse one packet from the start of `buf`, returning it and the bytes consumed.
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), DecodeError> {
        // Reject a wrong magic early, even on a partial read.
        let n = buf.len().min(MAGIC.len());
        if buf[..n] != MAGIC[..n] {
            return Err(DecodeError::BadMagic);
        }
        if buf.len() < HEADER_LEN {
            return Err(DecodeError::Incomplete { needed: HEADER_LEN });
        }
        if buf[4] != VERSION {
            return Err(DecodeError::UnsupportedVersion(buf[4]));
        }
        let message_type = MessageType::try_from(buf[5])?;
        let flags = u16::from_be_bytes([buf[6], buf[7]]);
        if flags != 0 {
            return Err(DecodeError::ReservedFlags(flags));
        }
        let len = usize::from(u16::from_be_bytes([buf[24], buf[25]]));
        if !message_type.allows_length(len) {
            return Err(DecodeError::BadLength(len));
        }
        let total = HEADER_LEN + len;
        if buf.len() < total {
            return Err(DecodeError::Incomplete { needed: total });
        }
        let u64_at = |i: usize| {
            let mut b = [0u8; 8];
            b.copy_from_slice(&buf[i..i + 8]);
            u64::from_be_bytes(b)
        };
        let packet = Self {
            message_type,
            flags: Flags(flags),
            session_id: u64_at(8),
            sequence: u64_at(16),
            payload: buf[HEADER_LEN..total].to_vec(),
        };
        Ok((packet, total))
    }
}
