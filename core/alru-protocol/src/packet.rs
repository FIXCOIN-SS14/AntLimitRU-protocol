use crate::{DecodeError, EncodeError, VERSION};

/// Magic identifier at the start of every packet.
pub const MAGIC: [u8; 4] = *b"ALWP";
/// Fixed header length in bytes.
pub const HEADER_LEN: usize = 26;
/// Authentication tag length in bytes.
pub const TAG_LEN: usize = 16;
/// Largest allowed payload in bytes.
pub const MAX_PAYLOAD_LEN: usize = 16 * 1024;

/// Kind of message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MessageType {
    /// Client offers versions.
    Hello = 1,
    /// Server selects a version and session.
    HelloAck = 2,
    /// Authentication data.
    Auth = 3,
    /// Authentication result.
    AuthAck = 4,
    /// Tunnelled data.
    Data = 5,
    /// Health check request.
    Ping = 6,
    /// Health check reply.
    Pong = 7,
    /// Key rotation.
    KeyUpdate = 8,
    /// Session termination.
    Close = 9,
    /// Error report.
    Error = 10,
}

impl TryFrom<u8> for MessageType {
    type Error = DecodeError;
    fn try_from(v: u8) -> Result<Self, DecodeError> {
        use MessageType::*;
        Ok(match v {
            1 => Hello,
            2 => HelloAck,
            3 => Auth,
            4 => AuthAck,
            5 => Data,
            6 => Ping,
            7 => Pong,
            8 => KeyUpdate,
            9 => Close,
            10 => Error,
            other => return Err(DecodeError::UnknownType(other)),
        })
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
    /// Authentication tag. NOT verified by this crate.
    pub tag: [u8; TAG_LEN],
}

impl Packet {
    /// Header bytes; a secure layer must authenticate these.
    pub fn header(&self) -> Result<[u8; HEADER_LEN], EncodeError> {
        let len = self.payload.len();
        if len > MAX_PAYLOAD_LEN {
            return Err(EncodeError::PayloadTooLarge(len));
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

    /// Serialize as header, payload, tag.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut out = self.header()?.to_vec();
        out.extend_from_slice(&self.payload);
        out.extend_from_slice(&self.tag);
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
        if len > MAX_PAYLOAD_LEN {
            return Err(DecodeError::PayloadTooLarge(len));
        }
        let total = HEADER_LEN + len + TAG_LEN;
        if buf.len() < total {
            return Err(DecodeError::Incomplete { needed: total });
        }
        let u64_at = |i: usize| {
            let mut b = [0u8; 8];
            b.copy_from_slice(&buf[i..i + 8]);
            u64::from_be_bytes(b)
        };
        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(&buf[HEADER_LEN + len..total]);
        let packet = Self {
            message_type,
            flags: Flags(flags),
            session_id: u64_at(8),
            sequence: u64_at(16),
            payload: buf[HEADER_LEN..HEADER_LEN + len].to_vec(),
            tag,
        };
        Ok((packet, total))
    }
}
