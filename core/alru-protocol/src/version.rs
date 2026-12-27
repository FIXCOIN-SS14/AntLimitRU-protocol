use crate::DecodeError;

/// Protocol version implemented by this crate.
pub const VERSION: u8 = 1;
/// All supported versions.
pub const SUPPORTED_VERSIONS: &[u8] = &[VERSION];

/// Highest version present in both lists.
pub fn negotiate(ours: &[u8], theirs: &[u8]) -> Option<u8> {
    ours.iter().copied().filter(|v| theirs.contains(v)).max()
}

/// `Hello` payload: count byte followed by versions (1 to 16 entries).
pub fn encode_versions(versions: &[u8]) -> Result<Vec<u8>, DecodeError> {
    if versions.is_empty() || versions.len() > 16 {
        return Err(DecodeError::MalformedPayload);
    }
    let mut out = vec![versions.len() as u8];
    out.extend_from_slice(versions);
    Ok(out)
}

/// Parse a `Hello` payload.
pub fn decode_versions(payload: &[u8]) -> Result<&[u8], DecodeError> {
    match payload.split_first() {
        Some((&n, rest)) if (1..=16).contains(&n) && rest.len() == usize::from(n) => Ok(rest),
        _ => Err(DecodeError::MalformedPayload),
    }
}
