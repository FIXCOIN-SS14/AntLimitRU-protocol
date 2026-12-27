//! In-memory TLS handshake tests.

use std::io::{Read, Write};

use alru_security::*;
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, ServerConnection};

fn connect(
    client_ca: &Authority,
    client_id: &Identity,
    server_ca: &Authority,
    name: &'static str,
) -> Result<(ClientConnection, ServerConnection), rustls::Error> {
    let server_id = server_ca.issue_server("node.test").unwrap();
    let sc = server_config(server_ca.certificate(), &server_id).unwrap();
    let cc = client_config(client_ca.certificate(), client_id).unwrap();
    let mut c = ClientConnection::new(cc, ServerName::try_from(name).unwrap())?;
    let mut s = ServerConnection::new(sc)?;
    for _ in 0..8 {
        let mut up = Vec::new();
        while c.wants_write() {
            c.write_tls(&mut up).unwrap();
        }
        let mut r = &up[..];
        while !r.is_empty() {
            s.read_tls(&mut r).unwrap();
            s.process_new_packets()?;
        }
        let mut down = Vec::new();
        while s.wants_write() {
            s.write_tls(&mut down).unwrap();
        }
        let mut r = &down[..];
        while !r.is_empty() {
            c.read_tls(&mut r).unwrap();
            c.process_new_packets()?;
        }
    }
    Ok((c, s))
}

#[test]
fn mutual_auth_and_data() {
    let ca = Authority::generate().unwrap();
    let id = ca.issue_client("alice").unwrap();
    let (mut c, mut s) = connect(&ca, &id, &ca, "node.test").unwrap();
    assert!(!c.is_handshaking() && !s.is_handshaking());
    assert_eq!(c.alpn_protocol(), Some(ALPN));
    assert_eq!(c.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
    c.writer().write_all(b"secret payload").unwrap();
    let mut wire = Vec::new();
    c.write_tls(&mut wire).unwrap();
    assert!(!wire.windows(6).any(|w| w == b"secret"));
    s.read_tls(&mut &wire[..]).unwrap();
    s.process_new_packets().unwrap();
    let mut got = [0; 14];
    s.reader().read_exact(&mut got).unwrap();
    assert_eq!(&got, b"secret payload");
}

#[test]
fn rejects_foreign_client() {
    let ca = Authority::generate().unwrap();
    let other = Authority::generate().unwrap();
    let id = other.issue_client("mallory").unwrap();
    // The client trusts the right CA but presents a foreign certificate.
    assert!(connect(&ca, &id, &ca, "node.test").is_err());
}

#[test]
fn rejects_foreign_server_and_wrong_name() {
    let ca = Authority::generate().unwrap();
    let other = Authority::generate().unwrap();
    let id = ca.issue_client("alice").unwrap();
    assert!(connect(&ca, &id, &other, "node.test").is_err());
    assert!(connect(&ca, &id, &ca, "evil.test").is_err());
}
