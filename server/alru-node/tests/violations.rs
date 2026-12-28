//! A node must answer a misbehaving client with the right `Error` code.

use std::sync::Arc;

use alru_core::serve;
use alru_monitor::Traffic;
use alru_protocol::{ErrorCode, Flags, MessageType, Packet};
use alru_security::rustls_types::ServerName;
use alru_security::{client_config, server_config, Authority};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

fn raw(message_type: MessageType, session_id: u64, sequence: u64, payload: &[u8]) -> Vec<u8> {
    Packet {
        message_type,
        flags: Flags::default(),
        session_id,
        sequence,
        payload: payload.to_vec(),
    }
    .encode()
    .unwrap()
}

/// Send raw bytes; return the code of the last packet the node sends.
async fn attack(bytes: Vec<u8>) -> ErrorCode {
    let ca = Authority::generate().unwrap();
    let node = ca.issue_server("node.test").unwrap();
    let user = ca.issue_client("user").unwrap();
    let sc = server_config(ca.certificate(), &node).unwrap();
    let cc = client_config(ca.certificate(), &user).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        serve(tcp, sc, Arc::new(Traffic::default())).await
    });
    let tcp = TcpStream::connect(address).await.unwrap();
    let name = ServerName::try_from("node.test").unwrap();
    let mut tls = TlsConnector::from(cc).connect(name, tcp).await.unwrap();
    tls.write_all(&bytes).await.unwrap();
    let mut reply = Vec::new();
    tls.read_to_end(&mut reply).await.unwrap();
    assert!(server.await.unwrap().is_err());
    let mut rest = &reply[..];
    loop {
        let (packet, used) = Packet::decode(rest).unwrap();
        rest = &rest[used..];
        if rest.is_empty() {
            assert_eq!(packet.message_type, MessageType::Error);
            let code = u16::from_be_bytes([packet.payload[0], packet.payload[1]]);
            return ErrorCode::try_from(code).unwrap();
        }
    }
}

#[tokio::test]
async fn violations_are_reported() {
    let hello = raw(MessageType::Hello, 0, 0, &[1, 1]);
    let after_hello = |next: Vec<u8>| [hello.clone(), next].concat();
    assert_eq!(attack(vec![b'X'; 26]).await, ErrorCode::Malformed);
    let mut newer = hello.clone();
    newer[4] = 9;
    assert_eq!(attack(newer).await, ErrorCode::Version);
    let foreign = raw(MessageType::Hello, 0, 0, &[1, 9]);
    assert_eq!(attack(foreign).await, ErrorCode::Version);
    let early = raw(MessageType::Data, 0, 0, b"x");
    assert_eq!(attack(early).await, ErrorCode::State);
    // The node assigns IDs, so u64::MAX is never a valid one here.
    let wrong = after_hello(raw(MessageType::Ping, u64::MAX, 1, &[]));
    assert_eq!(attack(wrong).await, ErrorCode::State);
    let repeated = after_hello(hello.clone());
    assert_eq!(attack(repeated).await, ErrorCode::State);
}
