//! Client and node over real TCP on localhost.

use std::sync::Arc;

use alru_core::{serve, Client};
use alru_monitor::Traffic;
use alru_protocol::MAX_PAYLOAD_LEN;
use alru_security::{client_config, server_config, Authority};
use tokio::net::TcpListener;

#[tokio::test]
async fn session_echo_and_accounting() {
    let ca = Authority::generate().unwrap();
    let node = ca.issue_server("node.test").unwrap();
    let user = ca.issue_client("user").unwrap();
    let sc = server_config(ca.certificate(), &node).unwrap();
    let cc = client_config(ca.certificate(), &user).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server_traffic = Arc::new(Traffic::default());
    let counters = server_traffic.clone();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        serve(tcp, sc, counters).await
    });
    let traffic = Arc::new(Traffic::default());
    let mut client = Client::connect(address, "node.test", cc, traffic.clone())
        .await
        .unwrap();
    client.ping().await.unwrap();
    let data = vec![42; MAX_PAYLOAD_LEN];
    assert_eq!(client.echo(&data).await.unwrap(), data);
    client.close().await.unwrap();
    server.await.unwrap().unwrap();
    assert_eq!(traffic.sent(), server_traffic.received());
    assert_eq!(traffic.received(), server_traffic.sent());
    assert!(traffic.sent() > MAX_PAYLOAD_LEN as u64);
}
