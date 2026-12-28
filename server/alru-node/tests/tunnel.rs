//! Tunnel over localhost with channels in place of adapters.

use std::sync::Arc;

use alru_core::{tunnel, Client};
use alru_monitor::Traffic;
use alru_security::{client_config, server_config, Authority};
use tokio::net::TcpListener;
use tokio::sync::mpsc::channel;

fn packet(source: [u8; 4], destination: [u8; 4], mark: u8) -> Vec<u8> {
    let mut p = vec![0; 21];
    p[0] = 0x45;
    p[12..16].copy_from_slice(&source);
    p[16..20].copy_from_slice(&destination);
    p[20] = mark;
    p
}

#[tokio::test]
async fn packets_flow_both_ways_and_spoofing_is_dropped() {
    let ca = Authority::generate().unwrap();
    let node = ca.issue_server("node.test").unwrap();
    let user = ca.issue_client("user").unwrap();
    let sc = server_config(ca.certificate(), &node).unwrap();
    let cc = client_config(ca.certificate(), &user).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();

    let (node_in, mut node_from) = channel(8);
    let (node_to, mut node_out) = channel(8);
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let traffic = Arc::new(Traffic::default());
        tunnel::serve(tcp, sc, traffic, &mut node_from, node_to).await
    });
    let client = Client::connect(address, "node.test", cc, Arc::new(Traffic::default()))
        .await
        .unwrap();
    let (client_in, mut client_from) = channel(8);
    let (client_to, mut client_out) = channel(8);
    tokio::spawn(async move { client.tunnel(&mut client_from, client_to).await });

    let (node_ip, client_ip) = (tunnel::NODE_IP.octets(), tunnel::CLIENT_IP.octets());
    let spoofed = packet([8, 8, 8, 8], node_ip, 1);
    let good = packet(client_ip, node_ip, 2);
    client_in.send(spoofed).await.unwrap();
    client_in.send(good.clone()).await.unwrap();
    assert_eq!(node_out.recv().await.unwrap(), good);

    let reply = packet(node_ip, client_ip, 3);
    node_in.send(reply.clone()).await.unwrap();
    assert_eq!(client_out.recv().await.unwrap(), reply);
}
