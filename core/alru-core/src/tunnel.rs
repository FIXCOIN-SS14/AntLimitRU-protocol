//! Full-duplex IPv4 tunnel. The virtual adapter is represented by two
//! channels, so this module is platform independent.

use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use alru_monitor::Traffic;
use alru_protocol::{ErrorCode, MessageType, MAX_PAYLOAD_LEN};
use alru_security::rustls_types::ServerConfig;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::mpsc::{channel, Receiver, Sender};
use tokio::time::{interval, MissedTickBehavior};

use crate::{accept, code_of, violation, Client, Session, IDLE_TIMEOUT};

/// Tunnel address of the node.
pub const NODE_IP: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
/// Tunnel address of the client.
pub const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
/// MTU of the virtual adapter.
pub const MTU: u16 = 1400;
const KEEPALIVE: Duration = Duration::from_secs(20);

/// Source and destination of an IPv4 packet, `None` for anything else.
pub fn ipv4_addresses(packet: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr)> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    let at = |i: usize| Ipv4Addr::new(packet[i], packet[i + 1], packet[i + 2], packet[i + 3]);
    Some((at(12), at(16)))
}

/// Control message the receiving half asks the sending half to send.
enum Reply {
    Pong(Vec<u8>),
    Error(ErrorCode, io::Error),
}

/// Which packets from the peer may reach the local adapter.
#[derive(Clone, Copy)]
enum Allow {
    /// Node side: only from the client's address.
    Source(Ipv4Addr),
    /// Client side: only to the client's address.
    Destination(Ipv4Addr),
}

impl Allow {
    fn check(self, packet: &[u8]) -> bool {
        ipv4_addresses(packet).is_some_and(|(source, destination)| match self {
            Self::Source(ip) => source == ip,
            Self::Destination(ip) => destination == ip,
        })
    }
}

async fn run<S: AsyncRead + AsyncWrite + Unpin>(
    session: Session<S>,
    from_device: &mut Receiver<Vec<u8>>,
    to_device: Sender<Vec<u8>>,
    allow: Allow,
    keepalive: bool,
) -> io::Result<()> {
    let (read, write) = session.link.split();
    let mut reader = Session {
        link: read,
        id: session.id,
        next_send: 0,
        next_recv: session.next_recv,
    };
    let mut writer = Session {
        link: write,
        id: session.id,
        next_send: session.next_send,
        next_recv: 0,
    };
    let (reply_tx, mut reply_rx) = channel::<Reply>(4);
    let failures = reply_tx.clone();

    let incoming = async move {
        let result: io::Result<()> = async {
            loop {
                let packet = reader.recv(IDLE_TIMEOUT).await?;
                if packet.session_id != reader.id {
                    return Err(violation(ErrorCode::State, "wrong session"));
                }
                match packet.message_type {
                    MessageType::Data if allow.check(&packet.payload) => {
                        // A full queue drops the packet, as a network would.
                        let _ = to_device.try_send(packet.payload);
                    }
                    MessageType::Data => {}
                    MessageType::Ping => {
                        let _ = reply_tx.try_send(Reply::Pong(packet.payload));
                    }
                    MessageType::Pong => {}
                    MessageType::Close => return Ok(()),
                    _ => return Err(violation(ErrorCode::State, "unexpected message")),
                }
            }
        }
        .await;
        match result.map_err(|e| (code_of(&e), e)) {
            Err((Some(code), e)) => {
                // The sending half reports it and ends the tunnel.
                if failures.send(Reply::Error(code, e)).await.is_ok() {
                    std::future::pending::<()>().await;
                }
                Ok(())
            }
            Err((None, e)) => Err(e),
            Ok(()) => Ok(()),
        }
    };

    let outgoing = async move {
        let mut timer = interval(KEEPALIVE);
        timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                packet = from_device.recv() => {
                    let Some(packet) = packet else {
                        return Err(io::Error::from(io::ErrorKind::BrokenPipe));
                    };
                    if packet.len() <= MAX_PAYLOAD_LEN && ipv4_addresses(&packet).is_some() {
                        writer.send(MessageType::Data, packet).await?;
                    }
                }
                Some(reply) = reply_rx.recv() => match reply {
                    Reply::Pong(payload) => writer.send(MessageType::Pong, payload).await?,
                    Reply::Error(code, error) => {
                        let payload = (code as u16).to_be_bytes().to_vec();
                        writer.send(MessageType::Error, payload).await?;
                        writer.link.shutdown().await?;
                        return Err(error);
                    }
                },
                _ = timer.tick(), if keepalive => {
                    writer.send(MessageType::Ping, Vec::new()).await?;
                }
            }
        }
    };

    tokio::select! {
        result = incoming => result,
        result = outgoing => result,
    }
}

impl Client {
    /// Carry packets between the adapter and the node until the link ends.
    pub async fn tunnel(
        self,
        from_device: &mut Receiver<Vec<u8>>,
        to_device: Sender<Vec<u8>>,
    ) -> io::Result<()> {
        let allow = Allow::Destination(CLIENT_IP);
        run(self.session, from_device, to_device, allow, true).await
    }
}

/// Serve one tunnel client.
pub async fn serve(
    tcp: TcpStream,
    config: Arc<ServerConfig>,
    traffic: Arc<Traffic>,
    from_device: &mut Receiver<Vec<u8>>,
    to_device: Sender<Vec<u8>>,
) -> io::Result<()> {
    let session = accept(tcp, config, traffic).await?;
    // Discard packets queued while nobody was connected.
    while from_device.try_recv().is_ok() {}
    let allow = Allow::Source(CLIENT_IP);
    run(session, from_device, to_device, allow, false).await
}
