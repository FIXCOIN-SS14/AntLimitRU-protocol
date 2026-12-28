//! ALWP sessions over TLS: Hello, HelloAck, then Ping and Data, then Close.
//!
//! [`serve`] only echoes data. [`tunnel`] carries IPv4 packets between a client
//! and a node; nothing is forwarded beyond the node.

pub mod tunnel;

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use alru_monitor::Traffic;
use alru_protocol::{
    decode_versions, encode_versions, negotiate, Flags, MessageType, Packet, SUPPORTED_VERSIONS,
    TAG_LEN,
};
use alru_security::rustls_types::{ClientConfig, ServerConfig, ServerName};
use alru_transport::Framed;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// Time limit for connecting, handshakes and replies.
pub const TIMEOUT: Duration = Duration::from_secs(10);
/// A silent client is disconnected after this time.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

static NEXT_SESSION: AtomicU64 = AtomicU64::new(1);

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_owned())
}

async fn limited<T>(
    limit: Duration,
    future: impl std::future::Future<Output = io::Result<T>>,
) -> io::Result<T> {
    timeout(limit, future)
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

/// One side of an established or starting session.
struct Session<S> {
    link: Framed<S>,
    id: u64,
    next_send: u64,
    next_recv: u64,
}

impl<S> Session<S> {
    fn new(link: Framed<S>) -> Self {
        Self {
            link,
            id: 0,
            next_send: 0,
            next_recv: 0,
        }
    }

    async fn send(&mut self, message_type: MessageType, payload: Vec<u8>) -> io::Result<()>
    where
        S: AsyncWrite + Unpin,
    {
        let packet = Packet {
            message_type,
            flags: Flags::default(),
            session_id: self.id,
            sequence: self.next_send,
            payload,
            tag: [0; TAG_LEN],
        };
        self.next_send += 1;
        limited(TIMEOUT, self.link.send(&packet)).await
    }

    /// Receive and check sequence and tag. The session ID is checked by callers.
    async fn recv(&mut self, limit: Duration) -> io::Result<Packet>
    where
        S: AsyncRead + Unpin,
    {
        let packet = limited(limit, self.link.recv()).await?;
        if packet.sequence != self.next_recv || packet.tag != [0; TAG_LEN] {
            return Err(invalid("bad sequence or tag"));
        }
        self.next_recv += 1;
        Ok(packet)
    }

    async fn expect(&mut self, message_type: MessageType) -> io::Result<Packet>
    where
        S: AsyncRead + Unpin,
    {
        let packet = self.recv(TIMEOUT).await?;
        if packet.message_type != message_type || packet.session_id != self.id {
            return Err(invalid("unexpected message"));
        }
        Ok(packet)
    }
}

/// Connected client session.
pub struct Client {
    session: Session<tokio_rustls::client::TlsStream<TcpStream>>,
}

impl Client {
    /// Connect, authenticate both sides and open a session.
    pub async fn connect(
        address: SocketAddr,
        server_name: &str,
        config: Arc<ClientConfig>,
        traffic: Arc<Traffic>,
    ) -> io::Result<Self> {
        let name =
            ServerName::try_from(server_name.to_owned()).map_err(|_| invalid("bad server name"))?;
        let tcp = limited(TIMEOUT, TcpStream::connect(address)).await?;
        let tls = limited(TIMEOUT, TlsConnector::from(config).connect(name, tcp)).await?;
        let mut session = Session::new(Framed::new(tls, traffic));
        let offer = encode_versions(SUPPORTED_VERSIONS).map_err(|_| invalid("versions"))?;
        session.send(MessageType::Hello, offer).await?;
        let ack = session.recv(TIMEOUT).await?;
        if ack.message_type != MessageType::HelloAck
            || ack.session_id == 0
            || ack.payload.len() != 1
            || !SUPPORTED_VERSIONS.contains(&ack.payload[0])
        {
            return Err(invalid("bad HelloAck"));
        }
        session.id = ack.session_id;
        Ok(Self { session })
    }

    /// Health check; returns the round-trip time.
    pub async fn ping(&mut self) -> io::Result<Duration> {
        let start = std::time::Instant::now();
        self.session.send(MessageType::Ping, Vec::new()).await?;
        self.session.expect(MessageType::Pong).await?;
        Ok(start.elapsed())
    }

    /// Send data and wait for the echo.
    pub async fn echo(&mut self, data: &[u8]) -> io::Result<Vec<u8>> {
        self.session.send(MessageType::Data, data.to_vec()).await?;
        Ok(self.session.expect(MessageType::Data).await?.payload)
    }

    /// End the session.
    pub async fn close(mut self) -> io::Result<()> {
        self.session.send(MessageType::Close, Vec::new()).await?;
        self.session.link.shutdown().await
    }
}

/// TLS handshake and Hello exchange on the node side.
async fn accept(
    tcp: TcpStream,
    config: Arc<ServerConfig>,
    traffic: Arc<Traffic>,
) -> io::Result<Session<tokio_rustls::server::TlsStream<TcpStream>>> {
    let tls = limited(TIMEOUT, TlsAcceptor::from(config).accept(tcp)).await?;
    let mut session = Session::new(Framed::new(tls, traffic));
    let hello = session.expect(MessageType::Hello).await?;
    let offered = decode_versions(&hello.payload).map_err(|_| invalid("bad Hello"))?;
    let version = negotiate(SUPPORTED_VERSIONS, offered).ok_or_else(|| invalid("no version"))?;
    session.id = NEXT_SESSION.fetch_add(1, Ordering::Relaxed);
    session.send(MessageType::HelloAck, vec![version]).await?;
    Ok(session)
}

/// Serve one accepted TCP connection until Close or an error.
pub async fn serve(
    tcp: TcpStream,
    config: Arc<ServerConfig>,
    traffic: Arc<Traffic>,
) -> io::Result<()> {
    let mut session = accept(tcp, config, traffic).await?;
    loop {
        let packet = session.recv(IDLE_TIMEOUT).await?;
        if packet.session_id != session.id {
            return Err(invalid("wrong session"));
        }
        match packet.message_type {
            MessageType::Ping => session.send(MessageType::Pong, packet.payload).await?,
            MessageType::Data => session.send(MessageType::Data, packet.payload).await?,
            MessageType::Close => return session.link.shutdown().await,
            _ => return Err(invalid("unexpected message")),
        }
    }
}
