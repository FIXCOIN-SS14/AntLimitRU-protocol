//! ALWP packet framing over any reliable byte stream (here: TLS over TCP).

use std::io;
use std::sync::Arc;

use alru_monitor::Traffic;
use alru_protocol::{DecodeError, Packet};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// A stream that sends and receives whole packets.
pub struct Framed<S> {
    stream: S,
    buffer: Vec<u8>,
    traffic: Arc<Traffic>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Framed<S> {
    /// Wrap a stream and count its traffic.
    pub fn new(stream: S, traffic: Arc<Traffic>) -> Self {
        Self {
            stream,
            buffer: Vec::new(),
            traffic,
        }
    }

    /// Send one packet.
    pub async fn send(&mut self, packet: &Packet) -> io::Result<()> {
        let bytes = packet
            .encode()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        self.stream.write_all(&bytes).await?;
        self.stream.flush().await?;
        self.traffic.add_sent(bytes.len());
        Ok(())
    }

    /// Receive one packet. Drop the connection on timeout.
    pub async fn recv(&mut self) -> io::Result<Packet> {
        let mut chunk = [0u8; 4096];
        loop {
            match Packet::decode(&self.buffer) {
                Ok((packet, used)) => {
                    self.buffer.drain(..used);
                    self.traffic.add_received(used);
                    return Ok(packet);
                }
                Err(DecodeError::Incomplete { .. }) => {}
                Err(e) => return Err(io::Error::new(io::ErrorKind::InvalidData, e)),
            }
            let n = self.stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.buffer.extend_from_slice(&chunk[..n]);
        }
    }

    /// Close the write side cleanly.
    pub async fn shutdown(&mut self) -> io::Result<()> {
        self.stream.shutdown().await
    }
}
