//! ALWP packet framing over any reliable byte stream (here: TLS over TCP).

use std::io;
use std::sync::Arc;

use alru_monitor::Traffic;
use alru_protocol::{DecodeError, Packet};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};

/// A stream that sends and receives whole packets.
pub struct Framed<S> {
    stream: S,
    buffer: Vec<u8>,
    traffic: Arc<Traffic>,
}

impl<S> Framed<S> {
    /// Wrap a stream and count its traffic.
    pub fn new(stream: S, traffic: Arc<Traffic>) -> Self {
        Self {
            stream,
            buffer: Vec::new(),
            traffic,
        }
    }

    /// Split into a receiving and a sending half for full-duplex use.
    pub fn split(self) -> (Framed<ReadHalf<S>>, Framed<WriteHalf<S>>)
    where
        S: AsyncRead + AsyncWrite,
    {
        let (read, write) = tokio::io::split(self.stream);
        let reader = Framed {
            stream: read,
            buffer: self.buffer,
            traffic: self.traffic.clone(),
        };
        (reader, Framed::new(write, self.traffic))
    }

    /// Send one packet.
    pub async fn send(&mut self, packet: &Packet) -> io::Result<()>
    where
        S: AsyncWrite + Unpin,
    {
        let bytes = packet
            .encode()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        self.stream.write_all(&bytes).await?;
        self.stream.flush().await?;
        self.traffic.add_sent(bytes.len());
        Ok(())
    }

    /// Receive one packet. Drop the connection on timeout.
    pub async fn recv(&mut self) -> io::Result<Packet>
    where
        S: AsyncRead + Unpin,
    {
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
    pub async fn shutdown(&mut self) -> io::Result<()>
    where
        S: AsyncWrite + Unpin,
    {
        self.stream.shutdown().await
    }
}
