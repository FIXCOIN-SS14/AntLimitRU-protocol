//! Virtual adapter: TUN on Linux and macOS, Wintun on Windows.
//! No routes, DNS or firewall rules are changed.

use std::net::Ipv4Addr;
use std::sync::Arc;

use alru_core::tunnel::MTU;
use alru_security::Error;
use tokio::sync::mpsc::{channel, Receiver, Sender};

/// Name of the virtual adapter on Linux and Windows.
pub const ADAPTER: &str = "alru0";

/// Packets read from the adapter, and packets to write to it.
pub type Channels = (Receiver<Vec<u8>>, Sender<Vec<u8>>);

/// Create the adapter and connect it to two packet channels.
pub fn open(address: Ipv4Addr) -> Result<Channels, Error> {
    let mut config = tun::Configuration::default();
    config
        .address(address)
        .netmask((255, 255, 255, 0))
        .mtu(MTU)
        .up();
    // A fixed name lets the DNS settings refer to the adapter.
    #[cfg(any(target_os = "linux", windows))]
    config.tun_name(ADAPTER);
    let device = Arc::new(tun::create_as_async(&config)?);
    let (read_tx, read_rx) = channel(256);
    let (write_tx, mut write_rx) = channel::<Vec<u8>>(256);

    let reader = device.clone();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 65536];
        loop {
            match reader.recv(&mut buffer).await {
                Ok(n) => {
                    if read_tx.send(buffer[..n].to_vec()).await.is_err() {
                        break;
                    }
                }
                Err(e) => {
                    eprintln!("adapter read: {e}");
                    break;
                }
            }
        }
    });
    tokio::spawn(async move {
        while let Some(packet) = write_rx.recv().await {
            if let Err(e) = device.send(&packet).await {
                eprintln!("adapter write: {e}");
            }
        }
    });
    Ok((read_rx, write_tx))
}
