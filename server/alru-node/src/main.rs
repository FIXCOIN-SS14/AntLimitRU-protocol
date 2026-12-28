//! ALRU test node and client: `keygen`, `serve`, `ping`.

mod device;
mod routes;

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use alru_core::{tunnel, Client};
use alru_monitor::Traffic;
use alru_security::rustls_types::{CertificateDer, ClientConfig};
use alru_security::{client_config, server_config, write_new, Authority, Error, Identity};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

const NODE_NAME: &str = "node.alru";
const MAX_CONNECTIONS: usize = 128;
const USAGE: &str = "usage:
  alru-node keygen <dir>
  alru-node serve <ip:port> <dir>
  alru-node ping <ip:port> <dir> [message]
  alru-node cleanup    (undo --all settings after a crash)
  alru-node tunnel-serve <ip:port> <dir>      (administrator rights)
  alru-node tunnel-connect <ip:port> <dir> [--all]    (administrator rights)";

fn keygen(dir: &Path) -> Result<(), Error> {
    std::fs::create_dir_all(dir)?;
    let ca = Authority::generate()?;
    write_new(&dir.join("ca.crt"), &ca.certificate(), false)?;
    ca.issue_server(NODE_NAME)?.save(dir, "node")?;
    ca.issue_client("client")?.save(dir, "client")
}

fn authority(dir: &Path) -> Result<CertificateDer<'static>, Error> {
    Ok(std::fs::read(dir.join("ca.crt"))?.into())
}

/// Keep the tunnel up until Ctrl+C. Routes stay while reconnecting, so
/// traffic is dropped instead of leaving outside the tunnel.
async fn connect(address: SocketAddr, config: Arc<ClientConfig>, all: bool) -> Result<(), Error> {
    let traffic = Arc::new(Traffic::default());
    // Fail early on wrong keys or address, before touching the system.
    let mut first =
        Some(Client::connect(address, NODE_NAME, config.clone(), traffic.clone()).await?);
    let (mut from_tun, to_tun) = device::open(tunnel::CLIENT_IP)?;
    let _routes = match all {
        true => Some(routes::Routes::full_tunnel(address.ip())?),
        false => None,
    };
    let session = async {
        let mut delay = 1;
        loop {
            let client = match first.take() {
                Some(client) => Ok(client),
                None => Client::connect(address, NODE_NAME, config.clone(), traffic.clone()).await,
            };
            let error = match client {
                Ok(client) => {
                    println!("connected");
                    delay = 1;
                    // Drop packets queued while disconnected.
                    while from_tun.try_recv().is_ok() {}
                    client.tunnel(&mut from_tun, to_tun.clone()).await.err()
                }
                Err(e) => Some(e),
            };
            println!("disconnected: {error:?}; reconnecting in {delay} s");
            tokio::time::sleep(Duration::from_secs(delay)).await;
            delay = (delay * 2).min(30);
        }
    };
    tokio::select! {
        () = session => {}
        result = tokio::signal::ctrl_c() => result?,
    }
    println!(
        "stopped; ALWP bytes: sent {}, received {}",
        traffic.sent(),
        traffic.received()
    );
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["keygen", dir] => {
            keygen(Path::new(dir))?;
            println!("keys written to {dir}; keep *.key secret");
        }
        ["serve", address, dir] => {
            let dir = Path::new(dir);
            let config = server_config(authority(dir)?, &Identity::load(dir, "node")?)?;
            let listener = TcpListener::bind(address.parse::<SocketAddr>()?).await?;
            println!("listening on {}", listener.local_addr()?);
            let limit = Arc::new(Semaphore::new(MAX_CONNECTIONS));
            loop {
                let permit = limit.clone().acquire_owned().await?;
                let (tcp, peer) = match listener.accept().await {
                    Ok(accepted) => accepted,
                    Err(e) => {
                        eprintln!("accept: {e}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let config = config.clone();
                tokio::spawn(async move {
                    let traffic = Arc::new(Traffic::default());
                    let result = alru_core::serve(tcp, config, traffic.clone()).await;
                    println!(
                        "{peer}: {result:?}, received {} B, sent {} B",
                        traffic.received(),
                        traffic.sent()
                    );
                    drop(permit);
                });
            }
        }
        ["ping", address, dir, rest @ ..] if rest.len() <= 1 => {
            let dir = Path::new(dir);
            let config = client_config(authority(dir)?, &Identity::load(dir, "client")?)?;
            let traffic = Arc::new(Traffic::default());
            let mut client =
                Client::connect(address.parse()?, NODE_NAME, config, traffic.clone()).await?;
            println!("connected, ping {:?}", client.ping().await?);
            let message = rest.first().copied().unwrap_or("hello");
            let echo = client.echo(message.as_bytes()).await?;
            println!("echo: {}", String::from_utf8_lossy(&echo));
            client.close().await?;
            println!(
                "ALWP bytes: sent {}, received {}",
                traffic.sent(),
                traffic.received()
            );
        }
        ["tunnel-serve", address, dir] => {
            let dir = Path::new(dir);
            let config = server_config(authority(dir)?, &Identity::load(dir, "node")?)?;
            let listener = TcpListener::bind(address.parse::<SocketAddr>()?).await?;
            let (mut from_tun, to_tun) = device::open(tunnel::NODE_IP)?;
            println!(
                "tunnel node on {}, {}",
                listener.local_addr()?,
                tunnel::NODE_IP
            );
            // One client at a time.
            loop {
                let (tcp, peer) = listener.accept().await?;
                let traffic = Arc::new(Traffic::default());
                let result = tunnel::serve(
                    tcp,
                    config.clone(),
                    traffic.clone(),
                    &mut from_tun,
                    to_tun.clone(),
                )
                .await;
                println!(
                    "{peer}: {result:?}, received {} B, sent {} B",
                    traffic.received(),
                    traffic.sent()
                );
            }
        }
        ["tunnel-connect", address, dir, flags @ ..] if flags.is_empty() || flags == ["--all"] => {
            let dir = Path::new(dir);
            let config = client_config(authority(dir)?, &Identity::load(dir, "client")?)?;
            connect(address.parse()?, config, !flags.is_empty()).await?;
        }
        ["cleanup"] => routes::cleanup(),
        _ => return Err(USAGE.into()),
    }
    Ok(())
}
