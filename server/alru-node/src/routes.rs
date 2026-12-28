//! Full-tunnel settings on the client (Linux and Windows), undone on drop.
//! IPv4 goes into the tunnel, IPv6 is blocked, DNS goes through the tunnel.

use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;

use alru_core::tunnel::NODE_IP;
use alru_security::Error;

use crate::device::ADAPTER;

/// Two halves of the address space; they win over the default route without replacing it.
const HALVES: [(&str, &str); 2] = [("0.0.0.0", "1"), ("128.0.0.0", "1")];

/// Changes made by this program.
#[derive(Default)]
pub struct Routes {
    undo: Vec<Vec<String>>,
    /// Original `/etc/resolv.conf`, if it was replaced.
    resolv: Option<Vec<u8>>,
}

fn words(line: &str) -> Vec<String> {
    line.split_whitespace().map(str::to_owned).collect()
}

fn run(args: &[String]) -> Result<String, Error> {
    let out = Command::new(&args[0]).args(&args[1..]).output()?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    // Windows `route` can exit with 0 after a failure and reports it on stderr.
    let failed = !out.status.success() || (cfg!(windows) && !out.stderr.is_empty());
    if failed {
        let error = String::from_utf8_lossy(&out.stderr);
        return Err(format!("{}: {}", args.join(" "), error.trim()).into());
    }
    Ok(text)
}

/// DNS server used while the full tunnel is up.
pub const DNS: &str = "1.1.1.1";
const RESOLV: &str = "/etc/resolv.conf";
const RULE: &str = "ALRU-IPv6";

fn powershell(script: &str) -> Vec<String> {
    ["powershell", "-NoProfile", "-NonInteractive", "-Command"]
        .into_iter()
        .chain([script])
        .map(str::to_owned)
        .collect()
}

fn windows_dns_remove() -> Vec<String> {
    powershell(
        "Get-DnsClientNrptRule | Where-Object Comment -eq 'ALRU' | Remove-DnsClientNrptRule -Force",
    )
}

fn windows_ipv6_unblock() -> Vec<String> {
    words(&format!(
        "netsh advfirewall firewall delete rule name={RULE}"
    ))
}

/// Remove settings left behind if the client was killed. Errors for rules
/// that do not exist are ignored.
pub fn cleanup() {
    let commands = if cfg!(windows) {
        vec![windows_dns_remove(), windows_ipv6_unblock()]
    } else {
        vec![
            words("ip -6 route del unreachable ::/1"),
            words("ip -6 route del unreachable 8000::/1"),
        ]
    };
    for command in commands {
        if let Err(e) = run(&command) {
            println!("skipped: {e}");
        }
    }
}

/// `via X dev Y` or `dev Y` from `ip -4 route get`.
fn linux_path(output: &str) -> Option<String> {
    let w = words(output.lines().next()?);
    let after = |key: &str| w.iter().position(|x| x == key).and_then(|i| w.get(i + 1));
    let device = after("dev")?;
    Some(match after("via") {
        Some(gateway) => format!("via {gateway} dev {device}"),
        None => format!("dev {device}"),
    })
}

/// Gateway of the default route with the lowest metric in `route print` output.
/// Uses only the numeric columns, so it works with any system language.
fn windows_gateway(output: &str) -> Option<Ipv4Addr> {
    output
        .lines()
        .filter_map(|line| match words(line).as_slice() {
            [dest, mask, gateway, _, metric] if dest == "0.0.0.0" && mask == "0.0.0.0" => {
                Some((metric.parse::<u32>().ok()?, gateway.parse().ok()?))
            }
            _ => None,
        })
        .min()
        .map(|(_, gateway)| gateway)
}

impl Routes {
    fn add(&mut self, add: String, delete: String) -> Result<(), Error> {
        self.apply(words(&add), words(&delete))
    }

    fn apply(&mut self, add: Vec<String>, undo: Vec<String>) -> Result<(), Error> {
        run(&add)?;
        self.undo.push(undo);
        Ok(())
    }

    /// Make IPv6 and DNS stop bypassing the tunnel.
    fn close_leaks(&mut self) -> Result<(), Error> {
        if cfg!(windows) {
            // Firewall rules block only while Windows Firewall is enabled.
            self.apply(
                words(&format!(
                    "netsh advfirewall firewall add rule name={RULE} dir=out action=block remoteip=2000::/3"
                )),
                windows_ipv6_unblock(),
            )?;
            self.apply(
                powershell(&format!(
                    "$ErrorActionPreference='Stop'; Add-DnsClientNrptRule -Namespace '.' -NameServers '{DNS}' -Comment 'ALRU'"
                )),
                windows_dns_remove(),
            )?;
            return Ok(());
        }
        if std::path::Path::new("/proc/net/if_inet6").exists() {
            for net in ["::/1", "8000::/1"] {
                self.add(
                    format!("ip -6 route add unreachable {net}"),
                    format!("ip -6 route del unreachable {net}"),
                )?;
            }
        }
        let current = std::fs::read(RESOLV)?;
        if String::from_utf8_lossy(&current).contains("127.0.0.53") {
            // systemd-resolved forgets these when the adapter disappears.
            run(&words(&format!("resolvectl dns {ADAPTER} {DNS}")))?;
            run(&words(&format!("resolvectl domain {ADAPTER} ~.")))?;
            run(&words(&format!("resolvectl default-route {ADAPTER} yes")))?;
        } else {
            self.resolv = Some(current);
            std::fs::write(RESOLV, format!("nameserver {DNS}\n"))?;
        }
        Ok(())
    }

    /// Send all IPv4 traffic into the tunnel, except the connection to `server`.
    pub fn full_tunnel(server: IpAddr) -> Result<Self, Error> {
        let IpAddr::V4(server) = server else {
            return Err("--all needs an IPv4 server address".into());
        };
        let mut routes = Self::default();
        if cfg!(target_os = "linux") {
            let found = run(&words(&format!("ip -4 route get {server}")))?;
            let path = linux_path(&found).ok_or("cannot find the route to the server")?;
            routes.add(
                format!("ip route add {server}/32 {path}"),
                format!("ip route del {server}/32 {path}"),
            )?;
            for (net, bits) in HALVES {
                routes.add(
                    format!("ip route add {net}/{bits} via {NODE_IP}"),
                    format!("ip route del {net}/{bits} via {NODE_IP}"),
                )?;
            }
        } else if cfg!(windows) {
            let table = run(&words("route print -4 0.0.0.0"))?;
            let gateway = windows_gateway(&table).ok_or("no default gateway found")?;
            routes.add(
                format!("route add {server} mask 255.255.255.255 {gateway}"),
                format!("route delete {server} mask 255.255.255.255 {gateway}"),
            )?;
            for (net, _) in HALVES {
                routes.add(
                    format!("route add {net} mask 128.0.0.0 {NODE_IP} metric 1"),
                    format!("route delete {net} mask 128.0.0.0 {NODE_IP}"),
                )?;
            }
        } else {
            return Err("--all is supported on Linux and Windows only".into());
        }
        routes.close_leaks()?;
        Ok(routes)
    }
}

impl Drop for Routes {
    fn drop(&mut self) {
        if let Some(original) = self.resolv.take() {
            if let Err(e) = std::fs::write(RESOLV, original) {
                eprintln!("could not restore {RESOLV}: {e}");
            }
        }
        for command in self.undo.iter().rev() {
            if let Err(e) = run(command) {
                eprintln!("route cleanup: {e}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_linux_route() {
        let via = "1.2.3.4 via 192.168.1.1 dev eth0 src 192.168.1.5 uid 0\n    cache\n";
        assert_eq!(linux_path(via).unwrap(), "via 192.168.1.1 dev eth0");
        assert_eq!(
            linux_path("10.0.0.2 dev eth1 src 10.0.0.1").unwrap(),
            "dev eth1"
        );
        assert_eq!(linux_path(""), None);
    }

    #[test]
    fn picks_lowest_metric_gateway() {
        let table = "Сетевой адрес  Маска  Шлюз  Интерфейс  Метрика
          0.0.0.0          0.0.0.0     10.0.0.1     10.0.0.7     50
          0.0.0.0          0.0.0.0  192.168.1.1  192.168.1.5     25";
        assert_eq!(windows_gateway(table), Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(windows_gateway("nothing"), None);
    }
}
