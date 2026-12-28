//! Full-tunnel routes on the client (Linux and Windows). Removed on drop.
//! IPv6 and DNS settings are not changed.

use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;

use alru_core::tunnel::NODE_IP;
use alru_security::Error;

/// Two halves of the address space; they win over the default route without replacing it.
const HALVES: [(&str, &str); 2] = [("0.0.0.0", "1"), ("128.0.0.0", "1")];

/// Routes added by this program.
#[derive(Default)]
pub struct Routes {
    undo: Vec<Vec<String>>,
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
        run(&words(&add))?;
        self.undo.push(words(&delete));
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
        Ok(routes)
    }
}

impl Drop for Routes {
    fn drop(&mut self) {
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
