use rand::random;
use std::collections::{BTreeMap, HashMap};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::str::FromStr;
use std::time::Duration;

use super::hostinfo::*;

fn cidr_to_ip_addresses(cidr: &str) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    if cidr.is_empty() {
        return Err("ERROR: Invalid CIDR format".into());
    }

    let cidr_parts: Vec<&str> = cidr.split('/').collect();
    if cidr_parts.len() != 2 {
        return Err("ERROR: Invalid CIDR format".into());
    }

    let ip_str = cidr_parts[0];
    if !ip_str.parse::<Ipv4Addr>().is_ok() {
        return Err("ERROR: Invalid IP of CIDR address".into());
    }

    let prefix_len_str = cidr_parts[1];
    if !is_valid_cidr_size(prefix_len_str) {
        return Err("ERROR: Invalid size of CIDR address".into());
    }

    let ip: Ipv4Addr = ip_str.parse().expect("parse failed");
    let prefix_len = prefix_len_str.parse::<u8>()?;

    let ip_num = u32::from_be_bytes(ip.octets());

    let mask = !((1 << (32 - prefix_len)) - 1);
    let network_addr = ip_num & mask;
    let broadcast_addr = network_addr | !mask;

    let mut ip_addresses = Vec::new();
    for ip_num in network_addr..=broadcast_addr {
        let ip = Ipv4Addr::from(ip_num.to_be_bytes());
        ip_addresses.push(ip.to_string());
    }

    Ok(ip_addresses)
}

fn is_ip_reachable(ip: &str, timeout: Duration) -> bool {
    let addr = ip.parse().unwrap();

    ping::ping(
        addr,
        Some(timeout),
        Some(166),
        Some(3),
        Some(5),
        Some(&random()),
    )
    .is_ok()
}

fn is_valid_cidr_size(cidr_size: &str) -> bool {
    if !cidr_size.parse::<u64>().is_ok() {
        return false;
    }

    if cidr_size.is_empty() {
        return false;
    }

    let int = match str_to_u8(cidr_size) {
        Ok(int) => int,
        Err(_) => return false,
    };
    (1..=32).contains(&int)
}

fn str_to_u8(s: &str) -> Result<u8, std::num::ParseIntError> {
    s.parse::<u8>()
}

fn is_valid_ip(ip_str: &str) -> bool {
    IpAddr::from_str(ip_str).is_ok()
}

fn check_ping_permission() -> Result<(), Box<dyn std::error::Error>> {
    // Check loopback once: pinging a broadcast address also fails with
    // PermissionDenied, so errors from scanned hosts are ambiguous.
    let loopback = Ipv4Addr::LOCALHOST.into();
    match ping::ping(loopback, Some(Duration::from_secs(1)), None, None, None, None) {
        Err(ping::Error::IoError { error }) if error.kind() == ErrorKind::PermissionDenied => {
            Err("ERROR: No permission to send pings. Run netscan as root, or give it the cap_net_raw capability.".into())
        }
        _ => Ok(()),
    }
}

pub fn scan(ip_range: &str, ports: Vec<u16>) -> Result<Vec<Host>, Box<dyn std::error::Error>> {
    let ips = if ip_range.contains('/') {
        cidr_to_ip_addresses(ip_range)?
    } else if is_valid_ip(ip_range) {
        vec![ip_range.to_string()]
    } else {
        return Err("ERROR: Invalid IP address".into());
    };
    check_ping_permission()?;

    Ok(ips
        .into_iter()
        .filter_map(|ip| scan_ports(ip, &ports))
        .collect())
}

fn scan_ports(ip: String, ports: &[u16]) -> Option<Host> {
    if !is_ip_reachable(&ip, Duration::from_secs(1)) {
        return None;
    }

    let mut open_ports = BTreeMap::new();
    for &port in ports {
        let socket_addr = SocketAddr::new(ip.parse().unwrap(), port);
        if let Ok(stream) = TcpStream::connect_timeout(&socket_addr, Duration::from_secs(3)) {
            open_ports.insert(port, get_banner(stream));
        }
    }

    Some(Host {
        ip,
        ports: open_ports,
    })
}

fn get_banner(mut stream: TcpStream) -> String {
    let request = b"GET / HTTP/1.1\r\n\r\n";
    let mut buffer = [0; 1024];
    // The port is open even if the service stays silent or drops the connection.
    let bytes_read = stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .and_then(|_| stream.write_all(request))
        .and_then(|_| stream.read(&mut buffer))
        .unwrap_or(0);
    let thing = String::from_utf8_lossy(&buffer[..bytes_read]);
    parse_server(thing.as_ref())
}

fn remove_blank_lines(text: &str) -> String {
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .collect::<Vec<&str>>()
        .join("\n")
}

fn parse_server(banner: &str) -> String {
    let mut map = HashMap::new();
    let binding = remove_blank_lines(banner);
    for line in binding.lines() {
        if let Some(ordinal_value) = line.chars().next().map(|c| c as u32) {
            if ordinal_value == 0 {
                break;
            }
        }

        if !line.contains(':') && banner.lines().count() <= 2 {
            map.insert("Server".to_string(), line.to_string());
            continue;
        }

        if !line.to_lowercase().contains("server:") {
            continue;
        }

        let mut parts = line.splitn(2, ':');
        let key = parts.next().unwrap().trim();
        let value = parts.next().unwrap().trim();

        if key.eq_ignore_ascii_case("server") {
            map.insert("Server".to_string(), value.to_string());
            break;
        }
    }

    if let Some(s) = map.get("Server") {
        return s.to_string();
    }
    "Service info not available.".to_string()
}

#[cfg(test)]
mod tests {
    use crate::netscan::*;

    #[test]
    fn test_cidr_to_ip_addresses() -> Result<(), Box<dyn std::error::Error>> {
        let expected_ips: Vec<String> = ["192.168.1.2", "192.168.1.3"].map(String::from).to_vec();
        assert_eq!(expected_ips, cidr_to_ip_addresses("192.168.1.2/31")?);
        Ok(())
    }

    #[test]
    fn test_cidr_to_ip_addresses_errors() {
        // Empty CIDR
        let result = cidr_to_ip_addresses("");
        assert!(result.is_err());

        // Invalid CIDR format (too many parts)
        let result = cidr_to_ip_addresses("192.168.1.0/24/32");
        assert!(result.is_err());

        // Invalid CIDR format (too few parts)
        let result = cidr_to_ip_addresses("192.168.1.0");
        assert!(result.is_err());

        // Invalid IP address
        let result = cidr_to_ip_addresses("invalid/24");
        assert!(matches!(result, Err(err) if err.to_string().contains("Invalid IP")));

        // Invalid prefix length
        let result = cidr_to_ip_addresses("192.168.1.0/64");
        assert!(result.is_err());
    }

    #[test]
    fn test_is_ip_reachable() {
        let duration = Duration::from_secs(3);
        assert!(is_ip_reachable("127.0.0.1", duration));
        assert!(!is_ip_reachable("10.1.1.10", duration));
    }

    #[test]
    fn test_get_banner_survives_silent_and_reset_connections() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        // Silent: the server side stays open but never sends anything.
        let client = TcpStream::connect(addr).unwrap();
        let _silent = listener.accept().unwrap();
        assert_eq!("Service info not available.", get_banner(client));

        // Reset: closing a socket with unread data sends an RST.
        let client = TcpStream::connect(addr).unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream.peek(&mut [0; 1]).unwrap();
        });
        assert_eq!("Service info not available.", get_banner(client));
        server.join().unwrap();
    }

    #[test]
    fn test_parse_server_ignores_header_case() {
        for name in ["Server", "server"] {
            let banner = format!("HTTP/1.1 200 OK\r\n{name}: demo/1\r\nX-A: b\r\n\r\n");
            assert_eq!("demo/1", parse_server(&banner));
        }
    }

    #[test]
    fn test_scan_reports_invalid_targets() {
        assert!(scan("10.0.0.0/99", vec![80]).is_err());
        assert!(scan("not-an-ip", vec![80]).is_err());
    }

    #[test]
    fn test_is_valid_cidr_size() {
        assert!(is_valid_cidr_size("1"));
        assert!(is_valid_cidr_size("21"));
        assert!(is_valid_cidr_size("32"));
        assert!(!is_valid_cidr_size("1k"));
        assert!(!is_valid_cidr_size(" 7"));
        assert!(!is_valid_cidr_size(""));
    }

    #[test]
    fn test_is_valid_ip() {
        assert!(is_valid_ip("192.168.1.1"));
        assert!(is_valid_ip("10.0.11.100"));
        assert!(!is_valid_ip("22.256.1.1"));
        assert!(!is_valid_ip("192.168,1.1"));
        assert!(!is_valid_ip("This is an invalid IP address"));
    }
}
