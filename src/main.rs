use clap::Parser;
use colored::*;
use std::process::exit;

mod text_colors;
use text_colors::*;

mod hostinfo;
use hostinfo::Host;

mod netscan;
use netscan::scan;

const BANNER: &str = "
░▒▓███████▓▒░░▒▓████████▓▒░▒▓████████▓▒░▒▓███████▓▒░░▒▓██████▓▒░ ░▒▓██████▓▒░░▒▓███████▓▒░  
░▒▓█▓▒░░▒▓█▓▒░▒▓█▓▒░         ░▒▓█▓▒░  ░▒▓█▓▒░      ░▒▓█▓▒░░▒▓█▓▒░▒▓█▓▒░░▒▓█▓▒░▒▓█▓▒░░▒▓█▓▒░ 
░▒▓█▓▒░░▒▓█▓▒░▒▓█▓▒░         ░▒▓█▓▒░  ░▒▓█▓▒░      ░▒▓█▓▒░      ░▒▓█▓▒░░▒▓█▓▒░▒▓█▓▒░░▒▓█▓▒░ 
░▒▓█▓▒░░▒▓█▓▒░▒▓██████▓▒░    ░▒▓█▓▒░   ░▒▓██████▓▒░░▒▓█▓▒░      ░▒▓████████▓▒░▒▓█▓▒░░▒▓█▓▒░ 
░▒▓█▓▒░░▒▓█▓▒░▒▓█▓▒░         ░▒▓█▓▒░         ░▒▓█▓▒░▒▓█▓▒░      ░▒▓█▓▒░░▒▓█▓▒░▒▓█▓▒░░▒▓█▓▒░ 
░▒▓█▓▒░░▒▓█▓▒░▒▓█▓▒░         ░▒▓█▓▒░         ░▒▓█▓▒░▒▓█▓▒░░▒▓█▓▒░▒▓█▓▒░░▒▓█▓▒░▒▓█▓▒░░▒▓█▓▒░ 
░▒▓█▓▒░░▒▓█▓▒░▒▓████████▓▒░  ░▒▓█▓▒░  ░▒▓███████▓▒░ ░▒▓██████▓▒░░▒▓█▓▒░░▒▓█▓▒░▒▓█▓▒░░▒▓█▓▒░
";

const DEFAULT_MAX: u16 = 1024;

#[derive(Parser)]
struct Cli {
    /// Either a single IP address or CIDR address.
    #[arg(short, long, required = true)]
    address: String,
    /// a single port, range of ports (ex: 21-711), or comma seperated list of ports
    #[arg(short, long)]
    ports: Option<String>,
}

fn parse_ports_str(ports: Option<&str>) -> Result<Vec<u16>, &'static str> {
    let Some(ports) = ports else {
        return Ok((1..=DEFAULT_MAX).collect());
    };
    let parse = |p: &str| p.parse::<u16>().map_err(|_| "ERROR: Invalid port format");

    let list: Vec<u16> = if let Some((start, end)) = ports.split_once('-') {
        let (start, end) = (parse(start)?, parse(end)?);
        if start > end {
            return Err("ERROR: starting port number must be less than ending port number.");
        }
        (start..=end).collect()
    } else {
        ports.split(',').map(parse).collect::<Result<_, _>>()?
    };

    if list.contains(&0) {
        return Err("ERROR: Invalid port value.");
    }
    Ok(list)
}

fn print_and_exit(msg: &str, code: i32) -> ! {
    println!("{}", msg);
    exit(code);
}

fn output_hosts(hosts: Vec<Host>) {
    if hosts.is_empty() {
        print_and_exit("\nNo hosts found.", 0);
    }
    println!(
        "{}",
        "\nIP                 Open Ports"
            .to_string()
            .truecolor(R, G, B)
    );
    println!(
        "{}",
        "-----------------------------"
            .to_string()
            .truecolor(R, G, B)
    );
    for host in hosts {
        println!("{}", host);
    }
}

fn main() {
    let args = Cli::parse();
    let target = args.address;
    let ports_list =
        parse_ports_str(args.ports.as_deref()).unwrap_or_else(|e| print_and_exit(e, 1));

    println!("{}", BANNER.truecolor(R, G, B));
    println!("Target IP: {}", target.truecolor(R, G, B));
    println!(
        "Ports: {}",
        args.ports
            .unwrap_or(format!("1-{DEFAULT_MAX}"))
            .truecolor(R, G, B)
    );

    let hosts = scan(&target, ports_list).unwrap_or_else(|e| print_and_exit(&e.to_string(), 1));
    output_hosts(hosts);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_ports_include_1024() {
        let ports = parse_ports_str(None).unwrap();
        assert_eq!((Some(&1), Some(&1024)), (ports.first(), ports.last()));
    }

    #[test]
    fn test_parse_ports_str() {
        assert_eq!(Ok(vec![443]), parse_ports_str(Some("443")));
        assert_eq!(Ok(vec![53, 80]), parse_ports_str(Some("53,80")));
        assert_eq!(Ok(vec![21, 22, 23]), parse_ports_str(Some("21-23")));
        assert_eq!(Ok(vec![65535]), parse_ports_str(Some("65535-65535")));
        for bad in [
            "", "abc", "0", "65536", "80,", "0,80", "0-5", "80-", "9-1", "1-2-3", "1-2,5",
        ] {
            assert!(parse_ports_str(Some(bad)).is_err(), "{bad}");
        }
    }
}
