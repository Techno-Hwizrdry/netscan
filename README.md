# NetScan
A TCP port scanner written in Rust.

I figured the best (i.e., fun) way to learn Rust is to write a tool used for network reconnaissance.

## Disclaimer
This project is a proof of concept for testing and educational purposes.
Use it only against your own devices!
Please check the legal regulations in your country before using it.
I don't take any responsibility for what you do with this program.

## Build
To build the development version:

`cargo build`

To build the release version:

`cargo build --release`

To run the unit tests:

`cargo test`

## Git hooks
This repo uses [pre-commit](https://pre-commit.com) to check every commit.  GitHub Actions runs the same hooks on pushes to `main` and `dev`, and on pull requests.

| Hook | Checks |
| --- | --- |
| gitleaks | Hardcoded secrets |
| semgrep | Insecure code patterns |
| cargo fmt | Formatting |
| cargo check | Types |
| cargo clippy | Lints |
| cargo audit | Dependencies with known vulnerabilities |

To turn the hooks on (once per clone):

`pre-commit install`

To run them on the whole repo:

`pre-commit run --all-files`

The first run takes a few minutes, because pre-commit downloads and builds the tools.

## Usage

Below are the command line arguments that can be passed to netscan.

1. **-a, --address <ADDRESS>:** Either a single IP address or CIDR address.  **This cli argument is required.**
2. **-p, --ports <PORTS>:** A single port, range of ports (ex: 21-711), or comma seperated list of ports.
3. **-h, --help:** Print help.

### Examples

Omitting the -p argument will default to scanning ports 1 - 1024 on the target IP address (or CIDR address).

`netscan --address 192.168.1.1`

To scan an IP given a single port:

`netscan --address 192.168.1.1 -p 443`

To scan an IP given a range of ports:

`netscan --address 192.168.1.1 -p 21-711`

To scan an IP given a list of ports:

`netscan --address 192.168.1.1 -p 53,80,443`

Providing a CIDR address allows you to scan a range of IP addresses.  Ports can be provided too:

`netscan --address 192.168.1.1/24 -p 443`

`netscan --address 192.168.1.1/24 -p 21-711`

`netscan --address 192.168.1.1/24 -p 53,80,443`

To print help:

`netscan --help`