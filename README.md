# wiremon

A real-time Linux Layer 2–4 packet sniffer and TCP handshake RTT analyzer written in Rust. It captures frames using `AF_PACKET` raw sockets and renders active flows and recent ARP activity in a terminal dashboard (`crossterm`).

## Features

- **Protocol parsing:** Ethernet II, 802.1Q VLAN, ARP, IPv4, IPv6, TCP, and UDP via a bounds checked byte cursor.
- **TCP flow & RTT tracking:** Groups packets into canonical `(client, server)` tuples, tracks connection state (`SYN_SENT`, `ESTABLISHED`, `CLOSED`), measures initial handshake RTT (`SYN` to `SYN-ACK`) delta in milliseconds, counts TX/RX bytes and packets, and evicts stale flows.
- **Interface handling:** Automatically detects the default gateway interface from `/proc/net/route`, binds an `AF_PACKET` raw socket with an 8 MB receive buffer, and supports optional promiscuous mode.
- **Terminal UI:** 10 FPS ANSI dashboard with live sorting, pause/freeze view, and recent ARP logging.

## Requirements

- Linux (requires `AF_PACKET` sockets and `/proc/net/route`).
- Rust toolchain (`cargo` / `rustc`).

## Build

```bash
cargo build --release
```

The binary is placed at `./target/release/`.

## Running & Permissions

Raw sockets require elevated privileges. You can either grant Linux capabilities to the binary (recommended) or run it with `sudo`:

```bash
# Standard capture
sudo setcap cap_net_raw+ep ./target/release/wiremon

# Required if using -p / --promisc
sudo setcap cap_net_raw,cap_net_admin+ep ./target/release/wiremon

./target/release/wiremon
```

Or directly:

```bash
sudo ./target/release/wiremon
```

## Usage

```text
wiremon [flags] [interface]
```

| Flag | Description |
| --- | --- |
| `-h`, `--help` | Show help message and exit. |
| `-p`, `--promisc` | Enable promiscuous mode (`PACKET_MR_PROMISC`) on the bound interface. |
| `[interface]` | Optional interface name (e.g., `eth0`, `wlan0`). Defaults to the `00000000` route in `/proc/net/route`. |

## Keybindings

| Key | Action |
| --- | --- |
| `Space` | Pause or resume live display updates (capture continues in the background) |
| `r` | Sort TCP flows by handshake RTT (ascending) |
| `b` | Sort TCP flows by total bytes (`TX + RX`, descending) |
| `p` | Sort TCP flows by packet count (descending) |
| `q`, `Esc`, `Ctrl+C` | Exit and restore terminal state |

## Architecture

`wiremon` uses two threads and minimal dependencies (`nix`, `crossterm`):

- **Capture thread:** Owns the `RawSocket` and `FlowTracker`, reading and dissecting packets without per-packet locking. Every 100 ms it evicts stale flows and writes a `DashboardSnapshot` into an `Arc<Mutex<DashboardSnapshot>>`.
- **Main thread:** Polls keyboard input, reads the latest snapshot every ~100 ms, and writes the dashboard in a single buffered ANSI update.

| Module | Responsibility |
| --- | --- |
| `src/packet_view.rs` | Bounds checked byte slice cursor for big-endian reads. |
| `src/parser.rs` | Stateless Layer 2–4 frame dissectors. |
| `src/flow_tracker.rs` | TCP 4-tuple state machine, RTT calculation, counters, and snapshots. |
| `src/net_socket.rs` | `/proc/net/route` lookup, `AF_PACKET` socket setup, and promiscuous mode `Drop` guard. |
| `src/terminal_ui.rs` | Raw-mode `TerminalGuard`, non-blocking key polling, and ANSI frame renderer. |
| `src/main.rs` | Manual CLI parsing, thread spawning, and main UI loop. |

## Limitations

- **Linux only:** Relies on `AF_PACKET` and `/proc/net/route`.
- **Ethernet II framing:** Expects a 14-byte Ethernet header; Layer 3 point-to-point interfaces (such as `tun0` or WireGuard) are not parsed as IP.
- **Handshake RTT only:** Reports the initial `SYN` to `SYN-ACK` RTT rather than continuous mid-stream `SEQ`/`ACK` samples.
