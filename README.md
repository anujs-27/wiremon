# wiremon

`wiremon` is a real-time Linux network packet sniffer and TCP handshake RTT analyzer written in Rust. It captures Ethernet frames using Linux `AF_PACKET` raw sockets, parses Layer 2–4 protocols, and displays active TCP flows and recent ARP activity in a terminal dashboard built with `crossterm`.

## Features

- **Protocol parsing:** Ethernet II, 802.1Q VLAN, ARP, IPv4, IPv6, TCP, and UDP using a bounds checked byte cursor.
- **TCP flow tracking:** Groups packets into canonical client/server tuples and tracks connection states (`SYN_SENT`, `ESTABLISHED`, `CLOSED`).
- **Handshake RTT measurement:** Measures the initial TCP handshake RTT using the time difference between a SYN and its corresponding SYN-ACK.
- **Traffic statistics:** Maintains per-flow TX/RX byte and packet counters, with stale flow eviction.
- **Interface handling:** Detects the default gateway interface using `/proc/net/route`, configures an `AF_PACKET` raw socket with an 8 MB receive buffer, and supports optional promiscuous mode.
- **Terminal dashboard:** Displays active TCP flows and recent ARP activity, with live sorting and pause/resume controls.

## Requirements

- Linux with `AF_PACKET` socket support.
- Rust toolchain (`cargo` and `rustc`).

## Build

```bash
cargo build --release
```

The compiled binary is available at:

```text
./target/release/wiremon
```

## Running and permissions

Packet capture using raw sockets requires elevated privileges.

Alternatively, Linux capabilities can be assigned to the binary:

```bash
# Standard packet capture
sudo setcap cap_net_raw+ep ./target/release/wiremon

# Packet capture with promiscuous mode
sudo setcap cap_net_raw,cap_net_admin+ep ./target/release/wiremon
```

Run the application:

```bash
./target/release/wiremon
```

Or use sudo directly:

```bash
sudo ./target/release/wiremon
```

## Usage

```text
wiremon [flags] [interface]
```

| Flag | Description |
|---|---|
| `-h`, `--help` | Display help and exit. |
| `-p`, `--promisc` | Enable promiscuous mode using `PACKET_MR_PROMISC`. |
| `[interface]` | Optional interface name, such as `eth0` or `wlan0`. If omitted, the interface is selected using the default route in `/proc/net/route`. |

## Keybindings

| Key | Action |
|---|---|
| `Space` | Pause or resume dashboard updates. Packet capture continues in the background. |
| `r` | Sort TCP flows by handshake RTT (ascending). |
| `b` | Sort TCP flows by total bytes (descending). |
| `p` | Sort TCP flows by packet count (descending). |
| `q`, `Esc`, `Ctrl+C` | Exit and restore terminal state. |

## Architecture

`wiremon` uses two threads for packet capture and dashboard rendering.

- **Capture thread:** Owns the `RawSocket` and `FlowTracker`. It receives and parses packets, updates flow statistics, evicts stale flows, and publishes dashboard snapshots every 100 ms.
- **Main thread:** Handles keyboard input, reads the latest dashboard snapshot, and renders the terminal interface approximately every 100 ms.

The threads share dashboard data through an `Arc<Mutex<DashboardSnapshot>>`. Packet capture and flow tracking are performed without acquiring this shared snapshot lock for every packet.

### Project structure

| Module | Responsibility |
|---|---|
| `src/packet_view.rs` | Bounds-checked byte cursor and big-endian reads. |
| `src/parser.rs` | Ethernet and Layer 3–4 packet parsing. |
| `src/flow_tracker.rs` | TCP flow state tracking, RTT calculation, counters, and snapshots. |
| `src/net_socket.rs` | Default interface detection, `AF_PACKET` socket setup, and promiscuous mode handling. |
| `src/terminal_ui.rs` | Terminal initialization, keyboard handling, and dashboard rendering. |
| `src/main.rs` | CLI parsing, thread management, and application entry point. |

## Limitations

- **Linux only:** Uses Linux specific `AF_PACKET` sockets and `/proc/net/route`.
- **Ethernet framing:** Currently expects Ethernet II framing with a 14-byte base header. Layer 3 point-to-point interfaces, such as `tun0` and WireGuard interfaces, are not supported by the current parser.
- **Handshake RTT only:** Measures the SYN to SYN-ACK timedelta as RTT. Continuous RTT estimation from subsequent TCP sequence and acknowledgment numbers is not implemented.

## Benchmarks

Initial packet capture tests were performed inside Arch Linux on WSL2 using a virtual Ethernet pair (`veth0` and `veth1`). Traffic was generated on `veth0` using `tcpreplay` and captured by `wiremon` on `veth1`.

The interfaces were configured with an MTU of 9000.

The test PCAP, `test_capture_1500.pcap`, contained 5,000 packets with an average frame size of approximately 614 bytes. It included approximately 142 unique flows and four ARP packets per replay loop.

Traffic was replayed using `tcpreplay --preload-pcap`.

### Results

| Replay configuration | Packets sent | Interface RX drops | Packets reported by wiremon | ARP entries observed | Apparent count discrepancy |
|---|---:|---:|---:|---:|---:|
| 50K PPS (10 loops) | 50,000 | 0 | 50,002 (2 background IPv6 packets) | 40/40 | 0.00% |
| 100K PPS (20 loops) | 100,000 | 0 | 99,931 | 80/80 | 0.069% |
| 200K PPS (40 loops) | 200,000 | 0 | 197,545 | 158/160 | 1.228% |
| Topspeed (100 loops) | 500,000 | 0 | 500,000 | 400/400 | 0.00% |

The topspeed run completed in approximately 0.805 seconds, corresponding to:

- **Observed replay rate:** ~621,216 packets/second
- **Replay throughput:** ~3.05 Gbps
- **Packets transmitted:** 500,000.
- **Packets reported by wiremon:** 500,000

### Benchmark methodology and notes

- `tcpreplay` reported zero failed, truncated, or retried packets in the recorded runs.
- `ip -s link show veth1` reported zero RX errors, drops, and missed packets in the recorded interface statistics.
- The apparent count discrepancy is calculated by comparing the transmitted packet count with the packet count displayed by wiremon.

These are preliminary, short-duration results from a WSL2 virtual Ethernet environment. They do not represent sustained performance on physical network interfaces.

The tests also use a relatively small set of recurring flows. Different packet sizes, higher flow churn, and different system scheduling conditions may produce different results.

Performance measurements and additional protocol support will be expanded as development continues.