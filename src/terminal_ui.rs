//! Raw-mode terminal guard, non-blocking input polling, and buffered TUI renderer.

use crossterm::{
    cursor::{Hide, Show},
    event::{Event, KeyCode, KeyEventKind, KeyModifiers},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use std::io::{self, Write as _};
use std::time::Duration;
use std::{cmp::Ordering, fmt::Write as _};

use crate::flow_tracker::DashboardSnapshot;

pub enum UserCommand {
    Quit,
    TogglePause,
    SortByRTT,
    SortByBytes,
    SortByPackets,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortMode {
    Rtt,
    Bytes,
    Packets,
}

pub struct TerminalGuard;

impl TerminalGuard {
    pub fn new() -> io::Result<Self> {
        enable_raw_mode()?;

        if let Err(err) = execute!(io::stdout(), EnterAlternateScreen, Hide) {
            let _ = disable_raw_mode();
            return Err(err);
        }

        Ok(Self)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = execute!(io::stdout(), Show, LeaveAlternateScreen);
        let _ = disable_raw_mode();
    }
}

pub fn poll_command() -> io::Result<Option<UserCommand>> {
    while crossterm::event::poll(Duration::from_millis(10))? {
        if let Event::Key(key) = crossterm::event::read()? {
            if key.kind == KeyEventKind::Press {
                let cmd = match key.code {
                    KeyCode::Char('q') | KeyCode::Char('Q') | KeyCode::Esc => {
                        Some(UserCommand::Quit)
                    }
                    KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                        Some(UserCommand::Quit)
                    }
                    KeyCode::Char(' ') => Some(UserCommand::TogglePause),
                    KeyCode::Char('r') | KeyCode::Char('R') => Some(UserCommand::SortByRTT),
                    KeyCode::Char('b') | KeyCode::Char('B') => Some(UserCommand::SortByBytes),
                    KeyCode::Char('p') | KeyCode::Char('P') => Some(UserCommand::SortByPackets),
                    _ => None,
                };
                if cmd.is_some() {
                    return Ok(cmd);
                }
            }
        }
    }
    Ok(None)
}

pub fn render_dashboard(
    snap: &DashboardSnapshot,
    iface: &str,
    sort: SortMode,
    paused: bool,
) -> io::Result<()> {
    let mut frame = String::with_capacity(4096);
    frame.push_str("\x1b[H");
    let pause_badge = if paused { "[PAUSED]" } else { "" };
    writeln!(
        frame,
        "=== wiremon : iface: {iface} {pause_badge} | pkts: {} | bytes: {} ===\x1b[K\r",
        snap.total_packets, snap.total_bytes
    )
    .map_err(io::Error::other)?;
    writeln!(
        frame,
        "Proto: IPv4={} IPv6={} ARP={} TCP={} UDP={} | Sort: {} | Keys: [Space] pause [r/b/p] sort [q] quit\x1b[K\r",
        snap.ipv4_count,
        snap.ipv6_count,
        snap.arp_count,
        snap.tcp_count,
        snap.udp_count,
        match sort {
            SortMode::Bytes => "Bytes",
            SortMode::Packets => "Packets",
            SortMode::Rtt => "Rtt"
        }
    )
    .map_err(io::Error::other)?;

    writeln!(frame, "\x1b[K\r").map_err(io::Error::other)?;

    writeln!(
        frame,
        "{:<43} {:<11} {:>9} {:>10} {:>10} {:>9}\x1b[K\r",
        "Client -> Server", "State", "RTT (ms)", "TX", "RX", "Pkts",
    )
    .map_err(io::Error::other)?;

    writeln!(
        frame,
        "{:-<43} {:-<11} {:->9} {:->10} {:->10} {:->9}\x1b[K\r",
        "", "", "", "", "", "",
    )
    .map_err(io::Error::other)?;

    let mut flows = snap.flows.clone();
    match sort {
        SortMode::Bytes => {
            flows.sort_by(|a, b| {
                let a_total = a.bytes_tx.saturating_add(a.bytes_rx);
                let b_total = b.bytes_tx.saturating_add(b.bytes_rx);
                b_total.cmp(&a_total)
            });
        }
        SortMode::Packets => {
            flows.sort_by(|a, b| b.packet_count.cmp(&a.packet_count));
        }
        SortMode::Rtt => {
            flows.sort_by(|a, b| match (a.handshake_rtt_ms, b.handshake_rtt_ms) {
                (Some(x), Some(y)) => x.total_cmp(&y),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => Ordering::Equal,
            });
        }
    }

    for flow in flows.into_iter().take(20) {
        let endpoint_pair = format!(
            "{}:{} -> {}:{}",
            flow.client_ip, flow.client_port, flow.server_ip, flow.server_port
        );
        let pair_col = truncate_fixed(&endpoint_pair, 43);
        let state_col = truncate_fixed(&flow.state.as_str(), 11);
        let rtt_col = match flow.handshake_rtt_ms {
            Some(ms) => format!("{ms:.1}"),
            None => "-".to_owned(),
        };

        writeln!(
            frame,
            "{:<43} {:<11} {:>9} {:>10} {:>10} {:>9}\x1b[K\r",
            pair_col, state_col, rtt_col, flow.bytes_tx, flow.bytes_rx, flow.packet_count,
        )
        .map_err(io::Error::other)?;
    }

    writeln!(frame, "\x1b[K\r").map_err(io::Error::other)?;

    // 3. Recent ARP Log (up to 8 entries)
    writeln!(frame, "--- Recent ARP ---\x1b[K\r").map_err(io::Error::other)?;
    for entry in snap.recent_arp.iter().rev().take(8) {
        writeln!(
            frame,
            "Sender: {} ({}) -> Target: {} ({})\x1b[K\r",
            entry.sender_ip,
            format_mac(&entry.sender_mac),
            entry.target_ip,
            format_mac(&entry.target_mac),
        )
        .map_err(io::Error::other)?;
    }

    frame.push_str("\x1b[J");

    let stdout = io::stdout();
    let mut handle = stdout.lock();
    handle.write_all(frame.as_bytes())?;
    handle.flush()?;

    Ok(())
}

fn format_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

fn truncate_fixed(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_owned();
    }
    if max_chars == 0 {
        return String::new();
    }
    let mut out: String = s.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}
