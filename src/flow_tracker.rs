//! flow_tracker.rs - Canonical 4-tuple TCP state machine, handshake RTT calculator, and snapshot publisher

use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    time::{Duration, Instant},
};

use crate::parser::{ArpPacket, L3Payload, L4Payload, ParsedPacket, TcpSegment};

const MAX_RECENT_ARP: usize = 10;
const CLOSED_FLOW_TTL: Duration = Duration::from_secs(5);
const INACTIVE_FLOW_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub ip_a: IpAddr,
    pub port_a: u16,
    pub ip_b: IpAddr,
    pub port_b: u16,
}

impl FlowKey {
    pub fn from_endpoints(
        src_ip: IpAddr,
        src_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
    ) -> (FlowKey, bool) {
        if (src_ip, src_port) <= (dst_ip, dst_port) {
            (
                FlowKey {
                    ip_a: src_ip,
                    port_a: src_port,
                    ip_b: dst_ip,
                    port_b: dst_port,
                },
                true,
            )
        } else {
            (
                FlowKey {
                    ip_a: dst_ip,
                    port_a: dst_port,
                    ip_b: src_ip,
                    port_b: src_port,
                },
                false,
            )
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    SynSent,
    Established,
    Closed,
}

#[derive(Debug, Clone)]
pub struct FlowMetrics {
    pub client_ip: IpAddr,
    pub client_port: u16,
    pub server_ip: IpAddr,
    pub server_port: u16,
    pub state: TcpState,
    pub initial_seq: u32,
    pub syn_time: Option<Instant>,
    pub handshake_rtt_ms: Option<f64>,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub packet_count: u64,
    pub last_seen: Instant,
}

#[derive(Debug, Clone)]
pub struct FlowSummary {
    pub client_ip: IpAddr,
    pub client_port: u16,
    pub server_ip: IpAddr,
    pub server_port: u16,
    pub state: TcpState,
    pub handshake_rtt_ms: Option<f64>,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub packet_count: u64,
}

#[derive(Debug, Clone)]
pub struct DashboardSnapshot {
    pub total_packets: u64,
    pub total_bytes: u64,
    pub ipv4_count: u64,
    pub ipv6_count: u64,
    pub arp_count: u64,
    pub tcp_count: u64,
    pub udp_count: u64,
    pub flows: Vec<FlowSummary>,
    pub recent_arp: Vec<ArpPacket>,
}

pub struct FlowTracker {
    flows: HashMap<FlowKey, FlowMetrics>,
    total_packets: u64,
    total_bytes: u64,
    ipv4_count: u64,
    ipv6_count: u64,
    arp_count: u64,
    tcp_count: u64,
    udp_count: u64,
    recent_arp: VecDeque<ArpPacket>,
}

impl Default for FlowTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl FlowTracker {
    pub fn new() -> Self {
        Self {
            flows: HashMap::new(),
            total_packets: 0,
            total_bytes: 0,
            ipv4_count: 0,
            ipv6_count: 0,
            arp_count: 0,
            tcp_count: 0,
            udp_count: 0,
            recent_arp: VecDeque::with_capacity(MAX_RECENT_ARP),
        }
    }

    pub fn ingest(&mut self, pkt: &ParsedPacket) {
        self.total_packets += 1;
        self.total_bytes += pkt.frame_len as u64;

        match &pkt.l3 {
            L3Payload::Arp(arp) => {
                self.arp_count += 1;
                if self.recent_arp.len() >= MAX_RECENT_ARP {
                    self.recent_arp.pop_front();
                }
                self.recent_arp.push_back(arp.clone());
            }
            L3Payload::IPv4 { src, dst, l4 } => {
                self.ipv4_count += 1;
                self.handle_l4(
                    pkt.timestamp,
                    pkt.is_outgoing,
                    IpAddr::V4(*src),
                    IpAddr::V4(*dst),
                    l4,
                );
            }
            L3Payload::IPv6 { src, dst, l4 } => {
                self.ipv6_count += 1;
                self.handle_l4(
                    pkt.timestamp,
                    pkt.is_outgoing,
                    IpAddr::V6(*src),
                    IpAddr::V6(*dst),
                    l4,
                );
            }
            L3Payload::Other(_) => {}
        }
    }

    fn handle_l4(
        &mut self,
        timestamp: Instant,
        is_outgoing: bool,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        l4: &L4Payload,
    ) {
        match l4 {
            L4Payload::Tcp(seg) => {
                self.tcp_count += 1;
                self.update_tcp_flow(timestamp, is_outgoing, src_ip, dst_ip, seg);
            }
            L4Payload::Udp(_) => {
                self.udp_count += 1;
            }
            L4Payload::Other(_) => {}
        }
    }

    fn update_tcp_flow(
        &mut self,
        timestamp: Instant,
        is_outgoing: bool,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        seg: &TcpSegment,
    ) {
        let (key, is_a_to_b) = FlowKey::from_endpoints(src_ip, seg.src_port, dst_ip, seg.dst_port);

        let syn = seg.is_syn();
        let ack_flag = seg.is_ack();
        let fin = seg.is_fin();
        let rst = seg.is_rst();
        let is_pure_syn = syn && !ack_flag;

        let flow = self.flows.entry(key).or_insert_with(|| {
            let (client_ip, client_port, server_ip, server_port) = if is_pure_syn || is_a_to_b {
                (src_ip, seg.src_port, dst_ip, seg.dst_port)
            } else {
                (dst_ip, seg.dst_port, src_ip, seg.src_port)
            };

            FlowMetrics {
                client_ip,
                client_port,
                server_ip,
                server_port,
                state: if is_pure_syn {
                    TcpState::SynSent
                } else {
                    TcpState::Established
                },
                initial_seq: if is_pure_syn { seg.seq } else { 0 },
                syn_time: if is_pure_syn { Some(timestamp) } else { None },
                handshake_rtt_ms: None,
                bytes_tx: 0,
                bytes_rx: 0,
                packet_count: 0,
                last_seen: timestamp,
            }
        });

        if is_pure_syn {
            flow.client_ip = src_ip;
            flow.client_port = seg.src_port;
            flow.server_ip = dst_ip;
            flow.server_port = seg.dst_port;
            flow.state = TcpState::SynSent;
            flow.initial_seq = seg.seq;
            flow.syn_time = Some(timestamp);
            flow.handshake_rtt_ms = None;
        } else if syn && ack_flag {
            if flow.state == TcpState::SynSent && seg.ack == flow.initial_seq.wrapping_add(1) {
                if let Some(syn_ts) = flow.syn_time {
                    let rtt_ms = timestamp.saturating_duration_since(syn_ts).as_secs_f64() * 1000.0;
                    flow.handshake_rtt_ms = Some(rtt_ms);
                }
                flow.state = TcpState::Established;
            }
        } else if ack_flag && flow.state == TcpState::SynSent && flow.handshake_rtt_ms.is_some() {
            flow.state = TcpState::Established;
        }

        // Direction matches the client-to-server flow orientation, with pkt.is_outgoing
        // available for host-level TX/RX attribution when needed.
        let _ = is_outgoing;
        let from_client = src_ip == flow.client_ip && seg.src_port == flow.client_port;
        let payload = seg.payload_len as u64;
        if from_client {
            flow.bytes_tx += payload;
        } else {
            flow.bytes_rx += payload;
        }

        flow.packet_count += 1;
        flow.last_seen = timestamp;

        if fin || rst {
            flow.state = TcpState::Closed;
        }
    }

    pub fn evict_stale(&mut self, now: Instant) {
        self.flows.retain(|_, flow| {
            let age = now.saturating_duration_since(flow.last_seen);
            match flow.state {
                TcpState::Closed => age <= CLOSED_FLOW_TTL,
                TcpState::SynSent | TcpState::Established => age <= INACTIVE_FLOW_TTL,
            }
        });
    }

    pub fn snapshot(&self) -> DashboardSnapshot {
        let flows = self
            .flows
            .values()
            .map(|f| FlowSummary {
                client_ip: f.client_ip,
                client_port: f.client_port,
                server_ip: f.server_ip,
                server_port: f.server_port,
                state: f.state,
                handshake_rtt_ms: f.handshake_rtt_ms,
                bytes_tx: f.bytes_tx,
                bytes_rx: f.bytes_rx,
                packet_count: f.packet_count,
            })
            .collect();

        DashboardSnapshot {
            total_packets: self.total_packets,
            total_bytes: self.total_bytes,
            ipv4_count: self.ipv4_count,
            ipv6_count: self.ipv6_count,
            arp_count: self.arp_count,
            tcp_count: self.tcp_count,
            udp_count: self.udp_count,
            flows,
            recent_arp: self.recent_arp.iter().cloned().collect(),
        }
    }
}

impl TcpState {
    pub fn as_str(&self) -> &'static str {
        match self {
            TcpState::SynSent => "SYN_SENT",
            TcpState::Established => "ESTAB",
            TcpState::Closed => "CLOSED",
        }
    }
}
