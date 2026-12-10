//! parser.rs - Stateless Layer 2–4 protocol dissectors (Ethernet, VLAN, ARP, IPv4/IPv6, TCP, UDP).

use std::{
    net::{Ipv4Addr, Ipv6Addr},
    time::Instant,
};

use crate::packet_view::PacketView;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpSegment {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub payload_len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpDatagram {
    pub src_port: u16,
    pub dst_port: u16,
    pub payload_len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArpPacket {
    pub opcode: u16,
    pub sender_mac: [u8; 6],
    pub sender_ip: Ipv4Addr,
    pub target_mac: [u8; 6],
    pub target_ip: Ipv4Addr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L4Payload {
    Tcp(TcpSegment),
    Udp(UdpDatagram),
    Other(u8),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L3Payload {
    Arp(ArpPacket),
    IPv4 {
        src: Ipv4Addr,
        dst: Ipv4Addr,
        l4: L4Payload,
    },
    IPv6 {
        src: Ipv6Addr,
        dst: Ipv6Addr,
        l4: L4Payload,
    },
    Other(u16),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPacket {
    pub timestamp: Instant,
    pub frame_len: usize,
    pub is_outgoing: bool,
    pub src_mac: [u8; 6],
    pub dst_mac: [u8; 6],
    pub l3: L3Payload,
}

impl TcpSegment {
    pub fn is_fin(&self) -> bool {
        self.flags & 0x01 != 0
    }
    pub fn is_syn(&self) -> bool {
        self.flags & 0x02 != 0
    }
    pub fn is_rst(&self) -> bool {
        self.flags & 0x04 != 0
    }
    pub fn is_psh(&self) -> bool {
        self.flags & 0x08 != 0
    }
    pub fn is_ack(&self) -> bool {
        self.flags & 0x10 != 0
    }
    pub fn is_urg(&self) -> bool {
        self.flags & 0x20 != 0
    }
}

pub fn dissect_frame(frame: &[u8], is_outgoing: bool, ts: Instant) -> Option<ParsedPacket> {
    let mut packet = PacketView::new(frame);
    let dst_mac: [u8; 6] = packet.read_bytes(6)?.try_into().ok()?;
    let src_mac: [u8; 6] = packet.read_bytes(6)?.try_into().ok()?;
    let mut ethertype = packet.read_u16_be()?;

    // 802.1Q VLAN tag
    if ethertype == 0x8100 {
        packet.skip(2)?;
        ethertype = packet.read_u16_be()?;
    }

    let l3 = match ethertype {
        0x0800 => parse_ipv4(&mut packet)?,
        0x86DD => parse_ipv6(&mut packet)?,
        0x0806 => parse_arp(&mut packet)?,
        other => L3Payload::Other(other),
    };

    Some(ParsedPacket {
        timestamp: ts,
        frame_len: frame.len(),
        is_outgoing,
        src_mac,
        dst_mac,
        l3,
    })
}

fn parse_ipv4(view: &mut PacketView) -> Option<L3Payload> {
    let ver_ihl = view.read_u8()?;
    if (ver_ihl >> 4) != 4 {
        return None;
    }

    let ihl = ver_ihl & 0x0F;
    if ihl < 5 {
        return None;
    }

    let ihl_bytes = (ihl as usize) * 4;
    let _tos = view.read_u8()?;
    let total_len = view.read_u16_be()? as usize;
    if total_len < ihl_bytes {
        return None;
    }

    let _id = view.read_u16_be()?;
    let _frag_off = view.read_u16_be()?;
    let _ttl = view.read_u8()?;
    let protocol = view.read_u8()?;
    let _checksum = view.read_u16_be()?;

    let src = Ipv4Addr::from(view.read_u32_be()?);
    let dst = Ipv4Addr::from(view.read_u32_be()?);
    view.skip(ihl_bytes - 20)?;

    let l4_len = total_len - ihl_bytes;
    let l4 = match protocol {
        6 => parse_tcp(view, l4_len)?,
        17 => parse_udp(view, l4_len)?,
        other => L4Payload::Other(other),
    };

    Some(L3Payload::IPv4 { src, dst, l4 })
}

fn parse_ipv6(view: &mut PacketView) -> Option<L3Payload> {
    let ver_tc_fl = view.read_u32_be()?;
    if (ver_tc_fl >> 28) != 6 {
        return None;
    }

    let mut payload_len = view.read_u16_be()? as usize;
    let mut next_header = view.read_u8()?;
    let _hop_limit = view.read_u8()?;

    let src_bytes: [u8; 16] = view.read_bytes(16)?.try_into().ok()?;
    let dst_bytes: [u8; 16] = view.read_bytes(16)?.try_into().ok()?;
    let src = Ipv6Addr::from(src_bytes);
    let dst = Ipv6Addr::from(dst_bytes);

    while matches!(next_header, 0 | 43 | 44 | 60) {
        let next_ext = view.read_u8()?;
        let ext_len = view.read_u8()?;
        let ext_total_bytes = if next_header == 44 {
            8 // Fragment header
        } else {
            ((ext_len as usize) + 1) * 8
        };

        view.skip(ext_total_bytes - 2)?;
        payload_len = payload_len.checked_sub(ext_total_bytes)?;
        next_header = next_ext;
    }

    let l4 = match next_header {
        6 => parse_tcp(view, payload_len)?,
        17 => parse_udp(view, payload_len)?,
        other => L4Payload::Other(other),
    };

    Some(L3Payload::IPv6 { src, dst, l4 })
}

fn parse_arp(view: &mut PacketView) -> Option<L3Payload> {
    let _hw_type = view.read_u16_be()?;
    let _proto_type = view.read_u16_be()?;
    let hw_len = view.read_u8()?;
    let proto_len = view.read_u8()?;

    if hw_len != 6 || proto_len != 4 {
        return None;
    }

    let opcode = view.read_u16_be()?;
    let sender_mac: [u8; 6] = view.read_bytes(6)?.try_into().ok()?;
    let sender_ip = Ipv4Addr::from(view.read_u32_be()?);
    let target_mac: [u8; 6] = view.read_bytes(6)?.try_into().ok()?;
    let target_ip = Ipv4Addr::from(view.read_u32_be()?);

    Some(L3Payload::Arp(ArpPacket {
        opcode,
        sender_mac,
        sender_ip,
        target_mac,
        target_ip,
    }))
}

fn parse_tcp(view: &mut PacketView, l4_len: usize) -> Option<L4Payload> {
    let src_port = view.read_u16_be()?;
    let dst_port = view.read_u16_be()?;
    let seq = view.read_u32_be()?;
    let ack = view.read_u32_be()?;
    let doff_res = view.read_u8()?;
    let flags = view.read_u8()?;
    let _window = view.read_u16_be()?;
    let _checksum = view.read_u16_be()?;
    let _urg_ptr = view.read_u16_be()?;

    let doff = doff_res >> 4;
    if doff < 5 {
        return None;
    }

    let tcp_hdr_bytes = (doff as usize) * 4;
    if l4_len < tcp_hdr_bytes {
        return None;
    }

    view.skip(tcp_hdr_bytes - 20)?;
    let payload_len = l4_len - tcp_hdr_bytes;

    Some(L4Payload::Tcp(TcpSegment {
        src_port,
        dst_port,
        seq,
        ack,
        flags,
        payload_len,
    }))
}

fn parse_udp(view: &mut PacketView, _l4_len: usize) -> Option<L4Payload> {
    let src_port = view.read_u16_be()?;
    let dst_port = view.read_u16_be()?;
    let udp_len = view.read_u16_be()? as usize;
    let _checksum = view.read_u16_be()?;

    if udp_len < 8 {
        return None;
    }

    Some(L4Payload::Udp(UdpDatagram {
        src_port,
        dst_port,
        payload_len: udp_len - 8,
    }))
}
