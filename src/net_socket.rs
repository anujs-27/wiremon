//! net_socket.rs - Linux AF_PACKET raw socket RAII wrapper and default route interface discovery.

use nix::libc;
use nix::sys::socket::{AddressFamily, LinkAddr, SockFlag, SockProtocol, SockType, sockopt};
use std::fs;
use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, OwnedFd};

pub fn resolve_default_interface() -> io::Result<String> {
    let contents = fs::read_to_string("/proc/net/route")?;

    for line in contents.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let iface = cols.next();
        let destination = cols.next();

        if let (Some(iface), Some("00000000")) = (iface, destination) {
            return Ok(iface.to_string());
        }
    }

    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "ERROR: No default route found in /proc/net/route",
    ))
}

// TODO: promisc mode
pub struct RawSocket {
    fd: OwnedFd,
    if_index: i32,
}

impl RawSocket {
    pub fn new(iface: &str) -> nix::Result<Self> {
        let fd = nix::sys::socket::socket(
            AddressFamily::Packet,
            SockType::Raw,
            SockFlag::empty(),
            Some(SockProtocol::EthAll),
        )?;

        let if_index = nix::net::if_::if_nametoindex(iface)? as i32;

        let addr = libc::sockaddr_ll {
            sll_family: libc::AF_PACKET as libc::sa_family_t,
            sll_protocol: (libc::ETH_P_ALL as u16).to_be(),
            sll_ifindex: if_index,
            sll_hatype: 0,
            sll_pkttype: 0,
            sll_halen: 0,
            sll_addr: [0; 8],
        };

        let result = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                &addr as *const _ as *const libc::sockaddr,
                size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        nix::errno::Errno::result(result)?;
        let _x = nix::sys::socket::setsockopt(&fd, sockopt::RcvBuf, &(8 * 1024 * 1024));
        Ok(Self { fd, if_index })
    }

    pub fn recv_frame(&self, buf: &mut [u8]) -> nix::Result<(usize, bool)> {
        let (frame_size, recieved_frame) =
            nix::sys::socket::recvfrom::<LinkAddr>(self.fd.as_raw_fd(), buf)?;

        let is_outgoing = recieved_frame
            .map(|addr| addr.as_ref().sll_pkttype == nix::libc::PACKET_OUTGOING)
            .unwrap_or(false);

        Ok((frame_size, is_outgoing))
    }
}
