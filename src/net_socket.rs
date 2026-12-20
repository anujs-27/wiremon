//! net_socket.rs - Linux AF_PACKET raw socket RAII wrapper and default route interface discovery.

use nix::libc;
use nix::sys::socket::{AddressFamily, LinkAddr, SockFlag, SockProtocol, SockType, sockopt};
use nix::sys::time::{TimeVal, TimeValLike};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::{fs, mem};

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

pub struct RawSocket {
    fd: OwnedFd,
    if_index: i32,
    promisc: bool,
}

fn set_promisc(fd: RawFd, if_index: i32, enable: bool) -> nix::Result<()> {
    let mreq = libc::packet_mreq {
        mr_ifindex: if_index as libc::c_int,
        mr_type: libc::PACKET_MR_PROMISC as libc::c_ushort,
        mr_alen: 0,
        mr_address: [0; 8],
    };

    let optname = if enable {
        libc::PACKET_ADD_MEMBERSHIP
    } else {
        libc::PACKET_DROP_MEMBERSHIP
    };

    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_PACKET,
            optname,
            &mreq as *const _ as *const libc::c_void,
            mem::size_of::<libc::packet_mreq>() as libc::socklen_t,
        )
    };

    nix::errno::Errno::result(ret).map(|_| ())
}

impl RawSocket {
    pub fn new(iface: &str, promisc: bool) -> nix::Result<Self> {
        let fd = nix::sys::socket::socket(
            AddressFamily::Packet,
            SockType::Raw,
            SockFlag::empty(),
            Some(SockProtocol::EthAll),
        )?;

        let timeout = TimeVal::milliseconds(100);
        let _ = nix::sys::socket::setsockopt(&fd, sockopt::ReceiveTimeout, &timeout)
            .map_err(|e| std::io::Error::from_raw_os_error(e as i32));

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

        if promisc {
            set_promisc(fd.as_raw_fd(), if_index, true)?;
        }

        Ok(Self {
            fd,
            if_index,
            promisc,
        })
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

impl Drop for RawSocket {
    fn drop(&mut self) {
        if self.promisc {
            let _ = set_promisc(self.fd.as_raw_fd(), self.if_index, false);
        }
    }
}
