//! Source addresses for replies from a dual-stack server.

use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};

#[derive(Debug)]
pub(super) struct ReplySocket(pub(super) Arc<dyn AsyncUdpSocket>);

fn compatible(source: IpAddr, destination: IpAddr) -> bool {
    source.to_canonical().is_ipv4() == destination.to_canonical().is_ipv4()
}

impl AsyncUdpSocket for ReplySocket {
    fn try_send(&self, packet: &Transmit<'_>) -> io::Result<()> {
        // Quinn 0.11 retains the local IP from the handshake across peer
        // migration. A mapped IPv4 source cannot send an IPv6 path challenge
        // (or vice versa). Only in that case let the existing socket's route
        // select a source. Preserve same-family hints on multi-homed hosts.
        if let Some(source) = packet.src_ip {
            if !compatible(source, packet.destination.ip()) {
                let mut reply = packet.clone();
                reply.src_ip = None;
                return self.0.try_send(&reply);
            }
        }
        self.0.try_send(packet)
    }

    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.0.clone().create_io_poller()
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.0.poll_recv(cx, bufs, meta)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.0.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.0.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.0.may_fragment()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn mapped_addresses_share_the_ipv4_family() {
        let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let mapped = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        for source in [v4, mapped] {
            assert!(compatible(source, v4));
            assert!(compatible(source, mapped));
            assert!(!compatible(source, v6));
            assert!(!compatible(v6, source));
        }
        assert!(compatible(v6, v6));
    }
}
