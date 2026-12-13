//! Source addresses for replies from a dual-stack server.

use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};

use crate::nat::candidates::is_lan_ip;

#[derive(Debug)]
pub(super) struct ReplySocket {
    pub(super) inner: Arc<dyn AsyncUdpSocket>,
    pub(super) hooked_lan: bool,
}

fn compatible(source: IpAddr, destination: IpAddr) -> bool {
    source.to_canonical().is_ipv4() == destination.to_canonical().is_ipv4()
}

impl AsyncUdpSocket for ReplySocket {
    fn try_send(&self, packet: &Transmit<'_>) -> io::Result<()> {
        // Migration is internal to Quinn and does not pass through accept().
        // On a socket bound around a VPN even a path probe must stay local.
        if self.hooked_lan && !is_lan_ip(packet.destination.ip()) {
            return Ok(());
        }
        // Quinn 0.11 retains the local IP from the handshake across peer
        // migration. A mapped IPv4 source cannot send an IPv6 path challenge
        // (or vice versa). Only in that case let the existing socket's route
        // select a source. Preserve same-family hints on multi-homed hosts.
        if let Some(source) = packet.src_ip {
            if !compatible(source, packet.destination.ip()) {
                let mut reply = packet.clone();
                reply.src_ip = None;
                return self.inner.try_send(&reply);
            }
        }
        self.inner.try_send(packet)
    }

    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let count = ready!(self.inner.poll_recv(cx, bufs, meta))?;
        if self.hooked_lan {
            // Keep each buffer paired with its metadata, including coalesced
            // datagrams. Quinn skips empty entries and counts the whole batch
            // against its receive budget, even if every packet was discarded.
            for entry in &mut meta[..count] {
                if !is_lan_ip(entry.addr.ip()) {
                    entry.len = 0;
                }
            }
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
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

    #[derive(Debug, Default)]
    struct Capture {
        sent: std::sync::Mutex<Vec<(IpAddr, Option<IpAddr>)>>,
    }

    fn addresses() -> [IpAddr; 6] {
        let local = Ipv4Addr::new(192, 168, 1, 2);
        let outside = Ipv4Addr::new(192, 0, 2, 1);
        [
            local.into(),
            outside.into(),
            local.to_ipv6_mapped().into(),
            outside.to_ipv6_mapped().into(),
            "fd00::2".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
        ]
    }

    impl AsyncUdpSocket for Capture {
        fn try_send(&self, packet: &Transmit<'_>) -> io::Result<()> {
            self.sent
                .lock()
                .unwrap()
                .push((packet.destination.ip(), packet.src_ip));
            Ok(())
        }

        fn poll_recv(
            &self,
            _: &mut Context<'_>,
            _: &mut [IoSliceMut<'_>],
            meta: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            for (entry, ip) in meta.iter_mut().zip(addresses()) {
                entry.addr = SocketAddr::new(ip, 6000);
                entry.len = 1200;
                entry.stride = 600;
            }
            Poll::Ready(Ok(addresses().len()))
        }

        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            unreachable!()
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            unreachable!()
        }
    }

    #[test]
    fn only_the_hooked_lan_socket_filters_both_directions_even_during_migration() {
        for hooked_lan in [true, false] {
            let inner = Arc::new(Capture::default());
            let socket = ReplySocket {
                inner: inner.clone(),
                hooked_lan,
            };
            let mut cx = Context::from_waker(std::task::Waker::noop());
            let mut buffers = [[0; 1200]; 6];
            let mut bufs = buffers.each_mut().map(|b| IoSliceMut::new(b));
            let mut meta = [RecvMeta::default(); 6];
            assert!(matches!(
                socket.poll_recv(&mut cx, &mut bufs, &mut meta),
                Poll::Ready(Ok(6))
            ));
            for (i, ip) in addresses().into_iter().enumerate() {
                let allowed = !hooked_lan || i % 2 == 0;
                assert_eq!(meta[i].len, if allowed { 1200 } else { 0 });
                assert_eq!(meta[i].addr.ip(), ip);
                assert_eq!(meta[i].stride, 600);
                for src_ip in [None, Some(addresses()[2]), Some(addresses()[4])] {
                    socket
                        .try_send(&Transmit {
                            destination: SocketAddr::new(ip, 6000),
                            ecn: None,
                            contents: &[0],
                            segment_size: None,
                            src_ip,
                        })
                        .unwrap();
                    let sent = inner.sent.lock().unwrap().pop();
                    let expected = if i < 4 {
                        addresses()[2]
                    } else {
                        addresses()[4]
                    };
                    assert_eq!(
                        sent,
                        allowed.then_some((ip, src_ip.filter(|&src| src == expected)))
                    );
                }
            }
        }
    }
}
