//! E2: a connection's peer may open the one two-way stream Fray uses and no
//! other stream, over real QUIC on loopback. The virtual-link endpoints are
//! tested beside the other virtual-link tests.

use super::*;
use crate::quic::{self, PEER_BIDI_STREAMS, PEER_UNI_STREAMS};
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;

/// Long enough for any credit the peer meant to give to have arrived.
const WAIT: Duration = Duration::from_millis(300);

/// How many two-way and one-way streams `conn` may open towards its peer.
async fn budget(conn: &quinn::Connection) -> (usize, usize) {
    let (bi, uni) = quic::open_until_blocked(conn, 8, WAIT).await;
    (bi.len(), uni.len())
}

const CAPPED: (usize, usize) = (PEER_BIDI_STREAMS as usize, PEER_UNI_STREAMS as usize);

#[test]
fn e2_the_cap_is_one_two_way_stream_and_no_one_way_streams() {
    assert_eq!(CAPPED, (1, 0));
}

/// A raw QUIC connection to `addr` as app `tag`, before any Fray handshake.
async fn dial(addr: SocketAddr, tag: &str) -> (quinn::Endpoint, quinn::Connection) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let ep = quic::client_endpoint(socket, tag, quic::Liveness::DEFAULT).unwrap();
    let conn = ep.connect(addr, quic::SERVER_NAME).unwrap().await.unwrap();
    (ep, conn)
}

#[test]
fn e2_a_host_lets_a_joiner_open_one_two_way_stream_and_no_one_way_stream() {
    let c = cfg();
    let h = host(&c, &Identity::ephemeral(), room(4));
    let addr = local_addr(&h);
    let got = crate::runtime().block_on(async {
        let (_ep, conn) = dial(addr, &c.app_tag).await;
        budget(&conn).await
    });
    assert_eq!(got, CAPPED);
}

#[test]
fn e2_a_listener_room_lets_a_joiner_open_one_two_way_stream_and_no_one_way_stream() {
    let l = Listener::bind(ListenerConfig {
        stun: Vec::new(),
        upnp: false,
        ..ListenerConfig::new()
    })
    .unwrap();
    let c = cfg();
    let h = l.host(&c, &Identity::ephemeral(), room(4));
    wait_host(&h, 10, |e| matches!(e, HostEvent::Ready { .. }));
    let addr = SocketAddr::new(
        std::net::Ipv4Addr::LOCALHOST.into(),
        l.local_addr().expect("bound").port(),
    );
    let got = crate::runtime().block_on(async {
        let (_ep, conn) = dial(addr, &c.app_tag).await;
        budget(&conn).await
    });
    assert_eq!(got, CAPPED);
}

#[test]
fn e2_a_joiner_lets_the_host_open_one_two_way_stream_and_no_one_way_stream() {
    let c = cfg();
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    let ep = crate::runtime()
        .block_on(async { quic::server_endpoint(socket, &c.app_tag, quic::Liveness::DEFAULT) })
        .unwrap();
    // The joiner is Fray's own client; this end answers nothing, so its join
    // never finishes, but its connection is up and its limits are known.
    let cl = join_addr(&c, &Identity::ephemeral(), addr, &hex::encode([5u8; 32]));
    let got = crate::runtime().block_on(async {
        let conn = tokio::time::timeout(Duration::from_secs(10), async {
            ep.accept().await.expect("a joiner arrives").await.unwrap()
        })
        .await
        .expect("the joiner connected");
        budget(&conn).await
    });
    drop(cl);
    assert_eq!(got, CAPPED);
}

/// A joiner that completes the real handshake and identifies, as a Fray
/// joiner does, then uses quinn directly.
struct Raw {
    _endpoint: quinn::Endpoint,
    opened: quic::Opened,
}

fn raw_join(addr: SocketAddr, token_hex: &str, tag: &str) -> Raw {
    let token: [u8; 32] = hex::decode(token_hex).unwrap().try_into().unwrap();
    crate::runtime().block_on(async {
        let (endpoint, conn) = dial(addr, tag).await;
        let check: quic::HostCheck = Arc::new(|_| Ok(()));
        let mut opened = quic::client_open(&conn, None, PathKind::Lan, &[token], &check)
            .await
            .unwrap();
        quic::client_identify(&mut opened, Identity::ephemeral().keys(), None, &[], None)
            .await
            .unwrap();
        Raw {
            _endpoint: endpoint,
            opened,
        }
    })
}

#[test]
fn e2_a_seated_joiner_cannot_make_the_host_buffer_a_second_stream() {
    const TRY: usize = 1024 * 1024;
    let c = cfg();
    let h = host(&c, &Identity::ephemeral(), room(4));
    let addr = local_addr(&h);
    let mut raw = raw_join(addr, &h.lan_token(), &c.app_tag);
    let HostEvent::PeerJoined { peer, .. } =
        wait_host(&h, 10, |e| matches!(e, HostEvent::PeerJoined { .. }))
    else {
        unreachable!()
    };
    let conn = raw.opened.conn.clone();
    let received = || h.link_stats(peer).expect("seated").bytes_received;
    let before = received();
    let sent_before = conn.stats().frame_tx.stream;

    // Try to send TRY bytes on a second two-way stream and on a one-way
    // stream, as a peer that ignores Fray's protocol would.
    let (second, one_way) = crate::runtime().block_on(async {
        let (a, b) = (conn.clone(), conn.clone());
        let second = tokio::spawn(async move {
            let (mut send, _recv) = a.open_bi().await.unwrap();
            send.write_all(&vec![7u8; TRY]).await.unwrap();
        });
        let one_way = tokio::spawn(async move {
            let mut send = b.open_uni().await.unwrap();
            send.write_all(&vec![7u8; TRY]).await.unwrap();
        });
        tokio::time::sleep(Duration::from_secs(2)).await;
        (second, one_way)
    });
    assert!(!second.is_finished(), "a second two-way stream opened");
    assert!(!one_way.is_finished(), "a one-way stream opened");
    assert_eq!(
        conn.stats().frame_tx.stream,
        sent_before,
        "no stream data went out"
    );
    let grew = received() - before;
    assert!(
        grew < 32 * 1024,
        "the host took in {grew} bytes from {} tried",
        2 * TRY
    );

    // The one real stream still carries reliable messages, and the
    // connection is still up.
    let payload = b"still here";
    let mut frame = (payload.len() as u32).to_le_bytes().to_vec();
    frame.extend_from_slice(payload);
    crate::runtime()
        .block_on(raw.opened.send.write_all(&frame))
        .unwrap();
    match wait_host(&h, 10, |e| matches!(e, HostEvent::Reliable { .. })) {
        HostEvent::Reliable { peer: p, bytes } => {
            assert_eq!(p, peer);
            assert_eq!(&bytes[..], payload);
        }
        _ => unreachable!(),
    }
    assert!(conn.close_reason().is_none());
    second.abort();
    one_way.abort();
}
