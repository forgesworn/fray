//! Fray's link statistics and the bound on the lossy send queue, checked on
//! real loopback QUIC through the shaper, against the shaper's and the probe's
//! own counts. The timing tests run one at a time.

use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use fray_net::{
    ClientEvent, HostEvent, Identity, Listener, ListenerConfig, NetConfig, RoomInfo, MAX_LOSSY_LEN,
};
use fray_netlab::probe::{self, ProbeConfig, Report};
use fray_netlab::shaper::{DirProfile, Profile};

static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn run(cfg: &ProbeConfig) -> Report {
    let report = probe::run(cfg).expect("the probe runs");
    eprintln!("{}", serde_json::to_string(&report).unwrap());
    assert_eq!(report.disconnected, 0, "a client was disconnected");
    report
}

/// P1 (480 kbit/s offered into 256 kbit/s) with the queue bound at 3,072
/// bytes: room for two 1,000-byte snapshots. Old state is dropped from the
/// queue instead of waiting in it, so the newest state a client has stays
/// young. (If a threshold fails, report the numbers; do not tune it.)
#[test]
fn p1_with_a_3072_byte_queue_keeps_the_newest_state_under_400_ms() {
    let _g = serial();
    let r = run(&ProbeConfig {
        label: "P1 bounded".into(),
        seconds: 8.0,
        profile: Profile::named("capped").unwrap(),
        lossy_send_queue_bytes: Some(3072),
        ..ProbeConfig::default()
    });
    assert!(
        r.down.age_us.p99 < 400_000,
        "down age p99 {} us",
        r.down.age_us.p99
    );
    assert!(!r.host_links.is_empty(), "no link statistics from the host");
    for l in &r.host_links {
        assert!(l.lossy_send_overflows > 0, "no overflow counted: {l:?}");
        assert!(
            l.lossy_send_queue_bytes_peak <= 3072,
            "the queue read {} bytes, over the 3072 bound",
            l.lossy_send_queue_bytes_peak
        );
        assert!(
            l.lossy_send_queue_bytes_peak > 1024,
            "the queue never held more than one message: {l:?}"
        );
    }
}

/// A clean link counts nothing as dropped or refused, reports a sane packet
/// size, and the two ends' datagram counts agree.
#[test]
fn a_clean_link_counts_no_drops_and_the_two_ends_agree() {
    let _g = serial();
    let r = run(&ProbeConfig {
        label: "stats clean".into(),
        seconds: 5.0,
        ..ProbeConfig::default()
    });
    let (h, c) = (&r.host_links[0], &r.client_links[0]);
    for (name, l) in [("host", h), ("client", c)] {
        assert_eq!(l.lossy_send_overflows, 0, "{name}: {l:?}");
        assert_eq!(l.lossy_send_refused, 0, "{name}: {l:?}");
        assert_eq!(l.lossy_inbound_dropped, 0, "{name}: {l:?}");
        assert!(l.mtu >= 1200, "{name}: mtu {}", l.mtu);
        assert_eq!(l.max_lossy_len as usize, MAX_LOSSY_LEN, "{name}: {l:?}");
        assert!(l.rtt_us > 0 && l.cwnd_bytes > 0, "{name}: {l:?}");
        assert!(l.sent_packets > 0 && l.bytes_sent > 0 && l.bytes_received > 0);
        assert!(l.lossy_send_queue_bytes_peak < 3 * 1056, "{name}: {l:?}");
    }
    // What one end put on the wire the other end received, but for what was in
    // flight when the two were read.
    let near = |a: u64, b: u64| a.abs_diff(b) <= 3;
    assert!(
        near(h.lossy_sent, c.lossy_received),
        "host sent {} lossy, client received {}",
        h.lossy_sent,
        c.lossy_received
    );
    assert!(
        near(c.lossy_sent, h.lossy_received),
        "client sent {} lossy, host received {}",
        c.lossy_sent,
        h.lossy_received
    );
    // And both agree with the probe's own count of what it sent and was given.
    assert!(
        near(h.lossy_sent, r.down.sent),
        "{} vs {}",
        h.lossy_sent,
        r.down.sent
    );
    assert!(
        near(c.lossy_sent, r.up.sent),
        "{} vs {}",
        c.lossy_sent,
        r.up.sent
    );
    assert!(
        near(c.lossy_received, r.down.delivered),
        "{} vs {}",
        c.lossy_received,
        r.down.delivered
    );
}

/// 5% loss each way: the host's own loss count is close to the loss the
/// shaper applied. The packets it sends are the datagrams and the
/// acknowledgements of the client's, and the shaper drops each at 5%.
#[test]
fn under_five_percent_loss_the_host_judges_about_five_percent_of_its_packets_lost() {
    let _g = serial();
    let r = run(&ProbeConfig {
        label: "stats loss5".into(),
        seconds: 20.0,
        profile: Profile::both(DirProfile {
            loss: 0.05,
            ..DirProfile::CLEAN
        }),
        ..ProbeConfig::default()
    });
    let h = &r.host_links[0];
    let share = h.lost_packets as f64 / h.sent_packets as f64;
    assert!(
        (0.025..=0.075).contains(&share),
        "host lost {} of {} packets ({:.4})",
        h.lost_packets,
        h.sent_packets,
        share
    );
    assert!(h.congestion_events > 0, "loss never cut the window: {h:?}");
}

fn data_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("fray-netlab-stats-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn config(dir: &std::path::Path, queue: usize) -> NetConfig {
    let mut c = NetConfig::new(dir, "fray-netlab").lan_only();
    c.lan_beacon = false;
    c.host_has_player = false;
    c.lossy_send_queue_bytes = queue;
    c
}

fn room() -> RoomInfo {
    RoomInfo {
        name: "netlab".into(),
        max_players: 2,
    }
}

fn wait_host(h: &fray_net::HostHandle) -> HostEvent {
    let end = Instant::now() + Duration::from_secs(10);
    while Instant::now() < end {
        while let Some(ev) = h.poll() {
            if matches!(ev, HostEvent::Ready { .. } | HostEvent::Failed { .. }) {
                return ev;
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    panic!("the host neither started nor failed");
}

/// A setting outside 2,048 ..= 1 MiB is refused the way the other bad settings
/// are: the host fails at start and a join fails, both naming the setting.
#[test]
fn a_queue_bound_outside_2048_to_1_mib_is_refused() {
    let _g = serial();
    let dir = data_dir("range");
    for bad in [0usize, 1024, 2047, 1024 * 1024 + 1] {
        let c = config(&dir, bad);
        let h = fray_net::host(&c, &Identity::ephemeral(), room());
        match wait_host(&h) {
            HostEvent::Failed { reason } => {
                assert!(reason.contains("lossy_send_queue_bytes"), "{bad}: {reason}")
            }
            other => panic!("{bad}: the host started: {other:?}"),
        }
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], 9));
        let cl = fray_net::join_addr(&c, &Identity::ephemeral(), addr, &"0".repeat(64));
        let end = Instant::now() + Duration::from_secs(10);
        let mut told = None;
        while told.is_none() && Instant::now() < end {
            while let Some(ev) = cl.poll() {
                if let ClientEvent::Failed { reason, .. } = ev {
                    told = Some(format!("{reason:?}"));
                }
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        let told = told.expect("the join did not fail");
        assert!(told.contains("lossy_send_queue_bytes"), "{bad}: {told}");

        let lc = ListenerConfig {
            lossy_send_queue_bytes: bad,
            stun: Vec::new(),
            upnp: false,
            ..ListenerConfig::new()
        };
        let err = Listener::bind(lc).err().expect("the listener bound");
        assert!(err.contains("lossy_send_queue_bytes"), "{bad}: {err}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The two ends of the range are allowed.
#[test]
fn a_queue_bound_of_2048_and_of_1_mib_is_accepted() {
    let _g = serial();
    let dir = data_dir("edges");
    for ok in [2048usize, 1024 * 1024] {
        let h = fray_net::host(&config(&dir, ok), &Identity::ephemeral(), room());
        assert!(
            matches!(wait_host(&h), HostEvent::Ready { .. }),
            "{ok} was refused"
        );
        h.shutdown();
        let lc = ListenerConfig {
            lossy_send_queue_bytes: ok,
            stun: Vec::new(),
            upnp: false,
            ..ListenerConfig::new()
        };
        Listener::bind(lc).unwrap().shutdown();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// On a listener the bound is the listener's, whatever a room's own config
/// says: a burst of sends from a room left at the default queue still finds the
/// queue full at 3,072 bytes and drops the oldest.
#[test]
fn a_listeners_bound_applies_to_its_rooms() {
    let _g = serial();
    let dir = data_dir("listener");
    let listener = Listener::bind(ListenerConfig {
        lossy_send_queue_bytes: 3072,
        stun: Vec::new(),
        upnp: false,
        ..ListenerConfig::new()
    })
    .unwrap();
    let addr = std::net::SocketAddr::new(
        std::net::Ipv4Addr::LOCALHOST.into(),
        listener
            .local_addr()
            .expect("the listener has an address")
            .port(),
    );
    let room_cfg = config(&dir, 256 * 1024);
    let host = listener.host(&room_cfg, &Identity::ephemeral(), room());
    assert!(matches!(wait_host(&host), HostEvent::Ready { .. }));
    let client_dir = data_dir("listener-client");
    let client = fray_net::join_addr(
        &config(&client_dir, 256 * 1024),
        &Identity::ephemeral(),
        addr,
        &host.lan_token(),
    );
    let (mut connected, mut peer) = (false, None);
    let end = Instant::now() + Duration::from_secs(10);
    while !(connected && peer.is_some()) && Instant::now() < end {
        while let Some(ev) = client.poll() {
            connected |= matches!(ev, ClientEvent::Connected { .. });
        }
        while let Some(ev) = host.poll() {
            if let HostEvent::PeerJoined { peer: p, .. } = ev {
                peer = Some(p);
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let peer = peer.expect("the client was not seated");
    let message = fray_net::Bytes::from(vec![7u8; 1000]);
    for _ in 0..300 {
        host.send_lossy(peer, message.clone());
    }
    let s = host.link_stats(peer).expect("the peer is connected");
    // Each overflow here drops exactly one 1,000-byte message, so the 300
    // sends are accounted for by what went out, what overflowed and the (at
    // most two) still queued, however fast the connection drained. Only a
    // queue really bounded at 3,072 bytes satisfies this: at 256 KiB nothing
    // overflows and most of the burst is still waiting.
    assert!(s.lossy_send_overflows + s.lossy_sent + 3 >= 300, "{s:?}");
    assert!(s.lossy_send_queue_bytes <= 3072, "{s:?}");
    host.shutdown();
    client.shutdown();
    listener.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&client_dir);
}

/// A host and a client seated on a listener; the client has been told it is
/// connected and the host knows the peer.
fn seated(
    tag: &str,
) -> (
    Listener,
    fray_net::HostHandle,
    fray_net::ClientHandle,
    fray_net::PeerId,
    [std::path::PathBuf; 2],
) {
    let host_dir = data_dir(&format!("{tag}-host"));
    let client_dir = data_dir(&format!("{tag}-client"));
    let listener = Listener::bind(ListenerConfig {
        stun: Vec::new(),
        upnp: false,
        ..ListenerConfig::new()
    })
    .unwrap();
    let addr = std::net::SocketAddr::new(
        std::net::Ipv4Addr::LOCALHOST.into(),
        listener
            .local_addr()
            .expect("the listener has an address")
            .port(),
    );
    let host = listener.host(
        &config(&host_dir, 256 * 1024),
        &Identity::ephemeral(),
        room(),
    );
    assert!(matches!(wait_host(&host), HostEvent::Ready { .. }));
    let client = fray_net::join_addr(
        &config(&client_dir, 256 * 1024),
        &Identity::ephemeral(),
        addr,
        &host.lan_token(),
    );
    let (mut connected, mut peer) = (false, None);
    let end = Instant::now() + Duration::from_secs(10);
    while !(connected && peer.is_some()) && Instant::now() < end {
        while let Some(ev) = client.poll() {
            connected |= matches!(ev, ClientEvent::Connected { .. });
        }
        while let Some(ev) = host.poll() {
            if let HostEvent::PeerJoined { peer: p, .. } = ev {
                peer = Some(p);
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let peer = peer.expect("the client was not seated");
    (listener, host, client, peer, [host_dir, client_dir])
}

/// A send over MAX_LOSSY_LEN is refused and counted as such, not as an
/// overflow; one of exactly MAX_LOSSY_LEN is not refused.
#[test]
fn an_oversize_lossy_send_is_counted_as_refused_and_not_as_an_overflow() {
    let _g = serial();
    let (listener, host, client, peer, dirs) = seated("refused");
    host.send_lossy(peer, fray_net::Bytes::from(vec![1u8; MAX_LOSSY_LEN + 1]));
    let s = host.link_stats(peer).expect("the peer is connected");
    assert_eq!(s.lossy_send_refused, 1, "{s:?}");
    assert_eq!(s.lossy_send_overflows, 0, "{s:?}");
    host.send_lossy(peer, fray_net::Bytes::from(vec![1u8; MAX_LOSSY_LEN]));
    let s = host.link_stats(peer).expect("the peer is connected");
    assert_eq!(
        s.lossy_send_refused, 1,
        "a full-size send is accepted: {s:?}"
    );
    assert_eq!(s.lossy_send_overflows, 0, "{s:?}");
    host.shutdown();
    client.shutdown();
    listener.shutdown();
    for d in dirs {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// A client that stops polling lets its inbound lossy queue fill (128 on a
/// client); what arrives after that is dropped and counted.
#[test]
fn lossy_messages_over_a_clients_inbound_cap_are_counted_as_dropped() {
    let _g = serial();
    let (listener, host, client, peer, dirs) = seated("inbound");
    let message = fray_net::Bytes::from(vec![3u8; 100]);
    let end = Instant::now() + Duration::from_secs(10);
    let mut dropped = 0;
    while dropped == 0 && Instant::now() < end {
        for _ in 0..100 {
            host.send_lossy(peer, message.clone());
        }
        std::thread::sleep(Duration::from_millis(20));
        dropped = client
            .link_stats()
            .expect("the client is connected")
            .lossy_inbound_dropped;
    }
    assert!(dropped > 0, "nothing was dropped over the inbound cap");
    host.shutdown();
    client.shutdown();
    listener.shutdown();
    for d in dirs {
        let _ = std::fs::remove_dir_all(d);
    }
}
