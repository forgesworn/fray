//! Rooms above eight seats (`NetConfig::max_room_players`), over real QUIC on
//! loopback: the default still holds eight, a raised ceiling seats and carries
//! sixteen, the beacon reports the room's size, out-of-range ceilings are
//! refused, and a room above eight can never be armed for host migration.

use std::collections::HashMap;

use super::*;
use crate::migration::{
    fresh_session, room_code_hash, Descriptor, Member, Promotion, ResourceLimits, Root, Sequencer,
    Watermark,
};

/// A dedicated host's config (no seat of its own) with the given ceiling.
fn dedicated(max_room_players: u8) -> NetConfig {
    let mut c = cfg();
    c.host_has_player = false;
    c.max_room_players = max_room_players;
    c
}

/// Join `n` clients one after another; each is connected and seated. Returns
/// the clients and the host's ids for them.
fn join_n(
    c: &NetConfig,
    h: &HostHandle,
    addr: std::net::SocketAddr,
    n: usize,
) -> (Vec<ClientHandle>, Vec<PeerId>) {
    let mut clients = Vec::new();
    let mut peers = Vec::new();
    for _ in 0..n {
        let client = join_addr(c, &Identity::ephemeral(), addr, &h.lan_token());
        wait_client(&client, 10, |e| matches!(e, ClientEvent::Connected { .. }));
        let HostEvent::PeerJoined { peer, .. } =
            wait_host(h, 5, |e| matches!(e, HostEvent::PeerJoined { .. }))
        else {
            unreachable!()
        };
        clients.push(client);
        peers.push(peer);
    }
    (clients, peers)
}

/// One more joiner is refused as a full room.
fn assert_next_is_refused_full(c: &NetConfig, h: &HostHandle, addr: std::net::SocketAddr) {
    let late = join_addr(c, &Identity::ephemeral(), addr, &h.lan_token());
    let event = wait_client(&late, 10, |e| matches!(e, ClientEvent::Failed { .. }));
    assert!(
        matches!(
            event,
            ClientEvent::Failed {
                stage: JoinStage::Handshake,
                reason: FailReason::RoomFull,
            }
        ),
        "{event:?}"
    );
    late.shutdown();
}

/// The `max_players` the LAN beacon of `h` reports.
fn beacon_max_players(browser: &mut LanBrowser, h: &HostHandle) -> u8 {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(found) = browser.poll().into_iter().find(|r| r.code == h.code()) {
            return found.max_players;
        }
        assert!(Instant::now() < deadline, "beacon not heard");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn by_default_a_room_asked_for_16_holds_8_and_refuses_the_ninth() {
    let c = dedicated(MAX_PLAYERS);
    assert_eq!(
        NetConfig::new(std::env::temp_dir(), TAG).max_room_players,
        8
    );
    let mut browser = lan_browse(&c);
    let h = host(&c, &Identity::ephemeral(), room(16));
    let addr = local_addr(&h);
    assert_eq!(beacon_max_players(&mut browser, &h), 8);
    let (clients, _) = join_n(&c, &h, addr, 8);
    assert_next_is_refused_full(&c, &h, addr);
    assert_eq!(h.peer_count(), 8);
    h.shutdown();
    for client in clients {
        client.shutdown();
    }
}

#[test]
fn the_lan_beacon_of_a_16_seat_room_reports_16() {
    let c = dedicated(16);
    let mut browser = lan_browse(&c);
    let h = host(&c, &Identity::ephemeral(), room(16));
    local_addr(&h);
    assert_eq!(beacon_max_players(&mut browser, &h), 16);
    h.shutdown();
}

/// Sixteen clients join a dedicated host under `max_room_players = 16`, a
/// seventeenth is refused as full, and each client and the host exchange
/// lossy datagrams at 60 a second each way for 5 s: over 99% delivered for
/// every client, each way.
#[test]
fn sixteen_clients_join_a_dedicated_host_and_exchange_lossy_messages() {
    const N: usize = 16;
    let c = dedicated(16);
    let h = host(&c, &Identity::ephemeral(), room(16));
    let addr = local_addr(&h);
    let (clients, peers) = join_n(&c, &h, addr, N);
    assert_next_is_refused_full(&c, &h, addr);
    assert_eq!(h.peer_count(), N);

    // Up: each datagram carries the client's index, so the host can tell
    // whose it is. Down: the host counts what it sent to each peer.
    let mut up_sent = [0u64; N];
    let mut up_recv: HashMap<PeerId, (usize, u64)> = HashMap::new();
    let mut down_sent: HashMap<PeerId, u64> = HashMap::new();
    let mut down_recv = [0u64; N];
    let interval = Duration::from_micros(16_667);
    let start = Instant::now();
    let send_for = Duration::from_secs(5);
    let stop = send_for + Duration::from_millis(500);
    let mut next = Duration::ZERO;
    let drain =
        |h: &HostHandle, up_recv: &mut HashMap<PeerId, (usize, u64)>, down_recv: &mut [u64; N]| {
            while let Some(ev) = h.poll() {
                if let HostEvent::Lossy { peer, bytes } = ev {
                    let index = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
                    let e = up_recv.entry(peer).or_insert((index, 0));
                    assert_eq!(e.0, index, "one peer, one client");
                    e.1 += 1;
                }
            }
            for (i, client) in clients.iter().enumerate() {
                while let Some(ev) = client.poll() {
                    match ev {
                        ClientEvent::Lossy(_) => down_recv[i] += 1,
                        ClientEvent::Disconnected { .. } | ClientEvent::Failed { .. } => {
                            panic!("client {i}: {ev:?}")
                        }
                        _ => {}
                    }
                }
            }
        };
    while start.elapsed() < stop {
        drain(&h, &mut up_recv, &mut down_recv);
        let now = start.elapsed();
        if now < send_for && now >= next {
            next += interval;
            for (i, client) in clients.iter().enumerate() {
                let mut b = vec![0u8; 100];
                b[..4].copy_from_slice(&(i as u32).to_le_bytes());
                client.send_lossy(Bytes::from(b));
                up_sent[i] += 1;
            }
            for &peer in &peers {
                h.send_lossy(peer, Bytes::from(vec![0u8; 1000]));
                *down_sent.entry(peer).or_insert(0) += 1;
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    drain(&h, &mut up_recv, &mut down_recv);

    assert_eq!(up_recv.len(), N, "the host heard from every client");
    for (peer, (index, got)) in &up_recv {
        let up = *got as f64 / up_sent[*index] as f64;
        let down = down_recv[*index] as f64 / down_sent[peer] as f64;
        assert!(
            up > 0.99 && down > 0.99,
            "client {index}: up {got} of {} ({up:.4}), down {} of {} ({down:.4})",
            up_sent[*index],
            down_recv[*index],
            down_sent[peer]
        );
        assert!(up_sent[*index] >= 250, "too few sends: {}", up_sent[*index]);
    }
    h.shutdown();
    for client in clients {
        client.shutdown();
    }
}

/// A room of twelve seats opened on a `Listener` (the likeliest first home of
/// a large room) seats twelve clients and refuses the thirteenth as full.
#[test]
fn a_twelve_seat_room_on_a_listener_seats_twelve_and_refuses_the_thirteenth() {
    const N: usize = 12;
    let c = dedicated(N as u8);
    let l = Listener::bind(ListenerConfig {
        stun: Vec::new(),
        upnp: false,
        ..ListenerConfig::new()
    })
    .unwrap();
    let addr = std::net::SocketAddr::new(
        std::net::Ipv4Addr::LOCALHOST.into(),
        l.local_addr().expect("bound").port(),
    );
    let h = l.host(&c, &Identity::ephemeral(), room(N as u8));
    wait_ready(&h);
    let (clients, _) = join_n(&c, &h, addr, N);
    assert_next_is_refused_full(&c, &h, addr);
    assert_eq!(h.peer_count(), N);
    h.shutdown();
    for client in clients {
        client.shutdown();
    }
    l.shutdown();
}

/// A migration descriptor for room `h`, as the original `host` with the
/// consenting `standby` and one player.
fn descriptor_for(
    code: &str,
    app: &str,
    host: &Identity,
    standby: &Identity,
    player: &Identity,
) -> Descriptor {
    let root = Root {
        session: fresh_session().unwrap(),
        app: app.to_string(),
        transport_version: 7,
        game_version: 1,
        checkpoint_version: 1,
        host: host.pubkey().to_bytes(),
        standby: standby.pubkey().to_bytes(),
        controller: host.pubkey().to_bytes(),
        code: room_code_hash(code).unwrap(),
        created_day: 20741,
        roster_revision: 1,
        members: vec![Member {
            player: 1,
            seat: 0,
            key: Some(player.pubkey().to_bytes()),
        }],
        config: [1; 32],
        content: [2; 32],
        limits: ResourceLimits::default(),
    };
    let mut descriptor = Descriptor::offer(root, host.keys()).unwrap();
    descriptor.consent(standby.keys()).unwrap();
    descriptor
}

/// A promotion of `descriptor`'s standby, for [`resume_host`].
fn promotion_for(descriptor: &Descriptor, standby: &Identity) -> Promotion {
    let mut sequencer = Sequencer::arm(
        descriptor.root.context().unwrap(),
        vec![0],
        0,
        vec![Watermark {
            player: 1,
            input: 0,
            output_ack: 0,
            retired: false,
        }],
        standby.keys(),
    )
    .unwrap();
    sequencer.promote(standby.keys()).unwrap()
}

/// Pin a fresh, ready host of `seats` under `c`.
fn pin_room(c: &NetConfig, seats: u8) -> (HostHandle, Result<(), String>) {
    let original = Identity::ephemeral();
    let h = host(c, &original, room(seats));
    local_addr(&h);
    let descriptor = descriptor_for(
        h.code(),
        &c.app_tag,
        &original,
        &Identity::ephemeral(),
        &Identity::ephemeral(),
    );
    let pinned = h.pin_session(descriptor);
    (h, pinned)
}

/// Resume a successor room of `seats` under `c`.
fn resume_room(c: &NetConfig, seats: u8) -> Result<HostHandle, String> {
    let (original, standby) = (Identity::ephemeral(), Identity::ephemeral());
    let descriptor = descriptor_for(
        "ABCDEF",
        &c.app_tag,
        &original,
        &standby,
        &Identity::ephemeral(),
    );
    let promotion = promotion_for(&descriptor, &standby);
    resume_host(
        c,
        &standby,
        RoomInfo {
            name: "Resumed".into(),
            max_players: seats,
        },
        "ABCDEF",
        descriptor,
        promotion,
    )
}

#[test]
fn a_room_above_eight_cannot_be_armed_and_a_room_of_eight_still_can() {
    let mut c = cfg();
    c.max_room_players = 16;

    // A room of 16: the pin is refused with the stated error, and the room
    // stays an ordinary open room.
    let (big, pinned) = pin_room(&c, 16);
    assert_eq!(pinned, Err(ARM_REFUSAL.to_string()));
    assert_eq!(
        ARM_REFUSAL,
        "a room of more than 8 players cannot be protected by host migration"
    );
    assert!(big.is_open());
    let addr = local_addr_again(&big);
    let client = join_addr(&c, &Identity::ephemeral(), addr, &big.lan_token());
    wait_client(&client, 10, |e| matches!(e, ClientEvent::Connected { .. }));
    client.shutdown();
    big.shutdown();

    // Nine seats is already too many; so is a dedicated room of nine.
    let (nine, pinned) = pin_room(&c, 9);
    assert_eq!(pinned, Err(ARM_REFUSAL.to_string()));
    nine.shutdown();
    let mut d = c.clone();
    d.host_has_player = false;
    let (nine, pinned) = pin_room(&d, 9);
    assert_eq!(pinned, Err(ARM_REFUSAL.to_string()));
    nine.shutdown();

    // A successor of 16 is refused before anything starts.
    assert_eq!(resume_room(&c, 16).err(), Some(ARM_REFUSAL.to_string()));

    // A room of 8 under the same config arms exactly as before.
    let (eight, pinned) = pin_room(&c, 8);
    assert_eq!(pinned, Ok(()));
    assert!(!eight.is_open());
    eight.shutdown();
    let resumed = resume_room(&c, 8).expect("a successor of 8 resumes");
    resumed.shutdown();

    // The standby is unchanged under a raised ceiling.
    let (original, standby) = (Identity::ephemeral(), Identity::ephemeral());
    let descriptor = descriptor_for(
        "ABCDEF",
        &c.app_tag,
        &original,
        &standby,
        &Identity::ephemeral(),
    );
    let standby_handle =
        host_standby(&c, &standby, "ABCDEF", descriptor).expect("the standby opens");
    standby_handle.shutdown();

    // Under the default ceiling a room asked for 16 is a room of 8, and arms.
    let (asked_16, pinned) = pin_room(&cfg(), 16);
    assert_eq!(pinned, Ok(()));
    asked_16.shutdown();
    assert!(resume_room(&cfg(), 16).is_ok_and(|h| {
        h.shutdown();
        true
    }));
}

#[test]
fn max_room_players_outside_2_to_255_is_refused() {
    for bad in [0u8, 1] {
        let c = dedicated(bad);
        let h = host(&c, &Identity::ephemeral(), room(8));
        let HostEvent::Failed { reason } = wait_host(&h, 10, |e| {
            matches!(e, HostEvent::Failed { .. } | HostEvent::Ready { .. })
        }) else {
            panic!("a host with max_room_players {bad} started");
        };
        assert!(reason.contains("max_room_players"), "{reason}");
        h.shutdown();
        let err = resume_room(&c, 8).err().expect("refused");
        assert!(err.contains("max_room_players"), "{err}");
    }
    let c = dedicated(255);
    let mut browser = lan_browse(&c);
    let h = host(&c, &Identity::ephemeral(), room(255));
    local_addr(&h);
    assert_eq!(beacon_max_players(&mut browser, &h), 255);
    h.shutdown();
}
