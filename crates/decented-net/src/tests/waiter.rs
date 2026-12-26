//! [`EventWaiter`] on real handles: events wake it, and a handle that is shut
//! down or whose room or host has gone wakes a thread blocked in `wait`.

use super::*;
use std::sync::Arc;
use std::thread;

/// How soon a blocked waiter must wake once its handle ends.
const WAKE: Duration = Duration::from_millis(100);

/// Block a thread in `wait` (with a long timeout) and return when it woke
/// and what it said. The caller waits a moment, acts, and compares.
fn blocked(w: EventWaiter) -> thread::JoinHandle<(bool, Instant)> {
    thread::spawn(move || {
        let ready = w.wait(Duration::from_secs(10));
        (ready, Instant::now())
    })
}

/// Give the waiting thread time to block, and check it has not woken yet.
fn settle(t: &thread::JoinHandle<(bool, Instant)>) {
    thread::sleep(Duration::from_millis(200));
    assert!(!t.is_finished(), "the waiter woke before the handle ended");
}

fn woke_within(t: thread::JoinHandle<(bool, Instant)>, since: Instant, what: &str) -> bool {
    let (ready, at) = t.join().unwrap();
    let took = at.saturating_duration_since(since);
    eprintln!("{what}: woke after {took:?} (ready {ready})");
    assert!(took < WAKE, "{what}: the waiter woke after {took:?}");
    ready
}

fn ready_host() -> HostHandle {
    let h = host(&cfg(), &Identity::ephemeral(), room(4));
    wait_host(&h, 10, |e| matches!(e, HostEvent::Ready { .. }));
    while h.poll().is_some() {}
    h
}

/// A connected client with nothing left to poll, and its host.
fn quiet_pair() -> (HostHandle, ClientHandle) {
    let (h, cl, _, _) = connected_pair(4);
    thread::sleep(Duration::from_millis(100));
    while cl.poll().is_some() {}
    while h.poll().is_some() {}
    (h, cl)
}

#[test]
fn a_waiting_host_wakes_on_a_join_and_a_message_and_times_out_when_idle() {
    let h = ready_host();
    let w = h.waiter();
    let t = Instant::now();
    assert!(!w.wait(Duration::from_millis(50)), "nothing to poll yet");
    assert!(t.elapsed() >= Duration::from_millis(50));

    let addr = local_addr_of(&h);
    let cl = join_addr(&cfg(), &Identity::ephemeral(), addr, &h.lan_token());
    assert!(w.wait(Duration::from_secs(10)), "the join wakes the host");
    let mut peer = None;
    let end = Instant::now() + Duration::from_secs(10);
    while peer.is_none() && Instant::now() < end {
        if w.wait(Duration::from_secs(1)) {
            while let Some(ev) = h.poll() {
                if let HostEvent::PeerJoined { peer: p, .. } = ev {
                    peer = Some(p);
                }
            }
        }
    }
    let peer = peer.expect("seated");
    let cw = cl.waiter();
    let end = Instant::now() + Duration::from_secs(10);
    let mut connected = false;
    while !connected && Instant::now() < end {
        if cw.wait(Duration::from_secs(1)) {
            while let Some(ev) = cl.poll() {
                connected |= matches!(ev, ClientEvent::Connected { .. });
            }
        }
    }
    assert!(connected);

    while h.poll().is_some() {}
    cl.send_lossy(Bytes::from_static(b"up"));
    assert!(w.wait(Duration::from_secs(5)), "a datagram wakes the host");
    // Opting in must not retime a message that has already woken the waiter.
    h.enable_lossy_receive_timing();
    assert!(matches!(
        h.poll_with_receive_time(),
        Some((HostEvent::Lossy { peer: p, .. }, None)) if p == peer
    ));
    let sent_at = Instant::now();
    cl.send_lossy(Bytes::from_static(b"input"));
    assert!(w.wait(Duration::from_secs(5)));
    let ready_at = Instant::now();
    let Some((HostEvent::Lossy { peer: p, bytes }, Some(received_at))) = h.poll_with_receive_time()
    else {
        panic!("expected a timed host input");
    };
    assert_eq!(p, peer);
    assert_eq!(bytes, b"input"[..]);
    assert!((sent_at..=ready_at).contains(&received_at));
    cl.send_reliable(Bytes::from_static(b"control"));
    assert!(w.wait(Duration::from_secs(5)));
    assert!(matches!(
        h.poll_with_receive_time(),
        Some((HostEvent::Reliable { peer: p, .. }, None)) if p == peer
    ));
    assert!(!w.wait(Duration::ZERO));

    while cl.poll().is_some() {}
    h.send_reliable(peer, Bytes::from_static(b"down"));
    assert!(
        cw.wait(Duration::from_secs(5)),
        "a message wakes the client"
    );
    assert!(matches!(cl.poll(), Some(ClientEvent::Reliable(b)) if &b[..] == b"down"));
    assert!(!cw.wait(Duration::ZERO), "drained");

    // Receive timing is opt-in and recorded before the event wakes the game.
    h.send_lossy(peer, Bytes::from_static(b"untimed"));
    assert!(cw.wait(Duration::from_secs(5)));
    assert!(matches!(
        cl.poll_with_receive_time(),
        Some((ClientEvent::Lossy(bytes), None)) if bytes == b"untimed"[..]
    ));

    cl.enable_lossy_receive_timing();
    let sent_at = Instant::now();
    h.send_lossy(peer, Bytes::from_static(b"timed"));
    assert!(cw.wait(Duration::from_secs(5)));
    let ready_at = Instant::now();
    let Some((ClientEvent::Lossy(bytes), Some(received_at))) = cl.poll_with_receive_time() else {
        panic!("expected a timed lossy event");
    };
    assert_eq!(bytes, b"timed"[..]);
    assert!((sent_at..=ready_at).contains(&received_at));

    h.send_reliable(peer, Bytes::from_static(b"reliable"));
    assert!(cw.wait(Duration::from_secs(5)));
    assert!(matches!(
        cl.poll_with_receive_time(),
        Some((ClientEvent::Reliable(bytes), None)) if bytes == b"reliable"[..]
    ));
    assert!(!cw.wait(Duration::ZERO), "drained");
}

fn local_addr_of(h: &HostHandle) -> std::net::SocketAddr {
    let a = h.local_addr().expect("listening");
    std::net::SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), a.port())
}

#[test]
fn shutting_a_host_down_wakes_its_waiter() {
    let h = ready_host();
    let w = h.waiter();
    assert!(!w.is_closed());
    let t = blocked(w.clone());
    settle(&t);
    let at = Instant::now();
    h.shutdown();
    assert!(
        woke_within(t, at, "host shutdown"),
        "the end reads as ready"
    );
    assert!(w.is_closed());
    let t = Instant::now();
    assert!(w.wait(Duration::from_secs(10)), "the handle has ended");
    assert!(t.elapsed() < WAKE);
}

#[test]
fn dropping_a_host_wakes_its_waiter() {
    let h = ready_host();
    let t = blocked(h.waiter());
    settle(&t);
    let at = Instant::now();
    drop(h);
    assert!(woke_within(t, at, "host drop"), "the drop reads as ready");
}

/// A host dropped while a thread waits on a clone of its waiter: the thread
/// wakes with true, and the clone left behind reads as ready from then on.
#[test]
fn a_waiter_whose_host_is_dropped_reads_as_ready_every_time() {
    let h = ready_host();
    let w = h.waiter();
    let t = blocked(w.clone());
    settle(&t);
    let at = Instant::now();
    drop(h);
    assert!(woke_within(t, at, "host drop"), "the drop reads as ready");
    assert!(w.is_closed(), "a dropped handle counts as closed");
    for _ in 0..3 {
        let t = Instant::now();
        assert!(w.wait(Duration::from_secs(10)), "still ready");
        assert!(t.elapsed() < WAKE);
    }
}

#[test]
fn shutting_a_client_down_wakes_its_waiter() {
    let (_h, cl) = quiet_pair();
    let w = cl.waiter();
    let t = blocked(w.clone());
    settle(&t);
    let at = Instant::now();
    cl.shutdown();
    assert!(
        woke_within(t, at, "client shutdown"),
        "the end reads as ready"
    );
    assert!(w.is_closed());
    let t = Instant::now();
    assert!(w.wait(Duration::from_secs(10)), "the handle has ended");
    assert!(t.elapsed() < WAKE);
}

/// A client whose host has gone: the disconnect wakes it, and the connection
/// is then over, so later waits return true at once.
#[test]
fn a_client_whose_host_goes_wakes_its_waiter() {
    let (h, cl) = quiet_pair();
    let w = cl.waiter();
    let t = blocked(w.clone());
    settle(&t);
    let at = Instant::now();
    h.shutdown();
    assert!(woke_within(t, at, "host gone"), "woken by the disconnect");
    assert!(matches!(cl.poll(), Some(ClientEvent::Disconnected { .. })));
    // The task ends just after its last event.
    let end = Instant::now() + Duration::from_secs(2);
    while !w.is_closed() && Instant::now() < end {
        w.wait(Duration::from_millis(20));
        while cl.poll().is_some() {}
    }
    assert!(w.is_closed(), "the connection is over");
    while cl.poll().is_some() {}
    let t = Instant::now();
    assert!(w.wait(Duration::from_secs(10)));
    assert!(t.elapsed() < WAKE, "the connection is over: no wait");
}

/// A client that never connects: the failure wakes it.
#[test]
fn a_client_that_fails_to_connect_wakes_its_waiter() {
    let silent = loopback_fixture_socket();
    let cl = join_addr(
        &cfg(),
        &Identity::ephemeral(),
        silent.local_addr().unwrap(),
        &"00".repeat(32),
    );
    let w = cl.waiter();
    let end = Instant::now() + Duration::from_secs(20);
    let mut failed_at = None;
    while failed_at.is_none() && Instant::now() < end {
        // A long timeout: only an event or the end may wake it.
        if w.wait(Duration::from_secs(20)) {
            while let Some(ev) = cl.poll() {
                if matches!(ev, ClientEvent::Failed { .. }) {
                    failed_at = Some(Instant::now());
                }
            }
        }
    }
    assert!(failed_at.is_some(), "the join failed");
}

/// A room whose listener shuts down has failed, from its handle's side: the
/// waiter wakes, and the room's `Failed` is there to poll.
#[test]
fn a_room_whose_listener_shuts_down_wakes_its_waiter() {
    let l = Listener::bind(ListenerConfig {
        stun: Vec::new(),
        upnp: false,
        ..ListenerConfig::new()
    })
    .unwrap();
    let h = l.host(&cfg(), &Identity::ephemeral(), room(4));
    wait_host(&h, 10, |e| matches!(e, HostEvent::Ready { .. }));
    while h.poll().is_some() {}
    let w = h.waiter();
    let t = blocked(w.clone());
    settle(&t);
    let at = Instant::now();
    l.shutdown();
    woke_within(t, at, "listener shutdown");
    let end = Instant::now() + Duration::from_secs(2);
    let mut failed = false;
    while !failed && Instant::now() < end {
        w.wait(Duration::from_millis(50));
        while let Some(ev) = h.poll() {
            failed |= matches!(ev, HostEvent::Failed { .. });
        }
    }
    assert!(failed && h.is_closed() && w.is_closed());
    let t = Instant::now();
    assert!(w.wait(Duration::from_secs(10)), "closed and drained");
    assert!(t.elapsed() < WAKE);
}

#[test]
fn shutting_a_virtual_host_down_wakes_its_waiter() {
    let (_links_tx, links_rx) = virtual_link_queue(4);
    let h = host_virtual(&cfg(), &Identity::ephemeral(), room(4), links_rx);
    wait_host(&h, 10, |e| matches!(e, HostEvent::Ready { .. }));
    while h.poll().is_some() {}
    let t = blocked(h.waiter());
    settle(&t);
    let at = Instant::now();
    h.shutdown();
    assert!(
        woke_within(t, at, "virtual host shutdown"),
        "the end reads as ready"
    );
}

/// The processor time this thread has used, from the scheduler's own count.
#[cfg(target_os = "linux")]
fn thread_cpu() -> Duration {
    let text = std::fs::read_to_string("/proc/thread-self/schedstat").expect("schedstat");
    let ns: u64 = text
        .split_whitespace()
        .next()
        .and_then(|n| n.parse().ok())
        .expect("schedstat's first field");
    Duration::from_nanos(ns)
}

/// An idle host with a thread in `wait(100 ms)` for 3 s: the waiting thread
/// uses under 1% of one core (30 ms of processor time).
#[cfg(target_os = "linux")]
#[test]
fn an_idle_waiter_uses_under_one_percent_of_a_core() {
    let h = ready_host();
    let w = h.waiter();
    let (cpu, wall, wakes) = thread::spawn(move || {
        let (cpu0, wall0) = (thread_cpu(), Instant::now());
        let mut wakes = 0u32;
        while wall0.elapsed() < Duration::from_secs(3) {
            w.wait(Duration::from_millis(100));
            wakes += 1;
        }
        (thread_cpu() - cpu0, wall0.elapsed(), wakes)
    })
    .join()
    .unwrap();
    let share = cpu.as_secs_f64() / wall.as_secs_f64();
    eprintln!(
        "idle waiter: {cpu:?} of processor time in {wall:?} ({:.4}% of a core), {wakes} waits",
        share * 100.0
    );
    assert!(share < 0.01, "{:.3}% of a core", share * 100.0);
    assert!(wakes <= 32, "{wakes} waits in 3 s: it is not waiting");
    while h.poll().is_some() {}
}

/// A thread that waits until its waiter reads closed, then drains `poll`
/// once, and reports whether `is_final` matched any event it polled. Every
/// other pass spins on `is_closed` instead of blocking, so it sees the close
/// the moment it happens.
fn drain_after_close<E: Send + 'static>(
    w: EventWaiter,
    spin: bool,
    poll: impl Fn() -> Option<E> + Send + 'static,
    is_final: fn(&E) -> bool,
) -> thread::JoinHandle<bool> {
    thread::spawn(move || {
        let mut found = false;
        let end = Instant::now() + Duration::from_secs(10);
        while !w.is_closed() && Instant::now() < end {
            if spin {
                std::hint::spin_loop();
                continue;
            }
            w.wait(Duration::from_secs(1));
            while let Some(ev) = poll() {
                found |= is_final(&ev);
            }
        }
        assert!(w.is_closed(), "the waiter never closed");
        while let Some(ev) = poll() {
            found |= is_final(&ev);
        }
        found
    })
}

/// A room whose listener shuts down, many times over: a thread that sees its
/// waiter closed and then drains `poll` always finds the room's `Failed`.
#[test]
fn once_the_waiter_reads_closed_a_listener_closed_rooms_failed_is_queued() {
    for rep in 0..40 {
        let l = Listener::bind(ListenerConfig {
            stun: Vec::new(),
            upnp: false,
            ..ListenerConfig::new()
        })
        .unwrap();
        let h = Arc::new(l.host(&cfg(), &Identity::ephemeral(), room(4)));
        wait_host(&h, 10, |e| matches!(e, HostEvent::Ready { .. }));
        while h.poll().is_some() {}
        let t = {
            let h = Arc::clone(&h);
            drain_after_close(
                h.waiter(),
                rep % 2 == 0,
                move || h.poll(),
                |e| matches!(e, HostEvent::Failed { .. }),
            )
        };
        thread::sleep(Duration::from_millis(20));
        l.shutdown();
        assert!(
            t.join().unwrap(),
            "pass {rep}: closed, but no Failed to poll"
        );
    }
}

/// A client whose host shuts down, many times over: a thread that sees its
/// waiter closed and then drains `poll` always finds the `Disconnected`.
#[test]
fn once_the_waiter_reads_closed_a_clients_disconnect_is_queued() {
    for rep in 0..20 {
        let (h, cl) = quiet_pair();
        let cl = Arc::new(cl);
        let t = {
            let cl = Arc::clone(&cl);
            drain_after_close(
                cl.waiter(),
                rep % 2 == 0,
                move || cl.poll(),
                |e| matches!(e, ClientEvent::Disconnected { .. }),
            )
        };
        thread::sleep(Duration::from_millis(20));
        h.shutdown();
        assert!(
            t.join().unwrap(),
            "pass {rep}: closed, but no Disconnected to poll"
        );
    }
}

/// A listener that shuts down while its room is still starting, many times
/// over: whether the room was still starting, failed to start, or had just
/// become ready, a thread that sees its waiter closed and then drains `poll`
/// always finds the room's `Failed`. Which of those a pass hits depends on
/// timing, so the passes spread the shutdown over the room's start-up. The
/// window it guards is too narrow to hit on demand: this is a regression
/// guard, not proof.
#[test]
fn once_the_waiter_reads_closed_a_room_closed_while_starting_has_its_failed_queued() {
    for rep in 0..200u64 {
        let l = Listener::bind(ListenerConfig {
            stun: Vec::new(),
            upnp: false,
            ..ListenerConfig::new()
        })
        .unwrap();
        let h = Arc::new(l.host(&cfg(), &Identity::ephemeral(), room(4)));
        let t = {
            let h = Arc::clone(&h);
            drain_after_close(
                h.waiter(),
                rep % 2 == 0,
                move || h.poll(),
                |e| matches!(e, HostEvent::Failed { .. }),
            )
        };
        thread::sleep(Duration::from_micros(rep % 40 * 25));
        l.shutdown();
        assert!(
            t.join().unwrap(),
            "pass {rep}: closed, but no Failed to poll"
        );
    }
}
