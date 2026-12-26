use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use fray_netlab::probe::{self, LoopMode, ProbeConfig};
use fray_netlab::shaper::HostUplink;

#[test]
fn only_the_target_receives_the_ordered_transfer_while_gameplay_continues() {
    let cfg = ProbeConfig {
        clients_per_room: 2,
        seconds: 2.0,
        loop_mode: LoopMode::Wait(4),
        ..ProbeConfig::default()
    };
    for rate in [None, NonZeroU64::new(64)] {
        let report = match rate {
            Some(rate) => probe::run_paced(&cfg, 16, rate),
            None => probe::run_mixed(&cfg, 16),
        }
        .expect("the mixed probe runs");
        assert_eq!(report.disconnected, 0);
        let mixed = report.mixed.unwrap();
        assert!(mixed.blackout.is_none());
        assert_eq!(mixed.window_start_us, 500_000);
        assert_eq!(mixed.window_end_us, 2_000_000);
        assert!(mixed.burst_sent_at_us.is_some_and(|t| t >= 500_000));
        assert_eq!(mixed.reliable_chunks_planned, 16);
        assert_eq!(mixed.reliable_chunks_submitted, 16);
        assert_eq!(mixed.reliable_chunks_received, 16);
        assert_eq!(mixed.invalid_reliable_chunks, 0);
        assert_eq!(mixed.unexpected_reliable_chunks, 0);
        assert!(mixed.reliable_completion_us.is_some());
        assert!(mixed.target.fresh_updates > 0);
        assert_eq!(mixed.other_clients.len(), 1);
        assert!(mixed.other_clients[0].fresh_updates > 0);
        if rate.is_some() {
            assert_eq!(mixed.reliable_pace_interval_us, Some(15_625));
            assert!(mixed.reliable_min_submission_gap_us.unwrap() >= 15_625);
            assert!(mixed.reliable_submission_span_us.unwrap() >= 15 * 15_625);
        } else {
            assert_eq!(mixed.reliable_pace_interval_us, None);
            assert_eq!(mixed.reliable_min_submission_gap_us, None);
            assert_eq!(mixed.reliable_submission_span_us, Some(0));
        }
    }
}

#[test]
fn interrupted_room_observes_new_host_ticks_at_every_seat() {
    let cfg = ProbeConfig {
        clients_per_room: 3,
        seconds: 3.0,
        loop_mode: LoopMode::Wait(4),
        host_uplink: Some(HostUplink {
            rate_bytes_per_s: NonZeroU64::new(2_500_000).unwrap(),
            queue_bytes: 65536,
        }),
        mixed_uplink_step: NonZeroU64::new(1_250_000),
        ..ProbeConfig::default()
    };
    let report = probe::run_mixed(&cfg, 0).unwrap();
    let mixed = report.mixed.unwrap();
    let blackout = mixed.blackout.unwrap();
    assert!(blackout.offline_us >= mixed.window_start_us + 1_000_000);
    assert!(blackout.restored_us >= blackout.offline_us + 150_000);
    assert!(blackout.dropped_packets > 0);
    assert_eq!(blackout.clients.len(), 3);
    for client in blackout.clients {
        assert!(client.last_before.unwrap().client_poll_us < blackout.offline_us);
        let first = client.first_after.unwrap();
        assert!(first.host_tick_us >= blackout.restored_us);
        assert!(first.client_poll_us <= mixed.window_end_us);
    }
}

#[test]
fn multiple_transfers_complete_on_one_host_uplink() {
    let cfg = ProbeConfig {
        clients_per_room: 3,
        seconds: 2.0,
        loop_mode: LoopMode::Wait(4),
        host_uplink: Some(HostUplink {
            rate_bytes_per_s: NonZeroU64::new(250_000).unwrap(),
            queue_bytes: 65536,
        }),
        transfer_clients: NonZeroUsize::new(2).unwrap(),
        ..ProbeConfig::default()
    };
    let report = probe::run_paced(&cfg, 16, NonZeroU64::new(32).unwrap()).unwrap();
    assert_eq!(report.disconnected, 0);
    assert!(report.shaper.host_uplink.unwrap().admitted_ip_bytes > 32 * 1024);
    let mixed = report.mixed.unwrap();
    assert_eq!(mixed.reliable_chunks_submitted, 32);
    assert_eq!(mixed.reliable_chunks_received, 32);
    assert_eq!(mixed.invalid_reliable_chunks, 0);
    assert_eq!(mixed.unexpected_reliable_chunks, 0);
    assert_eq!(mixed.transfers.len(), 2);
    for (client_index, row) in mixed.transfers.iter().enumerate() {
        assert_eq!(row.client_index, client_index);
        assert_eq!(row.chunks_received, 16);
        assert!(row.completion_us.is_some());
    }
    assert_eq!(
        mixed.reliable_completion_us,
        mixed.transfers.iter().filter_map(|t| t.completion_us).max()
    );
    assert!(mixed.target.p99_age_us.is_some());
    assert!(mixed
        .other_clients
        .iter()
        .all(|client| client.p99_age_us.is_some()));
}

#[test]
fn room_budget_delivers_every_chunk_with_receipts() {
    let cfg = ProbeConfig {
        clients_per_room: 3,
        seconds: 2.0,
        loop_mode: LoopMode::Wait(2),
        transfer_clients: NonZeroUsize::new(2).unwrap(),
        ..ProbeConfig::default()
    };
    let rate = NonZeroU64::new(64 * 1024).unwrap();
    let report = probe::run_budgeted(&cfg, 16, rate).unwrap();
    let mixed = report.mixed.unwrap();
    assert_eq!(report.disconnected, 0);
    assert_eq!(mixed.reliable_chunks_submitted, 32);
    assert_eq!(mixed.reliable_chunks_received, 32);
    assert_eq!(mixed.invalid_reliable_chunks, 0);
    assert_eq!(mixed.unexpected_reliable_chunks, 0);
    assert!(mixed.reliable_completion_us.is_some());
    assert!(mixed.reliable_submission_span_us.unwrap() >= 31 * 15_625);
    assert!(mixed.target.fresh_updates > 0);
    assert!(mixed
        .other_clients
        .iter()
        .all(|client| client.fresh_updates > 0));
}

#[test]
fn remote_measurement_waits_for_the_room_and_confirms_every_transfer() {
    let bulk_rate = NonZeroU64::new(96 * 1024);
    let clock_group = cfg!(any(
        target_os = "android",
        target_os = "linux",
        target_os = "macos"
    ))
    .then_some("local-device");
    let (ready, dial) = mpsc::channel();
    let host = thread::spawn(move || {
        probe::wan_host(
            &probe::WanHostConfig {
                port: 0,
                clients: 2,
                transfer_clients: 1,
                pace_kib: None,
                bulk_rate,
                adaptive_bulk: true,
                seconds: 5.0,
                clock_group: clock_group.map(str::to_owned),
            },
            |port, token| {
                ready
                    .send(probe::Dial {
                        addr: ([127, 0, 0, 1], port).into(),
                        token: token.into(),
                    })
                    .unwrap();
            },
        )
        .unwrap()
    });
    let dial = dial.recv_timeout(Duration::from_secs(10)).unwrap();
    let clients: Vec<_> = (0..2)
        .map(|_| {
            let dial = dial.clone();
            thread::spawn(move || probe::wan_probe(&dial, 5.0, bulk_rate, clock_group).unwrap())
        })
        .collect();
    let clients: Vec<_> = clients.into_iter().map(|c| c.join().unwrap()).collect();
    let host = host.join().unwrap();
    assert_eq!(host.clients, 2);
    assert_eq!(host.joined_seats, 2);
    assert_eq!(host.offered_updates_per_seat, 300);
    assert_eq!(host.bulk_bytes_per_second, bulk_rate);
    assert!(host.adaptive_bulk);
    assert!(host.bulk_min_bytes_per_second.is_some());
    assert!(host.bulk_min_bytes_per_second <= host.bulk_last_bytes_per_second);
    assert!(host.bulk_last_bytes_per_second <= bulk_rate);
    assert_eq!(host.reliable_chunks_submitted, 128);
    assert!(host.transfer_start_host_us.is_some_and(|t| t >= 2_000_000));
    assert!(host.reliable_min_submission_gap_us.unwrap() >= 10_416);
    assert_eq!(host.clock_anchor.is_some(), clock_group.is_some());
    for (index, seat) in host.seats.iter().enumerate() {
        let result = clients
            .iter()
            .find(|c| c.client_id == seat.client_id)
            .unwrap();
        assert!(!result.disconnected);
        assert!(!seat.left_during_window);
        assert_eq!(seat.transfer_recipient, index == 0);
        assert_eq!(
            result.reliable_chunks_received,
            if index == 0 { 128 } else { 0 }
        );
        assert_eq!(result.invalid_reliable_chunks, 0);
        assert_eq!(result.transfer_complete_client_us.is_some(), index == 0);
        assert_eq!(
            result.chunk_arrivals_us.len(),
            result.reliable_chunks_received
        );
        assert!(result.chunk_arrivals_us.is_sorted());
        assert_eq!(
            result.chunk_arrivals_us.last().copied(),
            result.transfer_complete_client_us
        );
        assert!((1..=seat.snapshots_sent).contains(&result.snapshots_received_in_window));
        assert!((1..=result.inputs_sent_in_window).contains(&seat.inputs_received));
        assert_eq!(
            seat.snapshot_submissions
                .iter()
                .filter(|sample| (1_000_000..6_000_000).contains(&sample.host_tick_us))
                .count() as u64,
            seat.snapshots_sent
        );
        assert_eq!(
            result
                .snapshot_arrivals
                .iter()
                .filter(|sample| (1_000_000..6_000_000).contains(&sample.host_tick_us))
                .count() as u64,
            result.snapshots_received_in_window
        );
        assert!(result.snapshot_arrivals.windows(2).all(|pair| {
            pair[0].sequence < pair[1].sequence && pair[0].client_poll_us <= pair[1].client_poll_us
        }));
        let window = 1_000_000..6_000_000;
        assert_eq!(
            result
                .input_submissions
                .iter()
                .filter(|s| window.contains(&s.client_tick_us))
                .count() as u64,
            result.inputs_sent_in_window
        );
        assert_eq!(
            seat.input_arrivals
                .iter()
                .filter(|s| window.contains(&s.client_tick_us))
                .count() as u64,
            seat.inputs_received
        );
        for arrival in &seat.input_arrivals {
            let submission = &result.input_submissions[arrival.sequence as usize];
            assert_eq!(submission.sequence, arrival.sequence);
            assert_eq!(submission.client_tick_us, arrival.client_tick_us);
            assert!(submission.client_due_us <= submission.client_tick_us);
            assert!(submission.client_tick_us <= submission.client_submit_us);
            if window.contains(&arrival.host_poll_us) {
                assert!(arrival.host_read_us.unwrap() <= arrival.host_poll_us);
            }
        }
        for arrival in &result.snapshot_arrivals {
            if window.contains(&arrival.client_poll_us) {
                assert!(arrival.client_read_us.unwrap() <= arrival.client_poll_us);
            }
            let submission = &seat.snapshot_submissions[arrival.sequence as usize];
            assert_eq!(submission.sequence, arrival.sequence);
            assert_eq!(submission.host_tick_us, arrival.host_tick_us);
            assert!(submission.host_due_us <= submission.host_tick_us);
            assert!(submission.host_submit_us >= submission.host_tick_us);
        }
        for link in [seat.link.as_ref().unwrap(), result.link.as_ref().unwrap()] {
            assert!(link.samples.len() > 1);
            assert!(link
                .samples
                .iter()
                .any(|sample| sample.gameplay_received > 0));
            assert!(link.samples.windows(2).all(|pair| {
                pair[1].elapsed_us - pair[0].elapsed_us >= 250_000
                    && pair[1].gameplay_submitted > pair[0].gameplay_submitted
                    && pair[1].gameplay_received >= pair[0].gameplay_received
                    && pair[1].lost_packets >= pair[0].lost_packets
                    && pair[1].sent_packets >= pair[0].sent_packets
            }));
        }
        let bounds = result.freshness.as_ref().unwrap();
        assert!(bounds.age_lower.p99_age_us.unwrap() <= bounds.age_upper.p99_age_us.unwrap());
        if let (Some(host), Some(client)) = (&host.clock_anchor, &result.clock_anchor) {
            assert_eq!(host.group, client.group);
            // On this one machine the two process origins can also be
            // derived from the echo exchange, whose bounds must overlap.
            assert!(host.lower_us - client.upper_us <= bounds.clock_offset.upper_us);
            assert!(host.upper_us - client.lower_us >= bounds.clock_offset.lower_us);
        }
        assert_eq!(
            bounds.age_lower.fresh_updates,
            bounds.age_upper.fresh_updates
        );
    }
}

#[test]
fn authenticated_room_recovers_after_a_blackout_and_client_port_change() {
    interrupted_path(Ipv4Addr::LOCALHOST.into(), Ipv4Addr::LOCALHOST.into());
}

#[test]
fn authenticated_room_recovers_after_ipv4_to_ipv6_rebinding() {
    interrupted_path(Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into());
}

#[test]
fn authenticated_room_recovers_after_ipv6_to_ipv4_rebinding() {
    interrupted_path(Ipv6Addr::LOCALHOST.into(), Ipv4Addr::LOCALHOST.into());
}

fn interrupted_path(before: IpAddr, after: IpAddr) {
    use std::time::Instant;

    let (ready, dial) = mpsc::channel();
    let host = thread::spawn(move || {
        let report = probe::wan_host(
            &probe::WanHostConfig {
                port: 0,
                clients: 1,
                transfer_clients: 0,
                pace_kib: None,
                bulk_rate: None,
                adaptive_bulk: false,
                seconds: 5.0,
                clock_group: None,
            },
            |port, token| ready.send((port, token.to_owned())).unwrap(),
        )
        .unwrap();
        (report, Instant::now())
    });
    let (port, token) = dial.recv_timeout(Duration::from_secs(10)).unwrap();
    let socket = |ip: IpAddr| {
        let udp = UdpSocket::bind((ip, 0)).unwrap();
        udp.set_nonblocking(true).unwrap();
        udp
    };
    let front = socket(Ipv4Addr::LOCALHOST.into());
    let dial = probe::Dial {
        addr: front.local_addr().unwrap(),
        token,
    };
    let started = Instant::now();
    let client = thread::spawn(move || {
        let report = probe::wan_probe(&dial, 5.0, None, None).unwrap();
        (report, Instant::now())
    });

    // Keep the address seen by the client stable. To the host this is a
    // change of client address. The proxy never sees plaintext or rejoins.
    let old = socket(before);
    let new = socket(after);
    assert_ne!(old.local_addr().unwrap(), new.local_addr().unwrap());
    old.connect((before, port)).unwrap();
    new.connect((after, port)).unwrap();
    let mut peer = None;
    let mut packet = [0u8; 65536];
    // Switch back to the original address family on a fresh mapping.
    // Reusing the old socket could replay queued datagrams on return.
    let back = socket(before);
    back.connect((before, port)).unwrap();
    let mut discarded = [[0usize; 2]; 2];
    let mut replies = [0usize; 3];
    let mut opened = [None; 3];
    while !client.is_finished() && started.elapsed() < Duration::from_secs(15) {
        let elapsed_ms = started.elapsed().as_millis();
        let blackout = (2300..2550).contains(&elapsed_ms) || (4000..4250).contains(&elapsed_ms);
        let path = usize::from(elapsed_ms >= 2550) + usize::from(elapsed_ms >= 4250);
        if !blackout {
            opened[path].get_or_insert(started.elapsed().as_micros() as u64);
        }
        let upstream = [&old, &new, &back][path];
        while let Ok((n, from)) = front.recv_from(&mut packet) {
            if *peer.get_or_insert(from) != from {
                continue;
            }
            if blackout {
                discarded[path][0] += 1;
            } else {
                upstream.send(&packet[..n]).unwrap();
            }
        }
        while let Ok(n) = upstream.recv(&mut packet) {
            if blackout {
                discarded[path][1] += 1;
            } else {
                replies[path] += 1;
                front.send_to(&packet[..n], peer.unwrap()).unwrap();
            }
        }
        thread::sleep(Duration::from_millis(1));
    }
    let (client, client_end) = client.join().unwrap();
    let (host, host_end) = host.join().unwrap();
    assert!(client.first_snapshot_us < 2_300_000);
    assert!(discarded.iter().flatten().all(|count| *count > 0));
    assert!(
        replies.iter().all(|count| *count > 0),
        "replies per path: {replies:?}"
    );
    assert_eq!(host.joined_seats, 1);
    let seat = &host.seats[0];
    assert_eq!(seat.client_id, client.client_id);
    assert!(!seat.left_during_window && !client.disconnected);
    assert!(seat.input_continuity.longest_gap_us >= 200_000);
    assert!(seat.input_continuity.gaps_over_100ms >= 2);
    // Each run clock starts after the proxy. Bound its latest possible
    // start by subtracting warm-up, measurement and drain from completion.
    // Count only fresh updates generated AND read wholly within one leg.
    let latest_start = |end: Instant, run_us: u64| {
        (end.duration_since(started).as_micros() as u64)
            .checked_sub(run_us)
            .unwrap()
    };
    let host_offset = latest_start(host_end, 8_000_000);
    let client_offset = latest_start(client_end, 6_500_000);
    for (open, close) in opened.into_iter().zip([2_300_000, 4_000_000, u64::MAX]) {
        let open = open.unwrap();
        let inputs = seat
            .input_arrivals
            .iter()
            .filter(|a| {
                a.client_tick_us >= open
                    && a.host_read_us
                        .is_some_and(|read| read + host_offset < close)
            })
            .count();
        let snapshots = client
            .snapshot_arrivals
            .iter()
            .filter(|a| {
                a.host_tick_us >= open
                    && a.client_read_us
                        .is_some_and(|read| read + client_offset < close)
            })
            .count();
        assert!(
            inputs >= 10 && snapshots >= 10,
            "leg at {open} us: {inputs} inputs, {snapshots} snapshots"
        );
    }
    assert!(seat.input_continuity.trailing_gap_us < 1_000_000);
    assert!(client.freshness.unwrap().age_upper.longest_gap_us >= 200_000);
    assert!(client
        .snapshot_arrivals
        .iter()
        .any(|a| a.host_tick_us > 4_000_000));
}
