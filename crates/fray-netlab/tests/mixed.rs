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
    let (ready, dial) = mpsc::channel();
    let host = thread::spawn(move || {
        probe::wan_host(
            &probe::WanHostConfig {
                port: 0,
                clients: 2,
                transfer_clients: 2,
                pace_kib: NonZeroU64::new(48),
                seconds: 5.0,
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
            thread::spawn(move || probe::wan_probe(&dial, 5.0).unwrap())
        })
        .collect();
    for client in clients {
        let result = client.join().unwrap();
        assert!(!result.disconnected);
        assert_eq!(result.reliable_chunks_received, 128);
        assert_eq!(result.invalid_reliable_chunks, 0);
        assert!(result.transfer_complete_client_us.is_some());
        let bounds = result.freshness.unwrap();
        assert!(bounds.age_lower.p99_age_us.unwrap() <= bounds.age_upper.p99_age_us.unwrap());
        assert_eq!(
            bounds.age_lower.fresh_updates,
            bounds.age_upper.fresh_updates
        );
    }
    let result = host.join().unwrap();
    assert_eq!(result.clients, 2);
    assert_eq!(result.chunks_submitted_per_recipient, 128);
    assert!(result.transfer_start_host_us.is_some());
}
