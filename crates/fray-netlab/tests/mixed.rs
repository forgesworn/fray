use std::num::NonZeroU64;

use fray_netlab::probe::{self, LoopMode, ProbeConfig};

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
