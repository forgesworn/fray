//! A second, application-level ceiling on optional chunks. QUIC still
//! controls packet transmission. No change to the game's own send cadence.
use crate::{LinkStats, PeerId};
use std::collections::HashMap;
use std::num::NonZeroU64;
use std::time::{Duration, Instant};

const INTERVAL: Duration = Duration::from_millis(250);

#[derive(Default)]
struct History {
    baseline_us: u32,
    lost: u64,
    sent: u64,
    overflows: u64,
}

impl History {
    fn update(&mut self, s: LinkStats) -> bool {
        let first = self.baseline_us == 0;
        let sent = s.sent_packets.saturating_sub(self.sent);
        let lost = s.lost_packets.saturating_sub(self.lost);
        let pressure = !first
            && (s.lossy_send_overflows > self.overflows
                || (lost >= 2 && lost.saturating_mul(50) >= sent)
                || s.rtt_us.saturating_sub(self.baseline_us) > (self.baseline_us / 4).max(12_000));
        // Track the low RTT, slowly ageing it out after a route change.
        if s.rtt_us > 0 {
            self.baseline_us = if first {
                s.rtt_us
            } else {
                self.baseline_us.saturating_add(500).min(s.rtt_us)
            };
        }
        self.sent = s.sent_packets;
        self.lost = s.lost_packets;
        self.overflows = s.lossy_send_overflows;
        pressure
    }
}

#[derive(Default)]
pub(super) struct Pacing {
    last: Option<Instant>,
    history: HashMap<PeerId, History>,
    // The share withheld from background traffic, in eighths of the configured rate.
    withheld: u64,
}

impl Pacing {
    pub(super) fn due(&self, now: Instant) -> bool {
        self.last
            .is_none_or(|at| now.saturating_duration_since(at) >= INTERVAL)
    }

    pub(super) fn sample(
        &mut self,
        now: Instant,
        links: impl Iterator<Item = (PeerId, LinkStats)>,
    ) {
        if !self.due(now) {
            return;
        }
        // Long gaps have no comparable counters. Never accrue catch-up credit.
        if self
            .last
            .is_some_and(|at| now.duration_since(at) > INTERVAL * 4)
        {
            self.history.clear();
            self.withheld = 0;
        }
        self.last = Some(now);
        let mut current = HashMap::with_capacity(self.history.len());
        let mut affected = 0;
        for (id, stats) in links {
            let mut history = self.history.remove(&id).unwrap_or_default();
            affected += usize::from(history.update(stats));
            current.insert(id, history);
        }
        self.history = current;
        // One poor route should not starve healthy recipients. Multiple
        // affected players are evidence of possible shared uplink pressure.
        if affected > 0 {
            let limit = if affected == 1 && self.history.len() > 1 {
                4
            } else {
                6
            };
            let cut = (8 - self.withheld).div_ceil(2);
            self.withheld = if self.withheld > limit {
                self.withheld - 1
            } else {
                (self.withheld + cut).min(limit)
            };
        } else {
            self.withheld = self.withheld.saturating_sub(1);
        }
    }

    pub(super) fn rate(&self, cap: NonZeroU64) -> NonZeroU64 {
        let bytes = (u128::from(cap.get()) * u128::from(8 - self.withheld) / 8) as u64;
        NonZeroU64::new(bytes).unwrap_or(NonZeroU64::MIN)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stats(rtt_us: u32) -> LinkStats {
        LinkStats {
            rtt_us,
            sent_packets: 200,
            ..Default::default()
        }
    }

    #[test]
    fn reacts_to_shared_pressure_then_restores_in_steps() {
        let mut pacing = Pacing::default();
        let cap = NonZeroU64::new(8192).unwrap();
        let t = Instant::now();
        let mut sample = |i, rtt| {
            pacing.sample(t + INTERVAL * i, (1..=3).map(|p| (PeerId(p), stats(rtt))));
            pacing.rate(cap).get()
        };
        assert_eq!(sample(0, 40_000), 8192);
        assert_eq!(sample(1, 85_000), 4096);
        assert_eq!(sample(1, 85_000), 4096);
        assert_eq!(sample(2, 85_000), 2048);
        assert_eq!(sample(3, 85_000), 2048);
        for i in 4..=10 {
            assert_eq!(
                sample(i, 40_000),
                (2048 + u64::from(i - 3) * 1024).min(8192)
            );
        }
    }

    #[test]
    fn one_remaining_bad_path_allows_partial_recovery() {
        let mut p = Pacing::default();
        let t = Instant::now();
        for (i, expected) in [0, 4, 6, 5, 4, 4].into_iter().enumerate() {
            let high = if i == 0 { 30_000 } else { 90_000 };
            let other = if i >= 3 { 30_000 } else { high };
            p.sample(
                t + INTERVAL * i as u32,
                [(PeerId(1), stats(high)), (PeerId(2), stats(other))].into_iter(),
            );
            assert_eq!(p.withheld, expected);
        }
    }

    #[test]
    fn loss_and_overflows_are_deltas_and_departed_peers_are_forgotten() {
        let mut p = Pacing::default();
        let t = Instant::now();
        let mut weak = stats(30_000);
        weak.lost_packets = 15;
        p.sample(
            t,
            [(PeerId(1), weak), (PeerId(2), stats(32_000))].into_iter(),
        );
        assert_eq!(p.withheld, 0);
        weak.sent_packets += 50;
        weak.lost_packets += 2;
        p.sample(
            t + INTERVAL,
            [(PeerId(1), weak), (PeerId(2), stats(32_000))].into_iter(),
        );
        assert_eq!(p.withheld, 4);
        weak.lossy_send_overflows += 1;
        p.sample(
            t + INTERVAL * 2,
            [(PeerId(1), weak), (PeerId(2), stats(32_000))].into_iter(),
        );
        assert_eq!(p.withheld, 4);
        p.sample(t + INTERVAL * 3, [(PeerId(1), weak)].into_iter());
        assert_eq!(p.withheld, 3);
        assert_eq!(p.history.len(), 1);
        weak.lossy_send_overflows += 1;
        p.sample(t + INTERVAL * 4, [(PeerId(1), weak)].into_iter());
        assert_eq!(p.withheld, 6);
        assert_eq!(p.rate(NonZeroU64::MIN), NonZeroU64::MIN);
        p.sample(t + INTERVAL * 10, [(PeerId(1), weak)].into_iter());
        assert_eq!(p.withheld, 0);
        assert_eq!(p.rate(NonZeroU64::MAX), NonZeroU64::MAX);
    }
}
