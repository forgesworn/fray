use std::collections::HashMap;
use std::num::{NonZeroU64, NonZeroUsize};
use std::ops::Range;
use std::time::Instant;

use bytes::Bytes;
use fray_net::{BulkSender, HostHandle, PeerId, MAX_RELIABLE_LEN};
use serde::Serialize;

/// Per-player downstream freshness within the comparison window.
#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct Freshness {
    pub fresh_updates: u64,
    pub longest_gap_us: u64,
    pub p99_age_us: Option<u64>,
    pub over_50ms_us: u64,
    pub over_100ms_us: u64,
}

impl Freshness {
    fn interval(&mut self, start_us: u64, end_us: u64, newest_send_us: Option<i64>) {
        self.longest_gap_us = self.longest_gap_us.max(end_us - start_us);
        let expired_for = |budget_us| {
            let stale_at = newest_send_us.map_or(start_us as i64, |sent| sent + budget_us);
            end_us.saturating_sub(start_us.max(stale_at.max(0) as u64))
        };
        self.over_50ms_us += expired_for(50_000);
        self.over_100ms_us += expired_for(100_000);
    }
}

/// Downstream freshness and the reliable transfer as seen by the game loops.
#[derive(Clone, Debug, Serialize)]
pub struct MixedReport {
    pub adaptive_bulk: bool,
    pub bulk_min_bytes_per_second: Option<NonZeroU64>,
    pub bulk_last_bytes_per_second: Option<NonZeroU64>,
    pub bulk_rate_changes: usize,
    pub window_start_us: u64,
    pub window_end_us: u64,
    pub reliable_chunks_planned: usize,
    pub reliable_chunks_submitted: usize,
    pub reliable_pace_interval_us: Option<u64>,
    pub burst_sent_at_us: Option<u64>,
    pub reliable_submission_span_us: Option<u64>,
    pub reliable_min_submission_gap_us: Option<u64>,
    pub reliable_chunks_received: usize,
    pub invalid_reliable_chunks: usize,
    pub unexpected_reliable_chunks: usize,
    pub reliable_completion_us: Option<u64>,
    pub transfers: Vec<TransferReport>,
    pub target: Freshness,
    pub other_clients: Vec<Freshness>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blackout: Option<BlackoutReport>,
}

/// Shared probe clock, with one row per seat in client index order.
#[derive(Clone, Debug, Serialize)]
pub struct BlackoutReport {
    pub offline_us: u64,
    pub restored_us: u64,
    pub dropped_packets: u64,
    pub clients: Vec<Recovery>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Recovery {
    pub last_before: Option<SnapshotArrival>,
    pub first_after: Option<SnapshotArrival>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TransferReport {
    pub client_index: usize,
    pub chunks_received: usize,
    pub invalid_chunks: usize,
    pub completion_us: Option<u64>,
}

#[derive(Clone, Copy)]
pub(crate) struct MixedWindow {
    pub(crate) target_count: usize,
    pub(crate) start_us: u64,
    pub(crate) chunks: usize,
    pub(crate) pace_interval_us: Option<u64>,
    pub(crate) bulk_rate: Option<NonZeroU64>,
    pub(crate) adaptive_bulk: bool,
    pub(crate) slow_receipts: bool,
}

impl MixedWindow {
    pub(crate) fn submit(host: &HostHandle, targets: &[PeerId], sequences: Range<usize>) {
        for sequence in sequences {
            let bytes = chunk(sequence);
            for &peer in targets {
                host.send_reliable(peer, bytes.clone());
            }
        }
    }

    pub(crate) fn report(
        self,
        end_us: u64,
        send: TransferSend,
        traces: Vec<ClientTrace>,
        blackout: Option<(Range<u64>, u64)>,
    ) -> MixedReport {
        let (targets, other_clients) = traces.split_at(self.target_count);
        let transfers: Vec<TransferReport> = targets
            .iter()
            .enumerate()
            .map(|(client_index, trace)| TransferReport {
                client_index,
                chunks_received: trace.chunks_received,
                invalid_chunks: trace.invalid_chunks,
                completion_us: trace
                    .completed_at_us
                    .zip(send.first_us)
                    .and_then(|(completed, sent)| completed.checked_sub(sent)),
            })
            .collect();
        let reliable_completion_us = transfers.iter().try_fold(0, |longest, transfer| {
            Some(longest.max(transfer.completion_us?))
        });
        let mut freshness = traces.iter().map(|c| c.freshness(self.start_us, end_us));
        MixedReport {
            adaptive_bulk: self.adaptive_bulk,
            bulk_min_bytes_per_second: send.min_rate,
            bulk_last_bytes_per_second: send.last_rate,
            bulk_rate_changes: send.rate_changes,
            window_start_us: self.start_us,
            window_end_us: end_us,
            reliable_chunks_planned: self.chunks * self.target_count,
            reliable_chunks_submitted: if self.bulk_rate.is_some() {
                send.submitted
            } else {
                send.submitted * self.target_count
            },
            reliable_pace_interval_us: self.pace_interval_us,
            burst_sent_at_us: send.first_us,
            reliable_submission_span_us: send
                .last_us
                .zip(send.first_us)
                .map(|(last, first)| last - first),
            reliable_min_submission_gap_us: send.min_gap_us,
            reliable_chunks_received: transfers.iter().map(|t| t.chunks_received).sum(),
            invalid_reliable_chunks: transfers.iter().map(|t| t.invalid_chunks).sum(),
            unexpected_reliable_chunks: other_clients.iter().map(|c| c.chunks_received).sum(),
            reliable_completion_us,
            transfers,
            target: freshness.next().unwrap_or_default(),
            other_clients: freshness.collect(),
            blackout: blackout.map(|(offline, dropped_packets)| BlackoutReport {
                offline_us: offline.start,
                restored_us: offline.end,
                dropped_packets,
                clients: traces
                    .iter()
                    .map(|trace| trace.recovery(self.start_us, end_us, &offline))
                    .collect(),
            }),
        }
    }
}

fn chunk(sequence: usize) -> Bytes {
    let mut payload = [0; MAX_RELIABLE_LEN];
    payload[..4].copy_from_slice(&(sequence as u32).to_le_bytes());
    Bytes::copy_from_slice(&payload)
}

pub(crate) struct BulkTransfer {
    sender: BulkSender,
    next_receipt: HashMap<PeerId, u32>,
}

impl BulkTransfer {
    pub(crate) fn new(host: &HostHandle, window: MixedWindow, rate: NonZeroU64) -> Self {
        let sender = BulkSender::new(
            host,
            rate,
            NonZeroUsize::new((window.chunks * window.target_count * MAX_RELIABLE_LEN).max(1))
                .unwrap(),
            NonZeroUsize::new(8 * MAX_RELIABLE_LEN).unwrap(),
        );
        Self {
            sender: if window.adaptive_bulk {
                sender.with_adaptive_pacing()
            } else {
                sender
            },
            next_receipt: HashMap::new(),
        }
    }

    pub(crate) fn start(&mut self, targets: &[PeerId], count: usize) {
        for &peer in targets {
            self.next_receipt.insert(peer, 0);
        }
        for sequence in 0..count {
            let bytes = chunk(sequence);
            for &peer in targets {
                // The fixture reserves space for the entire workload. A
                // departed recipient is reported as incomplete by the probe.
                let _ = self.sender.queue(peer, bytes.clone());
            }
        }
    }

    pub(crate) fn receipt(&mut self, peer: PeerId, bytes: &[u8]) {
        let (Some(expected), Ok(receipt)) = (self.next_receipt.get_mut(&peer), bytes.try_into())
        else {
            return;
        };
        if u32::from_le_bytes(receipt) == *expected
            && self.sender.acknowledge(peer, MAX_RELIABLE_LEN)
        {
            *expected += 1;
        }
    }

    pub(crate) fn peer_left(&mut self, peer: PeerId) {
        self.sender.peer_left(peer);
        self.next_receipt.remove(&peer);
    }

    pub(crate) fn poll(&mut self, now: Instant, elapsed_us: u64, report: &mut TransferSend) {
        if self.sender.poll(now).is_some() {
            let rate = self.sender.current_rate();
            report.min_rate = Some(report.min_rate.unwrap_or(rate).min(rate));
            if report
                .last_rate
                .replace(rate)
                .is_some_and(|last| last != rate)
            {
                report.rate_changes += 1;
            }
            report.submitted += 1;
            report.record(elapsed_us);
        }
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct TransferSend {
    pub(crate) min_rate: Option<NonZeroU64>,
    pub(crate) last_rate: Option<NonZeroU64>,
    pub(crate) rate_changes: usize,
    pub(crate) submitted: usize,
    pub(crate) first_us: Option<u64>,
    last_us: Option<u64>,
    pub(crate) min_gap_us: Option<u64>,
}

impl TransferSend {
    pub(crate) fn due(&mut self, window: MixedWindow, now_us: u64) -> Option<Range<usize>> {
        if now_us < window.start_us || self.submitted == window.chunks {
            return None;
        }
        let gap_us = self.last_us.map(|last| now_us - last);
        if gap_us
            .zip(window.pace_interval_us)
            .is_some_and(|(gap, pace)| gap < pace)
        {
            return None;
        }
        let start = self.submitted;
        // A late host pass still submits only one paced chunk. The next chunk
        // waits the full interval from this pass.
        self.submitted = if window.pace_interval_us.is_some() {
            start + 1
        } else {
            window.chunks
        };
        self.record(now_us);
        Some(start..self.submitted)
    }

    fn record(&mut self, now_us: u64) {
        self.first_us.get_or_insert(now_us);
        let gap_us = self.last_us.map(|last| now_us - last);
        self.last_us = Some(now_us);
        if let Some(gap) = gap_us {
            self.min_gap_us = Some(self.min_gap_us.map_or(gap, |previous| previous.min(gap)));
        }
    }
}

/// A snapshot that advanced the newest state seen by the client.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct SnapshotArrival {
    pub sequence: u64,
    /// Host loop time carried in the snapshot.
    pub host_tick_us: u64,
    /// Elapsed client time at the Fray read, if timing was enabled and
    /// the datagram did not arrive before the client clock started.
    pub client_read_us: Option<u64>,
    /// Client time when polling the snapshot from Fray.
    pub client_poll_us: u64,
}

#[derive(Default)]
pub(crate) struct ClientTrace {
    pub(crate) arrivals: Vec<SnapshotArrival>,
    pub(crate) chunks_received: usize,
    pub(crate) chunk_arrivals_us: Vec<u64>,
    pub(crate) invalid_chunks: usize,
    pub(crate) completed_at_us: Option<u64>,
}

impl ClientTrace {
    fn recovery(&self, start_us: u64, end_us: u64, offline: &Range<u64>) -> Recovery {
        // Queued state can advance the sequence after restoration without
        // showing that a new host tick can reach this seat. Exclude drain.
        Recovery {
            last_before: self
                .arrivals
                .iter()
                .rev()
                .find(|a| (start_us..offline.start).contains(&a.client_poll_us))
                .copied(),
            first_after: self
                .arrivals
                .iter()
                .find(|a| a.host_tick_us >= offline.end && a.client_poll_us <= end_us)
                .copied(),
        }
    }

    /// Record only arrivals that advanced the newest state seen by the game.
    pub(crate) fn fresh(
        &mut self,
        sequence: u64,
        host_tick_us: u64,
        client_poll_us: u64,
        client_read_us: Option<u64>,
    ) {
        self.arrivals.push(SnapshotArrival {
            sequence,
            host_tick_us,
            client_read_us,
            client_poll_us,
        });
    }

    pub(crate) fn reliable(&mut self, frame: &[u8], expected: usize, arrived_us: u64) -> bool {
        let valid = self.chunks_received < expected
            && frame.len() == MAX_RELIABLE_LEN
            && frame[..4] == (self.chunks_received as u32).to_le_bytes();
        self.chunks_received += 1;
        if valid {
            self.chunk_arrivals_us.push(arrived_us);
        } else {
            self.invalid_chunks += 1;
            self.completed_at_us = None;
        }
        if self.chunks_received == expected && self.invalid_chunks == 0 {
            self.completed_at_us = Some(arrived_us);
        }
        valid
    }

    fn freshness(&self, start_us: u64, end_us: u64) -> Freshness {
        self.freshness_with_offset(start_us, end_us, 0)
    }

    pub(crate) fn freshness_with_offset(
        &self,
        start_us: u64,
        end_us: u64,
        offset_us: i64,
    ) -> Freshness {
        let mut report = Freshness::default();
        let mut age_ranges = Vec::new();
        let mut cursor = start_us;
        let mut newest_send_us = None;
        for (arrived, sent) in self
            .arrivals
            .iter()
            .take_while(|arrival| arrival.client_poll_us <= end_us)
            .map(|arrival| {
                (
                    arrival.client_poll_us,
                    Some(arrival.host_tick_us as i64 + offset_us),
                )
            })
            .chain(std::iter::once((end_us, None)))
        {
            if arrived >= start_us {
                report.interval(cursor, arrived, newest_send_us);
                if let Some(newest) = newest_send_us {
                    age_ranges.push(cursor as i64 - newest..arrived as i64 - newest);
                }
                report.fresh_updates += u64::from(sent.is_some());
                cursor = arrived;
            }
            newest_send_us = sent;
        }
        report.p99_age_us = p99_age(&age_ranges, end_us - start_us);
        report
    }
}

/// Find the age threshold at or below which a game spends 99% of the window.
/// Age increases at one microsecond per microsecond between fresh arrivals.
fn p99_age(ranges: &[Range<i64>], window_us: u64) -> Option<u64> {
    let rank = window_us - window_us / 100;
    let known_time: u64 = ranges
        .iter()
        .map(|range| (range.end - range.start) as u64)
        .sum();
    if rank == 0 || known_time < rank {
        return None;
    }
    let mut low = ranges.iter().map(|range| range.start).min()?;
    let mut high = ranges.iter().map(|range| range.end).max()?;
    while low < high {
        let threshold = low + (high - low) / 2;
        let time_below: u64 = ranges
            .iter()
            .map(|range| (threshold.min(range.end) - range.start).max(0) as u64)
            .sum();
        if time_below >= rank {
            high = threshold;
        } else {
            low = threshold + 1;
        }
    }
    Some(low.max(0) as u64)
}

#[cfg(test)]
mod tests {
    use super::{p99_age, ClientTrace, Freshness, MixedWindow, TransferSend};

    #[test]
    fn recovery_requires_a_new_tick_inside_the_gameplay_window() {
        let mut trace = ClientTrace::default();
        for (seq, (sent, polled)) in [
            (70, 90),
            (100, 149),
            (130, 150),
            (240, 260),
            (250, 280),
            (270, 300),
            (290, 301),
        ]
        .into_iter()
        .enumerate()
        {
            trace.fresh(seq as u64, sent, polled, None);
        }
        let recovery = trace.recovery(100, 300, &(150..250));
        assert_eq!(recovery.last_before.unwrap().sequence, 1);
        assert_eq!(recovery.first_after.unwrap().sequence, 4);
        let missing = trace.recovery(100, 279, &(149..250));
        assert!(missing.last_before.is_none());
        assert!(missing.first_after.is_none());
        assert_eq!(
            trace
                .recovery(100, 300, &(150..270))
                .first_after
                .unwrap()
                .sequence,
            5
        );
    }

    #[test]
    fn a_late_paced_pass_does_not_catch_up_in_a_burst() {
        let window = MixedWindow {
            target_count: 1,
            start_us: 100,
            chunks: 3,
            pace_interval_us: Some(20),
            bulk_rate: None,
            adaptive_bulk: false,
            slow_receipts: false,
        };
        let mut send = TransferSend::default();
        assert_eq!(send.due(window, 99), None);
        assert_eq!(send.due(window, 100), Some(0..1));
        assert_eq!(send.due(window, 119), None);
        assert_eq!(send.due(window, 500), Some(1..2));
        assert_eq!(send.due(window, 500), None);
        assert_eq!(send.due(window, 519), None);
        assert_eq!(send.due(window, 520), Some(2..3));
        assert_eq!(send.due(window, 540), None);
        assert_eq!(send.first_us, Some(100));
        assert_eq!(send.last_us, Some(520));
        assert_eq!(send.min_gap_us, Some(20));
    }

    #[test]
    fn freshness_counts_wall_time_and_clips_to_the_window() {
        let mut trace = ClientTrace::default();
        for (sequence, (arrival, sent)) in [(80, 70), (120, 110), (240, 235), (301, 298)]
            .into_iter()
            .enumerate()
        {
            trace.fresh(sequence as u64, sent * 1_000, arrival * 1_000, None);
        }
        assert_eq!(
            trace.freshness(100_000, 300_000),
            Freshness {
                fresh_updates: 2,
                longest_gap_us: 120_000,
                p99_age_us: Some(128_000),
                over_50ms_us: 95_000,
                over_100ms_us: 30_000,
            }
        );
        assert_eq!(
            ClientTrace::default().freshness(100_000, 300_000),
            Freshness {
                fresh_updates: 0,
                longest_gap_us: 200_000,
                p99_age_us: None,
                over_50ms_us: 200_000,
                over_100ms_us: 200_000,
            }
        );
    }

    #[test]
    fn p99_age_weights_time_and_includes_missing_state() {
        assert_eq!(p99_age(&[10..90, 20..40], 100), Some(89));
        assert_eq!(p99_age(&[10..90, 20..39], 100), Some(90));
        assert_eq!(p99_age(&[10..90, 20..38], 100), None);
    }

    #[test]
    fn offset_bounds_keep_time_in_the_window_even_when_the_lower_age_crosses_zero() {
        let mut trace = ClientTrace::default();
        trace.fresh(0, 110_000, 20_000, None);
        trace.fresh(1, 240_000, 150_000, None);
        let lower = trace.freshness_with_offset(20_000, 160_000, -85_000);
        let upper = trace.freshness_with_offset(20_000, 160_000, -95_000);
        assert_eq!(lower.p99_age_us, Some(123_600));
        assert_eq!(upper.p99_age_us, Some(133_600));
        assert_eq!(lower.over_100ms_us, 25_000);
        assert_eq!(upper.over_100ms_us, 35_000);
        assert_eq!(lower.longest_gap_us, upper.longest_gap_us);
    }

    #[test]
    fn a_duplicate_chunk_revokes_transfer_completion() {
        let mut trace = ClientTrace::default();
        let frame = [0; fray_net::MAX_RELIABLE_LEN];
        trace.reliable(&frame, 1, 50);
        assert_eq!(trace.completed_at_us, Some(50));
        trace.reliable(&frame, 1, 60);
        assert_eq!(trace.invalid_chunks, 1);
        assert_eq!(trace.chunk_arrivals_us, [50]);
        assert_eq!(trace.completed_at_us, None);
    }
}
