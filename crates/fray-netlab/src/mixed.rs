use std::ops::Range;

use bytes::Bytes;
use fray_net::{HostHandle, PeerId, MAX_RELIABLE_LEN};
use serde::Serialize;

/// Per-player downstream freshness within the comparison window.
#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct Freshness {
    pub fresh_updates: u64,
    pub longest_gap_us: u64,
    pub over_50ms_us: u64,
    pub over_100ms_us: u64,
}

impl Freshness {
    fn interval(&mut self, start_us: u64, end_us: u64, newest_send_us: Option<u64>) {
        self.longest_gap_us = self.longest_gap_us.max(end_us - start_us);
        let expired_for = |budget_us| {
            let stale_at = newest_send_us.map_or(start_us, |sent| sent + budget_us);
            end_us.saturating_sub(start_us.max(stale_at))
        };
        self.over_50ms_us += expired_for(50_000);
        self.over_100ms_us += expired_for(100_000);
    }
}

/// Downstream freshness and the reliable transfer as seen by the game loops.
#[derive(Clone, Debug, Serialize)]
pub struct MixedReport {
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
    pub target: Freshness,
    pub other_clients: Vec<Freshness>,
}

#[derive(Clone, Copy)]
pub(crate) struct MixedWindow {
    pub(crate) target: PeerId,
    pub(crate) start_us: u64,
    pub(crate) chunks: usize,
    pub(crate) pace_interval_us: Option<u64>,
}

impl MixedWindow {
    pub(crate) fn submit(self, host: &HostHandle, sequences: Range<usize>) {
        let mut chunk = [0; MAX_RELIABLE_LEN];
        for sequence in sequences {
            chunk[..4].copy_from_slice(&(sequence as u32).to_le_bytes());
            host.send_reliable(self.target, Bytes::copy_from_slice(&chunk));
        }
    }

    pub(crate) fn report(
        self,
        end_us: u64,
        send: TransferSend,
        target: ClientTrace,
        others: Vec<ClientTrace>,
    ) -> MixedReport {
        let reliable_completion_us = target
            .completed_at_us
            .zip(send.first_us)
            .and_then(|(completed, sent)| completed.checked_sub(sent));
        MixedReport {
            window_start_us: self.start_us,
            window_end_us: end_us,
            reliable_chunks_planned: self.chunks,
            reliable_chunks_submitted: send.submitted,
            reliable_pace_interval_us: self.pace_interval_us,
            burst_sent_at_us: send.first_us,
            reliable_submission_span_us: send
                .last_us
                .zip(send.first_us)
                .map(|(last, first)| last - first),
            reliable_min_submission_gap_us: send.min_gap_us,
            reliable_chunks_received: target.chunks_received,
            invalid_reliable_chunks: target.invalid_chunks,
            unexpected_reliable_chunks: others.iter().map(|c| c.chunks_received).sum(),
            reliable_completion_us,
            target: target.freshness(self.start_us, end_us),
            other_clients: others
                .iter()
                .map(|c| c.freshness(self.start_us, end_us))
                .collect(),
        }
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct TransferSend {
    submitted: usize,
    first_us: Option<u64>,
    last_us: Option<u64>,
    min_gap_us: Option<u64>,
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
        self.first_us.get_or_insert(now_us);
        self.last_us = Some(now_us);
        if let Some(gap) = gap_us {
            self.min_gap_us = Some(self.min_gap_us.map_or(gap, |previous| previous.min(gap)));
        }
        Some(start..self.submitted)
    }
}

#[derive(Default)]
pub(crate) struct ClientTrace {
    arrivals: Vec<(u64, u64)>,
    chunks_received: usize,
    invalid_chunks: usize,
    completed_at_us: Option<u64>,
}

impl ClientTrace {
    /// Record only arrivals that advanced the newest state seen by the game.
    pub(crate) fn fresh(&mut self, arrived_us: u64, sent_us: u64) {
        self.arrivals.push((arrived_us, sent_us));
    }

    pub(crate) fn reliable(&mut self, frame: &[u8], expected: usize, arrived_us: u64) {
        let valid = self.chunks_received < expected
            && frame.len() == MAX_RELIABLE_LEN
            && frame[..4] == (self.chunks_received as u32).to_le_bytes();
        self.chunks_received += 1;
        if !valid {
            self.invalid_chunks += 1;
            self.completed_at_us = None;
        }
        if self.chunks_received == expected && self.invalid_chunks == 0 {
            self.completed_at_us = Some(arrived_us);
        }
    }

    fn freshness(&self, start_us: u64, end_us: u64) -> Freshness {
        let mut report = Freshness::default();
        let mut cursor = start_us;
        let mut newest_send_us = None;
        for &(arrived, sent) in &self.arrivals {
            if arrived > end_us {
                break;
            }
            if arrived >= start_us {
                report.interval(cursor, arrived, newest_send_us);
                report.fresh_updates += 1;
                cursor = arrived;
            }
            newest_send_us = Some(sent);
        }
        report.interval(cursor, end_us, newest_send_us);
        report
    }
}

#[cfg(test)]
mod tests {
    use super::{ClientTrace, Freshness, MixedWindow, TransferSend};

    #[test]
    fn a_late_paced_pass_does_not_catch_up_in_a_burst() {
        let window = MixedWindow {
            target: fray_net::PeerId(0),
            start_us: 100,
            chunks: 3,
            pace_interval_us: Some(20),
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
        for (arrival, sent) in [(80, 70), (120, 110), (240, 235), (301, 298)] {
            trace.fresh(arrival * 1_000, sent * 1_000);
        }
        assert_eq!(
            trace.freshness(100_000, 300_000),
            Freshness {
                fresh_updates: 2,
                longest_gap_us: 120_000,
                over_50ms_us: 95_000,
                over_100ms_us: 30_000,
            }
        );
        assert_eq!(
            ClientTrace::default().freshness(100_000, 300_000),
            Freshness {
                fresh_updates: 0,
                longest_gap_us: 200_000,
                over_50ms_us: 200_000,
                over_100ms_us: 200_000,
            }
        );
    }

    #[test]
    fn a_duplicate_chunk_revokes_transfer_completion() {
        let mut trace = ClientTrace::default();
        let frame = [0; fray_net::MAX_RELIABLE_LEN];
        trace.reliable(&frame, 1, 50);
        assert_eq!(trace.completed_at_us, Some(50));
        trace.reliable(&frame, 1, 60);
        assert_eq!(trace.invalid_chunks, 1);
        assert_eq!(trace.completed_at_us, None);
    }
}
