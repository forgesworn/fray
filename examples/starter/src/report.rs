//! Local measurements for a single starter match.

use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use fray_net::{JoinStage, LinkStats, PathKind, PeerId, UdpAddressFamily, NET_PROTOCOL_VERSION};
use serde_json::{json, Value};

pub const RTT_SAMPLE_EVERY: Duration = Duration::from_millis(250);
const HOST_TRACE_LIMIT: usize = 12_000;

pub struct HostStateTrace {
    file: File,
    samples: Vec<(u16, u128)>,
    send_progress: Vec<Option<SendProgress>>,
    input_wait_us: Vec<Option<u128>>,
    omitted: usize,
}

struct SendProgress {
    peer: PeerId,
    frames: u64,
    queue_bytes: u32,
    overflows: u64,
    refused: u64,
}

impl HostStateTrace {
    pub fn open(path: &Path) -> io::Result<Self> {
        Ok(Self {
            file: File::create_new(path)?,
            samples: Vec::with_capacity(HOST_TRACE_LIMIT),
            send_progress: Vec::with_capacity(HOST_TRACE_LIMIT),
            input_wait_us: Vec::with_capacity(HOST_TRACE_LIMIT),
            omitted: 0,
        })
    }

    pub fn is_recording(&self) -> bool {
        self.samples.len() < HOST_TRACE_LIMIT
    }

    pub fn record(
        &mut self,
        tick: u16,
        elapsed: Duration,
        before: Option<(PeerId, LinkStats)>,
        input_wait: Option<Duration>,
    ) {
        if self.is_recording() {
            self.samples.push((tick, elapsed.as_micros()));
            self.input_wait_us
                .push(input_wait.map(|wait| wait.as_micros()));
            self.send_progress
                .push(before.map(|(peer, stats)| SendProgress {
                    peer,
                    frames: stats.lossy_sent,
                    queue_bytes: stats.lossy_send_queue_bytes,
                    overflows: stats.lossy_send_overflows,
                    refused: stats.lossy_send_refused,
                }));
        } else {
            self.omitted += 1;
        }
    }

    pub fn finish(self) -> io::Result<()> {
        let send_progress: Vec<_> = self
            .send_progress
            .into_iter()
            .map(|sample| {
                sample.map(|s| {
                    json!({
                        "peer": s.peer.0,
                        "quic_datagram_frames": s.frames,
                        "lossy_send_queue_bytes": s.queue_bytes,
                        "lossy_send_overflows": s.overflows,
                        "lossy_send_refused": s.refused,
                    })
                })
            })
            .collect();
        let value = json!({
            "schema_version": 1,
            "samples_omitted": self.omitted,
            "states": self.samples,
            "send_progress": send_progress,
            "max_input_wait_us": self.input_wait_us,
        });
        let mut writer = BufWriter::new(self.file);
        writeln!(writer, "{value}")?;
        writer.flush()
    }
}

#[derive(Clone, Copy)]
pub enum Outcome {
    Completed,
    Disconnected,
    JoinTimedOut,
    NoGameplay,
}

struct StateGap {
    elapsed: Duration,
    from_tick: u16,
    to_tick: u16,
    skipped_ticks: u16,
    max_client_poll_gap: Duration,
    client_receive_timing: Option<ReceiveTiming>,
}

struct StateSample {
    tick: u16,
    accepted_at: Instant,
    received_at: Option<Instant>,
}

struct ReceiveTiming {
    gap: Duration,
    from_receive_to_accept: Duration,
    to_receive_to_accept: Duration,
}

#[derive(Default)]
pub struct MatchReport {
    pub discovery_started: Option<Instant>,
    pub join_started: Option<Instant>,
    pub match_started: Option<Instant>,
    pub match_ended: Option<Instant>,
    pub last_join_stage: Option<JoinStage>,
    pub connected: Option<Instant>,
    pub route: Option<PathKind>,
    pub welcomed: Option<Instant>,
    pub positions_submitted: u64,
    pub states_received: u64,
    pub last_link: Option<LinkStats>,
    first_state: Option<Instant>,
    last_state: Option<StateSample>,
    worst_state_gap: Option<StateGap>,
    last_poll: Option<Instant>,
    max_poll_gap_since_state: Duration,
    state_ticks_skipped: u64,
    rtt: Vec<u32>,
    next_rtt: Option<Instant>,
    peak_send_queue: u32,
}

impl MatchReport {
    pub fn polled(&mut self, now: Instant) {
        if let Some(last_poll) = self.last_poll.replace(now) {
            self.max_poll_gap_since_state = self.max_poll_gap_since_state.max(now - last_poll);
        }
    }

    pub fn sample_link(&mut self, link: Option<LinkStats>, now: Instant, collect: bool) {
        let Some(link) = link else { return };
        self.last_link = Some(link);
        if !collect {
            return;
        }
        self.peak_send_queue = self.peak_send_queue.max(link.lossy_send_queue_bytes);
        if self.next_rtt.is_none_or(|next| now >= next) {
            self.rtt.push(link.rtt_us);
            self.next_rtt = Some(now + RTT_SAMPLE_EVERY);
        }
    }

    pub fn state(&mut self, accepted_at: Instant, tick: u16, received_at: Option<Instant>) {
        // ClientSession only emits states with a newer tick.
        self.states_received += 1;
        self.first_state.get_or_insert(accepted_at);
        if let Some(previous) = &self.last_state {
            let elapsed = accepted_at - previous.accepted_at;
            let skipped_ticks = tick.wrapping_sub(previous.tick) - 1;
            self.state_ticks_skipped += u64::from(skipped_ticks);
            if self
                .worst_state_gap
                .as_ref()
                .is_none_or(|gap| elapsed > gap.elapsed)
            {
                self.worst_state_gap = Some(StateGap {
                    elapsed,
                    from_tick: previous.tick,
                    to_tick: tick,
                    skipped_ticks,
                    max_client_poll_gap: self.max_poll_gap_since_state,
                    client_receive_timing: previous.received_at.zip(received_at).map(
                        |(from, to)| ReceiveTiming {
                            gap: to - from,
                            from_receive_to_accept: previous.accepted_at - from,
                            to_receive_to_accept: accepted_at - to,
                        },
                    ),
                });
            }
        }
        self.last_state = Some(StateSample {
            tick,
            accepted_at,
            received_at,
        });
        self.max_poll_gap_since_state = Duration::ZERO;
    }

    pub fn at_deadline(&self) -> Outcome {
        if self.connected.is_none() {
            Outcome::JoinTimedOut
        } else if self.positions_submitted == 0 || self.states_received == 0 {
            Outcome::NoGameplay
        } else {
            Outcome::Completed
        }
    }

    pub fn json(
        &mut self,
        method: &str,
        requested_seconds: u64,
        result: &Result<Outcome, String>,
        now: Instant,
    ) -> Value {
        let ended = self.match_ended.unwrap_or(now);
        let status = match result {
            Ok(Outcome::Completed) => "completed",
            Ok(Outcome::Disconnected) => "disconnected",
            Ok(Outcome::JoinTimedOut) => "join_timed_out",
            Ok(Outcome::NoGameplay) => "no_gameplay",
            Err(_) if self.join_started.is_some() => "join_failed",
            Err(_) if self.discovery_started.is_some() => "discovery_failed",
            Err(_) => "setup_failed",
        };
        let since_join = |at: Option<Instant>| {
            self.join_started
                .zip(at)
                .map(|(start, end)| end.duration_since(start).as_millis())
        };
        let last_join_stage = self.last_join_stage.map(|stage| match stage {
            JoinStage::Preparing => "preparing",
            JoinStage::FindingHost => "finding_host",
            JoinStage::Connecting => "connecting",
            JoinStage::Handshake => "handshake",
        });
        let link = self.last_link.map(|s| {
            let path = match s.udp_address_family {
                Some(UdpAddressFamily::Ipv4) => "ipv4_udp",
                Some(UdpAddressFamily::Ipv6) => "ipv6_udp",
                None => "virtual",
            };
            json!({
                "gameplay_path": path,
                "route": self.route,
                "sent_packets": s.sent_packets,
                "lost_packets": s.lost_packets,
                "mtu_bytes": s.mtu,
                "lossy_sent": s.lossy_sent,
                "lossy_received": s.lossy_received,
                "lossy_send_queue_bytes_peak": self.peak_send_queue,
                "lossy_send_overflows": s.lossy_send_overflows,
                "lossy_send_refused": s.lossy_send_refused,
                "lossy_inbound_dropped": s.lossy_inbound_dropped,
            })
        });
        json!({
            "schema_version": 1,
            "transport_version": NET_PROTOCOL_VERSION,
            "join_method": method,
            "status": status,
            "requested_seconds": requested_seconds,
            "elapsed_ms": self.match_started.map(|start| ended.duration_since(start).as_millis()),
            "discovery_ms": self.discovery_started.map(|start| {
                self.join_started.unwrap_or(now).duration_since(start).as_millis()
            }),
            "join_ms": since_join(self.connected),
            "welcome_ms": since_join(self.welcomed),
            "first_state_ms": since_join(self.first_state),
            "last_join_stage": last_join_stage,
            "positions_submitted": self.positions_submitted,
            "states_received": self.states_received,
            "state_ticks_skipped": self.state_ticks_skipped,
            "max_state_gap_ms": self.worst_state_gap.as_ref().map(|gap| gap.elapsed.as_millis()),
            "worst_state_gap": self.worst_state_gap.as_ref().map(|gap| json!({
                "from_tick": gap.from_tick,
                "to_tick": gap.to_tick,
                "skipped_ticks": gap.skipped_ticks,
                "max_client_poll_gap_ms": gap.max_client_poll_gap.as_millis(),
                "client_receive_timing": gap.client_receive_timing.as_ref().map(|timing| json!({
                    "gap_us": timing.gap.as_micros(),
                    "from_receive_to_accept_us": timing.from_receive_to_accept.as_micros(),
                    "to_receive_to_accept_us": timing.to_receive_to_accept.as_micros(),
                })),
            })),
            "time_since_last_state_ms": self.last_state.as_ref().map(|last| {
                ended.duration_since(last.accepted_at).as_millis()
            }),
            "rtt_us": quantiles(&mut self.rtt),
            "link": link,
        })
    }
}

fn quantiles(samples: &mut [u32]) -> Value {
    samples.sort_unstable();
    // Nearest-rank percentiles, as in fray-netlab.
    let at = |p: usize| {
        let rank = (p * samples.len()).div_ceil(100);
        rank.checked_sub(1).map(|index| samples[index])
    };
    json!({
        "samples": samples.len(),
        "p50": at(50),
        "p95": at(95),
        "p99": at(99),
        "max": samples.last(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gaps_count_skipped_ticks_across_wrap_and_include_the_trailing_pause() {
        let start = Instant::now();
        let mut report = MatchReport {
            match_ended: Some(start + Duration::from_millis(400)),
            ..MatchReport::default()
        };
        report.polled(start);
        report.state(start, u16::MAX - 1, Some(start));
        report.polled(start + Duration::from_millis(30));
        let resumed = start + Duration::from_millis(120);
        report.polled(resumed);
        report.state(resumed, 0, Some(start + Duration::from_millis(50)));
        // A later gap that is shorter still must leave the first gap's
        // endpoints and polling interval intact.
        let next = start + Duration::from_millis(225);
        report.polled(next);
        report.state(next, 1, Some(next));

        let json = report.json("direct", 1, &Ok(Outcome::Disconnected), Instant::now());
        assert_eq!(json["states_received"], 3);
        assert_eq!(json["state_ticks_skipped"], 1);
        assert_eq!(json["max_state_gap_ms"], 120);
        assert_eq!(
            json["worst_state_gap"],
            json!({
                "from_tick": u16::MAX - 1,
                "to_tick": 0,
                "skipped_ticks": 1,
                "max_client_poll_gap_ms": 90,
                "client_receive_timing": {
                    "gap_us": 50_000,
                    "from_receive_to_accept_us": 0,
                    "to_receive_to_accept_us": 70_000,
                },
            })
        );
        assert_eq!(json["time_since_last_state_ms"], 175);
    }
}
