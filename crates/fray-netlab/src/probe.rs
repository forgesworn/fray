//! A stand-in for a game, on real loopback QUIC through the shaper.
//!
//! A dedicated host and N clients exchange lossy datagrams: the host sends each
//! client one of `down_bytes` `down_hz` times a second, each client sends one
//! of `up_bytes` `up_hz` times a second. Every end runs on its own thread, in a
//! loop that polls, samples, sends what is due and then sleeps or waits for
//! an event as its [`LoopMode`] says. Sends are scheduled from deadlines, not from the loop's
//! sleep, and a datagram is stamped with the moment it is handed to Fray.
//!
//! In one process the ends share a clock, so delays are true one-way figures.
//! In remote mode ([`remote_host`], [`remote_probe`]) there is no shared clock:
//! only round trip by echo, delay variation and delivered share are reported.

use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::{NonZeroU64, NonZeroUsize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use bytes::Bytes;
use fray_net::{
    ClientEvent, ClientHandle, EventWaiter, HostEvent, HostHandle, Identity, LinkStats, Listener,
    ListenerConfig, NetConfig, PathKind, PeerId, RoomInfo, UdpAddressFamily,
};
use serde::{Deserialize, Serialize};

use crate::mixed::{
    BulkTransfer, ClientTrace, Freshness, MixedReport, MixedWindow, SnapshotArrival, TransferSend,
};
use crate::shaper::{HostUplink, Profile, Rng, Shaper, ShaperStats};

/// The app tag of every room the probe opens.
pub const APP_TAG: &str = "fray-netlab";

const SETUP_TIMEOUT: Duration = Duration::from_secs(25);

/// How an end of the probe waits between passes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LoopMode {
    /// Sleep this many milliseconds after each pass.
    Sleep(u64),
    /// Block in Fray's [`EventWaiter::wait`] after each pass, for at most this
    /// many milliseconds: the next pass starts as soon as an event is ready.
    /// Once the end's handle has ended, sleep this long instead.
    Wait(u64),
}

impl LoopMode {
    /// One pause. `skew` stretches or shrinks a sleep a little (see
    /// `host_skew`); a wait needs none, as it ends on the other end's sends.
    /// `ended`: the end's handle is over, so a wait would return at once.
    fn pause(&self, skew: f64, waiter: &EventWaiter, ended: bool) {
        match *self {
            LoopMode::Sleep(ms) => {
                thread::sleep(Duration::from_secs_f64(ms as f64 / 1000.0 * skew))
            }
            LoopMode::Wait(ms) if ended => thread::sleep(Duration::from_millis(ms)),
            LoopMode::Wait(ms) => {
                waiter.wait(Duration::from_millis(ms));
            }
        }
    }

    /// The pause, or the wait's timeout, in milliseconds, for reports.
    pub fn millis(&self) -> u64 {
        match self {
            LoopMode::Sleep(ms) | LoopMode::Wait(ms) => *ms,
        }
    }

    /// `"sleep"` or `"wait"`, for reports.
    pub fn name(&self) -> &'static str {
        match self {
            LoopMode::Sleep(_) => "sleep",
            LoopMode::Wait(_) => "wait",
        }
    }
}

/// What to run.
#[derive(Clone, Debug)]
pub struct ProbeConfig {
    /// A label for the report.
    pub label: String,
    pub rooms: usize,
    pub clients_per_room: usize,
    /// Open the rooms on one [`Listener`] even when there is only one. More
    /// than one room always uses one.
    pub use_listener: bool,
    /// The loopback address family on both sides of the shaper.
    pub address_family: UdpAddressFamily,
    pub down_bytes: usize,
    pub down_hz: u32,
    pub up_bytes: usize,
    pub up_hz: u32,
    /// How long the ends send for.
    pub seconds: f64,
    /// How long the ends keep receiving after the last send. `None` allows the
    /// profile's longest hold, twice, and 300 ms.
    pub drain_ms: Option<u64>,
    pub loop_mode: LoopMode,
    pub profile: Profile,
    /// Optional host upload cap across every client and room.
    pub host_uplink: Option<HostUplink>,
    /// In a mixed test, step to this rate at transfer start, interrupt the
    /// downlink for 150 ms one second later, and delay the first peer's receipts.
    pub mixed_uplink_step: Option<NonZeroU64>,
    /// Number of recipients in mixed probes.
    pub transfer_clients: NonZeroUsize,
    pub seed: u64,
    /// Every end's `NetConfig::lossy_send_queue_bytes` (a listener's too).
    /// `None` leaves Fray's default.
    pub lossy_send_queue_bytes: Option<usize>,
    /// Read each link's statistics at most this often (milliseconds) for the
    /// queue's peak. 0 (the default) reads them after every send; a large room
    /// should read them less often, as each read takes the room's peer lock.
    pub link_stats_every_ms: u64,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        ProbeConfig {
            label: "probe".into(),
            rooms: 1,
            clients_per_room: 1,
            use_listener: false,
            address_family: UdpAddressFamily::Ipv4,
            down_bytes: 1000,
            down_hz: 60,
            up_bytes: 100,
            up_hz: 60,
            seconds: 10.0,
            drain_ms: None,
            loop_mode: LoopMode::Sleep(4),
            profile: Profile::CLEAN,
            host_uplink: None,
            mixed_uplink_step: None,
            transfer_clients: NonZeroUsize::MIN,
            seed: 1,
            lossy_send_queue_bytes: None,
            link_stats_every_ms: 0,
        }
    }
}

/// p50, p95, p99 and max of a set of samples, in microseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quant {
    pub p50: u64,
    pub p95: u64,
    pub p99: u64,
    pub max: u64,
    pub samples: u64,
}

impl Quant {
    pub(crate) fn of(values: &mut [u32]) -> Quant {
        if values.is_empty() {
            return Quant::default();
        }
        values.sort_unstable();
        let at = |p: f64| -> u64 {
            let rank = (p * values.len() as f64).ceil() as usize;
            values[rank.clamp(1, values.len()) - 1] as u64
        };
        Quant {
            p50: at(0.50),
            p95: at(0.95),
            p99: at(0.99),
            max: *values.last().unwrap() as u64,
            samples: values.len() as u64,
        }
    }
}

/// What one direction looked like at its receiving end.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DirReport {
    pub sent: u64,
    pub delivered: u64,
    pub delivered_share: f64,
    /// Fewest datagrams delivered to the receiving game loop on any link.
    /// `None` when there were no receivers.
    pub min_peer_delivered: Option<u64>,
    /// One way, send to the pass that handed it over.
    pub delay_us: Quant,
    /// Delay variation between consecutive in-order arrivals.
    pub jitter_us: Quant,
    /// Age of the newest state, sampled at each loop pass between the first
    /// arrival and the last send.
    pub age_us: Quant,
    /// Datagrams handed over after a newer one.
    pub stale: u64,
}

/// Fray's link statistics for one end's link, read at the end of the run, with
/// the largest queue reading seen while it ran (sampled after each send).
/// Counts are for the whole connection, from when it came up.
#[derive(Clone, Debug, Default, Serialize)]
pub struct LinkReport {
    /// The family reported by the live QUIC connection.
    pub udp_address_family: Option<&'static str>,
    pub rtt_us: u32,
    pub cwnd_bytes: u64,
    pub congestion_events: u64,
    pub sent_packets: u64,
    pub lost_packets: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub mtu: u16,
    pub max_lossy_len: u16,
    pub lossy_sent: u64,
    pub lossy_received: u64,
    pub lossy_send_queue_bytes: u32,
    /// The largest `lossy_send_queue_bytes` any sample read.
    pub lossy_send_queue_bytes_peak: u32,
    pub lossy_send_overflows: u64,
    pub lossy_send_refused: u64,
    pub lossy_inbound_dropped: u64,
    /// WAN measurements retain intermediate samples on the local run clock.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub samples: Vec<WanLinkSample>,
}

impl LinkReport {
    fn new(s: &LinkStats, peak: u32, samples: Vec<WanLinkSample>) -> LinkReport {
        LinkReport {
            udp_address_family: s.udp_address_family.map(|family| match family {
                UdpAddressFamily::Ipv4 => "ipv4",
                UdpAddressFamily::Ipv6 => "ipv6",
            }),
            rtt_us: s.rtt_us,
            cwnd_bytes: s.cwnd_bytes,
            congestion_events: s.congestion_events,
            sent_packets: s.sent_packets,
            lost_packets: s.lost_packets,
            bytes_sent: s.bytes_sent,
            bytes_received: s.bytes_received,
            mtu: s.mtu,
            max_lossy_len: s.max_lossy_len,
            lossy_sent: s.lossy_sent,
            lossy_received: s.lossy_received,
            lossy_send_queue_bytes: s.lossy_send_queue_bytes,
            lossy_send_queue_bytes_peak: peak.max(s.lossy_send_queue_bytes),
            lossy_send_overflows: s.lossy_send_overflows,
            lossy_send_refused: s.lossy_send_refused,
            lossy_inbound_dropped: s.lossy_inbound_dropped,
            samples,
        }
    }
}

/// Cumulative counters and the current QUIC RTT at one point in a WAN run.
#[derive(Clone, Debug, Serialize)]
pub struct WanLinkSample {
    pub elapsed_us: u64,
    pub gameplay_submitted: u64,
    pub gameplay_received: u64,
    pub rtt_us: u32,
    pub sent_packets: u64,
    pub lost_packets: u64,
    pub lossy_send_queue_bytes: u32,
}

/// Keeps an end's last link statistics and the largest queue reading.
#[derive(Default)]
pub(crate) struct LinkWatch {
    last: Option<LinkStats>,
    peak_queue: u32,
    /// When the last reading was taken (the run's clock), if any.
    read_at_us: Option<u64>,
    samples: Vec<WanLinkSample>,
}

impl LinkWatch {
    /// Whether a reading is due at `now_us`, at most one every `every_us`
    /// (0: always). Marks it taken.
    fn due(&mut self, now_us: u64, every_us: u64) -> bool {
        if every_us > 0 && self.read_at_us.is_some_and(|at| now_us < at + every_us) {
            return false;
        }
        self.read_at_us = Some(now_us);
        true
    }

    fn sample(&mut self, s: Option<LinkStats>) {
        if let Some(s) = s {
            self.peak_queue = self.peak_queue.max(s.lossy_send_queue_bytes);
            self.last = Some(s);
        }
    }

    fn sample_gameplay(&mut self, stats: Option<LinkStats>, wan: bool, sent: u64, recv: u64) {
        if let (Some(s), Some(elapsed_us), true) = (stats, self.read_at_us, wan) {
            self.samples.push(WanLinkSample {
                elapsed_us,
                gameplay_submitted: sent,
                gameplay_received: recv,
                rtt_us: s.rtt_us,
                sent_packets: s.sent_packets,
                lost_packets: s.lost_packets,
                lossy_send_queue_bytes: s.lossy_send_queue_bytes,
            });
        }
        self.sample(stats);
    }

    /// One last reading (if the link is still up), then the report from the
    /// newest reading there is.
    fn finish(mut self, last: Option<LinkStats>) -> Option<LinkReport> {
        self.sample(last);
        self.last
            .map(|s| LinkReport::new(&s, self.peak_queue, self.samples))
    }
}

/// One run, as one JSON line.
#[derive(Clone, Debug, Serialize)]
pub struct Report {
    pub label: String,
    pub rooms: usize,
    pub clients: usize,
    pub seconds: f64,
    /// `"sleep"` or `"wait"` ([`LoopMode`]).
    pub loop_mode: &'static str,
    /// The sleep, or the wait's timeout.
    pub loop_ms: u64,
    pub down_bytes: usize,
    pub down_hz: u32,
    pub up_bytes: usize,
    pub up_hz: u32,
    /// Host to client.
    pub down: DirReport,
    /// Client to host.
    pub up: DirReport,
    /// Round trip by echo, seen at the clients.
    pub rtt_us: Quant,
    /// The shaper's counts over the measured window.
    pub shaper: ShaperStats,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_uplink: Option<HostUplink>,
    /// Clients that were told they were disconnected during the run.
    pub disconnected: usize,
    /// The queue setting the run used (`null`: Fray's default).
    pub lossy_send_queue_bytes: Option<usize>,
    /// Fray's link statistics for the host's end of each client's link.
    pub host_links: Vec<LinkReport>,
    /// Fray's link statistics for each client's link.
    pub client_links: Vec<LinkReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mixed: Option<MixedReport>,
}

// ---------------------------------------------------------------- payload

const HDR: usize = 48;
const NONE: u64 = u64::MAX;

/// What every datagram carries: its own sequence number and send time, the
/// newest sequence number and send time seen from the other end, how long ago
/// that was seen (so a round trip can be measured with no shared clock), and
/// how many datagrams this end has seen from the other in all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Header {
    seq: u64,
    sent_us: u64,
    echo_seq: u64,
    echo_sent_us: u64,
    echo_hold_us: u64,
    recv_count: u64,
}

impl Header {
    fn encode(&self, size: usize) -> Bytes {
        let mut b = vec![0u8; size.max(HDR)];
        for (i, v) in [
            self.seq,
            self.sent_us,
            self.echo_seq,
            self.echo_sent_us,
            self.echo_hold_us,
            self.recv_count,
        ]
        .iter()
        .enumerate()
        {
            b[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
        }
        Bytes::from(b)
    }

    fn decode(b: &[u8]) -> Option<Header> {
        if b.len() < HDR {
            return None;
        }
        let f = |i: usize| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
        Some(Header {
            seq: f(0),
            sent_us: f(1),
            echo_seq: f(2),
            echo_sent_us: f(3),
            echo_hold_us: f(4),
            recv_count: f(5),
        })
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Clock(pub(crate) Instant);

impl Clock {
    // Events queued before the measurement clock started have no elapsed time.
    fn read_us(&self, at: Option<Instant>) -> Option<u64> {
        Some(at?.checked_duration_since(self.0)?.as_micros() as u64)
    }

    pub(crate) fn now_us(&self) -> u64 {
        self.0.elapsed().as_micros() as u64
    }
}

/// When to send, from deadlines.
struct Sender {
    size: usize,
    interval_us: u64,
    next_at_us: u64,
    count: u64,
    in_window: u64,
}

impl Sender {
    fn new(size: usize, hz: u32) -> Sender {
        Sender {
            size,
            interval_us: 1_000_000 / u64::from(hz.max(1)),
            next_at_us: 0,
            count: 0,
            in_window: 0,
        }
    }

    /// The sequence number to send now, if one is due. One send for each pass;
    /// a pass that is late by whole intervals does not send a burst.
    fn due(&mut self, now_us: u64, window: Option<DeliveryWindow>) -> Option<u64> {
        if now_us < self.next_at_us {
            return None;
        }
        self.next_at_us += self.interval_us;
        if self.next_at_us + self.interval_us <= now_us {
            self.next_at_us = now_us;
        }
        let seq = self.count;
        self.count += 1;
        self.in_window += u64::from(window.is_some_and(|w| w.contains(now_us)));
        Some(seq)
    }
}

/// What one end has received from one other end.
#[derive(Default)]
pub(crate) struct Recv {
    pub(crate) delivered: u64,
    in_window: u64,
    stale: u64,
    newest: Option<(u64, u64, u64)>, // seq, sent_us, recv_us
    prev: Option<(u64, u64)>,        // recv_us, sent_us of the last in-order arrival
    best_echo: Option<u64>,
    /// The other end's last report of how many it has seen of ours:
    /// (our newest sequence number it had seen, the count it had seen).
    peer_view: Option<(u64, u64)>,
    pub(crate) delays: Vec<u32>,
    jitters: Vec<u32>,
    ages: Vec<u32>,
    rtts: Vec<u32>,
    clock_offset: Option<ClockOffset>,
}

/// Client time minus host time, bounded by a complete datagram echo.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct ClockOffset {
    pub lower_us: i64,
    pub upper_us: i64,
}

impl ClockOffset {
    fn from_echo(arrived_us: u64, h: &Header) -> Option<Self> {
        let remote_seen = h.sent_us.checked_sub(h.echo_hold_us)?;
        let lower_us = h.echo_sent_us as i64 - remote_seen as i64;
        let upper_us = arrived_us as i64 - h.sent_us as i64;
        (lower_us <= upper_us).then_some(Self { lower_us, upper_us })
    }

    fn width(self) -> i64 {
        self.upper_us - self.lower_us
    }

    fn allow_drift(self, span_us: u64) -> Self {
        // Allow 200 ppm combined rate error and timestamp truncation.
        let slack = span_us.div_ceil(5_000) as i64 + 2;
        Self {
            lower_us: self.lower_us - slack,
            upper_us: self.upper_us + slack,
        }
    }
}

impl Recv {
    /// Return whether the game has new state to use.
    fn on_datagram(&mut self, now_us: u64, h: &Header, shared_clock: bool) -> bool {
        self.delivered += 1;
        if h.echo_seq != NONE && self.best_echo.is_none_or(|b| h.echo_seq > b) {
            self.best_echo = Some(h.echo_seq);
            self.peer_view = Some((h.echo_seq, h.recv_count));
            let rtt = now_us
                .saturating_sub(h.echo_sent_us)
                .saturating_sub(h.echo_hold_us);
            self.rtts.push(rtt.min(u32::MAX as u64) as u32);
            if !shared_clock {
                if let Some(offset) = ClockOffset::from_echo(now_us, h) {
                    if self
                        .clock_offset
                        .is_none_or(|best| offset.width() < best.width())
                    {
                        self.clock_offset = Some(offset);
                    }
                }
            }
        }
        let in_order = self.newest.is_none_or(|(s, _, _)| h.seq > s);
        if !in_order {
            self.stale += 1;
            return false;
        }
        if shared_clock {
            self.delays
                .push(now_us.saturating_sub(h.sent_us).min(u32::MAX as u64) as u32);
        }
        if let Some((prev_recv, prev_sent)) = self.prev {
            let gap_recv = now_us as i64 - prev_recv as i64;
            let gap_sent = h.sent_us as i64 - prev_sent as i64;
            self.jitters
                .push((gap_recv - gap_sent).unsigned_abs().min(u32::MAX as u64) as u32);
        }
        self.prev = Some((now_us, h.sent_us));
        self.newest = Some((h.seq, h.sent_us, now_us));
        true
    }

    fn sample_age(&mut self, now_us: u64) {
        if let Some((_, sent, _)) = self.newest {
            self.ages
                .push(now_us.saturating_sub(sent).min(u32::MAX as u64) as u32);
        }
    }

    /// The echo fields of the next datagram to the other end.
    fn echo(&self, now_us: u64) -> (u64, u64, u64) {
        match self.newest {
            Some((seq, sent, recv)) => (seq, sent, now_us.saturating_sub(recv)),
            None => (NONE, 0, 0),
        }
    }

    fn header(&self, seq: u64, now_us: u64) -> Header {
        let (echo_seq, echo_sent_us, echo_hold_us) = self.echo(now_us);
        Header {
            seq,
            sent_us: now_us,
            echo_seq,
            echo_sent_us,
            echo_hold_us,
            recv_count: self.delivered,
        }
    }
}

// ---------------------------------------------------------------- threads

/// Every end of a run starts its loop at the same instant, and two loops with
/// the same sleep then stay in step: a datagram is sent just after the other
/// end's pass and waits nearly a whole sleep, run after run, so the one-way
/// median would be set by the start-up phase and not by the loops' average of
/// half a sleep. To keep the ends out of step, the host's sleeps are 2% short
/// and each client's are 1% to 4% long (fixed for the run, from the seed). The
/// phases then drift through each other within a fraction of a second.
pub(crate) const fn host_skew() -> f64 {
    0.98
}

pub(crate) fn client_skew(seed: u64, index: usize) -> f64 {
    let mut rng = Rng::new(seed ^ (index as u64 + 1).wrapping_mul(0xD6E8_FEB8_6659_FD93));
    1.01 + 0.03 * rng.f64()
}

#[derive(Clone, Copy)]
pub(crate) struct DeliveryWindow {
    start_us: u64,
    end_us: u64,
}

impl DeliveryWindow {
    fn contains(self, sent_us: u64) -> bool {
        (self.start_us..self.end_us).contains(&sent_us)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Timing {
    pub(crate) clock: Clock,
    /// Sends stop and age sampling stops here.
    pub(crate) send_end_us: u64,
    /// Receiving stops here.
    pub(crate) stop_us: u64,
    pub(crate) mode: LoopMode,
    pub(crate) shared_clock: bool,
    /// Sample the age of the newest state at each pass (off in a capacity
    /// run: with many peers and waiting loops it would be most of the work).
    pub(crate) sample_age: bool,
    /// Read link statistics at most this often (microseconds); 0 after
    /// every send.
    pub(crate) stats_every_us: u64,
    pub(crate) mixed: Option<MixedWindow>,
    /// For WAN delivery counts, select the same interval at both ends using
    /// the timestamp from the sender. The receiver can count a late arrival.
    pub(crate) delivery_window: Option<DeliveryWindow>,
}

pub(crate) struct ClientOut {
    pub(crate) recv: Recv,
    pub(crate) sent: u64,
    sent_in_window: u64,
    pub(crate) disconnected: bool,
    link: Option<LinkReport>,
    trace: Option<ClientTrace>,
    input_submissions: Vec<WanInputSubmission>,
}

pub(crate) fn client_loop(
    handle: ClientHandle,
    t: Timing,
    size: usize,
    hz: u32,
    skew: f64,
) -> ClientOut {
    let mut recv = Recv::default();
    let mut sender = Sender::new(size, hz);
    let mut disconnected = false;
    let mut watch = LinkWatch::default();
    let mut trace = t.mixed.map(|_| ClientTrace::default());
    let mut input_submissions = Vec::new();
    let mut delayed_receipts = VecDeque::new();
    let waiter = handle.waiter();
    loop {
        let now = t.clock.now_us();
        if now >= t.stop_us {
            break;
        }
        while let Some((ev, read)) = handle.poll_with_receive_time() {
            match ev {
                ClientEvent::Lossy(b) => {
                    if let Some(h) = Header::decode(&b) {
                        let arrived = t.clock.now_us();
                        let fresh = recv.on_datagram(arrived, &h, t.shared_clock);
                        if fresh && t.delivery_window.is_some_and(|w| w.contains(h.sent_us)) {
                            recv.in_window += 1;
                        }
                        if let (true, Some(trace)) = (fresh, trace.as_mut()) {
                            trace.fresh(h.seq, h.sent_us, arrived, t.clock.read_us(read));
                        }
                    }
                }
                ClientEvent::Reliable(bytes) => {
                    if let (Some(window), Some(trace)) = (t.mixed, trace.as_mut()) {
                        let valid = trace.reliable(&bytes, window.chunks, t.clock.now_us());
                        if window.bulk_rate.is_some() && valid {
                            let receipt = bytes.slice(..4);
                            if window.slow_receipts {
                                delayed_receipts.push_back((t.clock.now_us() + 250_000, receipt));
                            } else {
                                handle.send_reliable(receipt);
                            }
                        }
                    }
                }
                ClientEvent::Disconnected { .. } | ClientEvent::Failed { .. } => {
                    disconnected = true;
                }
                _ => {}
            }
        }
        let now = t.clock.now_us();
        while delayed_receipts.front().is_some_and(|(due, _)| now >= *due) {
            handle.send_reliable(delayed_receipts.pop_front().unwrap().1);
        }
        if now <= t.send_end_us {
            if t.sample_age {
                recv.sample_age(now);
            }
            let due_us = sender.next_at_us;
            if let Some(seq) = sender.due(now, t.delivery_window) {
                let bytes = recv.header(seq, now).encode(sender.size);
                let submit = t.delivery_window.map(|_| t.clock.now_us());
                handle.send_lossy(bytes);
                if let Some(client_submit_us) = submit {
                    input_submissions.push(WanInputSubmission {
                        sequence: seq,
                        client_due_us: due_us,
                        client_tick_us: now,
                        client_submit_us,
                    });
                }
                if watch.due(now, t.stats_every_us) {
                    watch.sample_gameplay(
                        handle.link_stats(),
                        t.delivery_window.is_some(),
                        sender.count,
                        recv.delivered,
                    );
                }
            }
        }
        t.mode.pause(skew, &waiter, disconnected);
    }
    let link = watch.finish(handle.link_stats());
    handle.shutdown();
    ClientOut {
        recv,
        sent: sender.count,
        sent_in_window: sender.in_window,
        input_submissions,
        disconnected,
        link,
        trace,
    }
}

/// Fresh inputs as seen by the host, including silence at either edge of
/// its measurement window. The sender timestamps used for delivery counts
/// belong to another clock and must not define the gaps.
#[derive(Default, Debug, Serialize)]
pub struct InputContinuity {
    pub longest_gap_us: u64,
    pub gaps_over_100ms: u64,
    pub trailing_gap_us: u64,
    #[serde(skip)]
    last_arrival_us: Option<u64>,
}

impl InputContinuity {
    fn observe(&mut self, window: DeliveryWindow, now: u64) {
        if window.contains(now) {
            self.record_gap(window, now);
            self.last_arrival_us = Some(now);
        }
    }

    fn record_gap(&mut self, window: DeliveryWindow, now: u64) {
        let gap = now - self.last_arrival_us.unwrap_or(window.start_us);
        self.longest_gap_us = self.longest_gap_us.max(gap);
        self.gaps_over_100ms += u64::from(gap > 100_000);
    }

    fn finish(mut self, window: DeliveryWindow) -> Self {
        self.record_gap(window, window.end_us);
        self.trailing_gap_us = window.end_us - self.last_arrival_us.unwrap_or(window.start_us);
        self
    }
}

pub(crate) struct PeerOut {
    input_continuity: InputContinuity,
    pub(crate) recv: Recv,
    pub(crate) sent: u64,
    sent_in_window: u64,
    gone: bool,
    left_during_window: bool,
    watch: LinkWatch,
    link: Option<LinkReport>,
    snapshot_submissions: Vec<WanSnapshotSubmission>,
    input_arrivals: Vec<WanInputArrival>,
}

pub(crate) struct HostOut {
    pub(crate) peers: HashMap<PeerId, PeerOut>,
    transfer: TransferSend,
}

/// [`host_passes`], then shut the host down.
fn host_loop(
    host: HostHandle,
    initial: Vec<PeerId>,
    t: Timing,
    size: usize,
    hz: u32,
    skew: f64,
) -> HostOut {
    let out = host_passes(&host, initial, t, size, hz, skew);
    host.shutdown();
    out
}

/// The host's loop until `t.stop_us`: poll, send to every peer what is due,
/// pause. Leaves the host running.
pub(crate) fn host_passes(
    host: &HostHandle,
    initial: Vec<PeerId>,
    t: Timing,
    size: usize,
    hz: u32,
    skew: f64,
) -> HostOut {
    let target_count = t.mixed.map_or(0, |window| window.target_count);
    let targets: Vec<_> = initial.iter().take(target_count).copied().collect();
    let mut peers: HashMap<PeerId, (PeerOut, Sender)> = initial
        .into_iter()
        .map(|p| (p, new_peer(size, hz)))
        .collect();
    let waiter = host.waiter();
    let mut transfer = TransferSend::default();
    let mut bulk = t.mixed.and_then(|window| {
        window
            .bulk_rate
            .map(|rate| BulkTransfer::new(host, window, rate))
    });
    let mut bulk_started = false;
    loop {
        let now = t.clock.now_us();
        if now >= t.stop_us {
            break;
        }
        while let Some((ev, read)) = host.poll_with_receive_time() {
            match ev {
                HostEvent::PeerJoined { peer, .. } => {
                    peers.entry(peer).or_insert_with(|| new_peer(size, hz));
                }
                HostEvent::PeerLeft { peer, .. } => {
                    if let Some((p, _)) = peers.get_mut(&peer) {
                        p.gone = true;
                        p.left_during_window |= t.delivery_window.is_some_and(|w| now < w.end_us);
                    }
                    if let Some(bulk) = &mut bulk {
                        bulk.peer_left(peer);
                    }
                }
                HostEvent::Reliable { peer, bytes } => {
                    if let Some(bulk) = &mut bulk {
                        bulk.receipt(peer, &bytes);
                    }
                }
                HostEvent::Lossy { peer, bytes } => {
                    if let (Some((p, _)), Some(h)) = (peers.get_mut(&peer), Header::decode(&bytes))
                    {
                        let arrival = t.clock.now_us();
                        if p.recv.on_datagram(arrival, &h, t.shared_clock) {
                            if let Some(window) = t.delivery_window {
                                p.input_continuity.observe(window, arrival);
                                p.input_arrivals.push(WanInputArrival {
                                    sequence: h.seq,
                                    client_tick_us: h.sent_us,
                                    host_read_us: t.clock.read_us(read),
                                    host_poll_us: arrival,
                                });
                                p.recv.in_window += u64::from(window.contains(h.sent_us));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        let now = t.clock.now_us();
        if now <= t.send_end_us {
            if let Some(window) = t.mixed.filter(|window| window.bulk_rate.is_none()) {
                if let Some(sequences) = transfer.due(window, now) {
                    MixedWindow::submit(host, &targets, sequences);
                }
            }
            for (id, (p, sender)) in peers.iter_mut() {
                if p.gone {
                    continue;
                }
                if t.sample_age {
                    p.recv.sample_age(now);
                }
                let due_us = sender.next_at_us;
                if let Some(seq) = sender.due(now, t.delivery_window) {
                    let bytes = p.recv.header(seq, now).encode(sender.size);
                    let host_submit_us = t.delivery_window.map(|_| t.clock.now_us());
                    host.send_lossy(*id, bytes);
                    if let Some(host_submit_us) = host_submit_us {
                        p.snapshot_submissions.push(WanSnapshotSubmission {
                            sequence: seq,
                            host_due_us: due_us,
                            host_tick_us: now,
                            host_submit_us,
                        });
                    }
                    if p.watch.due(now, t.stats_every_us) {
                        p.watch.sample_gameplay(
                            host.link_stats(*id),
                            t.delivery_window.is_some(),
                            sender.count,
                            p.recv.delivered,
                        );
                    }
                }
            }
            if let (Some(window), Some(bulk)) = (t.mixed, &mut bulk) {
                if !bulk_started && now >= window.start_us {
                    bulk.start(&targets, window.chunks);
                    bulk_started = true;
                }
                let handoff = Instant::now();
                bulk.poll(
                    handoff,
                    handoff.duration_since(t.clock.0).as_micros() as u64,
                    &mut transfer,
                );
            }
        }
        t.mode.pause(skew, &waiter, host.is_closed());
    }
    let peers: HashMap<PeerId, PeerOut> = peers
        .into_iter()
        .map(|(id, (mut p, s))| {
            p.sent = s.count;
            p.sent_in_window = s.in_window;
            p.link = std::mem::take(&mut p.watch).finish(host.link_stats(id));
            (id, p)
        })
        .collect();
    HostOut { peers, transfer }
}

fn new_peer(size: usize, hz: u32) -> (PeerOut, Sender) {
    (
        PeerOut {
            input_continuity: InputContinuity::default(),
            recv: Recv::default(),
            sent: 0,
            sent_in_window: 0,
            gone: false,
            left_during_window: false,
            watch: LinkWatch::default(),
            link: None,
            snapshot_submissions: Vec::new(),
            input_arrivals: Vec::new(),
        },
        Sender::new(size, hz),
    )
}

// ---------------------------------------------------------------- setup

/// A directory under the system temporary directory, removed on drop. Its
/// path is never printed.
pub(crate) struct TempDir(PathBuf);

impl TempDir {
    pub(crate) fn new() -> std::io::Result<TempDir> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "fray-netlab-{}-{n}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.subsec_nanos())
        ));
        std::fs::create_dir_all(&dir)?;
        Ok(TempDir(dir))
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The temporary data directories of one run, kept until it ends.
struct Dirs(Vec<TempDir>);

impl Dirs {
    /// A config with a data directory of its own.
    fn config(&mut self, host: bool, queue: Option<usize>) -> Result<NetConfig, String> {
        let dir = TempDir::new().map_err(|e| e.to_string())?;
        let c = net_config(&dir, host, queue);
        self.0.push(dir);
        Ok(c)
    }
}

/// A probe end's config. A host is dedicated (no seat of its own) and may
/// open rooms of up to 255 seats (`NetConfig::max_room_players`); the room
/// itself asks for its own size ([`room_info`]).
pub(crate) fn net_config(dir: &TempDir, host: bool, queue: Option<usize>) -> NetConfig {
    let mut c = NetConfig::new(dir.path(), APP_TAG).lan_only();
    c.lan_beacon = false;
    if let Some(bytes) = queue {
        c.lossy_send_queue_bytes = bytes;
    }
    if host {
        c.host_has_player = false;
        c.max_room_players = MAX_ROOM;
    }
    c
}

/// The largest room the probe opens: the most `NetConfig::max_room_players`
/// allows.
pub const MAX_ROOM: u8 = u8::MAX;

/// A room of `clients` seats (the host is dedicated), 2 to [`MAX_ROOM`].
pub(crate) fn room_info(clients: usize) -> RoomInfo {
    RoomInfo {
        name: "netlab".into(),
        max_players: clients.clamp(2, usize::from(MAX_ROOM)) as u8,
    }
}

fn loopback(addr: SocketAddr, family: UdpAddressFamily) -> Result<SocketAddr, String> {
    let ip = match family {
        UdpAddressFamily::Ipv4 => Ipv4Addr::LOCALHOST.into(),
        UdpAddressFamily::Ipv6 if addr.is_ipv6() => Ipv6Addr::LOCALHOST.into(),
        UdpAddressFamily::Ipv6 => return Err("IPv6 requested but the host bound IPv4 only".into()),
    };
    Ok(SocketAddr::new(ip, addr.port()))
}

/// Poll a host until it is ready, keeping the peers it seats meanwhile.
pub(crate) fn wait_ready(host: &HostHandle, peers: &mut Vec<PeerId>) -> Result<(), String> {
    let end = Instant::now() + SETUP_TIMEOUT;
    while Instant::now() < end {
        while let Some(ev) = host.poll() {
            match ev {
                HostEvent::Ready { .. } => return Ok(()),
                HostEvent::Failed { reason } => return Err(format!("host failed: {reason}")),
                HostEvent::PeerJoined { peer, .. } => peers.push(peer),
                _ => {}
            }
        }
        thread::sleep(Duration::from_millis(2));
    }
    Err("host not ready in time".into())
}

/// Run the probe: set up, measure for `seconds`, drain, and report.
pub fn run(cfg: &ProbeConfig) -> Result<Report, String> {
    run_probe(cfg, None)
}

/// Start ordered reliable transfers to the configured first clients a quarter
/// of the way through one room's run. Zero chunks gives a matching control.
pub fn run_mixed(cfg: &ProbeConfig, chunks: usize) -> Result<Report, String> {
    run_mixed_probe(cfg, chunks, None, None, false)
}

/// Run the same transfers, submitting at most one 1 KiB chunk per recipient
/// per eligible host pass. The rate caps each recipient's payload submission.
pub fn run_paced(
    cfg: &ProbeConfig,
    chunks: usize,
    kib_per_second: NonZeroU64,
) -> Result<Report, String> {
    let interval_us = 1_000_000_u64.div_ceil(kib_per_second.get());
    run_mixed_probe(cfg, chunks, Some(interval_us), None, false)
}

/// Run the transfers with the library's room-wide bulk budget and real receipts.
pub fn run_budgeted(cfg: &ProbeConfig, chunks: usize, rate: NonZeroU64) -> Result<Report, String> {
    run_mixed_probe(cfg, chunks, None, Some(rate), false)
}

/// Use the same room budget and receipts with feedback from all the gameplay links.
pub fn run_adaptive(cfg: &ProbeConfig, chunks: usize, rate: NonZeroU64) -> Result<Report, String> {
    run_mixed_probe(cfg, chunks, None, Some(rate), true)
}

fn run_mixed_probe(
    cfg: &ProbeConfig,
    chunks: usize,
    pace_interval_us: Option<u64>,
    bulk_rate: Option<NonZeroU64>,
    adaptive_bulk: bool,
) -> Result<Report, String> {
    if cfg.rooms != 1 || cfg.clients_per_room < 2 {
        return Err("mixed traffic needs one room with at least two clients".into());
    }
    if cfg.transfer_clients.get() > cfg.clients_per_room {
        return Err("more transfer recipients than clients in the room".into());
    }
    if !cfg.seconds.is_finite() || cfg.seconds < 1.0 {
        return Err("mixed traffic needs at least one second of finite run time".into());
    }
    // Keep the burst within both default reliable queue bounds.
    if chunks > 1024 {
        return Err("at most 1024 reliable chunks fit the default queue bounds".into());
    }
    run_probe(
        cfg,
        Some(MixedWindow {
            target_count: cfg.transfer_clients.get(),
            start_us: 0,
            chunks,
            pace_interval_us,
            bulk_rate,
            adaptive_bulk,
            slow_receipts: false,
        }),
    )
}

fn wait_setup(
    hosts: &[HostHandle],
    host_peers: &mut [Vec<PeerId>],
    clients: &[ClientHandle],
    connected: &mut [bool],
    clients_per_room: usize,
) -> Result<(), String> {
    let end = Instant::now() + SETUP_TIMEOUT;
    loop {
        for (i, c) in clients.iter().enumerate() {
            while let Some(ev) = c.poll() {
                match ev {
                    ClientEvent::Connected { .. } => connected[i] = true,
                    ClientEvent::Failed { stage, reason } => {
                        return Err(format!("client {i} failed at {stage:?}: {reason}"));
                    }
                    ClientEvent::Disconnected { reason } => {
                        return Err(format!("client {i} disconnected during setup: {reason:?}"));
                    }
                    _ => {}
                }
            }
        }
        for (h, p) in hosts.iter().zip(host_peers.iter_mut()) {
            while let Some(ev) = h.poll() {
                if let HostEvent::PeerJoined { peer, .. } = ev {
                    p.push(peer);
                }
            }
        }
        let seated = host_peers.iter().all(|p| p.len() >= clients_per_room);
        if seated && connected.iter().all(|c| *c) {
            return Ok(());
        }
        if Instant::now() >= end {
            return Err(format!(
                "setup timed out: {} of {} clients connected",
                connected.iter().filter(|c| **c).count(),
                clients.len(),
            ));
        }
        thread::sleep(Duration::from_millis(2));
    }
}

fn run_probe(cfg: &ProbeConfig, mixed_transfer: Option<MixedWindow>) -> Result<Report, String> {
    if cfg.rooms == 0 || cfg.clients_per_room == 0 {
        return Err("need at least one room and one client".into());
    }
    if cfg.clients_per_room > usize::from(MAX_ROOM) {
        return Err(format!("a room holds at most {MAX_ROOM} clients"));
    }
    let io = |e: std::io::Error| e.to_string();
    let mut dirs = Dirs(Vec::new());

    // Rooms.
    let use_listener = cfg.use_listener || cfg.rooms > 1;
    let mut host_peers: Vec<Vec<PeerId>> = vec![Vec::new(); cfg.rooms];
    let mut hosts: Vec<HostHandle> = Vec::new();
    let mut listener: Option<Listener> = None;
    let target: SocketAddr;
    if use_listener {
        let base = dirs.config(true, cfg.lossy_send_queue_bytes)?;
        let l = Listener::bind(ListenerConfig::from_net(&base))?;
        target = loopback(
            l.local_addr().ok_or("listener has no address")?,
            cfg.address_family,
        )?;
        for _ in 0..cfg.rooms {
            let c = dirs.config(true, cfg.lossy_send_queue_bytes)?;
            hosts.push(l.host(&c, &Identity::ephemeral(), room_info(cfg.clients_per_room)));
        }
        listener = Some(l);
        for (h, p) in hosts.iter().zip(host_peers.iter_mut()) {
            wait_ready(h, p)?;
        }
    } else {
        let c = dirs.config(true, cfg.lossy_send_queue_bytes)?;
        let h = fray_net::host(&c, &Identity::ephemeral(), room_info(cfg.clients_per_room));
        wait_ready(&h, &mut host_peers[0])?;
        target = loopback(
            h.local_addr().ok_or("host has no address")?,
            cfg.address_family,
        )?;
        hosts.push(h);
    }

    // The shaper, and the clients through it.
    let shaper = Shaper::spawn_with_host_uplink(target, cfg.profile, cfg.seed, cfg.host_uplink)
        .map_err(io)?;
    let target_count = mixed_transfer.map_or(0, |window| window.target_count);
    let mut clients = Vec::new();
    let mut connected = Vec::new();
    for host in &hosts {
        let token = host.lan_token();
        for _ in 0..cfg.clients_per_room {
            let c = dirs.config(false, cfg.lossy_send_queue_bytes)?;
            clients.push(fray_net::join_addr(
                &c,
                &Identity::ephemeral(),
                shaper.front_addr(),
                &token,
            ));
            connected.push(false);
            // Seat the transfer recipients in client-index order. Their
            // shaper flow seeds stay paired across scenarios.
            if clients.len() <= target_count {
                wait_setup(
                    &hosts,
                    &mut host_peers,
                    &clients,
                    &mut connected,
                    clients.len(),
                )?;
            }
        }
    }
    let total = clients.len();
    wait_setup(
        &hosts,
        &mut host_peers,
        &clients,
        &mut connected,
        cfg.clients_per_room,
    )?;

    // The measured window.
    let drain_ms = cfg.drain_ms.unwrap_or_else(|| {
        let hold = cfg
            .profile
            .max_hold_ms()
            .saturating_add(cfg.host_uplink.map_or(0, HostUplink::max_hold_ms));
        300_u64.saturating_add(hold.saturating_mul(2))
    });
    let send_end_us = (cfg.seconds * 1e6) as u64;
    let stop_us = drain_ms
        .checked_mul(1000)
        .and_then(|drain_us| send_end_us.checked_add(drain_us))
        .ok_or("send and drain times are too long")?;
    let timing = Timing {
        clock: Clock(Instant::now()),
        send_end_us,
        stop_us,
        mode: cfg.loop_mode,
        shared_clock: true,
        sample_age: true,
        stats_every_us: cfg.link_stats_every_ms * 1000,
        delivery_window: None,
        mixed: mixed_transfer.map(|window| MixedWindow {
            start_us: send_end_us / 4,
            ..window
        }),
    };
    let before = shaper.stats();
    let host_threads: Vec<_> = hosts
        .into_iter()
        .zip(host_peers)
        .map(|(h, peers)| {
            let (size, hz) = (cfg.down_bytes, cfg.down_hz);
            thread::spawn(move || host_loop(h, peers, timing, size, hz, host_skew()))
        })
        .collect();
    let client_threads: Vec<_> = clients
        .into_iter()
        .enumerate()
        .map(|(i, c)| {
            let (size, hz) = (cfg.up_bytes, cfg.up_hz);
            let skew = client_skew(cfg.seed, i);
            let mut client_timing = timing;
            if let Some(window) = &mut client_timing.mixed {
                window.slow_receipts = i == 0 && cfg.mixed_uplink_step.is_some();
            }
            thread::spawn(move || client_loop(c, client_timing, size, hz, skew))
        })
        .collect();
    let blackout = if let (Some(rate), Some(window)) = (cfg.mixed_uplink_step, timing.mixed) {
        let start = timing.clock.0 + Duration::from_micros(window.start_us);
        thread::sleep(start.saturating_duration_since(Instant::now()));
        shaper.set_host_uplink_rate(rate);
        let offline = start + Duration::from_secs(1);
        thread::sleep(offline.saturating_duration_since(Instant::now()));
        shaper.set_downstream_offline(true);
        let offline_us = timing.clock.now_us();
        let drops_before = shaper.stats().down;
        thread::sleep(Duration::from_millis(150));
        let dropped = shaper.stats().down.since(&drops_before).dropped_loss;
        shaper.set_downstream_offline(false);
        Some((offline_us..timing.clock.now_us(), dropped))
    } else {
        None
    };
    let host_outs: Vec<HostOut> = host_threads
        .into_iter()
        .map(|t| t.join().map_err(|_| "a host thread panicked".to_string()))
        .collect::<Result<_, _>>()?;
    let client_outs: Vec<ClientOut> = client_threads
        .into_iter()
        .map(|t| t.join().map_err(|_| "a client thread panicked".to_string()))
        .collect::<Result<_, _>>()?;
    let after = shaper.stats();
    if let Some(l) = listener {
        l.shutdown();
    }
    drop(shaper);

    // Down: host sent, clients received. Up: the other way.
    let mut down_sent = 0;
    let mut up_sent = 0;
    let mut down = Collected::default();
    let mut up = Collected::default();
    let mut rtts = Vec::new();
    let mut host_links = Vec::new();
    let mut client_links = Vec::new();
    let transfer = host_outs[0].transfer;
    for h in host_outs {
        for (_, mut p) in h.peers {
            down_sent += p.sent;
            up.take(&mut p.recv);
            host_links.extend(p.link);
        }
    }
    let mut disconnected = 0;
    let mut traces = Vec::new();
    for mut c in client_outs {
        up_sent += c.sent;
        disconnected += usize::from(c.disconnected);
        rtts.append(&mut c.recv.rtts);
        down.take(&mut c.recv);
        client_links.extend(c.link);
        traces.extend(c.trace);
    }
    let mixed = timing
        .mixed
        .map(|window| window.report(send_end_us, transfer, traces, blackout));
    Ok(Report {
        label: cfg.label.clone(),
        rooms: cfg.rooms,
        clients: total,
        seconds: cfg.seconds,
        loop_mode: cfg.loop_mode.name(),
        loop_ms: cfg.loop_mode.millis(),
        down_bytes: cfg.down_bytes,
        down_hz: cfg.down_hz,
        up_bytes: cfg.up_bytes,
        up_hz: cfg.up_hz,
        down: down.report(down_sent),
        up: up.report(up_sent),
        rtt_us: Quant::of(&mut rtts),
        shaper: after.since(&before),
        host_uplink: cfg.host_uplink,
        disconnected,
        lossy_send_queue_bytes: cfg.lossy_send_queue_bytes,
        host_links,
        client_links,
        mixed,
    })
}

/// Samples from many receivers, pooled.
#[derive(Default)]
pub(crate) struct Collected {
    delivered: u64,
    min_peer_delivered: Option<u64>,
    stale: u64,
    delays: Vec<u32>,
    jitters: Vec<u32>,
    ages: Vec<u32>,
}

impl Collected {
    pub(crate) fn take(&mut self, r: &mut Recv) {
        self.delivered += r.delivered;
        self.min_peer_delivered = Some(
            self.min_peer_delivered
                .map_or(r.delivered, |min| min.min(r.delivered)),
        );
        self.stale += r.stale;
        self.delays.append(&mut r.delays);
        self.jitters.append(&mut r.jitters);
        self.ages.append(&mut r.ages);
    }

    pub(crate) fn report(mut self, sent: u64) -> DirReport {
        DirReport {
            sent,
            delivered: self.delivered,
            delivered_share: if sent == 0 {
                0.0
            } else {
                self.delivered as f64 / sent as f64
            },
            min_peer_delivered: self.min_peer_delivered,
            delay_us: Quant::of(&mut self.delays),
            jitter_us: Quant::of(&mut self.jitters),
            age_us: Quant::of(&mut self.ages),
            stale: self.stale,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ClockOffset, Collected, DeliveryWindow, Header, InputContinuity, Recv};

    #[test]
    fn input_continuity_includes_both_edges_and_ignores_warmup_and_drain() {
        let window = DeliveryWindow {
            start_us: 1_000_000,
            end_us: 1_600_000,
        };
        let mut inputs = InputContinuity::default();
        for arrival in [
            999_999, 1_150_000, 1_250_000, 1_475_000, 1_600_000, 1_700_000,
        ] {
            inputs.observe(window, arrival);
        }
        let result = inputs.finish(window);
        assert_eq!(result.gaps_over_100ms, 3);
        assert_eq!(result.longest_gap_us, 225_000);
        assert_eq!(result.trailing_gap_us, 125_000);
        let silent = InputContinuity::default().finish(window);
        assert_eq!(silent.gaps_over_100ms, 1);
        assert_eq!(silent.longest_gap_us, 600_000);
        assert_eq!(silent.trailing_gap_us, silent.longest_gap_us);
    }

    #[test]
    fn pooled_delivery_includes_a_peer_that_received_nothing() {
        let mut collected = Collected::default();
        for delivered in [24, 0, 30] {
            collected.take(&mut Recv {
                delivered,
                ..Recv::default()
            });
        }
        let report = collected.report(90);
        assert_eq!(report.delivered, 54);
        assert_eq!(report.min_peer_delivered, Some(0));
        assert_eq!(Collected::default().report(0).min_peer_delivered, None);
    }

    #[test]
    fn asymmetric_paths_bound_clock_offset_without_assuming_half_rtt() {
        // The client clock leads by 1000 us. The outbound leg took 30 us,
        // the host held the reply for 10 us, and the return leg took 5 us.
        let reply = Header {
            seq: 1,
            sent_us: 240,
            echo_seq: 1,
            echo_sent_us: 1200,
            echo_hold_us: 10,
            recv_count: 1,
        };
        let offset = ClockOffset::from_echo(1245, &reply).unwrap();
        assert_eq!((offset.lower_us, offset.upper_us), (970, 1005));
        assert_eq!(offset.width(), 35);
        let widened = offset.allow_drift(1_000_000);
        assert_eq!((widened.lower_us, widened.upper_us), (768, 1207));
        assert_eq!(ClockOffset::from_echo(1200, &reply), None);
    }
}

// ---------------------------------------------------------------- remote

/// The host half of a remote run.
#[derive(Clone, Debug)]
pub struct RemoteHostConfig {
    /// UDP port to bind; 0 picks one.
    pub port: u16,
    pub down_bytes: usize,
    pub down_hz: u32,
    pub loop_mode: LoopMode,
    /// Stop after this long; `None` runs until killed.
    pub seconds: Option<f64>,
    /// The host's `NetConfig::lossy_send_queue_bytes`; `None` leaves the default.
    pub lossy_send_queue_bytes: Option<usize>,
}

/// Where to reach a remote host.
#[derive(Clone, Debug)]
pub struct Dial {
    pub addr: SocketAddr,
    pub token: String,
}

/// What a remote host learned of one peer (no shared clock).
#[derive(Clone, Debug, Serialize)]
pub struct RemotePeerReport {
    pub sent: u64,
    pub delivered: u64,
    pub jitter_us: Quant,
    pub stale: u64,
    /// Fray's link statistics for this peer's link, at the end.
    pub link: Option<LinkReport>,
}

/// What a remote host prints when it stops.
#[derive(Clone, Debug, Serialize)]
pub struct RemoteHostReport {
    pub peers: Vec<RemotePeerReport>,
}

/// Start a host for a remote probe: print where to reach it through `say`,
/// then send to every peer that joins, until `seconds` have passed.
pub fn remote_host(
    cfg: &RemoteHostConfig,
    say: impl FnOnce(u16, &str),
) -> Result<RemoteHostReport, String> {
    let dir = TempDir::new().map_err(|e| e.to_string())?;
    let mut c = net_config(&dir, true, cfg.lossy_send_queue_bytes);
    c.quic_port = cfg.port;
    let host = fray_net::host(&c, &Identity::ephemeral(), room_info(8));
    let mut peers = Vec::new();
    wait_ready(&host, &mut peers)?;
    let port = host.local_addr().ok_or("host has no address")?.port();
    say(port, &host.lan_token());
    let stop_us = cfg.seconds.map_or(u64::MAX / 2, |s| (s * 1e6) as u64);
    let timing = Timing {
        clock: Clock(Instant::now()),
        send_end_us: stop_us,
        stop_us,
        mode: cfg.loop_mode,
        shared_clock: false,
        sample_age: true,
        stats_every_us: 0,
        mixed: None,
        delivery_window: None,
    };
    let out = host_loop(host, peers, timing, cfg.down_bytes, cfg.down_hz, 1.0);
    Ok(RemoteHostReport {
        peers: out
            .peers
            .into_values()
            .map(|mut p| RemotePeerReport {
                sent: p.sent,
                delivered: p.recv.delivered,
                jitter_us: Quant::of(&mut p.recv.jitters),
                stale: p.recv.stale,
                link: p.link,
            })
            .collect(),
    })
}

/// The probe half of a remote run.
#[derive(Clone, Debug)]
pub struct RemoteProbeConfig {
    pub up_bytes: usize,
    pub up_hz: u32,
    pub loop_mode: LoopMode,
    pub seconds: f64,
    /// This end's `NetConfig::lossy_send_queue_bytes`; `None` leaves the default.
    pub lossy_send_queue_bytes: Option<usize>,
}

/// What a remote probe prints.
#[derive(Clone, Debug, Serialize)]
pub struct RemoteReport {
    pub seconds: f64,
    /// Round trip by echo, microseconds.
    pub rtt_us: Quant,
    /// Delay variation of the host's datagrams at this end.
    pub jitter_us: Quant,
    /// Datagrams this end got of those the host sent, by sequence number.
    pub down_delivered_share: f64,
    /// Datagrams the host got of ours, as it last reported.
    pub up_delivered_share: Option<f64>,
    pub down_delivered: u64,
    pub stale: u64,
    /// Fray's link statistics for this end's link, at the end.
    pub link: Option<LinkReport>,
}

/// Join a remote host and measure the path for `cfg.seconds`.
pub fn remote_probe(dial: &Dial, cfg: &RemoteProbeConfig) -> Result<RemoteReport, String> {
    let dir = TempDir::new().map_err(|e| e.to_string())?;
    let c = net_config(&dir, false, cfg.lossy_send_queue_bytes);
    let client = fray_net::join_addr(&c, &Identity::ephemeral(), dial.addr, &dial.token);
    wait_client(&client, false)?;
    let send_end_us = (cfg.seconds * 1e6) as u64;
    let timing = Timing {
        clock: Clock(Instant::now()),
        send_end_us,
        stop_us: send_end_us + 500_000,
        mode: cfg.loop_mode,
        shared_clock: false,
        sample_age: true,
        stats_every_us: 0,
        mixed: None,
        delivery_window: None,
    };
    let mut out = client_loop(client, timing, cfg.up_bytes, cfg.up_hz, 1.0);
    let newest = out.recv.newest.map(|(s, _, _)| s + 1).unwrap_or(0);
    Ok(RemoteReport {
        seconds: cfg.seconds,
        rtt_us: Quant::of(&mut out.recv.rtts),
        jitter_us: Quant::of(&mut out.recv.jitters),
        down_delivered_share: if newest == 0 {
            0.0
        } else {
            out.recv.delivered as f64 / newest as f64
        },
        up_delivered_share: out
            .recv
            .peer_view
            .map(|(seen_seq, count)| count as f64 / (seen_seq + 1) as f64),
        down_delivered: out.recv.delivered,
        stale: out.recv.stale,
        link: out.link,
    })
}

fn wait_client(client: &ClientHandle, first_state: bool) -> Result<PathKind, String> {
    let end = Instant::now() + SETUP_TIMEOUT;
    let waiter = client.waiter();
    let mut path = None;
    while Instant::now() < end {
        while let Some(ev) = client.poll() {
            match ev {
                ClientEvent::Connected { path: joined, .. } => {
                    log::debug!(target: "fray_join", "stage=admitted path={joined:?}");
                    if !first_state {
                        return Ok(joined);
                    }
                    path = Some(joined);
                }
                ClientEvent::Lossy(bytes) if first_state && Header::decode(&bytes).is_some() => {
                    log::debug!(target: "fray_join", "stage=first_snapshot");
                    return path.ok_or_else(|| "snapshot arrived before admission".into());
                }
                ClientEvent::Failed { stage, reason } => {
                    log::debug!(target: "fray_join", "stage=join_failed at={stage:?}");
                    return Err(format!("join failed at {stage:?}: {reason}"));
                }
                ClientEvent::Disconnected { reason } => {
                    log::debug!(target: "fray_join", "stage=disconnected");
                    return Err(format!("disconnected: {reason:?}"));
                }
                _ => {}
            }
        }
        waiter.wait(Duration::from_millis(10));
    }
    log::debug!(target: "fray_join", "stage=setup_timeout waiting_for_snapshot={first_state}");
    Err(if first_state {
        "first state timed out"
    } else {
        "join timed out"
    }
    .into())
}

// ---------------------------------------------------------------- WAN mixed traffic

const WAN_WARMUP_US: u64 = 1_000_000;
const WAN_TRANSFER_AT_US: u64 = 2_000_000;
const WAN_CHUNKS: usize = 128;
const WAN_QUEUE_BYTES: usize = 3072;
const WAN_HZ: u32 = 60;
const WAN_DOWN_BYTES: usize = 1000;
const WAN_UP_BYTES: usize = 100;

#[derive(Clone, Debug)]
pub struct WanHostConfig {
    pub port: u16,
    pub clients: usize,
    pub transfer_clients: usize,
    pub pace_kib: Option<NonZeroU64>,
    pub bulk_rate: Option<NonZeroU64>,
    pub adaptive_bulk: bool,
    pub seconds: f64,
    pub clock_group: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct WanHostReport {
    pub adaptive_bulk: bool,
    pub bulk_min_bytes_per_second: Option<NonZeroU64>,
    pub bulk_last_bytes_per_second: Option<NonZeroU64>,
    pub bulk_rate_changes: usize,
    pub clients: usize,
    pub seconds: f64,
    pub snapshots_sent: Vec<u64>,
    pub transfer_clients: usize,
    pub chunks_submitted_per_recipient: Option<usize>,
    pub transfer_start_host_us: Option<u64>,
    pub pace_interval_us: Option<u64>,
    pub bulk_bytes_per_second: Option<NonZeroU64>,
    pub reliable_chunks_submitted: usize,
    pub reliable_min_submission_gap_us: Option<u64>,
    pub offered_updates_per_seat: u64,
    pub joined_seats: usize,
    pub seats: Vec<WanHostSeat>,
    pub clock_anchor: Option<WanClockAnchor>,
}

#[derive(Debug, Serialize)]
pub struct WanHostSeat {
    pub client_id: String,
    pub transfer_recipient: bool,
    pub left_during_window: bool,
    pub snapshots_sent: u64,
    pub inputs_received: u64,
    pub input_continuity: InputContinuity,
    pub link: Option<LinkReport>,
    pub snapshot_submissions: Vec<WanSnapshotSubmission>,
    pub input_arrivals: Vec<WanInputArrival>,
}

/// Input deadline, loop time carried on the wire and handoff to Fray, all
/// on the client clock. Late loops can skip deadlines without a send burst.
#[derive(Debug, Serialize)]
pub struct WanInputSubmission {
    pub sequence: u64,
    pub client_due_us: u64,
    pub client_tick_us: u64,
    pub client_submit_us: u64,
}

/// Only inputs that advanced the newest sequence at the host. The host's
/// read and poll share a clock. Comparing to client time needs offset bounds.
#[derive(Debug, Serialize)]
pub struct WanInputArrival {
    pub sequence: u64,
    pub client_tick_us: u64,
    pub host_read_us: Option<u64>,
    pub host_poll_us: u64,
}

#[derive(Debug, Serialize)]
pub struct WanSnapshotSubmission {
    pub sequence: u64,
    /// Deadline before the host loop checked for a due snapshot.
    pub host_due_us: u64,
    /// Host loop time carried in the snapshot.
    pub host_tick_us: u64,
    /// Host time just before submitting the snapshot to Fray.
    pub host_submit_us: u64,
}

/// The range on the machine's monotonic clock that corresponds to this
/// process's elapsed time zero. Processes on a given boot share this clock.
#[derive(Debug, Serialize)]
pub struct WanClockAnchor {
    pub group: String,
    pub lower_us: i64,
    pub upper_us: i64,
}

fn wan_clock(group: Option<&str>) -> Result<(Clock, Option<WanClockAnchor>), String> {
    let clock = Clock(Instant::now());
    let Some(group) = group else {
        return Ok((clock, None));
    };
    if group.trim().is_empty() {
        return Err("--clock-group needs a nonempty device label".into());
    }
    let before = clock.now_us() as i64;
    let monotonic = system_monotonic_us()?;
    let after = clock.now_us() as i64;
    Ok((
        clock,
        Some(WanClockAnchor {
            group: group.into(),
            lower_us: monotonic - after - 1,
            upper_us: monotonic - before + 1,
        }),
    ))
}

#[cfg(any(target_os = "android", target_os = "linux", target_os = "macos"))]
fn system_monotonic_us() -> Result<i64, String> {
    #[cfg(target_os = "macos")]
    let id = libc::CLOCK_UPTIME_RAW;
    #[cfg(any(target_os = "android", target_os = "linux"))]
    let id = libc::CLOCK_MONOTONIC;
    let mut time = std::mem::MaybeUninit::<libc::timespec>::uninit();
    // clock_gettime writes a timespec on success. Use the same clock as Instant.
    if unsafe { libc::clock_gettime(id, time.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let time = unsafe { time.assume_init() };
    let micros = i128::from(time.tv_sec) * 1_000_000 + i128::from(time.tv_nsec) / 1_000;
    i64::try_from(micros).map_err(|e| e.to_string())
}

#[cfg(not(any(target_os = "android", target_os = "linux", target_os = "macos")))]
fn system_monotonic_us() -> Result<i64, String> {
    Err("--clock-group is available on Android, Linux and macOS".into())
}

fn wan_delivery_window(seconds: f64) -> Result<DeliveryWindow, String> {
    if !(5.0..=45.0).contains(&seconds) {
        return Err("WAN measurement window must be 5 to 45 seconds".into());
    }
    Ok(DeliveryWindow {
        start_us: WAN_WARMUP_US,
        end_us: WAN_WARMUP_US + (seconds * 1e6) as u64,
    })
}

fn wait_for_wan_room(host: &HostHandle, count: usize) -> Result<Vec<(PeerId, String)>, String> {
    let deadline = Instant::now() + SETUP_TIMEOUT;
    let waiter = host.waiter();
    let mut seats = Vec::with_capacity(count);
    while Instant::now() < deadline {
        while let Some(event) = host.poll() {
            match event {
                HostEvent::PeerJoined { peer, pubkey, .. } => {
                    seats.push((peer, pubkey.to_hex()));
                    log::debug!(target: "fray_join", "stage=seat_joined seated={} expected={count}", seats.len());
                }
                HostEvent::PeerLeft { peer, .. } => seats.retain(|(id, _)| *id != peer),
                HostEvent::Failed { reason } => return Err(format!("host failed: {reason}")),
                _ => {}
            }
        }
        if seats.len() == count {
            return Ok(seats);
        }
        waiter.wait(Duration::from_millis(10));
    }
    log::debug!(target: "fray_join", "stage=room_timeout seated={} expected={count}", seats.len());
    Err(format!(
        "room setup timed out with {} of {count} clients",
        seats.len()
    ))
}

/// Start once every configured seat is occupied. The first arrivals get the
/// transfers. Zero transfer recipients gives the matching control.
pub fn wan_host(cfg: &WanHostConfig, say: impl FnOnce(u16, &str)) -> Result<WanHostReport, String> {
    wan_host_inner(cfg, None, say)
}

/// The signalling relay and address observer for a room-code WAN run.
#[derive(Clone, Copy)]
pub struct WanRendezvous<'a> {
    pub relay: Option<&'a str>,
    pub stun: Option<&'a str>,
}

/// Host a room-code WAN run. The UDP relay ingress, if given, must already
/// be routing to the configured host port.
pub fn wan_host_by_code(
    cfg: &WanHostConfig,
    rendezvous: WanRendezvous<'_>,
    relay_ingress: Option<SocketAddr>,
    say: impl FnOnce(u16, &str),
) -> Result<WanHostReport, String> {
    wan_host_inner(cfg, Some((rendezvous, relay_ingress)), say)
}

fn wan_net_config(dir: &TempDir, host: bool, rendezvous: Option<WanRendezvous<'_>>) -> NetConfig {
    let mut net = net_config(dir, host, Some(WAN_QUEUE_BYTES));
    if let Some(routes) = rendezvous {
        net.relays = match routes.relay {
            Some(relay) => vec![relay.to_owned()],
            None => fray_net::DEFAULT_RELAYS
                .iter()
                .map(|url| url.to_string())
                .collect(),
        };
        net.stun = routes.stun.map(str::to_owned).into_iter().collect();
        // Exercise hole punching without creating an automatic router forward.
        net.vpn_active = true;
    }
    net
}

fn wan_host_inner(
    cfg: &WanHostConfig,
    online: Option<(WanRendezvous<'_>, Option<SocketAddr>)>,
    say: impl FnOnce(u16, &str),
) -> Result<WanHostReport, String> {
    let window = wan_delivery_window(cfg.seconds)?;
    if !(1..=usize::from(MAX_ROOM)).contains(&cfg.clients) || cfg.transfer_clients > cfg.clients {
        return Err("WAN run needs 1 to 255 clients and at most one transfer per client".into());
    }
    if cfg.adaptive_bulk && cfg.bulk_rate.is_none() {
        return Err("adaptive pacing needs a bulk rate".into());
    }
    if cfg.bulk_rate.is_some() && (cfg.pace_kib.is_some() || cfg.transfer_clients == 0) {
        return Err(
            "--bulk-kib needs transfer recipients and cannot be used with --pace-kib".into(),
        );
    }
    let dir = TempDir::new().map_err(|e| e.to_string())?;
    let mut net = wan_net_config(&dir, true, online.map(|(routes, _)| routes));
    net.advertise_relay = online.and_then(|(_, ingress)| ingress);
    net.quic_port = cfg.port;
    let host = fray_net::host(&net, &Identity::ephemeral(), room_info(cfg.clients));
    wait_ready(&host, &mut Vec::new())?;
    let port = host.local_addr().ok_or("host has no address")?.port();
    if online.is_some() {
        let deadline = Instant::now() + SETUP_TIMEOUT;
        while host.relays_connected().0 == 0 {
            if host.is_closed() || Instant::now() >= deadline {
                return Err("room-code host could not connect to a signalling relay".into());
            }
            thread::sleep(Duration::from_millis(50));
        }
        log::debug!(target: "fray_join", "stage=relay_connected");
        say(port, host.code());
    } else {
        say(port, &host.lan_token());
    }
    host.enable_lossy_receive_timing();
    let seats = wait_for_wan_room(&host, cfg.clients)?;
    let stop_us = window.end_us + 2_000_000;
    let pace_interval_us = cfg.pace_kib.map(|rate| 1_000_000_u64.div_ceil(rate.get()));
    let (clock, clock_anchor) = wan_clock(cfg.clock_group.as_deref())?;
    let timing = Timing {
        clock,
        send_end_us: stop_us,
        stop_us,
        mode: LoopMode::Wait(2),
        shared_clock: false,
        sample_age: false,
        stats_every_us: 250_000,
        mixed: (cfg.transfer_clients > 0).then_some(MixedWindow {
            target_count: cfg.transfer_clients,
            start_us: WAN_TRANSFER_AT_US,
            chunks: WAN_CHUNKS,
            pace_interval_us,
            bulk_rate: cfg.bulk_rate,
            adaptive_bulk: cfg.adaptive_bulk,
            slow_receipts: false,
        }),
        delivery_window: Some(window),
    };
    let peers = seats.iter().map(|(peer, _)| *peer).collect();
    let mut out = host_passes(&host, peers, timing, WAN_DOWN_BYTES, WAN_HZ, 1.0);
    host.shutdown();
    let reliable_chunks_submitted = if cfg.bulk_rate.is_some() {
        out.transfer.submitted
    } else {
        out.transfer.submitted * cfg.transfer_clients
    };
    Ok(WanHostReport {
        adaptive_bulk: cfg.adaptive_bulk,
        bulk_min_bytes_per_second: out.transfer.min_rate,
        bulk_last_bytes_per_second: out.transfer.last_rate,
        bulk_rate_changes: out.transfer.rate_changes,
        clients: cfg.clients,
        seconds: cfg.seconds,
        snapshots_sent: seats.iter().map(|(id, _)| out.peers[id].sent).collect(),
        transfer_clients: cfg.transfer_clients,
        chunks_submitted_per_recipient: cfg.bulk_rate.is_none().then_some(out.transfer.submitted),
        transfer_start_host_us: out.transfer.first_us,
        pace_interval_us,
        bulk_bytes_per_second: cfg.bulk_rate,
        reliable_chunks_submitted,
        reliable_min_submission_gap_us: out.transfer.min_gap_us,
        offered_updates_per_seat: ((window.end_us - window.start_us) * u64::from(WAN_HZ))
            .div_ceil(1_000_000),
        joined_seats: out.peers.len(),
        clock_anchor,
        seats: seats
            .into_iter()
            .enumerate()
            .map(|(index, (peer, client_id))| {
                let out = out.peers.remove(&peer).expect("seated peer was retained");
                WanHostSeat {
                    client_id,
                    transfer_recipient: index < cfg.transfer_clients,
                    left_during_window: out.left_during_window,
                    snapshots_sent: out.sent_in_window,
                    inputs_received: out.recv.in_window,
                    input_continuity: out.input_continuity.finish(window),
                    link: out.link,
                    snapshot_submissions: out.snapshot_submissions,
                    input_arrivals: out.input_arrivals,
                }
            })
            .collect(),
    })
}

#[derive(Debug, Serialize)]
pub struct WanFreshness {
    pub clock_offset: ClockOffset,
    pub age_lower: Freshness,
    pub age_upper: Freshness,
}

#[derive(Debug, Serialize)]
pub struct WanClientReport {
    pub client_id: String,
    pub path: PathKind,
    pub first_snapshot_us: u64,
    pub seconds: f64,
    pub disconnected: bool,
    pub delivered_snapshots: u64,
    pub snapshots_received_in_window: u64,
    pub inputs_sent_in_window: u64,
    pub bulk_bytes_per_second: Option<NonZeroU64>,
    pub freshness: Option<WanFreshness>,
    pub reliable_chunks_received: usize,
    pub invalid_reliable_chunks: usize,
    /// Client poll time of each valid, in-order transfer chunk.
    pub chunk_arrivals_us: Vec<u64>,
    pub transfer_complete_client_us: Option<u64>,
    pub link: Option<LinkReport>,
    pub clock_anchor: Option<WanClockAnchor>,
    pub snapshot_arrivals: Vec<SnapshotArrival>,
    pub input_submissions: Vec<WanInputSubmission>,
}

/// Measure freshness for `seconds` after a one-second gameplay warm-up.
/// Bounds assume both monotonic clocks have at most 200 ppm combined drift.
pub fn wan_probe(
    dial: &Dial,
    seconds: f64,
    bulk_rate: Option<NonZeroU64>,
    clock_group: Option<&str>,
) -> Result<WanClientReport, String> {
    wan_probe_inner(WanJoin::Address(dial), seconds, bulk_rate, clock_group)
}

/// Join a room-code WAN run using the configured setup services.
pub fn wan_probe_by_code(
    code: &str,
    rendezvous: WanRendezvous<'_>,
    seconds: f64,
    bulk_rate: Option<NonZeroU64>,
    clock_group: Option<&str>,
) -> Result<WanClientReport, String> {
    wan_probe_inner(
        WanJoin::Code { code, rendezvous },
        seconds,
        bulk_rate,
        clock_group,
    )
}

enum WanJoin<'a> {
    Address(&'a Dial),
    Code {
        code: &'a str,
        rendezvous: WanRendezvous<'a>,
    },
}

fn wan_probe_inner(
    join: WanJoin<'_>,
    seconds: f64,
    bulk_rate: Option<NonZeroU64>,
    clock_group: Option<&str>,
) -> Result<WanClientReport, String> {
    let window = wan_delivery_window(seconds)?;
    let dir = TempDir::new().map_err(|e| e.to_string())?;
    let identity = Identity::ephemeral();
    let started = Instant::now();
    let client = match join {
        WanJoin::Address(dial) => {
            let net = wan_net_config(&dir, false, None);
            fray_net::join_addr(&net, &identity, dial.addr, &dial.token)
        }
        WanJoin::Code { code, rendezvous } => {
            let net = wan_net_config(&dir, false, Some(rendezvous));
            fray_net::join(&net, &identity, code)
        }
    };
    client.enable_lossy_receive_timing();
    let path = wait_client(&client, true)?;
    let first_snapshot_us = started.elapsed().as_micros() as u64;
    let (clock, clock_anchor) = wan_clock(clock_group)?;
    let timing = Timing {
        clock,
        send_end_us: window.end_us,
        stop_us: window.end_us + 500_000,
        mode: LoopMode::Wait(2),
        shared_clock: false,
        sample_age: false,
        stats_every_us: 250_000,
        mixed: Some(MixedWindow {
            target_count: 0,
            start_us: 0,
            chunks: WAN_CHUNKS,
            pace_interval_us: None,
            bulk_rate,
            adaptive_bulk: false,
            slow_receipts: false,
        }),
        delivery_window: Some(window),
    };
    let out = client_loop(client, timing, WAN_UP_BYTES, WAN_HZ, 1.0);
    let trace = out.trace.ok_or("WAN trace missing")?;
    let freshness = out.recv.clock_offset.map(|offset| {
        let clock_offset = offset.allow_drift(timing.stop_us);
        WanFreshness {
            clock_offset,
            age_lower: trace.freshness_with_offset(
                window.start_us,
                window.end_us,
                clock_offset.upper_us,
            ),
            age_upper: trace.freshness_with_offset(
                window.start_us,
                window.end_us,
                clock_offset.lower_us,
            ),
        }
    });
    Ok(WanClientReport {
        client_id: identity.pubkey().to_hex(),
        path,
        first_snapshot_us,
        seconds,
        disconnected: out.disconnected,
        delivered_snapshots: out.recv.delivered,
        snapshots_received_in_window: out.recv.in_window,
        inputs_sent_in_window: out.sent_in_window,
        bulk_bytes_per_second: bulk_rate,
        freshness,
        reliable_chunks_received: trace.chunks_received,
        invalid_reliable_chunks: trace.invalid_chunks,
        chunk_arrivals_us: trace.chunk_arrivals_us,
        transfer_complete_client_us: trace.completed_at_us,
        link: out.link,
        clock_anchor,
        snapshot_arrivals: trace.arrivals,
        input_submissions: out.input_submissions,
    })
}
