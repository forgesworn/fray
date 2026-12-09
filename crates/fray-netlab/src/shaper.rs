//! A UDP link shaper on loopback.
//!
//! The shaper sits between clients and one host. A client dials the shaper's
//! front address; the shaper gives each distinct client source address its own
//! upstream socket to the host, so the host sees distinct peers and replies
//! find their way back. Each client has its own path model for each direction
//! (rate, order and burst state are not shared between clients). An optional
//! host uplink serialises all host packets before their individual paths.
//!
//! Per direction, a packet goes through, in this order:
//!
//! 1. `loss`: dropped with this probability;
//! 2. `rate_bytes_per_s` and `queue_bytes`: a rate cap with a drop-tail queue
//!    (a packet that would make the backlog exceed `queue_bytes` is dropped);
//! 3. `delay_ms` and `jitter_ms`: a base delay plus a uniform extra, with
//!    order kept within the direction;
//! 4. `burst_period_ms` and `burst_hold_ms`: everything is held for `hold`
//!    once each `period`, then released at once.
//!
//! Threads: one blocking reader for each socket and one scheduler thread with
//! a time-ordered heap and a condition variable, so the shaper's own timing
//! error is a thread wake-up, not a polling interval.

use std::cmp::Ordering as CmpOrdering;
use std::collections::{BinaryHeap, HashMap};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::Serialize;

/// How long a blocking reader waits before it looks at the stop flag.
const READ_TICK: Duration = Duration::from_millis(50);
/// Big enough for any UDP datagram.
const RECV_BUF: usize = 65_536;
const UPSTREAM_OFFLINE: u8 = 1;
const DOWNSTREAM_OFFLINE: u8 = 2;

/// A small seeded generator (splitmix64), in place of a random-number crate.
#[derive(Clone, Debug)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed)
    }
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    /// Uniform in `[0, 1)`.
    pub fn f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }
}

/// What one direction of a path does to a packet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize)]
pub struct DirProfile {
    /// Share of packets dropped, `0.0..=1.0`.
    pub loss: f64,
    /// Rate cap in bytes a second; 0 = no cap.
    pub rate_bytes_per_s: u64,
    /// Most bytes that may wait behind the rate cap; a packet that would make
    /// the backlog exceed this is dropped. Used only with a rate cap.
    pub queue_bytes: usize,
    /// Base delay.
    pub delay_ms: u64,
    /// A uniform extra of `0..=jitter_ms` on top of the base delay.
    pub jitter_ms: u64,
    /// Hold everything for `burst_hold_ms` once each `burst_period_ms`, then
    /// release it at once. 0 = no bursts.
    pub burst_period_ms: u64,
    pub burst_hold_ms: u64,
    /// Packets of at least this many bytes are also counted in the `large_*`
    /// counters; 0 = off. Tests use it to tell a packet that carries a game
    /// datagram from an acknowledgement.
    pub large_len: usize,
}

impl DirProfile {
    pub const CLEAN: DirProfile = DirProfile {
        loss: 0.0,
        rate_bytes_per_s: 0,
        queue_bytes: 0,
        delay_ms: 0,
        jitter_ms: 0,
        burst_period_ms: 0,
        burst_hold_ms: 0,
        large_len: 0,
    };

    pub fn delay(delay_ms: u64) -> DirProfile {
        DirProfile {
            delay_ms,
            ..DirProfile::CLEAN
        }
    }

    pub fn loss(loss: f64) -> DirProfile {
        DirProfile {
            loss,
            ..DirProfile::CLEAN
        }
    }

    /// The longest a packet can be held by this direction, queue and delay and
    /// burst together, in milliseconds (a drain allowance).
    pub fn max_hold_ms(&self) -> u64 {
        let queue = (self.queue_bytes as u64 * 1000)
            .checked_div(self.rate_bytes_per_s)
            .unwrap_or(0);
        queue + self.delay_ms + self.jitter_ms + self.burst_hold_ms
    }
}

/// Both directions of a path. `up` is client to host, `down` is host to client.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize)]
pub struct Profile {
    pub up: DirProfile,
    pub down: DirProfile,
}

/// A single host-to-client rate cap shared by all client flows.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct HostUplink {
    pub rate_bytes_per_s: NonZeroU64,
    pub queue_bytes: usize,
}

impl HostUplink {
    pub(crate) fn max_hold_ms(self) -> u64 {
        ((self.queue_bytes as u128 * 1000).div_ceil(u128::from(self.rate_bytes_per_s.get())))
            .min(u128::from(u64::MAX)) as u64
    }
}

/// The names [`Profile::named`] knows.
pub const PROFILE_NAMES: [&str; 6] = ["clean", "lan", "wifi", "mobile_mild", "mobile", "capped"];

impl Profile {
    pub const CLEAN: Profile = Profile {
        up: DirProfile::CLEAN,
        down: DirProfile::CLEAN,
    };

    /// The same model in both directions.
    pub fn both(dir: DirProfile) -> Profile {
        Profile { up: dir, down: dir }
    }

    /// A named profile. `lan`, `wifi`, `mobile_mild` and `mobile` are
    /// Stampede's four path models (its race-session jitter harness); see the
    /// README for how they map onto this shaper. `capped` is the down
    /// direction at 256 kbit/s with a 4 KiB queue, 20 ms each way.
    pub fn named(name: &str) -> Option<Profile> {
        let p = match name {
            "clean" => Profile::CLEAN,
            // 1 +/- 1 ms: delay 0, extra 0..=2 ms.
            "lan" => Profile::both(DirProfile {
                delay_ms: 0,
                jitter_ms: 2,
                ..DirProfile::CLEAN
            }),
            // 15 +/- 8 ms, 0.2% loss.
            "wifi" => Profile::both(DirProfile {
                loss: 0.002,
                delay_ms: 7,
                jitter_ms: 16,
                ..DirProfile::CLEAN
            }),
            // 60 +/- 30 ms, 0.5% loss, a hold of 80..200 ms every 2..4 s.
            "mobile_mild" => Profile::both(DirProfile {
                loss: 0.005,
                delay_ms: 30,
                jitter_ms: 60,
                burst_period_ms: 3140,
                burst_hold_ms: 140,
                ..DirProfile::CLEAN
            }),
            // 80 +/- 60 ms, 1% loss, a hold of 120..300 ms every 0.7..2 s.
            "mobile" => Profile::both(DirProfile {
                loss: 0.01,
                delay_ms: 20,
                jitter_ms: 120,
                burst_period_ms: 1560,
                burst_hold_ms: 210,
                ..DirProfile::CLEAN
            }),
            "capped" => Profile {
                up: DirProfile::delay(20),
                down: DirProfile {
                    rate_bytes_per_s: 32_000,
                    queue_bytes: 4096,
                    delay_ms: 20,
                    ..DirProfile::CLEAN
                },
            },
            _ => return None,
        };
        Some(p)
    }

    /// A drain allowance: how long after the last send every packet still in
    /// the shaper has come out.
    pub fn max_hold_ms(&self) -> u64 {
        self.up.max_hold_ms().max(self.down.max_hold_ms())
    }
}

/// What the shaper did in one direction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct DirStats {
    /// Packets sent on.
    pub forwarded: u64,
    /// Packets dropped by `loss`.
    pub dropped_loss: u64,
    /// Packets dropped by the rate cap's queue.
    pub dropped_queue: u64,
    /// Of the above, those of at least `large_len` bytes.
    pub large_forwarded: u64,
    pub large_dropped_loss: u64,
    pub large_dropped_queue: u64,
}

impl DirStats {
    /// What happened since `earlier`.
    pub fn since(&self, earlier: &DirStats) -> DirStats {
        let d = |a: u64, b: u64| a.saturating_sub(b);
        DirStats {
            forwarded: d(self.forwarded, earlier.forwarded),
            dropped_loss: d(self.dropped_loss, earlier.dropped_loss),
            dropped_queue: d(self.dropped_queue, earlier.dropped_queue),
            large_forwarded: d(self.large_forwarded, earlier.large_forwarded),
            large_dropped_loss: d(self.large_dropped_loss, earlier.large_dropped_loss),
            large_dropped_queue: d(self.large_dropped_queue, earlier.large_dropped_queue),
        }
    }

    /// The sum of two directions' or shapers' counts.
    pub fn plus(&self, other: &DirStats) -> DirStats {
        DirStats {
            forwarded: self.forwarded + other.forwarded,
            dropped_loss: self.dropped_loss + other.dropped_loss,
            dropped_queue: self.dropped_queue + other.dropped_queue,
            large_forwarded: self.large_forwarded + other.large_forwarded,
            large_dropped_loss: self.large_dropped_loss + other.large_dropped_loss,
            large_dropped_queue: self.large_dropped_queue + other.large_dropped_queue,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ShaperStats {
    pub up: DirStats,
    pub down: DirStats,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_uplink: Option<UplinkStats>,
}

impl ShaperStats {
    pub fn since(&self, earlier: &ShaperStats) -> ShaperStats {
        ShaperStats {
            up: self.up.since(&earlier.up),
            down: self.down.since(&earlier.down),
            host_uplink: self.host_uplink.map(|now| {
                let before = earlier.host_uplink.unwrap_or_default();
                UplinkStats {
                    admitted_ip_bytes: now
                        .admitted_ip_bytes
                        .saturating_sub(before.admitted_ip_bytes),
                    dropped_packets: now.dropped_packets.saturating_sub(before.dropped_packets),
                }
            }),
        }
    }

    pub fn plus(&self, other: &ShaperStats) -> ShaperStats {
        ShaperStats {
            up: self.up.plus(&other.up),
            down: self.down.plus(&other.down),
            host_uplink: self.host_uplink.or(other.host_uplink).map(|_| {
                let a = self.host_uplink.unwrap_or_default();
                let b = other.host_uplink.unwrap_or_default();
                UplinkStats {
                    admitted_ip_bytes: a.admitted_ip_bytes + b.admitted_ip_bytes,
                    dropped_packets: a.dropped_packets + b.dropped_packets,
                }
            }),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct UplinkStats {
    /// Bytes admitted by the shared limiter, including base IP and UDP headers.
    pub admitted_ip_bytes: u64,
    pub dropped_packets: u64,
}

#[derive(Default)]
struct DirCounters {
    forwarded: AtomicU64,
    dropped_loss: AtomicU64,
    dropped_queue: AtomicU64,
    large_forwarded: AtomicU64,
    large_dropped_loss: AtomicU64,
    large_dropped_queue: AtomicU64,
}

impl DirCounters {
    fn snapshot(&self) -> DirStats {
        let l = |a: &AtomicU64| a.load(Ordering::Relaxed);
        DirStats {
            forwarded: l(&self.forwarded),
            dropped_loss: l(&self.dropped_loss),
            dropped_queue: l(&self.dropped_queue),
            large_forwarded: l(&self.large_forwarded),
            large_dropped_loss: l(&self.large_dropped_loss),
            large_dropped_queue: l(&self.large_dropped_queue),
        }
    }
}

fn bump(counter: &AtomicU64, large_counter: &AtomicU64, large: bool) {
    counter.fetch_add(1, Ordering::Relaxed);
    if large {
        large_counter.fetch_add(1, Ordering::Relaxed);
    }
}

enum Dropped {
    Loss,
    Queue,
}

struct RateQueue {
    rate: NonZeroU64,
    capacity: usize,
    busy_until: Instant,
}

impl RateQueue {
    fn admit(&mut self, now: Instant, len: usize) -> Result<Instant, Dropped> {
        let rate = self.rate.get() as f64;
        let backlog = self.busy_until.saturating_duration_since(now).as_secs_f64() * rate;
        if backlog + len as f64 > self.capacity as f64 {
            return Err(Dropped::Queue);
        }
        self.busy_until = self.busy_until.max(now) + Duration::from_secs_f64(len as f64 / rate);
        Ok(self.busy_until)
    }
}

struct Uplink {
    queue: RateQueue,
    header_bytes: usize,
    stats: UplinkStats,
}

impl Uplink {
    fn admit(&mut self, len: usize) -> Result<Instant, Dropped> {
        let ip_bytes = len + self.header_bytes;
        match self.queue.admit(Instant::now(), ip_bytes) {
            Ok(release) => {
                self.stats.admitted_ip_bytes += ip_bytes as u64;
                Ok(release)
            }
            Err(drop) => {
                self.stats.dropped_packets += 1;
                Err(drop)
            }
        }
    }
}

/// One client's one direction: the path model's state.
struct Link {
    p: DirProfile,
    rng: Rng,
    rate_queue: Option<RateQueue>,
    /// The release time of the last packet, so order is kept.
    last_release: Instant,
    epoch: Instant,
    burst_phase: Duration,
}

impl Link {
    fn new(p: DirProfile, seed: u64, now: Instant) -> Link {
        let mut rng = Rng::new(seed);
        let burst_phase = if p.burst_period_ms > 0 {
            Duration::from_secs_f64(rng.f64() * p.burst_period_ms as f64 / 1000.0)
        } else {
            Duration::ZERO
        };
        Link {
            p,
            rng,
            rate_queue: NonZeroU64::new(p.rate_bytes_per_s).map(|rate| RateQueue {
                rate,
                capacity: p.queue_bytes,
                busy_until: now,
            }),
            last_release: now,
            epoch: now,
            burst_phase,
        }
    }

    /// When a packet of `len` bytes arriving `now` leaves, or why it does not.
    fn admit(&mut self, now: Instant, len: usize) -> Result<Instant, Dropped> {
        let p = self.p;
        if p.loss > 0.0 && self.rng.f64() < p.loss {
            return Err(Dropped::Loss);
        }
        let mut t = now;
        if let Some(queue) = &mut self.rate_queue {
            t = queue.admit(now, len)?;
        }
        let extra = if p.jitter_ms > 0 {
            self.rng.f64() * p.jitter_ms as f64
        } else {
            0.0
        };
        t += Duration::from_secs_f64((p.delay_ms as f64 + extra) / 1000.0);
        if p.burst_period_ms > 0 && p.burst_hold_ms > 0 {
            let period = p.burst_period_ms as f64 / 1000.0;
            let hold = p.burst_hold_ms as f64 / 1000.0;
            let since = (t.saturating_duration_since(self.epoch) + self.burst_phase).as_secs_f64();
            let in_period = since % period;
            if in_period < hold {
                t += Duration::from_secs_f64(hold - in_period);
            }
        }
        t = t.max(self.last_release);
        self.last_release = t;
        Ok(t)
    }
}

enum Route {
    /// Send on this connected upstream socket.
    Up(Arc<UdpSocket>),
    /// Send from the front socket to this client.
    Down(SocketAddr),
}

struct Item {
    when: Instant,
    seq: u64,
    data: Vec<u8>,
    route: Route,
}

impl PartialEq for Item {
    fn eq(&self, other: &Self) -> bool {
        self.when == other.when && self.seq == other.seq
    }
}
impl Eq for Item {}
impl PartialOrd for Item {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}
impl Ord for Item {
    /// Reversed: the earliest item is the greatest, for the max-heap. The
    /// insertion counter breaks ties, so equal times keep their order.
    fn cmp(&self, other: &Self) -> CmpOrdering {
        (other.when, other.seq).cmp(&(self.when, self.seq))
    }
}

#[derive(Default)]
struct Queue {
    heap: BinaryHeap<Item>,
    next_seq: u64,
}

struct Inner {
    host: SocketAddr,
    profile: Profile,
    seed: u64,
    front: UdpSocket,
    stop: AtomicBool,
    offline: AtomicU8,
    queue: Mutex<Queue>,
    wake: Condvar,
    up: DirCounters,
    down: DirCounters,
    host_uplink: Option<Mutex<Uplink>>,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

impl Inner {
    fn push(&self, when: Instant, data: Vec<u8>, route: Route) {
        let mut q = self.queue.lock().unwrap();
        let seq = q.next_seq;
        q.next_seq += 1;
        q.heap.push(Item {
            when,
            seq,
            data,
            route,
        });
        drop(q);
        self.wake.notify_one();
    }

    fn counters(&self, up: bool) -> &DirCounters {
        if up {
            &self.up
        } else {
            &self.down
        }
    }

    fn is_offline(&self, up: bool) -> bool {
        let direction = if up {
            UPSTREAM_OFFLINE
        } else {
            DOWNSTREAM_OFFLINE
        };
        self.offline.load(Ordering::Relaxed) & direction != 0
    }

    /// Run a packet through a link and queue it, or count its drop.
    fn shape(&self, link: &Mutex<Link>, up: bool, data: Vec<u8>, route: Route) {
        let now = Instant::now();
        let c = self.counters(up);
        let (verdict, large) = {
            let mut l = link.lock().unwrap();
            let large = l.p.large_len > 0 && data.len() >= l.p.large_len;
            let verdict = if self.is_offline(up) {
                Err(Dropped::Loss)
            } else {
                let host_egress = self.host_uplink.as_ref().filter(|_| !up);
                let released =
                    host_egress.map_or(Ok(now), |uplink| uplink.lock().unwrap().admit(data.len()));
                released.and_then(|sent| l.admit(sent, data.len()))
            };
            (verdict, large)
        };
        match verdict {
            Ok(when) => self.push(when, data, route),
            Err(Dropped::Loss) => bump(&c.dropped_loss, &c.large_dropped_loss, large),
            Err(Dropped::Queue) => bump(&c.dropped_queue, &c.large_dropped_queue, large),
        }
    }

    fn send(&self, item: Item) {
        let up = matches!(item.route, Route::Up(_));
        let large_len = if up {
            self.profile.up.large_len
        } else {
            self.profile.down.large_len
        };
        if self.is_offline(up) {
            let c = self.counters(up);
            bump(
                &c.dropped_loss,
                &c.large_dropped_loss,
                large_len > 0 && item.data.len() >= large_len,
            );
            return;
        }
        let _ = match &item.route {
            Route::Up(sock) => sock.send(&item.data),
            Route::Down(addr) => self.front.send_to(&item.data, *addr),
        };
        let c = self.counters(up);
        bump(
            &c.forwarded,
            &c.large_forwarded,
            large_len > 0 && item.data.len() >= large_len,
        );
    }
}

struct Flow {
    up: Mutex<Link>,
    down: Mutex<Link>,
}

/// A running shaper. Dropping it stops its threads.
pub struct Shaper {
    inner: Arc<Inner>,
    front_addr: SocketAddr,
}

fn bind_loopback(target: SocketAddr) -> io::Result<UdpSocket> {
    let ip = match target {
        SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
        SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
    };
    UdpSocket::bind((ip, 0))
}

impl Shaper {
    /// Start a shaper in front of `host_addr`. `seed` makes loss and jitter
    /// repeatable (each client's links derive their own seeds from it).
    pub fn spawn(host_addr: SocketAddr, profile: Profile, seed: u64) -> io::Result<Shaper> {
        Self::spawn_with_host_uplink(host_addr, profile, seed, None)
    }

    /// Apply an optional host-to-client rate cap before each player's path.
    pub fn spawn_with_host_uplink(
        host_addr: SocketAddr,
        profile: Profile,
        seed: u64,
        host_uplink: Option<HostUplink>,
    ) -> io::Result<Shaper> {
        let front = bind_loopback(host_addr)?;
        front.set_read_timeout(Some(READ_TICK))?;
        let front_addr = front.local_addr()?;
        let inner = Arc::new(Inner {
            host: host_addr,
            profile,
            seed,
            front,
            stop: AtomicBool::new(false),
            offline: AtomicU8::new(0),
            queue: Mutex::new(Queue::default()),
            wake: Condvar::new(),
            up: DirCounters::default(),
            down: DirCounters::default(),
            host_uplink: host_uplink.map(|cfg| {
                Mutex::new(Uplink {
                    queue: RateQueue {
                        rate: cfg.rate_bytes_per_s,
                        capacity: cfg.queue_bytes,
                        busy_until: Instant::now(),
                    },
                    header_bytes: if host_addr.is_ipv4() { 28 } else { 48 },
                    stats: UplinkStats::default(),
                })
            }),
            threads: Mutex::new(Vec::new()),
        });
        let sched = {
            let inner = Arc::clone(&inner);
            thread::Builder::new()
                .name("netlab-sched".into())
                .spawn(move || run_scheduler(&inner))?
        };
        let front_reader = {
            let inner = Arc::clone(&inner);
            thread::Builder::new()
                .name("netlab-front".into())
                .spawn(move || run_front(&inner))?
        };
        inner.threads.lock().unwrap().extend([sched, front_reader]);
        Ok(Shaper { inner, front_addr })
    }

    /// The address clients dial.
    pub fn front_addr(&self) -> SocketAddr {
        self.front_addr
    }

    /// Drop packets in both directions without closing the endpoint.
    pub fn set_offline(&self, offline: bool) {
        let mask = if offline {
            UPSTREAM_OFFLINE | DOWNSTREAM_OFFLINE
        } else {
            0
        };
        self.inner.offline.store(mask, Ordering::Relaxed);
    }

    /// Interrupt host-to-client traffic while keeping the upstream setting.
    /// Dropped packets count as loss and are not replayed when the link is restored.
    pub fn set_downstream_offline(&self, offline: bool) {
        if offline {
            self.inner
                .offline
                .fetch_or(DOWNSTREAM_OFFLINE, Ordering::Relaxed);
        } else {
            self.inner
                .offline
                .fetch_and(!DOWNSTREAM_OFFLINE, Ordering::Relaxed);
        }
    }

    /// Change the shared uplink rate for newly arriving packets. Packets
    /// already scheduled keep their delivery times.
    pub fn set_host_uplink_rate(&self, rate: NonZeroU64) {
        if let Some(uplink) = &self.inner.host_uplink {
            uplink.lock().unwrap().queue.rate = rate;
        }
    }

    /// The counters now.
    pub fn stats(&self) -> ShaperStats {
        ShaperStats {
            up: self.inner.up.snapshot(),
            down: self.inner.down.snapshot(),
            host_uplink: self
                .inner
                .host_uplink
                .as_ref()
                .map(|uplink| uplink.lock().unwrap().stats),
        }
    }
}

impl Drop for Shaper {
    fn drop(&mut self) {
        self.inner.stop.store(true, Ordering::SeqCst);
        // Take the queue lock so the scheduler is either before its stop check
        // (and sees the flag) or already waiting (and gets the wake-up).
        drop(self.inner.queue.lock().unwrap());
        self.inner.wake.notify_all();
        let threads = std::mem::take(&mut *self.inner.threads.lock().unwrap());
        for t in threads {
            let _ = t.join();
        }
    }
}

fn run_scheduler(inner: &Inner) {
    let mut due: Vec<Item> = Vec::new();
    let mut q = inner.queue.lock().unwrap();
    loop {
        if inner.stop.load(Ordering::SeqCst) {
            return;
        }
        let now = Instant::now();
        while q.heap.peek().is_some_and(|i| i.when <= now) {
            due.push(q.heap.pop().unwrap());
        }
        if !due.is_empty() {
            drop(q);
            for item in due.drain(..) {
                inner.send(item);
            }
            q = inner.queue.lock().unwrap();
            continue;
        }
        q = match q.heap.peek().map(|i| i.when) {
            Some(when) => {
                inner
                    .wake
                    .wait_timeout(q, when.saturating_duration_since(now))
                    .unwrap()
                    .0
            }
            None => inner.wake.wait(q).unwrap(),
        };
    }
}

fn is_idle_error(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock
            | io::ErrorKind::TimedOut
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
    )
}

fn run_front(inner: &Arc<Inner>) {
    let mut flows: HashMap<SocketAddr, (Arc<Flow>, Arc<UdpSocket>)> = HashMap::new();
    let mut buf = vec![0u8; RECV_BUF];
    while !inner.stop.load(Ordering::SeqCst) {
        let (n, from) = match inner.front.recv_from(&mut buf) {
            Ok(x) => x,
            Err(e) if is_idle_error(&e) => continue,
            Err(_) => return,
        };
        if !flows.contains_key(&from) {
            match new_flow(inner, from, flows.len() as u64) {
                Some(f) => {
                    flows.insert(from, f);
                }
                None => continue,
            }
        }
        let (flow, upstream) = &flows[&from];
        inner.shape(
            &flow.up,
            true,
            buf[..n].to_vec(),
            Route::Up(Arc::clone(upstream)),
        );
    }
}

fn new_flow(
    inner: &Arc<Inner>,
    client: SocketAddr,
    index: u64,
) -> Option<(Arc<Flow>, Arc<UdpSocket>)> {
    let upstream = bind_loopback(inner.host).ok()?;
    upstream.connect(inner.host).ok()?;
    upstream.set_read_timeout(Some(READ_TICK)).ok()?;
    let upstream = Arc::new(upstream);
    let now = Instant::now();
    let seed = inner.seed ^ index.wrapping_mul(0xA24B_AED4_963E_E407);
    let flow = Arc::new(Flow {
        up: Mutex::new(Link::new(inner.profile.up, seed ^ 1, now)),
        down: Mutex::new(Link::new(inner.profile.down, seed ^ 2, now)),
    });
    let handle = {
        let inner = Arc::clone(inner);
        let flow = Arc::clone(&flow);
        let upstream = Arc::clone(&upstream);
        thread::Builder::new()
            .name("netlab-down".into())
            .spawn(move || run_down(&inner, &flow, &upstream, client))
            .ok()?
    };
    inner.threads.lock().unwrap().push(handle);
    Some((flow, upstream))
}

fn run_down(inner: &Inner, flow: &Flow, upstream: &UdpSocket, client: SocketAddr) {
    let mut buf = vec![0u8; RECV_BUF];
    while !inner.stop.load(Ordering::SeqCst) {
        match upstream.recv(&mut buf) {
            Ok(n) => inner.shape(&flow.down, false, buf[..n].to_vec(), Route::Down(client)),
            Err(e) if is_idle_error(&e) => {}
            Err(_) => return,
        }
    }
}
