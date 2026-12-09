//! The capacity run: what one room of N clients costs its host.
//!
//! In one process the clients would share Fray's two network threads with the
//! host, so the host's processor time would mean nothing. Here the host runs
//! in a child process of the same binary (`fray-netlab capacity-host`), and
//! the N clients run in this one, on loopback with no shaper: each client
//! dials the host directly. Both processes take their clock from one agreed
//! moment on the system clock, so one-way delays are still true one-way
//! figures.
//!
//! The parent and the child talk over the child's standard input and output,
//! one line each:
//!
//! ```text
//! child:  ready <port> <lan token>
//! parent: start <unix microseconds of the window's start>
//! child:  report <json>
//! ```
//!
//! The child exits when its standard input closes (the parent is gone), and
//! after a hard deadline; the parent kills and waits for it on every way out.

use std::io::{BufRead, BufReader, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fray_net::{ClientEvent, ClientHandle, Identity};
use serde::{Deserialize, Serialize};

use crate::probe::{
    client_loop, client_skew, host_passes, host_skew, net_config, room_info, wait_ready, Clock,
    Collected, DirReport, LoopMode, TempDir, Timing, MAX_ROOM,
};

/// How long the ends keep receiving after the last send (clean loopback).
const DRAIN_US: u64 = 300_000;
/// How long the parent gives the child to be ready, and to report after the
/// window ends.
const CHILD_TIMEOUT: Duration = Duration::from_secs(30);
/// The child's own hard deadline beyond the window, whatever happens.
const CHILD_GRACE: Duration = Duration::from_secs(180);
/// From the moment the parent says start to the window's start.
const START_LEAD: Duration = Duration::from_millis(1000);

/// What to run.
#[derive(Clone, Debug)]
pub struct CapacityConfig {
    /// Room sizes (clients; the host is dedicated), each up to 255.
    pub sizes: Vec<usize>,
    /// Each size runs once in each mode.
    pub modes: Vec<LoopMode>,
    /// How long the ends send for, each row.
    pub seconds: f64,
    pub down_bytes: usize,
    pub down_hz: u32,
    pub up_bytes: usize,
    pub up_hz: u32,
    /// How long every client gets to join, from the first dial.
    pub join_timeout: Duration,
    /// Read each link's statistics at most this often.
    pub link_stats_every_ms: u64,
    pub seed: u64,
}

impl Default for CapacityConfig {
    fn default() -> Self {
        CapacityConfig {
            sizes: vec![8, 16, 32, 64, 128],
            modes: vec![LoopMode::Sleep(4), LoopMode::Wait(4)],
            seconds: 20.0,
            down_bytes: 1000,
            down_hz: 60,
            up_bytes: 100,
            up_hz: 60,
            join_timeout: Duration::from_secs(60),
            link_stats_every_ms: 1000,
            seed: 1,
        }
    }
}

/// What one process used over the measured window.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ProcessUse {
    /// User and system processor time over the window, in milliseconds
    /// (10 ms resolution).
    pub cpu_ms: u64,
    /// The window, in milliseconds.
    pub window_ms: u64,
    /// `cpu_ms / window_ms`: 1.0 is one core kept busy. Fray's two network
    /// threads together can reach 2.0, plus the process's own loop threads.
    pub cpu_share_of_one_core: f64,
    /// The process's peak resident memory (`VmHWM`), KiB, over its whole life.
    pub peak_rss_kib: Option<u64>,
    /// Threads in the process at the end of the window.
    pub threads: Option<u64>,
}

/// One row: N clients in one loop mode.
#[derive(Clone, Debug, Default, Serialize)]
pub struct CapacityRow {
    pub clients: usize,
    /// `"sleep"` or `"wait"`.
    pub loop_mode: &'static str,
    pub loop_ms: u64,
    /// Clients that were connected when the window started.
    pub joined: usize,
    pub all_joined: bool,
    /// From the first dial to the last client connected (or to the join
    /// timeout, if not all joined), milliseconds.
    pub join_ms: u64,
    /// The first few join failures, as `stage: reason`.
    pub join_failures: Vec<String>,
    /// Peers the host's loop saw.
    pub host_peers: usize,
    /// Host to client, pooled over every client. `age_us` is not sampled.
    pub down: DirReport,
    /// Client to host, pooled.
    pub up: DirReport,
    /// The host's child process.
    pub host: ProcessUse,
    /// This process, which ran every client.
    pub clients_process: ProcessUse,
    /// Clients told they were disconnected during the window.
    pub disconnected: usize,
    /// Why the row could not run, if it could not.
    pub error: Option<String>,
}

/// The whole run, as one JSON object.
#[derive(Clone, Debug, Serialize)]
pub struct CapacityReport {
    pub cores: usize,
    pub seconds: f64,
    pub down_bytes: usize,
    pub down_hz: u32,
    pub up_bytes: usize,
    pub up_hz: u32,
    pub link_stats_every_ms: u64,
    pub rows: Vec<CapacityRow>,
}

/// What the child reports.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct ChildReport {
    peers: usize,
    down_sent: u64,
    /// Client to host, pooled; `sent` and `delivered_share` are the parent's
    /// to fill in.
    up: DirReport,
    host: ProcessUse,
}

/// Run every row with `exe` (this binary) as the host's child process.
pub fn capacity(exe: &Path, cfg: &CapacityConfig) -> CapacityReport {
    let mut rows = Vec::new();
    for &mode in &cfg.modes {
        for &n in &cfg.sizes {
            eprintln!(
                "capacity: {n} clients, {} {} ms",
                mode.name(),
                mode.millis()
            );
            let row = match run_row(exe, cfg, n, mode) {
                Ok(row) => row,
                Err(e) => CapacityRow {
                    clients: n,
                    loop_mode: mode.name(),
                    loop_ms: mode.millis(),
                    error: Some(e),
                    ..CapacityRow::default()
                },
            };
            rows.push(row);
        }
    }
    CapacityReport {
        cores: thread::available_parallelism().map_or(0, |n| n.get()),
        seconds: cfg.seconds,
        down_bytes: cfg.down_bytes,
        down_hz: cfg.down_hz,
        up_bytes: cfg.up_bytes,
        up_hz: cfg.up_hz,
        link_stats_every_ms: cfg.link_stats_every_ms,
        rows,
    }
}

/// The host's child process: killed and waited for when dropped, on every
/// way out of a row.
struct HostChild {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: mpsc::Receiver<String>,
}

impl HostChild {
    fn spawn(exe: &Path, cfg: &CapacityConfig, n: usize, mode: LoopMode) -> Result<Self, String> {
        let mut child = Command::new(exe)
            .arg("capacity-host")
            .args(["--clients", &n.to_string()])
            .args(["--mode", mode.name()])
            .args(["--ms", &mode.millis().to_string()])
            .args(["--seconds", &cfg.seconds.to_string()])
            .args(["--down-bytes", &cfg.down_bytes.to_string()])
            .args(["--down-hz", &cfg.down_hz.to_string()])
            .args(["--stats-every-ms", &cfg.link_stats_every_ms.to_string()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("cannot start the host process: {e}"))?;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().ok_or("host process has no stdout")?;
        let (tx, lines) = mpsc::channel();
        // Ends when the child's stdout closes.
        thread::Builder::new()
            .name("capacity-host-out".into())
            .spawn(move || {
                for line in BufReader::new(stdout).lines() {
                    let Ok(line) = line else { break };
                    if tx.send(line).is_err() {
                        break;
                    }
                }
            })
            .map_err(|e| format!("cannot start a thread: {e}"))?;
        Ok(HostChild {
            child,
            stdin,
            lines,
        })
    }

    /// The next line that starts with `tag`, without it.
    fn expect(&self, tag: &str, timeout: Duration) -> Result<String, String> {
        let end = Instant::now() + timeout;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let line = self.lines.recv_timeout(left).map_err(|e| match e {
                mpsc::RecvTimeoutError::Timeout => {
                    format!("the host process sent no {tag} in time")
                }
                mpsc::RecvTimeoutError::Disconnected => {
                    format!("the host process ended before {tag}")
                }
            })?;
            if let Some(rest) = line.strip_prefix(tag) {
                return Ok(rest.trim().to_string());
            }
            if let Some(err) = line.strip_prefix("error ") {
                return Err(format!("host process: {err}"));
            }
        }
    }

    fn say(&mut self, line: &str) -> Result<(), String> {
        let stdin = self.stdin.as_mut().ok_or("host process stdin closed")?;
        writeln!(stdin, "{line}")
            .and_then(|_| stdin.flush())
            .map_err(|e| format!("cannot reach the host process: {e}"))
    }
}

impl Drop for HostChild {
    fn drop(&mut self) {
        // Closing stdin tells the child to go; kill makes sure.
        drop(self.stdin.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn run_row(
    exe: &Path,
    cfg: &CapacityConfig,
    n: usize,
    mode: LoopMode,
) -> Result<CapacityRow, String> {
    if n == 0 || n > usize::from(MAX_ROOM) {
        return Err(format!("a room holds 1 to {MAX_ROOM} clients"));
    }
    let mut host = HostChild::spawn(exe, cfg, n, mode)?;
    let ready = host.expect("ready ", CHILD_TIMEOUT)?;
    let (port, token) = ready
        .split_once(' ')
        .ok_or_else(|| format!("bad ready line {ready:?}"))?;
    let port: u16 = port.parse().map_err(|_| format!("bad port {port:?}"))?;
    let addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port);

    // Join every client at once, straight to the host.
    let mut dirs = Vec::new();
    let mut pending: Vec<Option<ClientHandle>> = Vec::new();
    let join_start = Instant::now();
    for _ in 0..n {
        let dir = TempDir::new().map_err(|e| e.to_string())?;
        let c = net_config(&dir, false, None);
        dirs.push(dir);
        pending.push(Some(fray_net::join_addr(
            &c,
            &Identity::ephemeral(),
            addr,
            token,
        )));
    }
    let mut connected: Vec<ClientHandle> = Vec::new();
    let mut failures = Vec::new();
    let mut failed = 0;
    let mut join_ms = 0;
    while connected.len() + failed < n && join_start.elapsed() < cfg.join_timeout {
        for slot in pending.iter_mut() {
            let Some(c) = slot else { continue };
            let mut outcome = None;
            while let Some(ev) = c.poll() {
                match ev {
                    ClientEvent::Connected { .. } => outcome = Some(Ok(())),
                    ClientEvent::Failed { stage, reason } => {
                        outcome = Some(Err(format!("{stage:?}: {reason}")))
                    }
                    _ => {}
                }
                if outcome.is_some() {
                    break;
                }
            }
            match outcome {
                Some(Ok(())) => {
                    connected.push(slot.take().unwrap());
                    join_ms = join_start.elapsed().as_millis() as u64;
                }
                Some(Err(e)) => {
                    if failures.len() < 5 {
                        failures.push(e);
                    }
                    failed += 1;
                    if let Some(c) = slot.take() {
                        c.shutdown();
                    }
                }
                None => {}
            }
        }
        thread::sleep(Duration::from_millis(2));
    }
    for c in pending.into_iter().flatten() {
        if failures.len() < 5 {
            failures.push("not connected by the join timeout".into());
        }
        c.shutdown();
    }
    let joined = connected.len();
    let all_joined = joined == n;
    if !all_joined {
        join_ms = join_start.elapsed().as_millis() as u64;
    }

    // The window, from one agreed moment on the system clock.
    let start_unix_us = unix_now_us() + START_LEAD.as_micros() as u64;
    host.say(&format!("start {start_unix_us}"))?;
    let base = instant_at_unix_us(start_unix_us);
    let send_end_us = (cfg.seconds * 1e6) as u64;
    let timing = Timing {
        clock: Clock(base),
        send_end_us,
        stop_us: send_end_us + DRAIN_US,
        mode,
        shared_clock: true,
        sample_age: false,
        stats_every_us: cfg.link_stats_every_ms * 1000,
        mixed: None,
        delivery_window: None,
    };
    let usage = measure_window(base, timing.stop_us);
    thread::sleep(base.saturating_duration_since(Instant::now()));
    let mut threads = Vec::new();
    for (i, c) in connected.into_iter().enumerate() {
        let (size, hz) = (cfg.up_bytes, cfg.up_hz);
        let skew = client_skew(cfg.seed, i);
        threads.push(
            thread::Builder::new()
                .name(format!("client-{i}"))
                .spawn(move || client_loop(c, timing, size, hz, skew))
                .map_err(|e| format!("cannot start client thread {i}: {e}"))?,
        );
    }
    let mut down = Collected::default();
    let mut up_sent = 0;
    let mut disconnected = 0;
    for t in threads {
        let mut out = t
            .join()
            .map_err(|_| "a client thread panicked".to_string())?;
        up_sent += out.sent;
        disconnected += usize::from(out.disconnected);
        down.take(&mut out.recv);
    }
    let clients_process = usage
        .join()
        .map_err(|_| "the sampler thread panicked".to_string())?;
    let report = host.expect(
        "report ",
        CHILD_TIMEOUT + Duration::from_secs_f64(cfg.seconds),
    )?;
    let child: ChildReport =
        serde_json::from_str(&report).map_err(|e| format!("bad host report: {e}"))?;
    drop(host);
    drop(dirs);

    let mut up = child.up;
    up.sent = up_sent;
    up.delivered_share = if up_sent == 0 {
        0.0
    } else {
        up.delivered as f64 / up_sent as f64
    };
    Ok(CapacityRow {
        clients: n,
        loop_mode: mode.name(),
        loop_ms: mode.millis(),
        joined,
        all_joined,
        join_ms,
        join_failures: failures,
        host_peers: child.peers,
        down: down.report(child.down_sent),
        up,
        host: child.host,
        clients_process,
        disconnected,
        error: None,
    })
}

/// The host's child process (`fray-netlab capacity-host`).
#[derive(Clone, Debug)]
pub struct HostArgs {
    pub clients: usize,
    pub mode: LoopMode,
    pub seconds: f64,
    pub down_bytes: usize,
    pub down_hz: u32,
    pub link_stats_every_ms: u64,
}

/// Run the host's child: print `ready`, wait for `start`, run the window,
/// print `report`. Exits the process when its standard input closes before
/// the report, and after a hard deadline.
pub fn host_child(args: &HostArgs) -> Result<(), String> {
    let deadline = CHILD_GRACE + Duration::from_secs_f64(args.seconds);
    thread::Builder::new()
        .name("deadline".into())
        .spawn(move || {
            thread::sleep(deadline);
            eprintln!("capacity-host: hard deadline, exiting");
            std::process::exit(4);
        })
        .map_err(|e| e.to_string())?;
    let dir = TempDir::new().map_err(|e| e.to_string())?;
    let c = net_config(&dir, true, None);
    let host = fray_net::host(&c, &Identity::ephemeral(), room_info(args.clients));
    let mut early = Vec::new();
    wait_ready(&host, &mut early)?;
    let port = host.local_addr().ok_or("host has no address")?.port();
    let mut out = std::io::stdout();
    writeln!(out, "ready {port} {}", host.lan_token())
        .and_then(|_| out.flush())
        .map_err(|e| e.to_string())?;

    let mut stdin = std::io::stdin().lock();
    let mut line = String::new();
    if stdin.read_line(&mut line).map_err(|e| e.to_string())? == 0 {
        host.shutdown();
        return Err("the parent went away before start".into());
    }
    drop(stdin);
    let start_unix_us: u64 = line
        .trim()
        .strip_prefix("start ")
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("bad start line {line:?}"))?;
    // From here, a closed stdin means the parent is gone.
    thread::Builder::new()
        .name("parent-watch".into())
        .spawn(|| {
            let mut sink = String::new();
            while std::io::stdin().read_line(&mut sink).is_ok_and(|n| n > 0) {
                sink.clear();
            }
            std::process::exit(3);
        })
        .map_err(|e| e.to_string())?;

    let base = instant_at_unix_us(start_unix_us);
    let send_end_us = (args.seconds * 1e6) as u64;
    let timing = Timing {
        clock: Clock(base),
        send_end_us,
        stop_us: send_end_us + DRAIN_US,
        mode: args.mode,
        shared_clock: true,
        sample_age: false,
        stats_every_us: args.link_stats_every_ms * 1000,
        mixed: None,
        delivery_window: None,
    };
    let usage = measure_window(base, timing.stop_us);
    thread::sleep(base.saturating_duration_since(Instant::now()));
    let result = host_passes(
        &host,
        early,
        timing,
        args.down_bytes,
        args.down_hz,
        host_skew(),
    );
    let usage = usage.join().map_err(|_| "the sampler thread panicked")?;
    host.shutdown();
    let mut up = Collected::default();
    let mut down_sent = 0;
    let peers = result.peers.len();
    for (_, mut p) in result.peers {
        down_sent += p.sent;
        up.take(&mut p.recv);
    }
    let report = ChildReport {
        peers,
        down_sent,
        up: up.report(0),
        host: usage,
    };
    let json = serde_json::to_string(&report).map_err(|e| e.to_string())?;
    writeln!(out, "report {json}")
        .and_then(|_| out.flush())
        .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------- clocks

fn unix_now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_micros() as u64)
}

/// This process's `Instant` for a moment on the system clock, so two
/// processes on one machine share a clock to within a few microseconds.
fn instant_at_unix_us(at_us: u64) -> Instant {
    let (now, now_us) = (Instant::now(), unix_now_us());
    if at_us >= now_us {
        now + Duration::from_micros(at_us - now_us)
    } else {
        now.checked_sub(Duration::from_micros(now_us - at_us))
            .unwrap_or(now)
    }
}

// ---------------------------------------------------------------- process use

/// Read this process's processor time at `base` and at `base + stop_us`, on
/// a thread of its own.
fn measure_window(base: Instant, stop_us: u64) -> thread::JoinHandle<ProcessUse> {
    thread::spawn(move || {
        thread::sleep(base.saturating_duration_since(Instant::now()));
        let at_start = (Instant::now(), cpu_ms());
        thread::sleep(
            (base + Duration::from_micros(stop_us)).saturating_duration_since(Instant::now()),
        );
        let at_end = (Instant::now(), cpu_ms());
        let window_ms = at_end.0.duration_since(at_start.0).as_millis() as u64;
        let cpu = match (at_start.1, at_end.1) {
            (Some(a), Some(b)) => b.saturating_sub(a),
            _ => 0,
        };
        let (peak_rss_kib, threads) = status_fields();
        ProcessUse {
            cpu_ms: cpu,
            window_ms,
            cpu_share_of_one_core: if window_ms == 0 {
                0.0
            } else {
                cpu as f64 / window_ms as f64
            },
            peak_rss_kib,
            threads,
        }
    })
}

/// User plus system processor time of the whole process so far, in
/// milliseconds, from `/proc/self/stat` (Linux; `None` elsewhere). Its
/// `utime` and `stime` count in clock ticks of 1/100 s (`USER_HZ`, which is
/// 100 on Linux whatever the kernel's own tick).
fn cpu_ms() -> Option<u64> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    // The command name is in parentheses and may hold spaces: count fields
    // from after the last ')'. Field 3 (state) is the first one there, so
    // utime (field 14) is the 12th and stime (15) the 13th.
    let rest = &stat[stat.rfind(')')? + 1..];
    let mut fields = rest.split_whitespace().skip(11);
    let utime: u64 = fields.next()?.parse().ok()?;
    let stime: u64 = fields.next()?.parse().ok()?;
    Some((utime + stime) * 10)
}

/// `VmHWM` (KiB) and `Threads` from `/proc/self/status` (Linux).
fn status_fields() -> (Option<u64>, Option<u64>) {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return (None, None);
    };
    let field = |name: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(name))
            .and_then(|v| v.split_whitespace().next())
            .and_then(|v| v.parse().ok())
    };
    (field("VmHWM:"), field("Threads:"))
}
