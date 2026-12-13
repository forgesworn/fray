//! `fray-netlab`: the baseline runner, a one-off run, and the remote host and
//! probe. `shape` applies the same link profiles to an external game.
//!
//! ```text
//! fray-netlab baseline [--seconds N] [--only P0,P1,...] [--lossy-queue-bytes N]
//!                      [--family ipv4|ipv6]
//! fray-netlab run [--profile NAME] [--seconds N] [--rooms N] [--clients N]
//!                 [--family ipv4|ipv6]
//!                 [--sleep-ms N | --wait-ms N] [--down-bytes N] [--down-hz N]
//!                 [--up-bytes N] [--up-hz N] [--loss F] [--delay-ms N]
//!                 [--lossy-queue-bytes N] [--stats-every-ms N]
//!                 [--host-up-kbit N] [--host-up-queue-bytes N]
//! fray-netlab mixed [--seconds N] [--family ipv4|ipv6] [--seed N] [--down-kbit N]
//!                   [--pace-kib N] [--bulk-kib N] [--transfer-clients N]
//!                   [--step-down-kbit N] [--adaptive-bulk true]
//!                   [--host-up-kbit N] [--host-up-queue-bytes N]
//! fray-netlab capacity [--sizes 8,16,32,64,128] [--modes sleep,wait] [--ms N]
//!                      [--seconds N] [--down-bytes N] [--down-hz N] [--up-bytes N]
//!                      [--up-hz N] [--join-timeout-s N] [--stats-every-ms N]
//! fray-netlab host [--port N] [--down-bytes N] [--down-hz N] [--sleep-ms N | --wait-ms N]
//!                  [--seconds N]
//!                  [--lossy-queue-bytes N]
//! fray-netlab probe --addr HOST:PORT --token HEX [--seconds N] [--up-bytes N]
//!                   [--up-hz N] [--sleep-ms N | --wait-ms N] [--lossy-queue-bytes N]
//! fray-netlab wan-host [--port N] [--clients N] [--seconds N]
//!                      [--transfer-clients N] [--pace-kib N | --bulk-kib N] [--adaptive-bulk true]
//!                      [--stun HOST:PORT] [--clock-group LABEL] [--join-trace true]
//!                      [--rendezvous-relay URL] [--relay-ingress IP:PORT]
//! fray-netlab wan-probe --addr HOST:PORT --token HEX [--seconds N] [--bulk-kib N]
//!                      [--clock-group LABEL] [--join-trace true]
//! fray-netlab wan-probe --room-code CODE [--stun HOST:PORT] [--rendezvous-relay URL]
//!                      [--seconds N]
//!                      [--bulk-kib N] [--clock-group LABEL] [--join-trace true]
//! fray-netlab shape --addr LOOPBACK:PORT [--profile NAME] [--seed N]
//!                   [--delay-ms N] [--down-kbit N]
//!                   [--host-up-kbit N] [--host-up-queue-bytes N]
//! ```

use std::collections::HashMap;
use std::num::{NonZeroU64, NonZeroUsize};
use std::process::ExitCode;
use std::str::FromStr;
use std::sync::OnceLock;
use std::time::Instant;

use fray_net::UdpAddressFamily;
use fray_netlab::baseline_scenarios;
use fray_netlab::capacity::{self, CapacityConfig, HostArgs};
use fray_netlab::probe::{
    self, Dial, LoopMode, ProbeConfig, RemoteHostConfig, RemoteProbeConfig, WanHostConfig,
    WanRendezvous,
};
use fray_netlab::shaper::{DirProfile, HostUplink, Profile, Shaper, PROFILE_NAMES};
use serde_json::json;

struct Args {
    command: String,
    flags: HashMap<String, String>,
}

impl Args {
    fn parse() -> Result<Args, String> {
        let mut it = std::env::args().skip(1);
        let command = it.next().ok_or("no command")?;
        let mut flags = HashMap::new();
        while let Some(flag) = it.next() {
            let name = flag
                .strip_prefix("--")
                .ok_or_else(|| format!("unexpected argument {flag}"))?;
            let value = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
            flags.insert(name.to_string(), value);
        }
        Ok(Args { command, flags })
    }

    fn get<T: FromStr>(&self, name: &str) -> Result<Option<T>, String> {
        match self.flags.get(name) {
            None => Ok(None),
            Some(v) => v
                .parse()
                .map(Some)
                .map_err(|_| format!("--{name}: cannot read {v:?}")),
        }
    }

    fn or<T: FromStr>(&self, name: &str, default: T) -> Result<T, String> {
        Ok(self.get(name)?.unwrap_or(default))
    }

    fn bulk_rate(&self) -> Result<Option<NonZeroU64>, String> {
        self.get::<u64>("bulk-kib")?
            .map(|kib| {
                kib.checked_mul(1024).and_then(NonZeroU64::new).ok_or(
                    "--bulk-kib must be a positive rate that fits in bytes per second".into(),
                )
            })
            .transpose()
    }

    fn address_family(&self) -> Result<UdpAddressFamily, String> {
        match self.flags.get("family").map(String::as_str) {
            None | Some("ipv4") => Ok(UdpAddressFamily::Ipv4),
            Some("ipv6") => Ok(UdpAddressFamily::Ipv6),
            Some(other) => Err(format!("--family: expected ipv4 or ipv6, got {other:?}")),
        }
    }

    /// `--wait-ms N` waits for an event for at most N ms after each pass;
    /// otherwise each pass sleeps `--sleep-ms` (default 4).
    fn loop_mode(&self) -> Result<LoopMode, String> {
        match (self.get("wait-ms")?, self.get("sleep-ms")?) {
            (Some(_), Some(_)) => Err("give --sleep-ms or --wait-ms, not both".into()),
            (Some(ms), None) => Ok(LoopMode::Wait(ms)),
            (None, ms) => Ok(LoopMode::Sleep(ms.unwrap_or(4))),
        }
    }
}

const USAGE: &str =
    "usage: fray-netlab baseline | run | mixed | capacity | host | probe | wan-host | wan-probe | shape";

struct JoinTrace;

static JOIN_TRACE_START: OnceLock<Instant> = OnceLock::new();

impl log::Log for JoinTrace {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.target() == "fray_join" && metadata.level() == log::Level::Debug
    }

    fn log(&self, record: &log::Record<'_>) {
        if self.enabled(record.metadata()) {
            let elapsed = JOIN_TRACE_START.get_or_init(Instant::now).elapsed();
            eprintln!(
                "fray_join elapsed_us={} {}",
                elapsed.as_micros(),
                record.args()
            );
        }
    }

    fn flush(&self) {}
}

fn main() -> ExitCode {
    match real_main() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("fray-netlab: {e}\n{USAGE}");
            ExitCode::FAILURE
        }
    }
}

fn real_main() -> Result<(), String> {
    let args = Args::parse()?;
    if args.flags.contains_key("adaptive-bulk")
        && (!matches!(args.command.as_str(), "mixed" | "wan-host") || args.bulk_rate()?.is_none())
    {
        return Err("--adaptive-bulk requires mixed or wan-host with --bulk-kib".into());
    }
    if args.flags.contains_key("family")
        && !matches!(args.command.as_str(), "run" | "baseline" | "mixed")
    {
        return Err("--family is available on run, baseline and mixed".into());
    }
    if (args.flags.contains_key("host-up-kbit") || args.flags.contains_key("host-up-queue-bytes"))
        && !matches!(args.command.as_str(), "run" | "mixed" | "shape")
    {
        return Err("host uplink options are available on run, mixed and shape".into());
    }
    if args.flags.contains_key("transfer-clients")
        && !matches!(args.command.as_str(), "mixed" | "wan-host")
    {
        return Err("--transfer-clients is available on mixed and wan-host".into());
    }
    if args.flags.contains_key("bulk-kib")
        && !matches!(args.command.as_str(), "mixed" | "wan-host" | "wan-probe")
    {
        return Err("--bulk-kib is available on mixed, wan-host and wan-probe".into());
    }
    if (args.flags.contains_key("stun") || args.flags.contains_key("rendezvous-relay"))
        && !matches!(args.command.as_str(), "wan-host" | "wan-probe")
    {
        return Err("--stun and --rendezvous-relay are available on wan-host and wan-probe".into());
    }
    if args.flags.contains_key("relay-ingress") && args.command != "wan-host" {
        return Err("--relay-ingress is available on wan-host".into());
    }
    if args.flags.contains_key("room-code") && args.command != "wan-probe" {
        return Err("--room-code is available on wan-probe".into());
    }
    if let Some(trace) = args.get::<bool>("join-trace")? {
        if !matches!(args.command.as_str(), "wan-host" | "wan-probe") {
            return Err("--join-trace is available on wan-host and wan-probe".into());
        }
        if trace {
            JOIN_TRACE_START.get_or_init(Instant::now);
            log::set_logger(&JoinTrace).map_err(|e| e.to_string())?;
            log::set_max_level(log::LevelFilter::Debug);
        }
    }
    match args.command.as_str() {
        "baseline" => baseline(&args),
        "run" => run(&args),
        "mixed" => mixed(&args),
        "capacity" => capacity_run(&args),
        // The capacity run's host, started by `capacity` itself.
        "capacity-host" => capacity_host(&args),
        "host" => host(&args),
        "probe" => remote_probe(&args),
        "wan-host" => wan_host(&args),
        "wan-probe" => wan_probe(&args),
        "shape" => shape(&args),
        other => Err(format!("unknown command {other}")),
    }
}

fn print_json(v: &impl serde::Serialize) -> Result<(), String> {
    println!("{}", serde_json::to_string(v).map_err(|e| e.to_string())?);
    Ok(())
}

fn baseline(args: &Args) -> Result<(), String> {
    let seconds = args.or("seconds", 20.0)?;
    let address_family = args.address_family()?;
    let only: Option<String> = args.get("only")?;
    let queue: Option<usize> = args.get("lossy-queue-bytes")?;
    let mut results = Vec::new();
    for mut s in baseline_scenarios(seconds) {
        s.config.address_family = address_family;
        s.config.lossy_send_queue_bytes = queue;
        if let Some(only) = &only {
            if !only.split(',').any(|o| s.id.starts_with(o)) {
                continue;
            }
        }
        eprintln!("running {} ({seconds} s)", s.id);
        let report = probe::run(&s.config).map_err(|e| format!("{}: {e}", s.id))?;
        results.push(json!({"id": s.id, "shows": s.shows, "report": report}));
    }
    let cores = std::thread::available_parallelism().map_or(0, |n| n.get());
    print_json(&json!({
        "cores": cores,
        "seconds": seconds,
        "lossy_send_queue_bytes": queue,
        "scenarios": results,
    }))
}

fn named_profile(name: &str) -> Result<Profile, String> {
    Profile::named(name).ok_or_else(|| {
        format!(
            "unknown profile {name}; known: {}",
            PROFILE_NAMES.join(", ")
        )
    })
}

fn run(args: &Args) -> Result<(), String> {
    let name: String = args.or("profile", "clean".to_string())?;
    let mut profile = named_profile(&name)?;
    if let Some(loss) = args.get::<f64>("loss")? {
        profile.up.loss = loss;
        profile.down.loss = loss;
    }
    if let Some(delay) = args.get::<u64>("delay-ms")? {
        profile = Profile::both(DirProfile {
            delay_ms: delay,
            ..profile.up
        });
    }
    let d = ProbeConfig::default();
    let cfg = ProbeConfig {
        label: name,
        address_family: args.address_family()?,
        rooms: args.or("rooms", d.rooms)?,
        clients_per_room: args.or("clients", d.clients_per_room)?,
        down_bytes: args.or("down-bytes", d.down_bytes)?,
        down_hz: args.or("down-hz", d.down_hz)?,
        up_bytes: args.or("up-bytes", d.up_bytes)?,
        up_hz: args.or("up-hz", d.up_hz)?,
        seconds: args.or("seconds", d.seconds)?,
        loop_mode: args.loop_mode()?,
        lossy_send_queue_bytes: args.get("lossy-queue-bytes")?,
        link_stats_every_ms: args.or("stats-every-ms", d.link_stats_every_ms)?,
        profile,
        host_uplink: host_uplink(args)?,
        ..d
    };
    print_json(&probe::run(&cfg)?)
}

fn mixed(args: &Args) -> Result<(), String> {
    let adaptive = args.or("adaptive-bulk", false)?;
    let pace = args.get::<NonZeroU64>("pace-kib")?;
    let bulk_rate = args.bulk_rate()?;
    let mut profile = named_profile("wifi")?;
    apply_down_cap(args, &mut profile)?;
    let host_uplink = host_uplink(args)?;
    let mixed_uplink_step = args
        .get::<u64>("step-down-kbit")?
        .map(|kbit| {
            kbit.checked_mul(125)
                .and_then(NonZeroU64::new)
                .filter(|rate| host_uplink.is_some_and(|uplink| *rate < uplink.rate_bytes_per_s))
                .ok_or("--step-down-kbit needs a positive rate below --host-up-kbit")
        })
        .transpose()?;
    let seconds = args.or("seconds", 12.0)?;
    if mixed_uplink_step.is_some() && seconds < 3.0 {
        return Err("the combined fault test requires at least three seconds".into());
    }
    let mut cfg = ProbeConfig {
        address_family: args.address_family()?,
        clients_per_room: 16,
        seconds,
        loop_mode: LoopMode::Wait(4),
        profile,
        seed: args.or("seed", 1)?,
        link_stats_every_ms: 250,
        host_uplink,
        mixed_uplink_step,
        transfer_clients: args.or("transfer-clients", NonZeroUsize::MIN)?,
        ..ProbeConfig::default()
    };
    let workloads = [(0, "control", None), (128, "burst", None)];
    let mut scenarios = Vec::new();
    for (queue, label) in [(None, "default"), (Some(3072), "small")] {
        cfg.lossy_send_queue_bytes = queue;
        for (chunks, workload, pace) in workloads
            .into_iter()
            .chain(pace.map(|rate| (128, "paced", Some(rate))))
        {
            cfg.label = format!("{label}-{workload}");
            eprintln!("running {} ({} s)", cfg.label, cfg.seconds);
            let report = match pace {
                Some(rate) => probe::run_paced(&cfg, chunks, rate),
                None => probe::run_mixed(&cfg, chunks),
            }?;
            scenarios.push(report);
        }
        if let Some(rate) = bulk_rate {
            cfg.label = format!("{label}-budgeted");
            eprintln!("running {} ({} s)", cfg.label, cfg.seconds);
            scenarios.push(probe::run_budgeted(&cfg, 128, rate)?);
            if adaptive && queue.is_some() {
                cfg.label = format!("{label}-adaptive");
                eprintln!("running {} ({} s)", cfg.label, cfg.seconds);
                scenarios.push(probe::run_adaptive(&cfg, 128, rate)?);
            }
        }
    }
    print_json(&json!({
        "family": args.flags.get("family").map_or("ipv4", String::as_str),
        "profile": profile,
        "seed": cfg.seed,
        "bulk_bytes_per_second": bulk_rate,
        "step_down_bytes_per_second": mixed_uplink_step,
        "scenarios": scenarios,
    }))
}

fn apply_down_cap(args: &Args, profile: &mut Profile) -> Result<(), String> {
    if let Some(kbit) = args.get::<u64>("down-kbit")? {
        profile.down.rate_bytes_per_s = kbit
            .checked_mul(125)
            .filter(|rate| *rate > 0)
            .ok_or("--down-kbit must be a positive rate")?;
        if profile.down.queue_bytes == 0 {
            profile.down.queue_bytes = 4096;
        }
    }
    Ok(())
}

fn host_uplink(args: &Args) -> Result<Option<HostUplink>, String> {
    let queue = args.get::<NonZeroUsize>("host-up-queue-bytes")?;
    let Some(kbit) = args.get::<u64>("host-up-kbit")? else {
        if queue.is_some() {
            return Err("--host-up-queue-bytes requires --host-up-kbit".into());
        }
        return Ok(None);
    };
    let rate_bytes_per_s = kbit
        .checked_mul(125)
        .and_then(NonZeroU64::new)
        .ok_or("--host-up-kbit must be a positive rate that fits in bytes per second")?;
    Ok(Some(HostUplink {
        rate_bytes_per_s,
        queue_bytes: queue.map_or(65536, NonZeroUsize::get),
    }))
}

/// A list of values, comma-separated.
fn list<T: FromStr>(name: &str, v: &str) -> Result<Vec<T>, String> {
    v.split(',')
        .map(|s| {
            s.trim()
                .parse()
                .map_err(|_| format!("--{name}: cannot read {s:?}"))
        })
        .collect()
}

fn mode_named(name: &str, ms: u64) -> Result<LoopMode, String> {
    match name {
        "sleep" => Ok(LoopMode::Sleep(ms)),
        "wait" => Ok(LoopMode::Wait(ms)),
        other => Err(format!("unknown loop mode {other:?}; known: sleep, wait")),
    }
}

fn capacity_run(args: &Args) -> Result<(), String> {
    let d = CapacityConfig::default();
    let ms = args.or("ms", 4)?;
    let modes: Vec<LoopMode> = match args.get::<String>("modes")? {
        Some(v) => v
            .split(',')
            .map(|m| mode_named(m.trim(), ms))
            .collect::<Result<_, _>>()?,
        None => vec![LoopMode::Sleep(ms), LoopMode::Wait(ms)],
    };
    let cfg = CapacityConfig {
        sizes: match args.get::<String>("sizes")? {
            Some(v) => list("sizes", &v)?,
            None => d.sizes.clone(),
        },
        modes,
        seconds: args.or("seconds", d.seconds)?,
        down_bytes: args.or("down-bytes", d.down_bytes)?,
        down_hz: args.or("down-hz", d.down_hz)?,
        up_bytes: args.or("up-bytes", d.up_bytes)?,
        up_hz: args.or("up-hz", d.up_hz)?,
        join_timeout: std::time::Duration::from_secs_f64(
            args.or("join-timeout-s", d.join_timeout.as_secs_f64())?,
        ),
        link_stats_every_ms: args.or("stats-every-ms", d.link_stats_every_ms)?,
        ..d
    };
    let exe = std::env::current_exe().map_err(|e| format!("cannot find this binary: {e}"))?;
    print_json(&capacity::capacity(&exe, &cfg))
}

fn capacity_host(args: &Args) -> Result<(), String> {
    let ms = args.or("ms", 4)?;
    let mode: String = args.or("mode", "sleep".to_string())?;
    capacity::host_child(&HostArgs {
        clients: args.get("clients")?.ok_or("--clients is required")?,
        mode: mode_named(&mode, ms)?,
        seconds: args.or("seconds", 20.0)?,
        down_bytes: args.or("down-bytes", 1000)?,
        down_hz: args.or("down-hz", 60)?,
        link_stats_every_ms: args.or("stats-every-ms", 1000)?,
    })
}

fn host(args: &Args) -> Result<(), String> {
    let cfg = RemoteHostConfig {
        port: args.or("port", 0)?,
        down_bytes: args.or("down-bytes", 1000)?,
        down_hz: args.or("down-hz", 60)?,
        loop_mode: args.loop_mode()?,
        seconds: args.get("seconds")?,
        lossy_send_queue_bytes: args.get("lossy-queue-bytes")?,
    };
    let report = probe::remote_host(&cfg, |port, token| {
        println!("port: {port}");
        println!("token: {token}");
        println!(
            "join with: fray-netlab probe --addr <this machine's address>:{port} --token {token}"
        );
    })?;
    print_json(&report)
}

fn remote_probe(args: &Args) -> Result<(), String> {
    let cfg = RemoteProbeConfig {
        up_bytes: args.or("up-bytes", 100)?,
        up_hz: args.or("up-hz", 60)?,
        loop_mode: args.loop_mode()?,
        seconds: args.or("seconds", 10.0)?,
        lossy_send_queue_bytes: args.get("lossy-queue-bytes")?,
    };
    print_json(&probe::remote_probe(&dial(args)?, &cfg)?)
}

fn dial(args: &Args) -> Result<Dial, String> {
    Ok(Dial {
        addr: args.get("addr")?.ok_or("--addr is required")?,
        token: args.get("token")?.ok_or("--token is required")?,
    })
}

fn wan_host(args: &Args) -> Result<(), String> {
    let cfg = WanHostConfig {
        port: args.or("port", 0)?,
        clients: args.or("clients", 16)?,
        transfer_clients: args.or("transfer-clients", 0)?,
        pace_kib: args.get("pace-kib")?,
        bulk_rate: args.bulk_rate()?,
        adaptive_bulk: args.or("adaptive-bulk", false)?,
        seconds: args.or("seconds", 10.0)?,
        clock_group: args.get("clock-group")?,
    };
    let ingress = args.get("relay-ingress")?;
    let report = match wan_rendezvous(args)? {
        Some(routes) => probe::wan_host_by_code(&cfg, routes, ingress, |port, code| {
            eprintln!("{}", json!({"port": port, "room_code": code}));
        }),
        None if ingress.is_some() => {
            return Err(
                "--relay-ingress needs --rendezvous-relay or --stun for room-code setup".into(),
            );
        }
        None => probe::wan_host(&cfg, |port, token| {
            eprintln!("{}", json!({"port": port, "token": token}));
        }),
    }?;
    print_json(&report)
}

fn wan_probe(args: &Args) -> Result<(), String> {
    let seconds = args.or("seconds", 10.0)?;
    let bulk_rate = args.bulk_rate()?;
    let clock_group = args.flags.get("clock-group").map(String::as_str);
    let report = match (args.flags.get("room-code"), wan_rendezvous(args)?) {
        (Some(code), Some(routes)) => {
            if args.flags.contains_key("addr") || args.flags.contains_key("token") {
                return Err("--room-code cannot be combined with --addr or --token".into());
            }
            probe::wan_probe_by_code(code, routes, seconds, bulk_rate, clock_group)
        }
        (None, None) => probe::wan_probe(&dial(args)?, seconds, bulk_rate, clock_group),
        _ => {
            return Err(
                "supply --room-code with --rendezvous-relay or --stun for a room-code join".into(),
            )
        }
    }?;
    print_json(&report)
}

fn wan_rendezvous(args: &Args) -> Result<Option<WanRendezvous<'_>>, String> {
    let relay = args.flags.get("rendezvous-relay").map(String::as_str);
    let stun = args.flags.get("stun").map(String::as_str);
    if stun.is_some_and(|endpoint| {
        !endpoint.rsplit_once(':').is_some_and(|(host, port)| {
            !host.is_empty() && port.parse::<std::num::NonZeroU16>().is_ok()
        })
    }) {
        return Err("--stun requires HOST:PORT with a nonzero UDP port".into());
    }
    if relay.is_some_and(|url| !url.starts_with("wss://") && !url.starts_with("ws://")) {
        return Err("--rendezvous-relay requires a WebSocket URL".into());
    }
    Ok((relay.is_some() || stun.is_some()).then_some(WanRendezvous { relay, stun }))
}

fn shape(args: &Args) -> Result<(), String> {
    use std::{
        io::{self, BufRead, Write},
        net::SocketAddr,
    };

    let host: SocketAddr = args.get("addr")?.ok_or("--addr is required")?;
    if !host.ip().is_loopback() || host.port() == 0 {
        return Err("--addr must be a loopback address with a nonzero port".into());
    }
    let name: String = args.or("profile", "clean".to_string())?;
    let mut profile = named_profile(&name)?;
    if let Some(delay) = args.get("delay-ms")? {
        profile.up.delay_ms = delay;
        profile.down.delay_ms = delay;
    }
    apply_down_cap(args, &mut profile)?;
    let seed = args.or("seed", 1)?;
    let host_uplink = host_uplink(args)?;
    let shaper = Shaper::spawn_with_host_uplink(host, profile, seed, host_uplink)
        .map_err(|e| e.to_string())?;
    let mut ready = json!({"addr": shaper.front_addr(), "profile": profile, "seed": seed});
    if let Some(config) = host_uplink {
        ready["host_uplink"] = json!(config);
    }
    print_json(&ready)?;
    io::stdout().flush().map_err(|e| e.to_string())?;
    for command in io::stdin().lock().lines() {
        let command = command.map_err(|e| e.to_string())?;
        let status = match command.trim() {
            "" => break,
            "offline" | "online" => {
                let offline = command.trim() == "offline";
                shaper.set_offline(offline);
                json!({"offline": offline})
            }
            "down-offline" | "down-online" => {
                let offline = command.trim() == "down-offline";
                shaper.set_downstream_offline(offline);
                json!({"downstream_offline": offline})
            }
            other => return Err(format!("unknown shape command {other:?}")),
        };
        print_json(&status)?;
        io::stdout().flush().map_err(|e| e.to_string())?;
    }
    print_json(&shaper.stats())
}
