//! `fray-netlab`: the baseline runner, a one-off run, and the remote host and
//! probe.
//!
//! ```text
//! fray-netlab baseline [--seconds N] [--only P0,P1,...] [--lossy-queue-bytes N]
//! fray-netlab run [--profile NAME] [--seconds N] [--rooms N] [--clients N]
//!                 [--sleep-ms N | --wait-ms N] [--down-bytes N] [--down-hz N]
//!                 [--up-bytes N] [--up-hz N] [--loss F] [--delay-ms N]
//!                 [--lossy-queue-bytes N]
//! fray-netlab host [--port N] [--down-bytes N] [--down-hz N] [--sleep-ms N | --wait-ms N]
//!                  [--seconds N]
//!                  [--lossy-queue-bytes N]
//! fray-netlab probe --addr HOST:PORT --token HEX [--seconds N] [--up-bytes N]
//!                   [--up-hz N] [--sleep-ms N | --wait-ms N] [--lossy-queue-bytes N]
//! ```

use std::collections::HashMap;
use std::process::ExitCode;
use std::str::FromStr;

use fray_netlab::baseline_scenarios;
use fray_netlab::probe::{self, Dial, LoopMode, ProbeConfig, RemoteHostConfig, RemoteProbeConfig};
use fray_netlab::shaper::{DirProfile, Profile, PROFILE_NAMES};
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

const USAGE: &str = "usage: fray-netlab baseline | run | host | probe  (see the README)";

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
    match args.command.as_str() {
        "baseline" => baseline(&args),
        "run" => run(&args),
        "host" => host(&args),
        "probe" => remote_probe(&args),
        other => Err(format!("unknown command {other}")),
    }
}

fn print_json(v: &impl serde::Serialize) -> Result<(), String> {
    println!("{}", serde_json::to_string(v).map_err(|e| e.to_string())?);
    Ok(())
}

fn baseline(args: &Args) -> Result<(), String> {
    let seconds = args.or("seconds", 20.0)?;
    let only: Option<String> = args.get("only")?;
    let queue: Option<usize> = args.get("lossy-queue-bytes")?;
    let mut results = Vec::new();
    for mut s in baseline_scenarios(seconds) {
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

fn run(args: &Args) -> Result<(), String> {
    let name: String = args.or("profile", "clean".to_string())?;
    let mut profile = Profile::named(&name).ok_or_else(|| {
        format!(
            "unknown profile {name}; known: {}",
            PROFILE_NAMES.join(", ")
        )
    })?;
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
        rooms: args.or("rooms", d.rooms)?,
        clients_per_room: args.or("clients", d.clients_per_room)?,
        down_bytes: args.or("down-bytes", d.down_bytes)?,
        down_hz: args.or("down-hz", d.down_hz)?,
        up_bytes: args.or("up-bytes", d.up_bytes)?,
        up_hz: args.or("up-hz", d.up_hz)?,
        seconds: args.or("seconds", d.seconds)?,
        loop_mode: args.loop_mode()?,
        lossy_send_queue_bytes: args.get("lossy-queue-bytes")?,
        profile,
        ..d
    };
    print_json(&probe::run(&cfg)?)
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
    let dial = Dial {
        addr: args.get("addr")?.ok_or("--addr is required")?,
        token: args.get("token")?.ok_or("--token is required")?,
    };
    let cfg = RemoteProbeConfig {
        up_bytes: args.or("up-bytes", 100)?,
        up_hz: args.or("up-hz", 60)?,
        loop_mode: args.loop_mode()?,
        seconds: args.or("seconds", 10.0)?,
        lossy_send_queue_bytes: args.get("lossy-queue-bytes")?,
    };
    print_json(&probe::remote_probe(&dial, &cfg)?)
}
