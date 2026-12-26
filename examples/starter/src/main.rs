//! Command line for the starter game: `host` and `join`.
//!
//! LAN only by default. `--code` switches to room codes over public Nostr
//! relays, which see the lookup (not the game messages).

mod report;

use std::fmt::Arguments;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use fray_net::{discovery, ClientHandle, Identity, LanRoom, NetConfig, RoomInfo, UdpAddressFamily};
use fray_starter::{ClientNote, ClientSession, HostNote, HostSession, APP_TAG, BULK_DEMO_CHUNKS};
use report::{HostStateTrace, MatchReport, Outcome};

const USAGE: &str = "\
fray-starter: a tiny game that shows how to use Fray.

USAGE
  fray-starter host [OPTIONS]
  fray-starter join [OPTIONS]

COMMON OPTIONS
  --name NAME        Your player name, or the room name for a host (default: player)
  --data-dir DIR     Keep a persistent identity key in DIR (default: a new identity each run)
  --lan-port PORT    UDP port of the LAN beacon (default: Fray's default)
  --seconds N        Stop after N seconds (default: run until the other side goes)
  --code             Use room codes over Nostr relays instead of LAN only.
                     The relays you reach can see that a lookup happened and your
                     IP address, and so can the STUN servers asked for your public
                     address; they do not see game messages.
  --code-relay URL   Repeat with --code to use only the specified signalling relays.
  --stun HOST:PORT   Repeat to use only these address observers for online discovery.
  --no-stun          Skip address observers during online discovery.
  --public-relay URL List or find an open game at the given relay. The host's
                     game identity is public. STUN and UDP work as in --code.

HOST OPTIONS
  --quic-port PORT   Use a fixed UDP game port.
  --no-upnp          Skip the automatic router port mapping.
  --no-lan-beacon    Suppress LAN announcements for an online room.
  --relay-ingress IP:PORT
                     With --code or --public-relay: advertise this operator-run UDP
                     fallback. Repeat for multiple regions. Each tunnel must
                     already route to --quic-port.
  --max-players N    Seats (2 to 8, default 4); the host's own seat counts unless --dedicated
  --dedicated        The host has no player of its own (all seats are for remote players)
  --until-empty      Stop once a player has joined and then everyone has left
  --bulk-demo        Send each player an optional paced 32 KiB transfer during play
  --state-trace FILE Write snapshot ticks and sender progress to a new JSON file on exit

JOIN OPTIONS
  --addr HOST:PORT   Join a host directly, with --token (skips LAN discovery)
  --token HEX        The LAN token the host printed
  --keep-plan FILE   Choose a saved Keep from a trusted local match plan.
                     Requires --data-dir, --code and --code-relay.
  --room-code CODE   With --code: the room code the host printed
  --find-seconds N   How long to look for a LAN or public room (default 10)
  --report-json      Write one match report to stdout and progress to stderr.
                     Requires --seconds N with N greater than zero.
";

#[derive(Default)]
struct Options {
    name: Option<String>,
    data_dir: Option<PathBuf>,
    lan_port: Option<u16>,
    seconds: Option<u64>,
    public_relays: bool,
    code_relays: Vec<String>,
    stun: Vec<String>,
    no_stun: bool,
    no_upnp: bool,
    no_lan_beacon: bool,
    public_discovery: Option<String>,
    quic_port: Option<u16>,
    relay_ingress: Vec<SocketAddr>,
    max_players: Option<u8>,
    dedicated: bool,
    until_empty: bool,
    bulk_demo: bool,
    state_trace: Option<PathBuf>,
    addr: Option<String>,
    token: Option<String>,
    room_code: Option<String>,
    keep_plan: Option<PathBuf>,
    find_seconds: Option<u64>,
    report_json: bool,
}

fn parse(mut args: impl Iterator<Item = String>) -> Result<Options, String> {
    let mut o = Options::default();
    while let Some(flag) = args.next() {
        let mut value = |what: &str| {
            args.next()
                .filter(|v| !v.starts_with("--"))
                .ok_or_else(|| format!("{flag} needs {what}"))
        };
        match flag.as_str() {
            "--name" => o.name = Some(value("a name")?),
            "--data-dir" => o.data_dir = Some(PathBuf::from(value("a directory")?)),
            "--lan-port" => o.lan_port = Some(number(&flag, &value("a port")?)?),
            "--seconds" => o.seconds = Some(number(&flag, &value("a number")?)?),
            "--code" => o.public_relays = true,
            "--code-relay" => o.code_relays.push(value("a relay WebSocket URL")?),
            "--stun" => o.stun.push(value("HOST:PORT")?),
            "--no-stun" => o.no_stun = true,
            "--no-upnp" => o.no_upnp = true,
            "--no-lan-beacon" => o.no_lan_beacon = true,
            "--public-relay" => o.public_discovery = Some(value("a relay WebSocket URL")?),
            "--quic-port" => o.quic_port = Some(number(&flag, &value("a port")?)?),
            "--relay-ingress" => o.relay_ingress.push(number(&flag, &value("IP:PORT")?)?),
            "--max-players" => o.max_players = Some(number(&flag, &value("a number")?)?),
            "--dedicated" => o.dedicated = true,
            "--until-empty" => o.until_empty = true,
            "--bulk-demo" => o.bulk_demo = true,
            "--state-trace" => o.state_trace = Some(value("a trace file path")?.into()),
            "--addr" => o.addr = Some(value("HOST:PORT")?),
            "--token" => o.token = Some(value("the token")?),
            "--keep-plan" => o.keep_plan = Some(value("a trusted local match plan")?.into()),
            "--room-code" => o.room_code = Some(value("the code")?),
            "--find-seconds" => o.find_seconds = Some(number(&flag, &value("a number")?)?),
            "--report-json" => o.report_json = true,
            other => return Err(format!("unknown option {other}")),
        }
    }
    if o.keep_plan.is_some()
        && (o.data_dir.is_none()
            || !o.public_relays
            || o.code_relays.is_empty()
            || o.room_code.is_some()
            || o.addr.is_some()
            || o.token.is_some()
            || o.public_discovery.is_some())
    {
        return Err(
            "--keep-plan requires --data-dir, --code and --code-relay without another join method"
                .into(),
        );
    }
    let online = o.public_relays || o.public_discovery.is_some();
    if o.no_stun && !o.stun.is_empty() {
        return Err("Choose either --no-stun or --stun".into());
    }
    if (o.no_stun || !o.stun.is_empty() || o.no_lan_beacon) && !online {
        return Err("Address discovery and beacon options require online discovery".into());
    }
    if !o.code_relays.is_empty() && (!o.public_relays || o.addr.is_some()) {
        return Err("--code-relay requires --code without a direct address".into());
    }
    if !o
        .code_relays
        .iter()
        .chain(&o.public_discovery)
        .all(|r| valid_relay(r))
    {
        return Err("A signalling relay needs a ws:// or wss:// URL with a host".into());
    }
    if !o.stun.iter().all(|s| valid_observer(s)) {
        return Err("--stun requires HOST:PORT with a nonzero port".into());
    }
    if o.public_discovery.is_some()
        && (o.public_relays || o.room_code.is_some() || o.addr.is_some())
    {
        return Err("--public-relay chooses discovery without a code or direct address".into());
    }
    if !o.relay_ingress.is_empty()
        && (o.quic_port.unwrap_or(0) == 0 || (!o.public_relays && o.public_discovery.is_none()))
    {
        return Err("--relay-ingress requires a fixed --quic-port and online hosting".into());
    }
    Ok(o)
}

fn valid_relay(value: &str) -> bool {
    let Some(rest) = value
        .strip_prefix("wss://")
        .or_else(|| value.strip_prefix("ws://"))
    else {
        return false;
    };
    !rest.starts_with('/')
        && !value.contains(['\\', '#'])
        && !value.chars().any(char::is_whitespace)
        && url::Url::parse(value).is_ok_and(|url| {
            url.has_host()
                && url.port() != Some(0)
                && url.username().is_empty()
                && url.password().is_none()
        })
}

fn valid_observer(value: &str) -> bool {
    if let Ok(addr) = value.parse::<SocketAddr>() {
        return addr.port() != 0;
    }
    let Some((host, port)) = value.rsplit_once(':') else {
        return false;
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    host.len() <= 253
        && host.split('.').all(|part| {
            (1..=63).contains(&part.len())
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<std::num::NonZeroU16>().is_ok()
}

fn number<T: std::str::FromStr>(flag: &str, text: &str) -> Result<T, String> {
    text.parse()
        .map_err(|_| format!("{flag}: '{text}' is not a valid number"))
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let command = args.next();
    let options = match parse(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    if options.keep_plan.is_some() && command.as_deref() != Some("join") {
        eprintln!("--keep-plan requires join");
        return ExitCode::from(2);
    }
    if (options.no_upnp || options.no_lan_beacon) && command.as_deref() != Some("host") {
        eprintln!("--no-upnp and --no-lan-beacon require host");
        return ExitCode::from(2);
    }
    if options.report_json
        && (command.as_deref() != Some("join") || options.seconds.unwrap_or(0) == 0)
    {
        eprintln!("--report-json requires join with a positive --seconds value");
        return ExitCode::from(2);
    }
    if options.state_trace.is_some() && command.as_deref() != Some("host") {
        eprintln!("--state-trace requires host");
        return ExitCode::from(2);
    }
    if (options.quic_port.is_some() || !options.relay_ingress.is_empty())
        && command.as_deref() != Some("host")
    {
        eprintln!("--quic-port and --relay-ingress require host");
        return ExitCode::from(2);
    }
    if options.bulk_demo && command.as_deref() != Some("host") {
        eprintln!("--bulk-demo requires host");
        return ExitCode::from(2);
    }
    let result = match command.as_deref() {
        Some("host") => run_host(&options),
        Some("join") => run_join(&options),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

/// The config and identity both commands need.
fn setup(o: &Options) -> Result<(NetConfig, Identity), String> {
    let data_dir = o
        .data_dir
        .clone()
        .unwrap_or_else(|| std::env::temp_dir().join(APP_TAG));
    let mut config = NetConfig::new(data_dir, APP_TAG);
    if let Some(relay) = &o.public_discovery {
        config.relays = vec![relay.clone()];
        config.relay_fallback = false;
        config.lan_beacon = false;
    } else if !o.code_relays.is_empty() {
        config.relays.clone_from(&o.code_relays);
        config.relay_fallback = false;
    } else if !o.public_relays {
        config = config.lan_only();
    }
    if o.no_stun {
        config.stun.clear();
    } else if !o.stun.is_empty() {
        config.stun.clone_from(&o.stun);
    }
    // Fray uses this flag to suppress automatic UPnP. It never starts a VPN.
    config.vpn_active |= o.no_upnp;
    config.lan_beacon &= !o.no_lan_beacon;
    if let Some(port) = o.lan_port {
        config.lan_port = port;
    }
    // With a data directory the identity key is kept between runs; without
    // one, every run is a new, throwaway identity and nothing is written.
    let identity = match &o.data_dir {
        Some(dir) => Identity::load_or_create(dir)?,
        None => Identity::ephemeral(),
    };
    Ok((config, identity))
}

const STATE_EVERY: Duration = Duration::from_millis(50);
const POSITION_EVERY: Duration = Duration::from_millis(100);

fn next_deadline(deadline: Instant, now: Instant, period: Duration) -> Instant {
    let next = deadline + period;
    if next <= now {
        // A whole interval was missed. Resume with a fresh snapshot or input.
        now + period
    } else {
        next
    }
}

fn run_host(o: &Options) -> Result<(), String> {
    let (mut config, identity) = setup(o)?;
    config.host_has_player = !o.dedicated;
    config.quic_port = o.quic_port.unwrap_or(0);
    if let Some((&first, rest)) = o.relay_ingress.split_first() {
        config.advertise_relay = Some(first);
        config.additional_relay_ingresses = rest.to_vec();
    }
    let name = o.name.clone().unwrap_or_else(|| "player".into());
    let room = RoomInfo {
        name: name.clone(),
        max_players: o.max_players.unwrap_or(4),
    };
    if o.public_relays {
        println!(
            "Room-code lookups go through Nostr relays, which can see them and your IP address."
        );
    }
    let scope = o
        .public_discovery
        .as_ref()
        .map(|_| starter_scope(&config))
        .transpose()?;
    let mut trace = o
        .state_trace
        .as_deref()
        .map(HostStateTrace::open)
        .transpose()
        .map_err(|e| format!("Could not open host state trace: {e}"))?;
    let mut session = HostSession::new(fray_net::host(&config, &identity, room));
    if trace.is_some() {
        session.handle().enable_lossy_receive_timing();
    }
    if o.bulk_demo {
        session = session.with_bulk_demo();
    }
    let end = o.seconds.map(|s| Instant::now() + Duration::from_secs(s));
    let started = Instant::now();
    let mut next_state = started;
    let mut next_report = started + Duration::from_secs(1);
    let mut last_relay_status = None;
    let mut ever_joined = false;
    // The CLI has no display to pace it. Poll as soon as an event arrives
    // or a local deadline comes due.
    let waiter = session.handle().waiter();
    let result = 'hosting: loop {
        let now = Instant::now();
        let mut failed = None;
        for note in session.poll(now) {
            match note {
                HostNote::Ready { code } => {
                    if let Some(scope) = &scope {
                        match session.handle().enable_public_discovery(scope.clone()) {
                            Ok(opening) => println!("Discoverable room: {}", opening.room_key),
                            Err(error) => break 'hosting Err(error),
                        }
                    } else {
                        announce(&session, &code);
                    }
                }
                HostNote::PlayerJoined { player, name } => {
                    ever_joined = true;
                    println!("player {player} joined: {name}");
                }
                HostNote::PlayerLeft {
                    player,
                    name,
                    reason,
                } => println!("player {player} left: {name} ({reason:?})"),
                HostNote::Refused { why } => println!("refused a peer: {why}"),
                HostNote::Failed { reason } => failed = Some(reason),
            }
        }
        if let Some(reason) = failed {
            break Err(format!("Hosting failed: {reason}"));
        }
        if !o.dedicated {
            // The host is player 0 and drifts along a line so there is
            // something to see.
            let t = (now - started).as_millis() as i64 / 100;
            session.set_host_position((t % 100 * 10) as i16, 0);
        }
        if now >= next_state {
            let before = trace
                .as_ref()
                .filter(|trace| trace.is_recording())
                .and_then(|_| session.single_remote_link_stats());
            session.broadcast_state();
            if let Some(trace) = &mut trace {
                trace.record(
                    session.state_tick(),
                    started.elapsed(),
                    before,
                    session.take_max_input_wait(),
                );
            }
            next_state = next_deadline(next_state, now, STATE_EVERY);
        }
        if now >= next_report {
            next_report = now + Duration::from_secs(1);
            if o.public_relays {
                let (connected, configured) = session.handle().relays_connected();
                if configured > 0 && last_relay_status != Some((connected, configured)) {
                    println!("Room-code relay connections: {connected}/{configured}");
                    last_relay_status = Some((connected, configured));
                }
            }
            if let Some(view) = session.players().first() {
                println!("player {} is at ({}, {})", view.player, view.x, view.y);
            }
        }
        if end.is_some_and(|end| now >= end) {
            println!("Time is up; closing the room.");
            break Ok(());
        }
        if o.until_empty && ever_joined && session.players().is_empty() {
            println!("Everyone has left; closing the room.");
            break Ok(());
        }
        let mut wake_at = next_state.min(next_report).min(end.unwrap_or(next_state));
        if o.bulk_demo {
            let now = Instant::now();
            session.poll_bulk(now);
            wake_at = wake_at.min(now + Duration::from_millis(4));
        }
        waiter.wait(wake_at.saturating_duration_since(Instant::now()));
    };
    session.shutdown();
    let written = trace
        .map(HostStateTrace::finish)
        .transpose()
        .map(|_| ())
        .map_err(|e| format!("Could not write host state trace: {e}"));
    result.and(written)
}

fn announce(session: &HostSession, code: &str) {
    let handle = session.handle();
    println!("Room code: {code}");
    if let Some(addr) = handle.local_addr() {
        println!("LAN port: {}", addr.port());
    }
    println!("LAN token: {}", handle.lan_token());
    println!(
        "Join from another terminal with: fray-starter join --addr 127.0.0.1:{} --token {}",
        handle.local_addr().map_or(0, |a| a.port()),
        handle.lan_token()
    );
}

fn choose_host(plan: &[u8], identity: &Identity, now: u64) -> Result<[u8; 32], String> {
    fray_keep::selection::select_host(
        plan,
        identity.pubkey().to_bytes(),
        now,
        fray_net::MAX_PLAYERS,
    )
    .ok_or_else(|| "No eligible Keep in the local match plan".to_owned())
}

fn choose_invite(host: [u8; 32], keeps: &[fray_keep::Keep]) -> Result<fray_keep::Invite, String> {
    let (_, secret) = keeps
        .iter()
        .filter_map(fray_keep::Keep::keys)
        .find(|(key, _)| *key == host)
        .ok_or("No saved pass for the chosen Keep")?;
    Ok(fray_keep::Invite {
        host_key: host,
        secret,
    })
}

fn start_join(
    o: &Options,
    config: &NetConfig,
    identity: &Identity,
    report: &mut MatchReport,
) -> Result<ClientHandle, String> {
    let timeout = Duration::from_secs(o.find_seconds.unwrap_or(10));
    if o.public_discovery.is_some() {
        report.discovery_started = Some(Instant::now());
        let mut browser = discovery::Browser::new(starter_scope(config)?, config)?;
        let started = Instant::now();
        while started.elapsed() < timeout {
            if let Some(listing) = browser.poll().max_by_key(|room| room.created_at()) {
                report.join_started = Some(Instant::now());
                join_log(o, format_args!("Found public room {}", listing.room_key()));
                return listing.join(config, identity);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        return Err("No compatible public room found on the relay.".into());
    }
    if let Some(plan) = &o.keep_plan {
        use std::io::Read;
        let mut bytes = Vec::new();
        std::fs::File::open(plan)
            .and_then(|file| file.take(256 * 1024 + 1).read_to_end(&mut bytes))
            .map_err(|_| "Cannot read the local match plan")?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| "Cannot check match plan expiry")?
            .as_secs();
        let host = choose_host(&bytes, identity, now)?;
        let keeps = fray_keep::Keeps::load(config.data_dir.join("keeps.json"))
            .map_err(|_| "Cannot read saved Keeps")?;
        let invite = choose_invite(host, keeps.list())?;
        report.join_started = Some(Instant::now());
        return Ok(fray_net::join_invite(
            config,
            identity,
            &invite.secret,
            invite.host_key,
        ));
    }
    if o.public_relays {
        let code = o
            .room_code
            .as_deref()
            .ok_or("--code needs --room-code CODE")?;
        report.join_started = Some(Instant::now());
        return Ok(fray_net::join(config, identity, code));
    }
    if let Some(addr) = &o.addr {
        let addr = addr
            .parse()
            .map_err(|e| format!("'{addr}' is not HOST:PORT ({e})"))?;
        let token = o.token.as_deref().ok_or("--addr needs --token")?;
        report.join_started = Some(Instant::now());
        return Ok(fray_net::join_addr(config, identity, addr, token));
    }
    report.discovery_started = Some(Instant::now());
    let room = find_lan_room(config, timeout).ok_or("No room found on the LAN.")?;
    report.join_started = Some(Instant::now());
    join_log(
        o,
        format_args!("Found room {:?} ({})", room.name, room.code),
    );
    Ok(fray_net::join_lan(config, identity, &room))
}

fn starter_scope(config: &NetConfig) -> Result<discovery::Scope, String> {
    discovery::Scope::new("dev.forgesworn.fray.starter", 1, config)
}

fn find_lan_room(config: &NetConfig, timeout: Duration) -> Option<LanRoom> {
    let mut browser = fray_net::lan_browse(config);
    let started = Instant::now();
    while started.elapsed() < timeout {
        if let Some(room) = browser.poll().into_iter().next() {
            return Some(room);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    None
}

fn run_join(o: &Options) -> Result<(), String> {
    let mut report = MatchReport::default();
    let result = play(o, &mut report);
    if o.report_json {
        let method = if o.keep_plan.is_some() {
            "keep"
        } else if o.public_discovery.is_some() {
            "public_discovery"
        } else if o.public_relays {
            "room_code"
        } else if o.addr.is_some() {
            "direct"
        } else {
            "lan"
        };
        let value = report.json(
            method,
            o.seconds.unwrap_or_default(),
            &result,
            Instant::now(),
        );
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "{value}").map_err(|e| format!("Could not write match report: {e}"))?;
    }
    match result? {
        Outcome::Completed => Ok(()),
        _ if !o.report_json => Ok(()),
        Outcome::Disconnected => Err("The connection ended before the match deadline.".into()),
        Outcome::JoinTimedOut => {
            Err("The match deadline passed before the connection opened.".into())
        }
        Outcome::NoGameplay => Err("The match ended without exchanging gameplay updates.".into()),
    }
}

fn join_log(o: &Options, message: Arguments<'_>) {
    if o.report_json {
        eprintln!("{message}");
    } else {
        println!("{message}");
    }
}

fn play(o: &Options, report: &mut MatchReport) -> Result<Outcome, String> {
    let (config, identity) = setup(o)?;
    let name = o.name.clone().unwrap_or_else(|| "player".into());
    let handle = start_join(o, &config, &identity, report)?;
    if o.report_json {
        handle.enable_lossy_receive_timing();
    }
    let waiter = handle.waiter();
    let mut session = ClientSession::new(handle, &name);
    let started = Instant::now();
    report.match_started = Some(started);
    let duration = o.seconds.map(Duration::from_secs);
    let mut next_position = started;
    let mut bulk_reported = false;
    let result = 'frames: loop {
        let now = Instant::now();
        report.sample_link(session.link_stats(), now, o.report_json);
        report.polled(now);
        let notes = session.poll_with_receive_times();
        let accepted_at = Instant::now();
        for (note, received_at) in notes {
            match note {
                ClientNote::Joining(stage) => {
                    report.last_join_stage = Some(stage);
                    join_log(o, format_args!("joining: {stage:?}"));
                }
                ClientNote::Connected { host_name } => {
                    report.connected = Some(now);
                    report.route = session.path();
                    join_log(o, format_args!("connected to {host_name:?}"));
                }
                ClientNote::Welcome { player } => {
                    report.welcomed = Some(now);
                    join_log(o, format_args!("welcome: you are player {player}"));
                }
                ClientNote::State { tick, players } => {
                    report.state(accepted_at, tick, received_at);
                    if report.states_received % 20 == 1 {
                        join_log(o, format_args!("state {tick}: {players:?}"));
                    }
                }
                ClientNote::JoinFailed(text) => break 'frames Err(text),
                ClientNote::HostGone(text) => join_log(o, format_args!("{text}")),
                ClientNote::BadMessage(text) => {
                    join_log(o, format_args!("ignored a message: {text}"))
                }
            }
        }
        if session.is_finished() {
            break Ok(Outcome::Disconnected);
        }
        if !bulk_reported && session.bulk_demo_complete() {
            bulk_reported = true;
            join_log(
                o,
                format_args!("received all {BULK_DEMO_CHUNKS} bulk demo chunks in order"),
            );
        }
        if now >= next_position {
            let n = i16::try_from(report.positions_submitted % 100).unwrap_or(0) * 10;
            if session.send_position(n, i16::from(session.player().unwrap_or(0)) * 100) {
                report.positions_submitted += 1;
            }
            next_position = next_deadline(next_position, now, POSITION_EVERY);
        }
        if duration.is_some_and(|duration| now.duration_since(started) >= duration) {
            join_log(o, format_args!("Time is up; leaving."));
            break Ok(report.at_deadline());
        }
        let now = Instant::now();
        let until_position = next_position.saturating_duration_since(now);
        let until_end = duration.map(|duration| duration.saturating_sub(now - started));
        waiter.wait(until_position.min(until_end.unwrap_or(until_position)));
    };
    report.match_ended = Some(Instant::now());
    let outcome = result?;
    join_log(
        o,
        format_args!(
            "sent {} positions, saw {} states",
            report.positions_submitted, report.states_received,
        ),
    );
    // Fray's view of the link: the last reading taken while it was up (the
    // link is gone once the host has left).
    if let Some(s) = report.last_link {
        let path = match s.udp_address_family {
            Some(UdpAddressFamily::Ipv4) => "IPv4 UDP",
            Some(UdpAddressFamily::Ipv6) => "IPv6 UDP",
            None => "virtual link",
        };
        join_log(
            o,
            format_args!(
                "link: round trip {:.1} ms, {} of {} packets lost, packet size {}, \
             lossy queue {} bytes, {} overflows, {} refused, {} dropped on arrival, {path}",
                f64::from(s.rtt_us) / 1000.0,
                s.lost_packets,
                s.sent_packets,
                s.mtu,
                s.lossy_send_queue_bytes,
                s.lossy_send_overflows,
                s.lossy_send_refused,
                s.lossy_inbound_dropped,
            ),
        );
    }
    session.shutdown();
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network(args: &[&str]) -> Result<NetConfig, String> {
        let options = parse(args.iter().map(|a| a.to_string()))?;
        setup(&options).map(|(config, _)| config)
    }

    #[test]
    fn custom_services_never_mix_in_the_built_in_lists() {
        let cfg = network(&[
            "--code",
            "--code-relay",
            "wss://one.invalid",
            "--code-relay",
            "wss://two.invalid",
            "--stun",
            "observer.invalid:3478",
            "--stun",
            "[::1]:3479",
            "--no-upnp",
            "--no-lan-beacon",
        ])
        .unwrap();
        assert_eq!(cfg.relays, ["wss://one.invalid", "wss://two.invalid"]);
        assert!(!cfg.relay_fallback);
        assert_eq!(cfg.stun, ["observer.invalid:3478", "[::1]:3479"]);
        assert!(cfg.vpn_active);
        assert!(!cfg.lan_beacon);
        assert!(cfg.advertise_relay.is_none());

        let online = network(&["--code", "--no-stun"]).unwrap();
        assert!(online.stun.is_empty());
        assert!(online.relay_fallback && !online.relays.is_empty());
        assert!(online.lan_beacon && !online.vpn_active);
        let listing = network(&["--public-relay", "wss://list.invalid", "--no-stun"]).unwrap();
        assert!(listing.stun.is_empty() && !listing.relay_fallback && !listing.lan_beacon);
        let default = network(&[]).unwrap();
        assert!(default.stun.is_empty() && default.relays.is_empty() && !default.relay_fallback);
    }

    #[test]
    fn conflicting_or_malformed_services_fail_before_launch() {
        for flag in ["--no-stun", "--no-upnp", "--no-lan-beacon"] {
            assert!(network(&["--code", "--name", flag]).is_err());
        }
        for url in [
            "wss://",
            "wss:///bad",
            "ws://bad:0",
            "wss://bad:65536",
            "ws://bad name",
            "wss://bad#fragment",
        ] {
            assert!(network(&[
                "--code",
                "--code-relay",
                "wss://ok.invalid",
                "--code-relay",
                url
            ])
            .is_err());
            assert!(network(&["--public-relay", url]).is_err());
        }
        for observer in [
            "http://bad:3478",
            "bad:port",
            ":3478",
            "host:65536",
            "[::1:3478",
        ] {
            assert!(network(&["--code", "--stun", "ok.invalid:3478", "--stun", observer]).is_err());
        }
        for args in [
            &["--code", "--stun", "bad:0", "--stun", "good.invalid:3478"][..],
            &[
                "--code",
                "--code-relay",
                "bad",
                "--code-relay",
                "wss://good.invalid",
            ],
            &["--code", "--no-stun", "--stun", "good.invalid:3478"],
            &["--no-lan-beacon"],
            &["--no-stun"],
            &["--stun", "bad:1"],
        ] {
            assert!(network(args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn keep_plan_is_explicit_and_cannot_mix_with_other_join_methods() {
        let args = [
            "--keep-plan",
            "plan.json",
            "--code",
            "--code-relay",
            "wss://relay.invalid",
            "--data-dir",
            "player",
        ];
        assert!(parse(args.into_iter().map(String::from)).is_ok());
        assert!(parse(args[..3].iter().map(|a| a.to_string())).is_err());
        for method in ["--room-code", "--public-relay", "--addr", "--token"] {
            assert!(parse(args.into_iter().chain([method, "unused"]).map(String::from)).is_err());
        }
    }

    #[test]
    fn group_choice_respects_the_starter_seat_limit() {
        use serde_json::json;
        let local = Identity::ephemeral();
        let host = Identity::ephemeral();
        let mut players = vec![local.pubkey().to_hex()];
        for _ in 1..9 {
            players.push(Identity::ephemeral().pubkey().to_hex());
        }
        for count in [8, 9] {
            let roster = &players[..count];
            let paths: Vec<_> = roster
                .iter()
                .map(|player| {
                    json!({
                        "player":player, "trusted":true, "rtt_us":100, "jitter_us":0, "loss_ppm":0
                    })
                })
                .collect();
            let plan = serde_json::to_vec(&json!({"players":roster,"expires_at":100,
                "keeps":[{"host_key":host.pubkey().to_hex(),"owner_consents":true,
                    "free_seats":9, "paths":paths}]}))
            .unwrap();
            assert_eq!(choose_host(&plan, &local, 1).is_ok(), count == 8);
        }
    }

    #[test]
    fn group_choice_uses_only_the_winning_saved_pass_and_pins_the_host() {
        use fray_net::{relay::FakeRelayHub, ClientEvent, HostEvent};
        use serde_json::json;
        let local = Identity::ephemeral();
        let host = Identity::ephemeral();
        let other = Identity::ephemeral();
        let player = local.pubkey().to_hex();
        let candidate = |id: &Identity, rtt: u32| {
            json!({
                "host_key":id.pubkey().to_hex(),"owner_consents":true,"free_seats":2,
                "paths":[{"player":player,"trusted":true,"rtt_us":rtt,"jitter_us":700,"loss_ppm":30}]
            })
        };
        let plan = serde_json::to_vec(&json!({"players":[player],"expires_at":100,
            "keeps":[candidate(&other,50000),candidate(&host,40000)]}))
        .unwrap();
        let mut saved = vec![fray_keep::Keep::new(
            &other.pubkey().to_bytes(),
            &[3; 32],
            None,
            1,
        )];
        let chosen = choose_host(&plan, &local, 1).unwrap();
        assert!(choose_invite(chosen, &saved).is_err());
        saved.push(fray_keep::Keep::new(
            &host.pubkey().to_bytes(),
            &[4; 32],
            None,
            1,
        ));
        let invite = choose_invite(chosen, &saved).unwrap();
        let hub = FakeRelayHub::new();
        let mut cfg = NetConfig::new(std::env::temp_dir(), APP_TAG).lan_only();
        cfg.lan_beacon = false;
        let room = fray_net::host_with_relay(
            &cfg,
            &host,
            RoomInfo {
                name: "Group".into(),
                max_players: 2,
            },
            Some(Box::new(hub.client())),
        );
        let deadline = Instant::now() + Duration::from_secs(12);
        while !matches!(room.poll(), Some(HostEvent::Ready { .. })) {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        room.add_invite([4; 32]).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let client = fray_net::join_invite_with_relay(
            &cfg,
            &local,
            &invite.secret,
            invite.host_key,
            Box::new(hub.client()),
        );
        loop {
            assert!(Instant::now() < deadline);
            match client.poll() {
                Some(ClientEvent::Connected { host_pubkey, .. }) => {
                    assert_eq!(host_pubkey, host.pubkey());
                    break;
                }
                Some(ClientEvent::Failed { stage, reason }) => panic!("{stage:?} {reason:?}"),
                _ => std::thread::sleep(Duration::from_millis(5)),
            }
        }
        room.shutdown();
    }

    #[test]
    fn update_deadlines_keep_their_cadence_and_recover_from_stalls() {
        let deadline = Instant::now();
        let period = Duration::from_millis(50);
        let late = deadline + Duration::from_millis(14);
        assert_eq!(next_deadline(deadline, late, period), deadline + period);

        let stalled = deadline + period * 3;
        assert_eq!(next_deadline(deadline, stalled, period), stalled + period);
    }
}
