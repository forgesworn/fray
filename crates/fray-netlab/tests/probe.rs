//! The probe on real loopback QUIC through the shaper. The tests are timing
//! tests, so they run one at a time.

use std::sync::{Mutex, MutexGuard};

use fray_net::UdpAddressFamily;
use fray_netlab::probe::{self, LoopMode, ProbeConfig, Report};
use fray_netlab::shaper::{DirProfile, Profile};

static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn run(cfg: &ProbeConfig) -> Report {
    let report = probe::run(cfg).expect("the probe runs");
    eprintln!("{}", serde_json::to_string(&report).unwrap());
    assert_eq!(report.disconnected, 0, "a client was disconnected");
    report
}

#[test]
fn clean_link_delivers_over_99_percent_with_p99_under_20ms() {
    let _g = serial();
    let r = run(&ProbeConfig {
        label: "clean".into(),
        seconds: 6.0,
        ..ProbeConfig::default()
    });
    for (name, d) in [("down", &r.down), ("up", &r.up)] {
        assert!(
            d.delivered_share > 0.99,
            "{name}: delivered {:.4}",
            d.delivered_share
        );
        assert!(
            d.delay_us.p99 < 20_000,
            "{name}: one-way p99 {} us",
            d.delay_us.p99
        );
    }
}

/// 5% loss each way. Long enough for about 1,300 datagrams each way, so the
/// delivered share is within the 93-97% band by more than three standard
/// deviations. Datagrams are made larger than any acknowledgement, so the
/// shaper can count the packets that carried them (`large_*`).
#[test]
fn five_percent_loss_each_way_delivers_93_to_97_percent_and_the_counts_match() {
    let _g = serial();
    let dir = DirProfile {
        loss: 0.05,
        large_len: 300,
        ..DirProfile::CLEAN
    };
    let r = run(&ProbeConfig {
        label: "loss5".into(),
        seconds: 22.0,
        up_bytes: 400,
        down_bytes: 1000,
        profile: Profile {
            up: DirProfile {
                large_len: 300,
                ..dir
            },
            down: DirProfile {
                large_len: 800,
                ..dir
            },
        },
        ..ProbeConfig::default()
    });
    let missing_down = r.down.sent - r.down.delivered;
    let missing_up = r.up.sent - r.up.delivered;
    for (name, d) in [("down", &r.down), ("up", &r.up)] {
        assert!(
            (0.93..=0.97).contains(&d.delivered_share),
            "{name}: delivered {:.4}",
            d.delivered_share
        );
    }
    // The shaper's loss drops of packets that carried a datagram are the
    // datagrams that did not arrive. The run drains after its last send, so
    // nothing is in flight at the end; allow two for a packet caught by the end.
    let drops_down = r.shaper.down.large_dropped_loss;
    let drops_up = r.shaper.up.large_dropped_loss;
    assert!(
        drops_down.abs_diff(missing_down) <= 2,
        "down: shaper dropped {drops_down}, probe missing {missing_down}"
    );
    assert!(
        drops_up.abs_diff(missing_up) <= 2,
        "up: shaper dropped {drops_up}, probe missing {missing_up}"
    );
}

#[test]
fn fifty_ms_each_way_puts_one_way_p50_between_45_and_60_ms() {
    let _g = serial();
    let r = run(&ProbeConfig {
        label: "delay50".into(),
        seconds: 6.0,
        profile: Profile::both(DirProfile::delay(50)),
        ..ProbeConfig::default()
    });
    for (name, d) in [("down", &r.down), ("up", &r.up)] {
        assert!(
            (45_000..=60_000).contains(&d.delay_us.p50),
            "{name}: one-way p50 {} us",
            d.delay_us.p50
        );
    }
}

/// P1: 480 kbit/s offered into a 256 kbit/s cap, with Fray's defaults. Old
/// state queues up in the send queue, so the newest state a client has is
/// seconds old. (If this ever fails, report the numbers; do not tune it.)
#[test]
fn p1_capped_link_leaves_the_newest_state_over_a_second_old() {
    let _g = serial();
    let r = run(&ProbeConfig {
        label: "P1".into(),
        seconds: 8.0,
        profile: Profile::named("capped").unwrap(),
        ..ProbeConfig::default()
    });
    assert!(
        r.down.age_us.p99 > 1_000_000,
        "down age p99 {} us",
        r.down.age_us.p99
    );
}

/// Two rooms on one listener, two clients each: every client is seated in the
/// right room and every room's traffic flows.
#[test]
fn rooms_on_one_listener_all_deliver() {
    let _g = serial();
    let r = run(&ProbeConfig {
        label: "listener".into(),
        rooms: 2,
        clients_per_room: 2,
        seconds: 3.0,
        ..ProbeConfig::default()
    });
    assert_eq!(r.clients, 4);
    assert!(r.down.delivered_share > 0.99, "{:?}", r.down);
    assert!(r.up.delivered_share > 0.99, "{:?}", r.up);
}

#[test]
fn ipv6_rooms_exchange_datagrams_on_native_ipv6() {
    let _g = serial();
    let r = run(&ProbeConfig {
        address_family: UdpAddressFamily::Ipv6,
        rooms: 2,
        clients_per_room: 2,
        seconds: 1.0,
        ..ProbeConfig::default()
    });
    assert_eq!(r.clients, 4);
    for links in [&r.host_links, &r.client_links] {
        assert_eq!(links.len(), r.clients);
        for link in links {
            assert_eq!(link.udp_address_family, Some("ipv6"));
            assert!(link.lossy_sent > 0 && link.lossy_received > 0);
        }
    }
}

/// Both ends wait for an event (timeout 4 ms) in place of sleeping 4 ms: a
/// datagram is handed to the game as soon as it arrives, not at the next pass.
/// (If this ever fails, report the numbers; do not tune it.)
#[test]
fn wait_mode_on_a_clean_link_puts_one_way_p50_under_1_5ms_and_p99_under_3ms() {
    let _g = serial();
    let r = run(&ProbeConfig {
        label: "wait".into(),
        seconds: 6.0,
        loop_mode: LoopMode::Wait(4),
        ..ProbeConfig::default()
    });
    assert_eq!(r.loop_mode, "wait");
    for (name, d) in [("down", &r.down), ("up", &r.up)] {
        assert!(
            d.delivered_share > 0.99,
            "{name}: delivered {:.4}",
            d.delivered_share
        );
        assert!(
            d.delay_us.p50 < 1_500,
            "{name}: one-way p50 {} us",
            d.delay_us.p50
        );
        assert!(
            d.delay_us.p99 < 3_000,
            "{name}: one-way p99 {} us",
            d.delay_us.p99
        );
    }
}
