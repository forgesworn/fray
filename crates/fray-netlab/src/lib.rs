//! A link shaper and a probe for measuring what a game would feel over Fray.
//!
//! A development tool, not published. It uses Fray's public API only and
//! changes no behaviour of Fray. See the crate's README.

pub mod probe;
pub mod shaper;

use probe::{LoopMode, ProbeConfig};
use shaper::{DirProfile, Profile};

/// One baseline scenario of the low-latency spec: its id, what it shows and
/// what to run.
pub struct Scenario {
    pub id: String,
    pub shows: &'static str,
    pub config: ProbeConfig,
}

/// The baseline scenarios P0, P1, P2, P5 (eight runs) and P6, each lasting
/// `seconds`.
pub fn baseline_scenarios(seconds: f64) -> Vec<Scenario> {
    let base = |label: &str| ProbeConfig {
        label: label.into(),
        seconds,
        ..ProbeConfig::default()
    };
    let mut out = vec![
        Scenario {
            id: "P0".into(),
            shows: "clean loopback, loops that sleep 4 ms: the floor",
            config: base("P0"),
        },
        Scenario {
            id: "P1".into(),
            shows: "capped (480 kbit/s offered into 256 kbit/s, 40 ms round trip): stale state in the send queue",
            config: ProbeConfig {
                profile: Profile::named("capped").unwrap(),
                ..base("P1")
            },
        },
        Scenario {
            id: "P2".into(),
            shows: "P0 with loops that sleep 1 ms: what a shorter sleep buys",
            config: ProbeConfig {
                loop_mode: LoopMode::Sleep(1),
                ..base("P2")
            },
        },
    ];
    for loss in [0.02, 0.05] {
        for rtt_ms in [50u64, 100] {
            for hz in [60u32, 120] {
                let label = format!("P5 loss={}% rtt={rtt_ms}ms hz={hz}", loss * 100.0);
                out.push(Scenario {
                    id: label.clone(),
                    shows: "random loss at a round trip: is a steady stream throttled",
                    config: ProbeConfig {
                        profile: Profile::both(DirProfile {
                            loss,
                            delay_ms: rtt_ms / 2,
                            ..DirProfile::CLEAN
                        }),
                        down_hz: hz,
                        up_hz: hz,
                        ..base(&label)
                    },
                });
            }
        }
    }
    out.push(Scenario {
        id: "P6".into(),
        shows: "four rooms of eight clients on one listener, 60 a second, clean loopback",
        config: ProbeConfig {
            rooms: 4,
            clients_per_room: 8,
            use_listener: true,
            ..base("P6")
        },
    });
    out
}
