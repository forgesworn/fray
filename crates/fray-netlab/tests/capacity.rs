//! The capacity run: the host in a child process of the binary, the clients
//! here, one room above eight seats. The tests are timing tests, so they run
//! one at a time.

use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use fray_netlab::capacity::{capacity, CapacityConfig};
use fray_netlab::probe::{run, LoopMode, ProbeConfig};

static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// A room of sixteen in one process (the probe's own `run`): every client
/// joins one room through the shaper and the datagrams arrive.
#[test]
fn one_room_of_sixteen_clients_delivers() {
    let _g = serial();
    let r = run(&ProbeConfig {
        label: "sixteen".into(),
        clients_per_room: 16,
        seconds: 3.0,
        link_stats_every_ms: 1000,
        ..ProbeConfig::default()
    })
    .unwrap();
    assert_eq!(r.clients, 16);
    assert_eq!(r.disconnected, 0);
    assert!(r.down.delivered_share > 0.99, "{:?}", r.down);
    assert!(r.up.delivered_share > 0.99, "{:?}", r.up);
}

/// Sixteen clients and a host child: everyone joins, both ways deliver, the
/// host's processor time and peak memory are read, and the child is gone
/// when the run returns.
#[test]
fn a_capacity_row_of_sixteen_runs_with_the_host_in_a_child_process() {
    let _g = serial();
    let exe = Path::new(env!("CARGO_BIN_EXE_fray-netlab"));
    let report = capacity(
        exe,
        &CapacityConfig {
            sizes: vec![16],
            modes: vec![LoopMode::Wait(4)],
            seconds: 3.0,
            join_timeout: Duration::from_secs(20),
            ..CapacityConfig::default()
        },
    );
    assert_eq!(report.rows.len(), 1);
    let row = &report.rows[0];
    assert_eq!(row.error, None, "{row:?}");
    assert!(row.all_joined, "{row:?}");
    assert_eq!(row.host_peers, 16, "{row:?}");
    assert!(row.down.delivered_share > 0.99, "{row:?}");
    assert!(row.up.delivered_share > 0.99, "{row:?}");
    assert!(row.down.delay_us.samples > 0 && row.up.delay_us.samples > 0);
    if cfg!(target_os = "linux") {
        assert!(row.host.cpu_ms > 0, "{:?}", row.host);
        assert!(row.host.peak_rss_kib.is_some_and(|k| k > 0));
        assert!(row.host.window_ms >= 3000, "{:?}", row.host);
    }
}

/// A row that cannot run (a room larger than the wire's 255) is recorded
/// with its reason, and the run goes on.
#[test]
fn a_row_that_cannot_run_is_recorded_with_its_reason() {
    let _g = serial();
    let exe = Path::new(env!("CARGO_BIN_EXE_fray-netlab"));
    let report = capacity(
        exe,
        &CapacityConfig {
            sizes: vec![256],
            modes: vec![LoopMode::Sleep(4)],
            seconds: 1.0,
            ..CapacityConfig::default()
        },
    );
    let row = &report.rows[0];
    assert!(
        row.error.as_deref().is_some_and(|e| e.contains("255")),
        "{row:?}"
    );
    assert!(!row.all_joined);
}
