//! The shaper on plain UDP, with no Fray in the way.

use std::net::{SocketAddr, UdpSocket};
use std::num::NonZeroU64;
use std::sync::{Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use fray_netlab::shaper::{DirProfile, HostUplink, Profile, Shaper, UplinkStats};

static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn socket() -> UdpSocket {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
    s
}

fn percentile(v: &mut [f64], p: f64) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[((p * v.len() as f64).ceil() as usize).clamp(1, v.len()) - 1]
}

/// Send `n` numbered packets of `len` bytes, `gap` apart, from `from` to `to`.
fn send_paced(from: &UdpSocket, to: SocketAddr, n: u32, len: usize, gap: Duration) {
    let start = Instant::now();
    for i in 0..n {
        let mut b = vec![0u8; len.max(4)];
        b[..4].copy_from_slice(&i.to_le_bytes());
        from.send_to(&b, to).unwrap();
        let due = start + gap * (i + 1);
        if let Some(wait) = due.checked_duration_since(Instant::now()) {
            thread::sleep(wait);
        }
    }
}

/// Collect `(number, arrival)` until nothing arrives for `quiet`.
fn collect(sock: &UdpSocket, quiet: Duration) -> Vec<(u32, Instant)> {
    let mut out = Vec::new();
    let mut buf = [0u8; 2048];
    let mut last = Instant::now();
    while last.elapsed() < quiet {
        if let Ok((n, _)) = sock.recv_from(&mut buf) {
            if n >= 4 {
                out.push((
                    u32::from_le_bytes(buf[..4].try_into().unwrap()),
                    Instant::now(),
                ));
                last = Instant::now();
            }
        }
    }
    out
}

#[test]
fn each_client_gets_its_own_upstream_and_its_own_replies() {
    let _g = serial();
    let host = socket();
    let shaper = Shaper::spawn(host.local_addr().unwrap(), Profile::CLEAN, 1).unwrap();
    let (a, b) = (socket(), socket());
    a.send_to(b"from-a", shaper.front_addr()).unwrap();
    b.send_to(b"from-b", shaper.front_addr()).unwrap();
    let mut buf = [0u8; 64];
    let mut seen = Vec::new();
    for _ in 0..2 {
        let (n, src) = host.recv_from(&mut buf).unwrap();
        seen.push((buf[..n].to_vec(), src));
    }
    assert_ne!(seen[0].1, seen[1].1, "the host should see two peers");
    for (msg, src) in &seen {
        host.send_to(&[b"to-".as_slice(), &msg[5..]].concat(), src)
            .unwrap();
    }
    let mut got = |s: &UdpSocket| {
        let (n, from) = s.recv_from(&mut buf).unwrap();
        assert_eq!(from, shaper.front_addr(), "replies come from the front");
        buf[..n].to_vec()
    };
    assert_eq!(got(&a), b"to-a");
    assert_eq!(got(&b), b"to-b");
}

#[test]
fn downstream_blackout_drops_three_updates_and_keeps_upstream_live() {
    let _guard = serial();
    let host = socket();
    let client = socket();
    let shaper = Shaper::spawn(host.local_addr().unwrap(), Profile::CLEAN, 1).unwrap();
    let mut buf = [0u8; 64];
    client.send_to(b"ready", shaper.front_addr()).unwrap();
    let (_, upstream) = host.recv_from(&mut buf).unwrap();

    shaper.set_downstream_offline(true);
    for update in 1_u32..=3 {
        host.send_to(&update.to_le_bytes(), upstream).unwrap();
        client
            .send_to(&update.to_le_bytes(), shaper.front_addr())
            .unwrap();
        let (len, source) = host.recv_from(&mut buf).unwrap();
        assert_eq!(source, upstream);
        assert_eq!(buf[..len], update.to_le_bytes());
    }
    assert!(collect(&client, Duration::from_millis(150)).is_empty());
    assert_eq!(shaper.stats().down.dropped_loss, 3);

    shaper.set_downstream_offline(false);
    host.send_to(&4_u32.to_le_bytes(), upstream).unwrap();
    let (len, source) = client.recv_from(&mut buf).unwrap();
    assert_eq!(source, shaper.front_addr());
    assert_eq!(buf[..len], 4_u32.to_le_bytes());
    assert_eq!(shaper.stats().up.dropped_loss, 0);
}

#[test]
fn host_uplink_queue_is_shared_by_two_client_flows() {
    let _guard = serial();
    let host = socket();
    let shaper = Shaper::spawn_with_host_uplink(
        host.local_addr().unwrap(),
        Profile::CLEAN,
        1,
        Some(HostUplink {
            rate_bytes_per_s: NonZeroU64::new(2_500).unwrap(),
            queue_bytes: 1_100,
        }),
    )
    .unwrap();
    let clients = [socket(), socket()];
    let mut sources = Vec::new();
    let mut buf = [0; 972];
    for client in &clients {
        client.send_to(b"ready", shaper.front_addr()).unwrap();
        sources.push(host.recv_from(&mut buf).unwrap().1);
    }
    assert_ne!(sources[0], sources[1]);
    for src in sources {
        host.send_to(&[0; 972], src).unwrap();
    }
    let admitted = clients
        .iter()
        .filter(|client| {
            client
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            client.recv_from(&mut buf).is_ok_and(|(len, _)| len == 972)
        })
        .count();
    assert_eq!(admitted, 1);
    let stats = shaper.stats();
    assert_eq!(stats.up.forwarded, 2);
    assert_eq!(stats.down.dropped_queue, 1);
    assert_eq!(
        stats.host_uplink,
        Some(UplinkStats {
            admitted_ip_bytes: 1_000,
            dropped_packets: 1,
        })
    );
}

/// The shaper's own contribution on a clean profile: the same packets sent
/// direct and through it. The brief asks for under about 0.3 ms.
#[test]
fn clean_profile_adds_under_a_third_of_a_millisecond() {
    let _g = serial();
    let host = socket();
    let shaper = Shaper::spawn(host.local_addr().unwrap(), Profile::CLEAN, 1).unwrap();
    let client = socket();
    let measure = |target: SocketAddr| -> Vec<f64> {
        let receiver = host.try_clone().unwrap();
        let t = thread::spawn(move || collect(&receiver, Duration::from_millis(300)));
        let sent_at = Instant::now();
        let n = 400u32;
        let mut sends = Vec::new();
        for i in 0..n {
            sends.push(Instant::now());
            client.send_to(&i.to_le_bytes(), target).unwrap();
            thread::sleep(Duration::from_micros(1500));
        }
        let got = t.join().unwrap();
        let _ = sent_at;
        got.iter()
            .map(|(i, at)| at.duration_since(sends[*i as usize]).as_secs_f64() * 1e3)
            .collect()
    };
    let mut direct = measure(host.local_addr().unwrap());
    let mut shaped = measure(shaper.front_addr());
    assert!(shaped.len() >= 396, "delivered {} of 400", shaped.len());
    let added = percentile(&mut shaped, 0.5) - percentile(&mut direct, 0.5);
    let added99 = percentile(&mut shaped, 0.99) - percentile(&mut direct, 0.99);
    eprintln!("shaper adds p50 {added:.3} ms, p99 {added99:.3} ms");
    assert!(added < 0.3, "the shaper added {added:.3} ms at the median");
}

#[test]
fn delay_and_jitter_apply_and_order_is_kept() {
    let _g = serial();
    let host = socket();
    let profile = Profile {
        up: DirProfile {
            delay_ms: 30,
            jitter_ms: 20,
            ..DirProfile::CLEAN
        },
        down: DirProfile::CLEAN,
    };
    let shaper = Shaper::spawn(host.local_addr().unwrap(), profile, 7).unwrap();
    let client = socket();
    let receiver = host.try_clone().unwrap();
    let t = thread::spawn(move || collect(&receiver, Duration::from_millis(300)));
    let start = Instant::now();
    let n = 300u32;
    let mut sends = Vec::new();
    for i in 0..n {
        sends.push(Instant::now());
        client
            .send_to(&i.to_le_bytes(), shaper.front_addr())
            .unwrap();
        thread::sleep(Duration::from_millis(2));
    }
    let got = t.join().unwrap();
    let _ = start;
    assert_eq!(got.len(), n as usize);
    assert!(
        got.windows(2).all(|w| w[0].0 < w[1].0),
        "order was not kept"
    );
    let mut delays: Vec<f64> = got
        .iter()
        .map(|(i, at)| at.duration_since(sends[*i as usize]).as_secs_f64() * 1e3)
        .collect();
    let min = percentile(&mut delays, 0.0001);
    assert!(min >= 29.5, "shortest delay {min:.2} ms");
    // Order is kept by holding later packets behind earlier ones, so delays
    // sit above the uniform's 40 ms median and below 30 + 20 + a little.
    let p50 = percentile(&mut delays, 0.5);
    assert!((38.0..=52.0).contains(&p50), "median delay {p50:.2} ms");
    let max = percentile(&mut delays, 1.0);
    assert!(max < 56.0, "longest delay {max:.2} ms");
}

#[test]
fn loss_is_seeded_and_counted() {
    let _g = serial();
    let run = |seed: u64| -> (Vec<u32>, u64, u64) {
        let host = socket();
        let profile = Profile {
            up: DirProfile::loss(0.2),
            down: DirProfile::CLEAN,
        };
        let shaper = Shaper::spawn(host.local_addr().unwrap(), profile, seed).unwrap();
        let client = socket();
        let receiver = host.try_clone().unwrap();
        let t = thread::spawn(move || collect(&receiver, Duration::from_millis(300)));
        send_paced(
            &client,
            shaper.front_addr(),
            2000,
            50,
            Duration::from_micros(400),
        );
        let got: Vec<u32> = t.join().unwrap().into_iter().map(|(i, _)| i).collect();
        let stats = shaper.stats();
        (got, stats.up.forwarded, stats.up.dropped_loss)
    };
    let (a, forwarded, dropped) = run(42);
    assert_eq!(a.len() as u64, forwarded, "everything forwarded arrived");
    assert_eq!(forwarded + dropped, 2000, "every packet is counted");
    let share = dropped as f64 / 2000.0;
    assert!((0.17..=0.23).contains(&share), "dropped share {share:.3}");
    let (b, _, _) = run(42);
    assert_eq!(a, b, "the same seed should drop the same packets");
    let (c, _, _) = run(43);
    assert_ne!(a, c, "another seed should drop other packets");
}

#[test]
fn a_rate_cap_drops_what_its_queue_cannot_hold_and_passes_the_rate() {
    let _g = serial();
    let host = socket();
    let profile = Profile {
        up: DirProfile {
            rate_bytes_per_s: 100_000,
            queue_bytes: 3000,
            ..DirProfile::CLEAN
        },
        down: DirProfile::CLEAN,
    };
    let shaper = Shaper::spawn(host.local_addr().unwrap(), profile, 1).unwrap();
    let client = socket();
    // A burst of 20 packets of 1000 bytes: the queue holds about three.
    for i in 0..20u32 {
        let mut b = vec![0u8; 1000];
        b[..4].copy_from_slice(&i.to_le_bytes());
        client.send_to(&b, shaper.front_addr()).unwrap();
    }
    let got = collect(&host, Duration::from_millis(300));
    let stats = shaper.stats().up;
    assert!((3..=5).contains(&got.len()), "passed {}", got.len());
    assert_eq!(stats.forwarded as usize, got.len());
    assert_eq!(stats.forwarded + stats.dropped_queue, 20);
    assert_eq!(stats.dropped_loss, 0);

    // Twice the rate offered for 2 s: about the rate gets through.
    let before = shaper.stats().up;
    let receiver = host.try_clone().unwrap();
    let t = thread::spawn(move || collect(&receiver, Duration::from_millis(400)));
    send_paced(
        &client,
        shaper.front_addr(),
        200,
        1000,
        Duration::from_millis(10),
    );
    let got = t.join().unwrap();
    let passed = shaper.stats().up.since(&before);
    assert_eq!(passed.forwarded as usize, got.len());
    let rate = got.len() as f64 * 1000.0 / 2.0;
    assert!(
        (85_000.0..=115_000.0).contains(&rate),
        "passed {rate:.0} bytes a second"
    );
}

#[test]
fn a_burst_holds_everything_then_releases_it_at_once() {
    let _g = serial();
    let host = socket();
    let profile = Profile {
        up: DirProfile {
            burst_period_ms: 400,
            burst_hold_ms: 150,
            ..DirProfile::CLEAN
        },
        down: DirProfile::CLEAN,
    };
    let shaper = Shaper::spawn(host.local_addr().unwrap(), profile, 3).unwrap();
    let client = socket();
    let receiver = host.try_clone().unwrap();
    let t = thread::spawn(move || collect(&receiver, Duration::from_millis(400)));
    send_paced(
        &client,
        shaper.front_addr(),
        400,
        20,
        Duration::from_millis(5),
    );
    let got = t.join().unwrap();
    assert_eq!(got.len(), 400);
    let gaps: Vec<f64> = got
        .windows(2)
        .map(|w| w[1].1.duration_since(w[0].1).as_secs_f64() * 1e3)
        .collect();
    let longest = gaps.iter().cloned().fold(0.0, f64::max);
    assert!(longest > 100.0, "longest silence {longest:.1} ms");
    // Held packets come out together: many tiny gaps after each silence.
    let tiny = gaps.iter().filter(|g| **g < 1.0).count();
    assert!(tiny >= 10, "only {tiny} packets were released together");
}
