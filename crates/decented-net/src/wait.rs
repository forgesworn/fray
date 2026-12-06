//! Blocking until a handle has an event for `poll` ([`EventWaiter`]).
//!
//! Every handle's event queue is paired with one [`EventSignal`]: a count of
//! the events in the queue and a condition variable, under one lock. Every
//! send onto the queue runs inside [`EventSignal::push`] and every receive
//! inside [`EventSignal::pop`], so whenever the lock is free the count equals
//! the queue's length (until the handle is dropped, when it is set to zero:
//! nobody can `poll` what is left), and a waiter that reads the count and goes
//! to sleep in one step under the lock cannot miss an event queued after its
//! check.

use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

#[derive(Default)]
struct State {
    /// Events in the handle's queue (exact whenever the lock is free, until
    /// `detached`, when it is zero from then on).
    pending: usize,
    /// Threads blocked in [`EventWaiter::wait`]; a push notifies only if
    /// there are any.
    waiters: usize,
    /// The handle, or the room or connection behind it, has ended. Sticky.
    closed: bool,
    /// The handle is gone: its queue can no longer be read, so nothing is
    /// pending for anyone from now on. Sticky; implies `closed`.
    detached: bool,
}

/// The count and condition variable behind one handle's event queue.
#[derive(Default)]
pub(crate) struct EventSignal {
    state: Mutex<State>,
    cv: Condvar,
}

impl EventSignal {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // The state is two counters and two flags, each written in one
        // step, and the closures below run before any of them is touched: a
        // panic elsewhere cannot leave it half-written.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queue one event: `send` puts it on the handle's queue and says whether
    /// it went in. It runs under the signal's lock, which must be the
    /// innermost lock: `send` must not take another.
    pub(crate) fn push(&self, send: impl FnOnce() -> bool) {
        let mut st = self.lock();
        if !send() || st.detached {
            return;
        }
        st.pending += 1;
        let notify = st.waiters > 0;
        drop(st);
        // After the lock is released: a waiter counted in `waiters` was
        // asleep before this push could take the lock, and stays asleep
        // until notified (or its timeout), so the wake-up still reaches it.
        if notify {
            self.cv.notify_all();
        }
    }

    /// Take one event off the handle's queue with `recv`, under the signal's
    /// lock (innermost, as for [`EventSignal::push`]).
    pub(crate) fn pop<T>(&self, recv: impl FnOnce() -> Option<T>) -> Option<T> {
        let mut st = self.lock();
        let item = recv();
        if item.is_some() {
            st.pending = st.pending.saturating_sub(1);
        }
        item
    }

    /// The handle, its room or its connection has ended: wake every waiter,
    /// and every later [`EventWaiter::wait`] returns true at once.
    pub(crate) fn close(&self) {
        let mut st = self.lock();
        let notify = !st.closed && st.waiters > 0;
        st.closed = true;
        drop(st);
        if notify {
            self.cv.notify_all();
        }
    }

    /// The handle is being dropped: as [`EventSignal::close`] (a waiter left
    /// behind reads as ready from then on), and what is still queued no
    /// longer counts (nobody can `poll` it).
    pub(crate) fn detach(&self) {
        let mut st = self.lock();
        let notify = st.waiters > 0;
        st.closed = true;
        st.detached = true;
        st.pending = 0;
        drop(st);
        if notify {
            self.cv.notify_all();
        }
    }

    fn wait(&self, timeout: Duration) -> bool {
        let mut st = self.lock();
        if st.pending > 0 || st.closed || timeout.is_zero() {
            return st.pending > 0 || st.closed;
        }
        // `None`: a timeout too long to add to the clock; wait without one.
        let deadline = Instant::now().checked_add(timeout);
        st.waiters += 1;
        while st.pending == 0 && !st.closed {
            match deadline {
                None => st = self.cv.wait(st).unwrap_or_else(PoisonError::into_inner),
                Some(deadline) => {
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    st = self
                        .cv
                        .wait_timeout(st, deadline - now)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0;
                }
            }
        }
        st.waiters -= 1;
        st.pending > 0 || st.closed
    }

    fn is_closed(&self) -> bool {
        self.lock().closed
    }

    #[cfg(test)]
    fn pending(&self) -> usize {
        self.lock().pending
    }
}

/// Closes an [`EventSignal`] when dropped: held by a handle's background task,
/// so the signal closes however the task ends (it returns, panics or is
/// aborted).
pub(crate) struct CloseOnDrop(pub(crate) Arc<EventSignal>);

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// Blocks a thread until a handle has an event for `poll`, for a dedicated
/// host, a headless client or a game's own network thread. A game paced by
/// its display still polls once a frame and does not wait inside the frame.
///
/// Get one from [`crate::HostHandle::waiter`] or
/// [`crate::ClientHandle::waiter`]. It is cheap to clone, and the clones may
/// wait on other threads; every blocked clone wakes when an event is queued.
///
/// A waiter belongs to the one handle it came from. After a reconnect or a
/// host takeover, take a new one from the new handle.
#[derive(Clone)]
pub struct EventWaiter {
    signal: Arc<EventSignal>,
}

impl EventWaiter {
    pub(crate) fn new(signal: &Arc<EventSignal>) -> Self {
        EventWaiter {
            signal: Arc::clone(signal),
        }
    }

    /// Blocks the calling thread until at least one event is ready for
    /// `poll`, or `timeout` passes. True if an event is ready, or if the
    /// handle has closed.
    ///
    /// - It is level-triggered: if events are already queued it returns at
    ///   once, and it keeps returning true until `poll` has taken them.
    /// - It may return true and the next `poll` return nothing: a host's
    ///   `poll` drops events from a peer that has since been replaced, and a
    ///   clone of this waiter on another thread may have polled first.
    /// - Once the handle has closed ([`EventWaiter::is_closed`]: it was shut
    ///   down or dropped, or its room or connection has ended), blocked
    ///   threads wake, and every later `wait` returns true at once, whether
    ///   or not events are still queued, as a closed socket reads as ready.
    ///   So the end is never taken for a timeout, and a loop that paces
    ///   itself on `wait` must notice the end and stop, or it will spin.
    /// - Once the waiter reads closed, the handle's final event (the room's
    ///   `Failed`, the client's `Disconnected` or `Failed`) is already
    ///   queued: poll until `poll` returns nothing, then leave. A shutdown or
    ///   drop by the game itself has no final event.
    /// - A loop that watches [`crate::HostHandle::is_closed`] instead stops
    ///   on the `Failed` event or on
    ///   [`crate::HostHandle::closed_by_listener`]: the handle can read
    ///   closed a moment before that event is queued.
    /// - A zero `timeout` only checks.
    pub fn wait(&self, timeout: Duration) -> bool {
        self.signal.wait(timeout)
    }

    /// Whether the handle has closed: it was shut down or dropped, or its room
    /// or connection has ended. Once true it stays true, and
    /// [`EventWaiter::wait`] returns true at once from then on. A thread that
    /// holds only the waiter tells an ended handle from an event with it. By
    /// the time this reads true, the handle's final event is already queued,
    /// so polling until `poll` returns nothing finds it.
    ///
    /// A virtual-link host ([`crate::host_virtual`]) reports its end by its
    /// [`crate::HostEvent::Failed`] event only, not by
    /// [`crate::HostHandle::is_closed`]; its waiter's `is_closed` turns true
    /// once the host is shut down or its task has ended.
    pub fn is_closed(&self) -> bool {
        self.signal.is_closed()
    }
}

impl std::fmt::Debug for EventWaiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventWaiter").finish_non_exhaustive()
    }
}

const _: () = {
    const fn shareable<T: Send + Sync + Clone>() {}
    shareable::<EventWaiter>();
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    use std::thread;

    /// A queue as a handle has one: a channel, its sender behind a lock, and
    /// the signal.
    struct Queue {
        tx: Mutex<mpsc::Sender<(usize, u64)>>,
        rx: Mutex<mpsc::Receiver<(usize, u64)>>,
        signal: Arc<EventSignal>,
    }

    impl Queue {
        fn new() -> Arc<Queue> {
            let (tx, rx) = mpsc::channel();
            Arc::new(Queue {
                tx: Mutex::new(tx),
                rx: Mutex::new(rx),
                signal: EventSignal::new(),
            })
        }
        fn push(&self, item: (usize, u64)) {
            let tx = self.tx.lock().unwrap();
            self.signal.push(|| tx.send(item).is_ok());
        }
        fn poll(&self) -> Option<(usize, u64)> {
            let rx = self.rx.lock().unwrap();
            self.signal.pop(|| rx.try_recv().ok())
        }
    }

    /// Four threads queue 1,000,000 events in all, in irregular bursts with
    /// pauses, while one thread waits (timeout 1 s) and drains. No wait may
    /// time out, or take anywhere near the timeout, while events are still to
    /// come (a lost wake-up would show as a wait of a whole second that then
    /// finds the queue full), and every event is seen exactly once, in order
    /// for each sender.
    #[test]
    fn a_million_events_from_four_threads_lose_no_wake_up() {
        const SENDERS: usize = 4;
        const EACH: u64 = 250_000;
        const TIMEOUT: Duration = Duration::from_secs(1);
        let q = Queue::new();
        let go = Arc::new(AtomicBool::new(false));
        let senders: Vec<_> = (0..SENDERS)
            .map(|id| {
                let (q, go) = (Arc::clone(&q), Arc::clone(&go));
                thread::spawn(move || {
                    while !go.load(Ordering::Acquire) {
                        std::hint::spin_loop();
                    }
                    // A small xorshift per sender: burst lengths and pauses.
                    let mut r = 0x9E37_79B9_7F4A_7C15u64 ^ (id as u64 + 1);
                    let mut next = || {
                        r ^= r << 13;
                        r ^= r >> 7;
                        r ^= r << 17;
                        r
                    };
                    let mut seq = 0;
                    while seq < EACH {
                        let burst = 1 + next() % 64;
                        for _ in 0..burst.min(EACH - seq) {
                            q.push((id, seq));
                            seq += 1;
                        }
                        match next() % 16 {
                            0 => thread::sleep(Duration::from_micros(next() % 200)),
                            1..=5 => thread::yield_now(),
                            _ => {
                                for _ in 0..next() % 2_000 {
                                    std::hint::spin_loop();
                                }
                            }
                        }
                    }
                })
            })
            .collect();
        let waiter = EventWaiter::new(&q.signal);
        let mut next_seq = [0u64; SENDERS];
        let mut seen = 0u64;
        let (mut waits, mut blocked, mut longest) = (0u64, 0u64, Duration::ZERO);
        go.store(true, Ordering::Release);
        while seen < SENDERS as u64 * EACH {
            let empty = q.signal.pending() == 0;
            let started = Instant::now();
            let ready = waiter.wait(TIMEOUT);
            let took = started.elapsed();
            waits += 1;
            blocked += u64::from(empty);
            longest = longest.max(took);
            assert!(ready, "a wait timed out with {seen} of 1,000,000 seen");
            assert!(
                took < TIMEOUT / 2,
                "a wait took {took:?} with {seen} seen: a lost wake-up"
            );
            while let Some((id, seq)) = q.poll() {
                assert_eq!(seq, next_seq[id], "sender {id}: out of order or repeated");
                next_seq[id] += 1;
                seen += 1;
            }
        }
        for s in senders {
            s.join().unwrap();
        }
        assert_eq!(next_seq, [EACH; SENDERS]);
        assert!(q.poll().is_none(), "an event beyond the million");
        assert_eq!(q.signal.pending(), 0);
        assert!(!waiter.wait(Duration::ZERO));
        eprintln!("{waits} waits, {blocked} on an empty queue, longest {longest:?}");
        assert!(
            blocked > 100,
            "the waiter blocked only {blocked} times: the test proved little"
        );
    }

    #[test]
    fn wait_is_level_triggered_and_times_out_when_empty() {
        let q = Queue::new();
        let w = EventWaiter::new(&q.signal);
        let t = Instant::now();
        assert!(!w.wait(Duration::from_millis(30)));
        assert!(t.elapsed() >= Duration::from_millis(30));
        q.push((0, 0));
        q.push((0, 1));
        assert!(w.wait(Duration::from_secs(5)));
        assert!(w.wait(Duration::from_secs(5)), "still queued");
        assert_eq!(q.poll(), Some((0, 0)));
        assert!(w.wait(Duration::ZERO));
        assert_eq!(q.poll(), Some((0, 1)));
        assert!(!w.wait(Duration::ZERO));
        assert_eq!(q.poll(), None);
        assert_eq!(q.signal.pending(), 0);
    }

    #[test]
    fn a_failed_send_counts_nothing() {
        let q = Queue::new();
        q.signal.push(|| false);
        assert_eq!(q.signal.pending(), 0);
        assert!(!EventWaiter::new(&q.signal).wait(Duration::ZERO));
    }

    #[test]
    fn every_blocked_clone_wakes_on_one_event() {
        let q = Queue::new();
        let w = EventWaiter::new(&q.signal);
        let threads: Vec<_> = (0..3)
            .map(|_| {
                let w = w.clone();
                thread::spawn(move || {
                    let t = Instant::now();
                    (w.wait(Duration::from_secs(5)), t.elapsed())
                })
            })
            .collect();
        thread::sleep(Duration::from_millis(100));
        q.push((0, 0));
        for t in threads {
            let (ready, took) = t.join().unwrap();
            assert!(ready);
            assert!(took < Duration::from_secs(2), "{took:?}");
        }
    }

    #[test]
    fn close_wakes_blocked_waiters_and_later_waits_return_at_once() {
        let q = Queue::new();
        let w = EventWaiter::new(&q.signal);
        let blocked = {
            let w = w.clone();
            thread::spawn(move || {
                let r = w.wait(Duration::from_secs(10));
                (r, Instant::now())
            })
        };
        thread::sleep(Duration::from_millis(100));
        let closed_at = Instant::now();
        q.signal.close();
        let (ready, woke) = blocked.join().unwrap();
        assert!(ready, "a close reads as ready");
        assert!(woke - closed_at < Duration::from_millis(100));
        let t = Instant::now();
        assert!(w.wait(Duration::from_secs(10)));
        assert!(t.elapsed() < Duration::from_millis(100));
        // Closed, with events queued or not: true at once.
        q.push((0, 0));
        assert!(w.wait(Duration::from_secs(10)));
        assert!(q.poll().is_some());
        let t = Instant::now();
        assert!(w.wait(Duration::from_secs(10)));
        assert!(t.elapsed() < Duration::from_millis(100));
    }

    #[test]
    fn detach_drops_what_is_queued_and_counts_nothing_after() {
        let q = Queue::new();
        let w = EventWaiter::new(&q.signal);
        q.push((0, 0));
        q.signal.detach();
        assert_eq!(q.signal.pending(), 0);
        let t = Instant::now();
        assert!(
            w.wait(Duration::from_secs(10)),
            "a dropped handle reads as ready"
        );
        q.push((0, 1));
        assert_eq!(q.signal.pending(), 0);
        assert!(w.wait(Duration::from_secs(10)));
        assert!(t.elapsed() < Duration::from_millis(100));
    }

    #[test]
    fn a_timeout_too_long_for_the_clock_still_wakes_on_an_event() {
        let q = Queue::new();
        let w = EventWaiter::new(&q.signal);
        let t = {
            let w = w.clone();
            thread::spawn(move || w.wait(Duration::MAX))
        };
        thread::sleep(Duration::from_millis(50));
        q.push((0, 0));
        assert!(t.join().unwrap());
    }

    /// A thread blocked on an empty queue when the handle closes wakes with
    /// true, and every later wait returns true at once, as a closed socket
    /// reads as ready: a loop that waits cannot take the end for a timeout.
    #[test]
    fn a_close_with_nothing_queued_reads_as_ready_every_time() {
        let q = Queue::new();
        let w = EventWaiter::new(&q.signal);
        let blocked = {
            let w = w.clone();
            thread::spawn(move || w.wait(Duration::from_secs(10)))
        };
        thread::sleep(Duration::from_millis(100));
        q.signal.close();
        assert!(blocked.join().unwrap(), "the close reads as ready");
        for _ in 0..3 {
            let t = Instant::now();
            assert!(w.wait(Duration::from_secs(10)), "still ready");
            assert!(t.elapsed() < Duration::from_millis(100));
        }
        assert!(w.wait(Duration::ZERO));
        assert_eq!(q.poll(), None);
        assert_eq!(q.signal.pending(), 0);
    }

    /// The handle is dropped while a thread waits: it wakes with true, and a
    /// waiter left behind reads as ready from then on.
    #[test]
    fn a_dropped_handle_reads_as_ready_every_time() {
        let q = Queue::new();
        let w = EventWaiter::new(&q.signal);
        let blocked = {
            let w = w.clone();
            thread::spawn(move || w.wait(Duration::from_secs(10)))
        };
        thread::sleep(Duration::from_millis(100));
        q.signal.detach();
        assert!(blocked.join().unwrap(), "the drop reads as ready");
        for _ in 0..3 {
            let t = Instant::now();
            assert!(w.wait(Duration::from_secs(10)), "still ready");
            assert!(t.elapsed() < Duration::from_millis(100));
        }
        assert_eq!(q.signal.pending(), 0);
    }

    #[test]
    fn close_on_drop_closes() {
        let s = EventSignal::new();
        let w = EventWaiter::new(&s);
        assert!(!w.is_closed());
        drop(CloseOnDrop(Arc::clone(&s)));
        assert!(w.is_closed());
        let t = Instant::now();
        assert!(w.wait(Duration::from_secs(10)));
        assert!(t.elapsed() < Duration::from_millis(100));
    }

    /// `is_closed` is false while the handle is open, with events queued or
    /// not, and true for good once it closes or is dropped.
    #[test]
    fn is_closed_tells_an_ended_handle_from_an_event() {
        let q = Queue::new();
        let w = EventWaiter::new(&q.signal);
        assert!(!w.is_closed());
        q.push((0, 0));
        assert!(w.wait(Duration::ZERO));
        assert!(!w.is_closed(), "an event is not the end");
        q.signal.close();
        assert!(w.is_closed());
        assert!(w.clone().is_closed(), "clones share it");
        assert!(q.poll().is_some());
        assert!(w.is_closed(), "sticky");

        let q = Queue::new();
        let w = EventWaiter::new(&q.signal);
        q.signal.detach();
        assert!(w.is_closed(), "a dropped handle counts as closed");
    }
}
