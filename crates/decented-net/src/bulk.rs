mod pacing;

use std::collections::VecDeque;
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use crate::host::Shared;
use crate::{Bytes, HostHandle, PeerId, MAX_RELIABLE_LEN};

/// Why a bulk chunk could not be queued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BulkQueueError {
    /// The room no longer has this peer.
    PeerGone,
    /// The chunk is empty or exceeds a frame, the room queue or the peer's in-flight limit.
    ChunkSize,
    /// The room's budget for unsent bulk payloads is full. Try again later.
    QueueFull,
}

#[derive(Default)]
struct PeerQueue {
    pending: VecDeque<Bytes>,
    awaiting_ack: usize,
}

/// Pace optional reliable bulk traffic across the peers of one hosted room.
/// Construct one sender per room. The game supplies its wire format and
/// acknowledges bytes when it receives a validated receipt from that peer.
/// Ordinary sends keep using the room's regular reliable or lossy methods.
pub struct BulkSender {
    room: Weak<Shared>,
    rate: NonZeroU64,
    pacing: Option<pacing::Pacing>,
    queue_limit: NonZeroUsize,
    peer_window: NonZeroUsize,
    queued: usize,
    ready_at: Option<Instant>,
    peers: VecDeque<(PeerId, PeerQueue)>,
}

impl BulkSender {
    /// `rate` is aggregate payload bytes per second. `queue_limit` bounds
    /// unsent payload bytes across the room, and `peer_window` bounds sent
    /// payload bytes awaiting a receipt on each ordered reliable stream.
    pub fn new(
        host: &HostHandle,
        rate: NonZeroU64,
        queue_limit: NonZeroUsize,
        peer_window: NonZeroUsize,
    ) -> Self {
        Self {
            room: Arc::downgrade(&host.shared_arc()),
            rate,
            queue_limit,
            peer_window,
            queued: 0,
            pacing: None,
            ready_at: None,
            peers: VecDeque::new(),
        }
    }

    /// Opt in to reducing the room budget on rising RTT, packet loss or
    /// gameplay queue overflows. Poll regularly, including before enqueueing,
    /// to measure the path without bulk traffic. The original rate is a ceiling.
    pub fn with_adaptive_pacing(mut self) -> Self {
        self.pacing = Some(pacing::Pacing::default());
        self
    }

    /// Current aggregate payload ceiling in bytes per second.
    pub fn current_rate(&self) -> NonZeroU64 {
        self.pacing
            .as_ref()
            .map_or(self.rate, |p| p.rate(self.rate))
    }

    /// Queue one non-empty bulk chunk. Hold a `Bytes` clone if you need to
    /// retry `QueueFull`. Bulk chunks for a peer are sent in submission order.
    pub fn queue(&mut self, peer: PeerId, bytes: Bytes) -> Result<(), BulkQueueError> {
        let link = self
            .room
            .upgrade()
            .and_then(|room| room.link(peer))
            .ok_or(BulkQueueError::PeerGone)?;
        let max = MAX_RELIABLE_LEN
            .min(link.max_reliable_len)
            .min(link.outbound_queue_bytes)
            .min(self.queue_limit.get())
            .min(self.peer_window.get());
        if bytes.is_empty() || bytes.len() > max {
            return Err(BulkQueueError::ChunkSize);
        }
        self.enqueue(peer, bytes)
    }

    fn enqueue(&mut self, peer: PeerId, bytes: Bytes) -> Result<(), BulkQueueError> {
        if bytes.len() > self.queue_limit.get() - self.queued {
            return Err(BulkQueueError::QueueFull);
        }
        self.queued += bytes.len();
        if let Some((_, queue)) = self.peers.iter_mut().find(|(id, _)| *id == peer) {
            queue.pending.push_back(bytes);
        } else {
            self.peers.push_back((
                peer,
                PeerQueue {
                    pending: VecDeque::from([bytes]),
                    awaiting_ack: 0,
                },
            ));
        }
        Ok(())
    }

    /// Release `bytes` of this peer's outstanding payload after the game
    /// validates its receipt. Count each received chunk once. Returns false
    /// for an unknown peer or a receipt larger than its outstanding payload.
    pub fn acknowledge(&mut self, peer: PeerId, bytes: usize) -> bool {
        let Some(index) = self.peers.iter().position(|(id, _)| *id == peer) else {
            return false;
        };
        let queue = &mut self.peers[index].1;
        if bytes == 0 || bytes > queue.awaiting_ack {
            return false;
        }
        queue.awaiting_ack -= bytes;
        if queue.awaiting_ack == 0 && queue.pending.is_empty() {
            self.peers.remove(index);
        }
        true
    }

    /// Drop unsent data and receipt accounting on `PeerLeft`. For a connected
    /// peer, stop enqueueing and drain its receipts before starting new bulk
    /// work for that peer on the same stream.
    pub fn peer_left(&mut self, peer: PeerId) {
        if let Some(index) = self.peers.iter().position(|(id, _)| *id == peer) {
            let (_, queue) = self.peers.remove(index).unwrap();
            self.queued -= queue.pending.iter().map(Bytes::len).sum::<usize>();
        }
    }

    /// Hand at most one eligible chunk to Fray. Call with a monotonic clock,
    /// after ordinary sends on this pass. Late calls never build burst credit.
    /// Returns the peer and payload length handed off, before peer receipt.
    pub fn poll(&mut self, now: Instant) -> Option<(PeerId, usize)> {
        let Some(room) = self.room.upgrade() else {
            self.peers.clear();
            self.queued = 0;
            return None;
        };
        if let Some(pacing) = self.pacing.as_mut().filter(|p| p.due(now)) {
            pacing.sample(
                now,
                room.bulk_links()
                    .into_iter()
                    .map(|(peer, link)| (peer, link.link_stats())),
            );
        }
        self.send_due(now, |peer, bytes| {
            room.link(peer).map(|link| link.try_send_bulk(bytes))
        })
    }

    // `submit` returns None on a departed peer and false on local backpressure.
    fn send_due(
        &mut self,
        now: Instant,
        mut submit: impl FnMut(PeerId, Bytes) -> Option<bool>,
    ) -> Option<(PeerId, usize)> {
        if self.queued == 0 || self.ready_at.is_some_and(|at| now < at) {
            return None;
        }
        for _ in 0..self.peers.len() {
            let (peer, mut queue) = self.peers.pop_front()?;
            let spare = self.peer_window.get() - queue.awaiting_ack;
            let Some(bytes) = queue.pending.front().filter(|bytes| bytes.len() <= spare) else {
                self.peers.push_back((peer, queue));
                continue;
            };
            let len = bytes.len();
            match submit(peer, bytes.clone()) {
                Some(true) => {
                    queue.pending.pop_front();
                    queue.awaiting_ack += len;
                    self.queued -= len;
                    self.peers.push_back((peer, queue));
                    let nanos = (len as u64 * 1_000_000_000).div_ceil(self.current_rate().get());
                    self.ready_at = Some(now + Duration::from_nanos(nanos));
                    return Some((peer, len));
                }
                Some(false) => self.peers.push_back((peer, queue)),
                None => self.queued -= queue.pending.iter().map(Bytes::len).sum::<usize>(),
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sender() -> BulkSender {
        BulkSender {
            room: Weak::new(),
            rate: NonZeroU64::new(1000).unwrap(),
            queue_limit: NonZeroUsize::new(5).unwrap(),
            peer_window: NonZeroUsize::new(1).unwrap(),
            queued: 0,
            pacing: None,
            ready_at: None,
            peers: VecDeque::new(),
        }
    }

    #[test]
    fn budgets_are_shared_and_unacknowledged_peers_do_not_block_others() {
        let mut sender = sender();
        let a = PeerId(1);
        let b = PeerId(2);
        for (peer, data) in [(a, b"a"), (a, b"b"), (b, b"c"), (b, b"d"), (a, b"e")] {
            assert_eq!(sender.enqueue(peer, Bytes::from_static(data)), Ok(()));
        }
        assert_eq!(
            sender.enqueue(b, Bytes::from_static(b"x")),
            Err(BulkQueueError::QueueFull)
        );

        let start = Instant::now();
        let mut written = Vec::new();
        let mut send = |peer, bytes: Bytes| {
            written.push((peer, bytes[0]));
            Some(true)
        };
        assert_eq!(sender.send_due(start, &mut send), Some((a, 1)));
        assert_eq!(sender.send_due(start, &mut send), None);
        let late = start + Duration::from_millis(50);
        assert_eq!(sender.send_due(late, &mut send), Some((b, 1)));
        assert!(!sender.acknowledge(a, 2));
        assert!(sender.acknowledge(b, 1));
        assert_eq!(sender.send_due(late, &mut send), None);
        assert_eq!(
            sender.send_due(late + Duration::from_millis(1), &mut send),
            Some((b, 1))
        );
        assert!(sender.acknowledge(a, 1));
        assert_eq!(
            sender.send_due(late + Duration::from_millis(2), &mut send),
            Some((a, 1))
        );
        assert_eq!(written, [(a, b'a'), (b, b'c'), (b, b'd'), (a, b'b')]);
        sender.peer_left(a);
        assert_eq!(sender.queued, 0);
        assert!(!sender.acknowledge(a, 1));
    }

    #[test]
    fn local_backpressure_defers_one_link_and_disconnect_frees_its_queue() {
        let mut sender = sender();
        let a = PeerId(1);
        let b = PeerId(2);
        sender.enqueue(a, Bytes::from_static(b"a")).unwrap();
        sender.enqueue(b, Bytes::from_static(b"b")).unwrap();
        let start = Instant::now();
        assert_eq!(
            sender.send_due(start, |peer, _| Some(peer != a)),
            Some((b, 1))
        );
        assert_eq!(sender.queued, 1);
        assert_eq!(
            sender.send_due(start + Duration::from_millis(1), |_, _| None),
            None
        );
        assert_eq!(sender.queued, 0);
    }
}
