//! `decented-net` — generic decentralised real-time transport.
//!
//! Nostr relays are used only to find the other players (an encrypted offer /
//! answer exchange keyed by a short room code). After that every peer talks to
//! the host directly over QUIC: one reliable, ordered stream per peer plus QUIC
//! datagrams for lossy traffic. On a LAN the host also broadcasts a UDP beacon
//! so a joiner can connect with no internet at all.
//!
//! The API is synchronous and non-blocking: every call returns at once, and
//! everything that takes time happens on the crate's own tokio runtime and
//! comes back as events from `poll()`.
//!
//! Adapted from Axe'n'Stax (MIT) — see `NOTICE`.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::OnceLock;

pub use bytes::Bytes;
pub use nostr::prelude::{Keys, PublicKey};

mod bulk;
mod client;
pub mod discovery;
#[cfg(test)]
mod fake_ws;
mod host;
mod identity;
pub mod ifaces;
mod lan;
mod listener;
mod strict_hex;
pub use fray_session::migration;
pub mod nat;
pub mod netbind;
mod quic;
pub mod relay;
pub mod rendezvous;
pub mod room;
mod virt;
mod wait;

pub use bulk::{BulkQueueError, BulkSender};
pub use client::{
    join, join_addr, join_invite, join_invite_with_relay, join_lan, join_session_addr,
    join_with_relay, ClientHandle,
};
pub use host::{HostHandle, LISTENER_SHUTDOWN_REASON, MAX_INVITES};
pub use identity::{npub_of, Identity};
pub use lan::{lan_browse, LanBrowser};
pub use listener::{Listener, ListenerConfig};
pub use netbind::{check_lan_binding, lan_blocked, LanBindError, LanSocketHook, VPN_BLOCKS_LAN};
pub use room::{generate_invite_secret, InviteId};
pub use virt::{
    host_virtual, join_virtual, virtual_link_queue, virtual_pair, VirtualLink, VirtualLinkReceiver,
    VirtualLinkSender, MAX_VIRTUAL_PACKET, VIRTUAL_MTU,
};
pub use wait::EventWaiter;

#[cfg(test)]
mod tests;

/// Relays used when the app does not configure its own.
pub use decented_relays::DEFAULT_RELAYS;
/// STUN servers used when the app does not configure its own.
pub const DEFAULT_STUN: [&str; 2] = ["stun.l.google.com:19302", "stun.cloudflare.com:3478"];
/// UDP port of the LAN beacon.
pub const DEFAULT_LAN_PORT: u16 = 7715;
/// Version of this crate's own wire (offer/answer, hello/welcome, beacon, and
/// the ALPN). v2: 6-char codes with the Argon2id room derivation and a signed
/// host welcome. v3: the encrypted answer names the host identity, which must
/// sign the welcome (review-net-1 N1). v4: the joiner proves admission first
/// and sends its identity only after verifying the welcome (review-net-1 N5).
/// v5: 6-letter codes from a 24-letter alphabet and the `room-v3` salt, so the
/// room derivation changed.
/// v6: the identify frame and the welcome carry the sender's inbox relays
/// (0 to 3 `wss://` URLs, each at most 256 characters), covered by the same
/// signatures as the attestation; both digests changed. The room derivation
/// is the same as v5, so a v5 build and a v6 one do find each other on the
/// relays and are told "version"; on the LAN the beacon is filtered on the
/// version, so they never list each other.
/// v7: signed welcome and identify bind a fresh server challenge and the
/// migration session, descriptor, term and endpoint roles when enabled.
/// A v1 build can never half-match a later one: different tags, different
/// ALPN, and the beacon is filtered on it. v2 to v4 share the room
/// derivation, so a mix is told "version"; v5 has its own derivation, so a v5
/// build and an older one never find each other on the relays at all, and the
/// bump keeps an older LAN browser from listing a v5 beacon (a code of letters
/// outside I and O is valid in both alphabets) and joining it by beacon token.
pub const NET_PROTOCOL_VERSION: u32 = 7;
/// Default for [`NetConfig::max_reliable_len`]: the largest reliable message
/// `send_reliable` will carry (and accept: a bigger frame from a peer ends the
/// connection). Host migration always uses this size. Defined in
/// `fray_session`, which owns the bound; re-exported here.
pub use fray_session::MAX_RELIABLE_LEN;
/// The largest [`NetConfig::max_reliable_len`] an app can ask for.
pub(crate) const MAX_RELIABLE_LEN_CEILING: usize = 1024 * 1024;
/// Largest lossy message `send_lossy` will carry (always fits a QUIC datagram
/// at the minimum 1200-byte path MTU).
pub const MAX_LOSSY_LEN: usize = 1024;
/// The default room size ceiling ([`NetConfig::max_room_players`]) and the
/// largest room host migration protects. A playing host occupies one seat.
pub const MAX_PLAYERS: u8 = 8;
/// The error every way of arming host migration returns for a room of more
/// than [`MAX_PLAYERS`] seats.
pub(crate) const ARM_REFUSAL: &str =
    "a room of more than 8 players cannot be protected by host migration";
/// The largest [`NetConfig::max_room_players`]: the room size travels as one
/// byte in the LAN beacon.
pub(crate) const MAX_ROOM_PLAYERS_CEILING: u8 = u8::MAX;

/// The IP family used by a live game's UDP path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdpAddressFamily {
    /// IPv4, including an IPv4 peer reached through a dual-stack socket.
    Ipv4,
    /// Native IPv6.
    Ipv6,
}

/// A link's statistics, from [`HostHandle::link_stats`] and
/// [`ClientHandle::link_stats`]. A snapshot taken when asked; each call reads
/// the connection afresh.
///
/// The fields up to `lossy_received` come from QUIC's own bookkeeping for this
/// connection. The last four are counted by Fray and are per connection: a
/// peer that reconnects starts again at zero. Loss of messages on the way in,
/// and jitter, are for the game to work out from its own sequence numbers;
/// Fray does not number the game's messages.
///
/// New fields may be added, so build one only with `LinkStats::default()`.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinkStats {
    /// The gameplay path's current IP family. Virtual links have no UDP path.
    pub udp_address_family: Option<UdpAddressFamily>,
    /// Smoothed round trip, in microseconds.
    pub rtt_us: u32,
    /// The congestion window: how many bytes may be in flight now.
    pub cwnd_bytes: u64,
    /// Times congestion control has cut the window.
    pub congestion_events: u64,
    /// Packets this end has sent (path-probe packets included).
    pub sent_packets: u64,
    /// Packets this end sent and has judged lost. A packet judged lost late
    /// may still have arrived, so this can run a little above the true loss.
    pub lost_packets: u64,
    /// Bytes this end has sent in UDP datagrams, headers and all.
    pub bytes_sent: u64,
    /// Bytes this end has received in UDP datagrams, headers and all.
    pub bytes_received: u64,
    /// The path's current packet size, in bytes (at least 1,200 once the
    /// connection is up).
    pub mtu: u16,
    /// The largest lossy message that fits a packet now, capped at
    /// [`MAX_LOSSY_LEN`]. Information only: the limit that
    /// [`HostHandle::send_lossy`] and [`ClientHandle::send_lossy`] enforce is
    /// [`MAX_LOSSY_LEN`], whatever this says.
    pub max_lossy_len: u16,
    /// Lossy messages QUIC has encoded into outgoing packet frames. A message
    /// dropped from the send queue (see `lossy_send_overflows`) is never
    /// counted here. UDP send and delivery are later steps.
    pub lossy_sent: u64,
    /// Lossy messages that have arrived at this end, before Fray's inbound cap.
    pub lossy_received: u64,
    /// Bytes waiting in the lossy send queue now, each message counted as its
    /// length plus 32 bytes (on a 64-bit target). Never above
    /// [`NetConfig::lossy_send_queue_bytes`]; it reads that size when less than
    /// one message's overhead is free.
    pub lossy_send_queue_bytes: u32,
    /// Sends that found the queue full, so that older messages were dropped to
    /// make room. Approximate: it is judged from the free space just before
    /// the send, and a send from another thread in between can shift it by one.
    pub lossy_send_overflows: u64,
    /// Lossy sends that were refused: over [`MAX_LOSSY_LEN`], or rejected by
    /// the connection (for example once it has closed).
    pub lossy_send_refused: u64,
    /// Lossy messages dropped on arrival: over [`MAX_LOSSY_LEN`], or over the
    /// cap on messages waiting for `poll` (the newest is dropped).
    pub lossy_inbound_dropped: u64,
}

/// A bound on reliable messages waiting for the app to `poll`: at most
/// `messages` of them and `bytes` of payload. One more of either disconnects
/// the sender (it is flooding, or the app has stalled). Both must be non-zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueueBound {
    /// Most messages waiting.
    pub messages: usize,
    /// Most payload bytes waiting (framing is not counted).
    pub bytes: usize,
}

/// The reliable-message limits one link runs with, read from a [`NetConfig`]
/// (already checked) when the link comes up.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ReliableLimits {
    /// Largest reliable message sent or accepted on the link.
    pub max_len: usize,
    /// Received reliable messages waiting for `poll` (per peer on a host).
    pub inbound: QueueBound,
    /// Reliable bytes queued to send before the link is closed as too slow.
    pub outbound_bytes: usize,
    /// The lossy send queue's size. The transport applies it; the link reads
    /// it to report how full the queue is.
    pub lossy_send_queue_bytes: usize,
}

/// Everything the transport needs to know about this install.
#[derive(Clone, Debug)]
pub struct NetConfig {
    /// Where `identity.key` lives.
    pub data_dir: PathBuf,
    /// `wss://` relay URLs for room-code rendezvous. Empty = LAN only.
    /// The player's order is the priority order.
    pub relays: Vec<String>,
    /// While every relay in `relays` is failing, also try the built-in
    /// defaults (the app says so). On by default; off for [`NetConfig::lan_only`].
    pub relay_fallback: bool,
    /// `host:port` STUN servers. Empty = no reflexive candidate.
    pub stun: Vec<String>,
    /// UDP port of the LAN beacon (host sends to it, browsers bind it).
    pub lan_port: u16,
    /// Send this room's discovery beacon on the LAN. Default true. Set false
    /// for a private host whose endpoint/admission are shared out of band.
    /// This suppresses only the beacon, not relay, STUN, candidate or punch
    /// traffic; configure those separately. Listener rooms keep their own value.
    pub lan_beacon: bool,
    /// UDP port QUIC binds. 0 = ephemeral.
    pub quic_port: u16,
    /// Whether the host reserves a local player seat. Defaults to true.
    /// Set false for a dedicated host with only remote players.
    pub host_has_player: bool,
    /// The app's id. It namespaces room codes, the QUIC ALPN and the LAN
    /// beacon, so two apps on this crate never cross-connect. The crate has
    /// no default: the app passes its own to [`NetConfig::new`].
    pub app_tag: String,
    /// This install's inbox relays: at most 3 `wss://` URLs of at most 256
    /// characters each (anything else is dropped before sending). They travel
    /// next to the attestation in the identify frame and the welcome, signed
    /// with it, and come back to the app beside the peer's attestation. A host
    /// that withholds its attestation ([`NetConfig::withhold_host_attestation`])
    /// withholds these too.
    pub inbox_relays: Vec<String>,
    /// Leave the host's persona attestation and inbox relays out of its
    /// welcome (it then carries the key only; the app can share the persona once it has
    /// accepted the joiner). `None` = the transport's default: withheld on
    /// virtual links ([`host_virtual`]: anyone in radio range can get as far as
    /// the welcome), sent on LAN and code joins.
    pub withhold_host_attestation: Option<bool>,
    /// Virtual (Bluetooth) hosts only: sign each joiner's welcome with a door
    /// key, a fresh key per [`host_virtual`] handle (one handle is one door
    /// opening), instead of the runtime key. A stranger in radio range then
    /// learns that key, not the host's runtime key;
    /// [`HostHandle::door_key`] returns it, and the app decides whether and
    /// when to tie it to the runtime key. A door welcome always withholds the
    /// host's attestation and inbox relays, whatever
    /// [`NetConfig::withhold_host_attestation`] says: they would name the
    /// persona behind the door key. Session-bound welcomes are never
    /// affected, and other hosts ignore it. Default false.
    pub virtual_door_key: bool,
    /// Binds a socket that talks to local peers to the local network, so a VPN
    /// cannot swallow it (Android: the Wi-Fi `Network`). See [`netbind`].
    /// `None` = sockets use the default route.
    pub lan_socket_hook: Option<LanSocketHook>,
    /// A VPN is carrying the phone's internet traffic (the app sets this; it
    /// knows the network). A router port mapping (UPnP) would then name the
    /// home router's real public address while the VPN carries the traffic,
    /// so no UPnP is attempted and no room-code offer carries a UPnP
    /// candidate. STUN still reports the address the VPN presents.
    pub vpn_active: bool,
    /// How long a silent connection lives before it is dropped. Default 6 s.
    /// QUIC uses the lower of the two ends' values (and never less than three
    /// round-trip timeouts), so a peer can only shorten it. A longer timeout
    /// also delays the drop events that start a host migration.
    pub idle_timeout: std::time::Duration,
    /// How often an idle connection sends a keep-alive. Default 1 s.
    pub keep_alive: std::time::Duration,
    /// The app's own TLS exporter label (RFC 5705). `None` (the default) =
    /// none. When set, Fray computes 32 bytes per connection with it and an
    /// empty context, on both ends: [`ClientHandle::app_binding`] and
    /// [`HostHandle::app_binding`] return them. Both ends of one connection
    /// get the same bytes; two different TLS sessions never do. The label must
    /// start with `EXPORTER-`, be at most 249 bytes, and differ from every
    /// label Fray uses itself (`EXPORTER-decented-net-hello-v2`); anything else
    /// fails the host or join at start, like a bad idle-timeout pair. The value
    /// is `None` if the exporter fails. A host that resumes or stands by gives
    /// each peer's new connection its own value, the same way.
    pub app_binding_label: Option<String>,
    /// Extra addresses the host announces in its answer, after the ones it
    /// gathered: a router port forward, or a VPN's forwarded port. The host
    /// still binds [`NetConfig::quic_port`]; the app sets that to the port the
    /// forward targets. Each address is sent as the candidate kind a joiner
    /// accepts for it: private (RFC 1918) and carrier-NAT (100.64/10) IPv4 and
    /// IPv6 unique-local as `lan`, global IPv4 as `upnp`, global IPv6 as `v6`.
    /// Loopback, unspecified, link-local, multicast, documentation and other
    /// reserved addresses, and ports below 1024, fail the host at start (a
    /// joiner would drop them), as do more than 8 addresses, a non-empty list
    /// with `quic_port` 0 (no forward can target an ephemeral port), and any
    /// address but a private or unique-local one while
    /// [`NetConfig::lan_socket_hook`] is set (the hooked socket serves local
    /// sources only, and its replies bypass a VPN). Default empty.
    pub advertise: Vec<SocketAddr>,
    /// Operator-provisioned public UDP relay ingress for this host. The relay
    /// must forward both ways to the fixed `quic_port` over a private tunnel.
    /// Offered in online answers after direct candidates. No relay is selected
    /// by default. Requires a socket without a LAN hook.
    pub advertise_relay: Option<SocketAddr>,
    /// Additional operator-run UDP ingresses to the same fixed game port.
    /// These have the same validation as [`Self::advertise_relay`]. The joiner
    /// can contact every configured ingress when falling back.
    pub additional_relay_ingresses: Vec<SocketAddr>,
    /// Announce only the explicitly configured addresses: the host skips its own LAN,
    /// STUN, UPnP and IPv6 gathering, starts no router mapping, and sends no
    /// LAN beacon. Fails the host at start if neither advertised address
    /// setting is populated. The host also sends no hole punches
    /// towards the addresses a joiner offers: joiners reach it by dialling the
    /// advertised addresses. Its relay connections still leave by the default
    /// route (relay operators see its address; players do not). Default false.
    pub advertise_only: bool,
    /// Largest reliable message this app sends or accepts, in bytes. Allowed
    /// range 1024 ..= 1 MiB; default [`MAX_RELIABLE_LEN`] (1024). There is no
    /// negotiation and the wire does not change: both ends of one app set the
    /// same value, and an app that changes its cap should change its
    /// `app_tag` (or ALPN version) at the same time, so builds with different
    /// caps never meet. A send above it is dropped and logged. A frame above
    /// it from the peer is a protocol error: the receiver logs a warning with
    /// the frame size and its own cap, and ends the connection (the sender
    /// sees the peer leave, not a distinct error). An end left at the default
    /// therefore drops a connection whose other end sends more. The
    /// handshake keeps its own small frame cap whatever this is: a stranger
    /// cannot send a large frame before admission. Host migration always uses
    /// the default size: a non-default value is for apps that do not migrate,
    /// and [`host_standby`], [`resume_host`], [`HostHandle::pin_session`] and
    /// [`join_session_addr`] refuse it. Checked where the config is first
    /// used, like the idle-timeout pair.
    pub max_reliable_len: usize,
    /// Reliable messages from one joined peer waiting for the host app to
    /// `poll`. Default 256 messages and 256 KiB. Each byte bound must be at
    /// least `max_reliable_len` and no bound may be zero (checked where the
    /// config is first used). Lossy limits are unchanged.
    pub host_inbound: QueueBound,
    /// Reliable messages from the host waiting for the client app to `poll`.
    /// Default 1024 messages and 1 MiB. Checked as `host_inbound` is.
    pub client_inbound: QueueBound,
    /// Reliable bytes queued to one link before it is closed as too slow (the
    /// peer is not reading). Default 1 MiB; at least `max_reliable_len` and
    /// non-zero (checked where the config is first used).
    pub outbound_queue_bytes: usize,
    /// How many bytes of lossy messages may wait in this end's send queue
    /// before the oldest are dropped to make room for the newest. Allowed
    /// range 2,048 ..= 1 MiB; default 256 KiB. Each waiting message counts as
    /// its length plus 32 bytes (on a 64-bit target), and the queue is sent
    /// oldest first, so at the default a game that sends faster than the link
    /// carries can leave state seconds old at the front. For state that only
    /// matters when fresh, give room for about two of the game's largest lossy
    /// messages: with 1,000-byte snapshots, 3,072. At 2,048 there is room for
    /// one full-size message. Nothing on the wire changes and
    /// each end sets its own. Checked where the config is first used, like
    /// the idle-timeout pair. A host opened on a [`Listener`] uses the
    /// listener's value ([`ListenerConfig::lossy_send_queue_bytes`]), one for
    /// every room.
    pub lossy_send_queue_bytes: usize,
    /// The largest room this install's hosts open, in seats, the host's own
    /// seat included: [`RoomInfo::max_players`] is clamped to `2..=` this.
    /// Allowed range 2 ..= 255 (the room size travels as one byte in the LAN
    /// beacon); default [`MAX_PLAYERS`] (8), so a game that does not set it
    /// sees no change. A room of more than 8 seats can never be protected by
    /// host migration: [`HostHandle::pin_session`] refuses it ("a room of more
    /// than 8 players cannot be protected by host migration"), and so does
    /// [`resume_host`] for the room it is asked to open. The refusal comes at
    /// `pin_session`, after the session has been armed with a standby and the
    /// ordinary players have been drained for the pin, and a successor of 8
    /// seats can still resume such a session: a game must not offer a
    /// migration descriptor for a room of more than 8 seats. A room on virtual
    /// links ([`host_virtual`]) holds at most 32 seats whatever this says. A
    /// larger room costs the host upload in proportion (one 1,000-byte
    /// datagram to each of N players 60 times a second is N x 480 kbit/s) and
    /// memory for each seat (about 3 MiB for a Fray client that floods or stops
    /// reading; a hostile client can make QUIC hold about 1.25 MB of unread
    /// stream data plus about 10 MB of sends it never acknowledges, since a
    /// peer may open only Fray's one stream; see the getting-started guide); joins
    /// by room code or invite stay limited to 16 new sessions in 10 seconds.
    /// Read by hosts; an out-of-range value also fails a client's join, as
    /// other invalid settings do. Checked where the config is first used, like
    /// the idle-timeout pair.
    pub max_room_players: u8,
    /// Tests only: whether the hooked LAN endpoint treats loopback sources as
    /// local (always so outside tests: loopback is this device).
    #[cfg(test)]
    pub(crate) lan_allow_loopback: bool,
}

impl NetConfig {
    /// Defaults for everything but the data directory and the app tag.
    pub fn new(data_dir: impl Into<PathBuf>, app_tag: impl Into<String>) -> Self {
        NetConfig {
            data_dir: data_dir.into(),
            relays: DEFAULT_RELAYS.iter().map(|s| s.to_string()).collect(),
            relay_fallback: true,
            stun: DEFAULT_STUN.iter().map(|s| s.to_string()).collect(),
            lan_port: DEFAULT_LAN_PORT,
            lan_beacon: true,
            quic_port: 0,
            host_has_player: true,
            app_tag: app_tag.into(),
            inbox_relays: Vec::new(),
            withhold_host_attestation: None,
            virtual_door_key: false,
            lan_socket_hook: None,
            vpn_active: false,
            idle_timeout: quic::IDLE_TIMEOUT,
            keep_alive: quic::KEEP_ALIVE,
            app_binding_label: None,
            advertise: Vec::new(),
            advertise_relay: None,
            additional_relay_ingresses: Vec::new(),
            advertise_only: false,
            max_reliable_len: MAX_RELIABLE_LEN,
            host_inbound: QueueBound {
                messages: host::MAX_QUEUED_RELIABLE,
                bytes: host::MAX_QUEUED_RELIABLE * MAX_RELIABLE_LEN,
            },
            client_inbound: QueueBound {
                messages: client::MAX_QUEUED_RELIABLE,
                bytes: client::MAX_QUEUED_RELIABLE * MAX_RELIABLE_LEN,
            },
            outbound_queue_bytes: quic::MAX_OUTBOUND_QUEUE_BYTES,
            lossy_send_queue_bytes: quic::DEFAULT_LOSSY_SEND_QUEUE_BYTES,
            max_room_players: MAX_PLAYERS,
            #[cfg(test)]
            lan_allow_loopback: true,
        }
    }

    /// The checked idle-timeout / keep-alive pair: both non-zero and
    /// `keep_alive < idle_timeout`. Checked where the config is first used.
    pub(crate) fn liveness(&self) -> Result<quic::Liveness, String> {
        quic::Liveness::new(self.idle_timeout, self.keep_alive)?
            .with_lossy_send_queue(self.lossy_send_queue_bytes)
    }

    /// The reliable limits: the cap in range, no zero bound, and every byte
    /// bound at least one legal message. Checked where the config is first used.
    fn check_reliable_limits(&self) -> Result<(), String> {
        let cap = self.max_reliable_len;
        if !(MAX_RELIABLE_LEN..=MAX_RELIABLE_LEN_CEILING).contains(&cap) {
            return Err(format!(
                "max_reliable_len {cap} is outside {MAX_RELIABLE_LEN}..={MAX_RELIABLE_LEN_CEILING}"
            ));
        }
        for (name, bound) in [
            ("host_inbound", self.host_inbound),
            ("client_inbound", self.client_inbound),
        ] {
            if bound.messages == 0 || bound.bytes == 0 {
                return Err(format!("{name} has a zero bound"));
            }
            if bound.bytes < cap {
                return Err(format!(
                    "{name}.bytes {} is below max_reliable_len {cap}: one message must fit",
                    bound.bytes
                ));
            }
        }
        if self.outbound_queue_bytes == 0 {
            return Err("outbound_queue_bytes is zero".into());
        }
        if self.outbound_queue_bytes < cap {
            return Err(format!(
                "outbound_queue_bytes {} is below max_reliable_len {cap}: one message must fit",
                self.outbound_queue_bytes
            ));
        }
        Ok(())
    }

    /// Host migration (standby, resume, pin, session joins) runs at the
    /// default reliable size only; refused for any other.
    pub(crate) fn check_migration_cap(&self) -> Result<(), String> {
        if self.max_reliable_len != MAX_RELIABLE_LEN {
            return Err(format!(
                "max_reliable_len {} is not the default {MAX_RELIABLE_LEN}: host migration \
                 keeps its journal at the default size, so an app that migrates cannot raise it",
                self.max_reliable_len
            ));
        }
        Ok(())
    }

    /// The room size ceiling in range (2 ..= 255).
    fn check_room_ceiling(&self) -> Result<(), String> {
        let n = self.max_room_players;
        if !(2..=MAX_ROOM_PLAYERS_CEILING).contains(&n) {
            return Err(format!(
                "max_room_players {n} is outside 2..={MAX_ROOM_PLAYERS_CEILING}"
            ));
        }
        Ok(())
    }

    /// Everything checked where the config is first used: the liveness pair,
    /// the app's exporter label, the reliable limits and the room size ceiling.
    pub(crate) fn checked(&self) -> Result<quic::Liveness, String> {
        if let Some(label) = &self.app_binding_label {
            quic::check_app_label(label)?;
        }
        self.check_reliable_limits()?;
        self.check_room_ceiling()?;
        self.liveness()
    }

    /// The reliable limits for a host's links (call after [`Self::checked`]).
    pub(crate) fn host_limits(&self) -> ReliableLimits {
        ReliableLimits {
            max_len: self.max_reliable_len,
            inbound: self.host_inbound,
            outbound_bytes: self.outbound_queue_bytes,
            lossy_send_queue_bytes: self.lossy_send_queue_bytes,
        }
    }

    /// The reliable limits for a client's link (call after [`Self::checked`]).
    pub(crate) fn client_limits(&self) -> ReliableLimits {
        ReliableLimits {
            max_len: self.max_reliable_len,
            inbound: self.client_inbound,
            outbound_bytes: self.outbound_queue_bytes,
            lossy_send_queue_bytes: self.lossy_send_queue_bytes,
        }
    }

    /// The candidates for [`NetConfig::advertise`], checked where a host
    /// starts (a joiner's config is not held to it): see the field for the
    /// rules.
    pub(crate) fn advertised(&self) -> Result<Vec<rendezvous::Candidate>, String> {
        checked_advertise(
            &self.advertise,
            self.advertise_relay,
            &self.additional_relay_ingresses,
            self.advertise_only,
            self.lan_socket_hook.is_some(),
            self.quic_port,
        )
    }

    /// No relays and no STUN: a host or joiner that never touches the internet.
    pub fn lan_only(mut self) -> Self {
        self.relays.clear();
        self.relay_fallback = false;
        self.stun.clear();
        self.advertise_relay = None;
        self.additional_relay_ingresses.clear();
        self
    }
}

/// The candidates for an `advertise` list, checked as
/// [`NetConfig::advertise`] describes (a host's or a [`Listener`]'s).
pub(crate) fn checked_advertise(
    advertise: &[SocketAddr],
    advertise_relay: Option<SocketAddr>,
    additional: &[SocketAddr],
    advertise_only: bool,
    hooked: bool,
    quic_port: u16,
) -> Result<Vec<rendezvous::Candidate>, String> {
    if advertise_only && advertise.is_empty() && advertise_relay.is_none() && additional.is_empty()
    {
        return Err("advertise_only is set but advertise is empty".into());
    }
    let mut list = nat::candidates::advertised_candidates(advertise)?;
    for addr in advertise_relay
        .into_iter()
        .chain(additional.iter().copied())
    {
        use nat::candidates::{dialable, MAX_CANDIDATE_ADDRS, RELAY_KIND};
        let relay = rendezvous::Candidate {
            kind: RELAY_KIND.into(),
            addr: nat::addr::canonical(addr).to_string(),
        };
        if dialable(std::slice::from_ref(&relay)).is_empty() {
            return Err("advertise_relay needs a public unicast address and port >= 1024".into());
        }
        if list.iter().any(|c| c.addr == relay.addr) {
            return Err("advertise_relay repeats an advertised address".into());
        }
        if list.len() == MAX_CANDIDATE_ADDRS {
            return Err(format!(
                "advertise and advertise_relay together allow {MAX_CANDIDATE_ADDRS} addresses"
            ));
        }
        list.push(relay);
    }
    if hooked {
        // The hooked endpoint serves `is_lan_ip` sources only, which
        // leaves out carrier-NAT (100.64/10) as well as public ones.
        let local = |c: &rendezvous::Candidate| {
            c.addr
                .parse::<SocketAddr>()
                .is_ok_and(|a| nat::candidates::is_lan_ip(a.ip()))
        };
        if let Some(c) = list.iter().find(|c| !local(c)) {
            return Err(format!(
                "advertise {}: with a lan_socket_hook the host's QUIC port is bound for \
                 local peers only, so only private and unique-local addresses can be announced",
                c.addr
            ));
        }
    }
    if !list.is_empty() && quic_port == 0 {
        return Err("advertise is set but quic_port is 0: a forward needs a fixed port".into());
    }
    Ok(list)
}

/// Start hosting. Watch [`HostHandle::poll`] for `Ready` or `Failed`.
pub fn host(cfg: &NetConfig, id: &Identity, room: RoomInfo) -> HostHandle {
    host::host(cfg, &virt::host_identity(cfg, id, false), room)
}

/// Host over a caller-supplied relay (`None` = LAN only).
pub fn host_with_relay(
    cfg: &NetConfig,
    id: &Identity,
    room: RoomInfo,
    relay: Option<Box<dyn relay::RendezvousRelay>>,
) -> HostHandle {
    host::host_with_relay(cfg, &virt::host_identity(cfg, id, false), room, relay)
}

/// Start the designated standby's passive, unadvertised control listener.
/// The code and credentials arrive through the existing encrypted consent path.
pub fn host_standby(
    cfg: &NetConfig,
    id: &Identity,
    code: &str,
    descriptor: migration::Descriptor,
) -> Result<HostHandle, String> {
    let policy = migration::EndpointPolicy {
        descriptor,
        role: migration::LinkRole::Standby,
        promotion: None,
        membership: None,
    };
    host::start_session_endpoint(
        cfg,
        &virt::host_identity(cfg, id, false),
        RoomInfo {
            name: "Standby".into(),
            max_players: MAX_PLAYERS,
        },
        code,
        policy,
    )
}
/// Resume exactly the signed promotion under the existing room code. Ordinary
/// host() still generates a fresh code. Known roster links may authenticate
/// while gameplay admission remains closed; the runner requires ResumeProof.
/// `room` is clamped as [`host`] clamps it, and a room of more than
/// [`MAX_PLAYERS`] seats is refused: host migration does not protect it. The
/// check is on this room only, not on the one it replaces (see
/// [`NetConfig::max_room_players`]).
pub fn resume_host(
    cfg: &NetConfig,
    id: &Identity,
    room: RoomInfo,
    code: &str,
    descriptor: migration::Descriptor,
    promotion: migration::Promotion,
) -> Result<HostHandle, String> {
    let policy = migration::EndpointPolicy {
        descriptor,
        role: migration::LinkRole::Successor,
        promotion: Some(promotion),
        membership: None,
    };
    host::start_session_endpoint(
        cfg,
        &virt::host_identity(cfg, id, false),
        room,
        code,
        policy,
    )
}

/// What the host advertises.
#[derive(Clone, Debug)]
pub struct RoomInfo {
    pub name: String,
    /// Including the host. Clamped to `2..=` [`NetConfig::max_room_players`]
    /// (default [`MAX_PLAYERS`], 8; at most 32 on virtual links). A room of
    /// more than [`MAX_PLAYERS`] seats cannot be armed for host migration.
    pub max_players: u8,
}

/// A connected peer, as numbered by the host. Never reused within one host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PeerId(pub u32);

impl std::fmt::Display for PeerId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "peer{}", self.0)
    }
}

/// How a connection got through.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum PathKind {
    /// Same network: a LAN beacon join, or a room-code join whose LAN candidate won.
    Lan,
    /// Through the internet: a STUN, UPnP or IPv6 candidate won.
    Direct,
    /// Over a [`VirtualLink`] (Bluetooth LE L2CAP in the app).
    Virtual,
    /// Through the host's advertised UDP relay ingress.
    Relayed,
}

/// Which admission token a joiner's hello proved: how it got in. Reported on
/// [`HostEvent::PeerJoined`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Admission {
    /// The room code.
    Code,
    /// The LAN beacon token, proved from a source on the local network (a
    /// LAN join, or [`join_addr`] with [`HostHandle::lan_token`] from there).
    Lan,
    /// The invite with this id (see [`HostHandle::add_invite`]).
    Invite(InviteId),
    /// The LAN token proved over a path that is not a person's own LAN join:
    /// a Bluetooth [`VirtualLink`], a session-bound reconnect during a host
    /// handover, or a connection from a source off the local network (the
    /// token is in the cleartext beacon, so hearing one is not being on the
    /// LAN). Who may join is then the session policy's decision, not the
    /// token's. A session-bound hello that proves the room code or an invite
    /// is still reported as [`Admission::Code`] or [`Admission::Invite`].
    Other,
}

/// Why a peer left (host side).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LeaveReason {
    /// The peer closed the connection.
    Left,
    /// Nothing heard from the peer within the idle timeout.
    TimedOut,
    /// The host kicked it.
    Kicked,
    /// The connection broke some other way.
    Error(String),
}

/// The longest reason, in bytes, a host sends with `disconnect_with_reason`
/// and a client passes on in `DisconnectReason::KickedWith`.
pub const MAX_DISCONNECT_REASON: usize = 200;

/// The text cut to at most [`MAX_DISCONNECT_REASON`] bytes, on a character
/// boundary.
pub(crate) fn cut_reason(s: &str) -> &str {
    if s.len() <= MAX_DISCONNECT_REASON {
        return s;
    }
    let mut end = MAX_DISCONNECT_REASON;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// What a client tells the game about a `KICKED` close's reason bytes: `None`
/// (plain `Kicked`) unless they are valid UTF-8, not exactly `kicked`, and
/// something is left after turning line breaks and tabs into single spaces,
/// removing control, bidi and invisible characters and trimming; the rest is cut to [`MAX_DISCONNECT_REASON`] bytes.
pub(crate) fn kick_reason_text(bytes: &[u8]) -> Option<String> {
    if bytes == b"kicked" {
        return None;
    }
    clean_peer_text(std::str::from_utf8(bytes).ok()?)
}

/// The one cleaner for text a peer put in a close frame, whichever way it
/// reaches a game: whitespace (line breaks, tabs, U+0085, U+2028/9 included)
/// reads as a space (a run of them as one); every other control, bidi and
/// invisible character is dropped; trimmed and cut to [`MAX_DISCONNECT_REASON`]
/// bytes. `None` when nothing is left.
pub(crate) fn clean_peer_text(text: &str) -> Option<String> {
    let mut clean = String::new();
    for c in text.chars() {
        if c.is_whitespace() {
            if !clean.ends_with(' ') {
                clean.push(' ');
            }
        } else if !c.is_control() && !fray_keep::is_invisible(c) {
            clean.push(c);
        }
    }
    let cut = cut_reason(clean.trim()).trim();
    (!cut.is_empty()).then(|| cut.to_string())
}

/// `what` (the error kind and code, our own text) followed by `: ` and the
/// peer's close reason bytes, cleaned by [`clean_peer_text`]; just `what` when
/// there are no reason bytes or nothing is left of them. Bytes that are not
/// UTF-8 are read as lossily as quinn's own `Display` does (invalid sequences
/// become U+FFFD), then cleaned.
pub(crate) fn with_peer_text(what: String, reason: &[u8]) -> String {
    match clean_peer_text(&String::from_utf8_lossy(reason)) {
        Some(text) => format!("{what}: {text}"),
        None => what,
    }
}

/// Why the connection to the host ended (client side).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DisconnectReason {
    /// The host shut down or closed the connection.
    HostLeft,
    /// The host kicked us (or disconnected us) and gave no reason of its own.
    Kicked,
    /// The host disconnected us with a reason (`HostHandle::disconnect_with_reason`):
    /// a short plain sentence for the player, such as "The world restarted;
    /// join again with the same code." It is the host's text, cleaned: control,
    /// bidi and invisible characters removed, trimmed, at most
    /// [`MAX_DISCONNECT_REASON`] bytes, never empty. Show it as a message,
    /// never as markup or a command.
    ///
    /// Arrives only from a host that sends reasons. A client built before this
    /// variant existed reads the same close as `Kicked`, and this client
    /// talking to an older host sees `Kicked`, so nothing breaks either way.
    KickedWith(String),
    /// We stayed on the confirm screen too long and the host dropped us (not
    /// a ban: we may join again).
    ConfirmTimeout,
    /// Nothing heard from the host within the idle timeout.
    TimedOut,
    /// The connection broke some other way.
    Error(String),
}

/// The stages a join goes through, in order. `Failed` names the one that broke.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JoinStage {
    /// Binding a socket and gathering our own candidates.
    Preparing,
    /// Room-code or invite join: reaching relays, sending the offer, waiting
    /// for the answer.
    FindingHost,
    /// Punching and racing QUIC across the host's candidates (or dialling the
    /// LAN address directly). For a code or invite join each candidate must
    /// also send a verified welcome before it can win.
    Connecting,
    /// QUIC is up; verifying the host's welcome, then (only to a verified
    /// host) sending our identity and waiting to be seated.
    Handshake,
}

/// Why a join failed. `Display` gives friendly copy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FailReason {
    /// The code is not 6 characters from the room-code alphabet.
    BadCode,
    /// No relay could be reached.
    RelayUnreachable,
    /// Relays were reached but no host answered the code.
    NoAnswer,
    /// The host answered but no candidate address connected.
    PunchFailed,
    /// The room is full.
    RoomFull,
    /// The room is not accepting players (a match is running).
    RoomClosed,
    /// The host runs an incompatible version.
    VersionMismatch,
    /// The host's signed welcome did not verify, or (code join) it was not
    /// signed by the identity the encrypted relay answer named, or it named a
    /// different relay key than the one that answered. An invite join also
    /// fails with this when the host's key is not the one the invite pins.
    /// Fails closed.
    HostUnverified,
    /// Two different keys answered our offer for this code: someone else knows
    /// the code and is racing the real host. Fails closed.
    HostConflict,
    /// The host refused our admission proof: wrong or stale code / LAN token
    /// (the room rotated it), or we were kicked from this room earlier.
    NotAdmitted,
    /// Local socket / runtime / protocol trouble.
    Network(String),
    /// A virtual link opened but the host never sent its pre-frame (or the
    /// link closed first).
    NoLinkAnswer,
}

impl std::fmt::Display for FailReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FailReason::BadCode => write!(f, "That isn't a valid room code."),
            FailReason::RelayUnreachable => {
                write!(f, "Couldn't reach the internet meeting points (relays).")
            }
            FailReason::NoAnswer => write!(
                f,
                "No host answered. Check the code, that the room is open and that both peers share a relay."
            ),
            FailReason::PunchFailed => {
                write!(f, "Found the host but couldn't connect to it.")
            }
            FailReason::RoomFull => write!(f, "Room full."),
            FailReason::RoomClosed => write!(f, "That game has already started."),
            FailReason::VersionMismatch => {
                write!(f, "The host is running a different version of the app.")
            }
            FailReason::HostUnverified => {
                write!(f, "Couldn't confirm who the host is, so we didn't join.")
            }
            FailReason::HostConflict => write!(
                f,
                "Someone else answered that code too, so we didn't join. Ask the host to make a new game."
            ),
            FailReason::NotAdmitted => {
                write!(f, "The host didn't let us in (the code may be out of date).")
            }
            FailReason::Network(e) => write!(f, "Network problem: {e}"),
            FailReason::NoLinkAnswer => write!(f, "The host's phone didn't answer over the link."),
        }
    }
}

/// Host-side events, from [`HostHandle::poll`].
#[derive(Clone, Debug)]
pub enum HostEvent {
    /// Listening; the room code is live (relays and beacon start in the background).
    Ready {
        code: String,
    },
    /// Hosting could not start at all, or the room ended without its owner
    /// asking (its task failed, or the [`Listener`] it was on shut down).
    /// Nobody joins the room after it; [`HostHandle::is_closed`] is then `true`.
    Failed {
        reason: String,
    },
    /// A joiner is seated. `pubkey` is the identity key it proved over this
    /// connection; `attestation` is the persona attestation it sent with that
    /// proof (signed with it, so it was not swapped on the way). This crate
    /// does not verify the attestation: the app must, against `pubkey`.
    /// `inbox_relays` are the joiner's inbox relays from the same signed
    /// frame (validated: at most 3 `wss://` URLs, each at most 256 chars).
    /// `admitted_by` is which admission token the joiner's hello proved. If it
    /// proved more than one, the first of: the LAN token, the room code's,
    /// then an invite's (a joiner sends one kind, so this is only a tie-break).
    PeerJoined {
        peer: PeerId,
        pubkey: PublicKey,
        path: PathKind,
        rtt_ms: u32,
        attestation: Option<String>,
        inbox_relays: Vec<String>,
        admitted_by: Admission,
    },
    PeerLeft {
        peer: PeerId,
        reason: LeaveReason,
    },
    Reliable {
        peer: PeerId,
        bytes: Bytes,
    },
    Lossy {
        peer: PeerId,
        bytes: Bytes,
    },
}

/// Client-side events, from [`ClientHandle::poll`].
#[derive(Clone, Debug)]
pub enum ClientEvent {
    Progress {
        stage: JoinStage,
    },
    /// In. `host_name` / `host_pubkey` come from the host's welcome, signed
    /// over this connection (and, for a code join, from the same key that
    /// answered the code). Show "Join <host_name>'s game?" before entering
    /// the lobby; backing out is just [`ClientHandle::shutdown`].
    /// `attestation` is the host's persona attestation from the same signed
    /// welcome. Not verified here: the app must check it against `host_pubkey`.
    /// `inbox_relays` are the host's, from the same signed welcome (empty if
    /// the host withheld them).
    Connected {
        path: PathKind,
        host_name: String,
        host_pubkey: PublicKey,
        attestation: Option<String>,
        inbox_relays: Vec<String>,
    },
    Failed {
        stage: JoinStage,
        reason: FailReason,
    },
    Reliable(Bytes),
    Lossy(Bytes),
    Disconnected {
        reason: DisconnectReason,
    },
}

/// A room heard on the LAN beacon.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LanRoom {
    pub name: String,
    pub code: String,
    pub player_count: u8,
    pub max_players: u8,
    /// Where to dial: the beacon's source IP and the advertised QUIC port.
    pub addr: SocketAddr,
    /// The room's LAN admission token (hex), proven in the hello.
    pub token: String,
}

/// The crate's own runtime. Created on first use; lives for the process.
pub(crate) fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("decented-net")
            .enable_all()
            .build()
            .expect("decented-net: could not start the tokio runtime")
    })
}

pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
