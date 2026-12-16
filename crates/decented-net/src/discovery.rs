//! Signed public room discovery over Nostr. Listings identify candidates;
//! admission and the authenticated join still run in Fray.

use std::collections::BTreeMap;
use std::sync::Arc;

use nostr::prelude::FinalizeEvent;
use nostr::prelude::{Event, EventBuilder, EventId, Keys, Kind, PublicKey, Tag, Timestamp};

use crate::relay::{MultiRelay, RendezvousRelay, TagFilter};
use crate::{ClientHandle, Identity, InviteId, NetConfig, NET_PROTOCOL_VERSION};

/// Legacy Winter Grid queue announcement.
pub const KIND_HOST_ANNOUNCEMENT: u16 = 24786;
/// Provisional Fray public room discovery v1 event kind.
pub const KIND_ROOM_ANNOUNCEMENT: u16 = 24787;
pub const MAX_AGE_SECONDS: u64 = 8;
pub const MAX_CLOCK_LEAD_SECONDS: u64 = 5;
const MAX_WAITING: u8 = 7;
const MAX_ADVERTISED_SEATS: usize = 8;
const MAX_LISTINGS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostAnnouncement {
    pub host_key: PublicKey,
    pub created_at: u64,
    pub waiting: u8,
}

/// Subscribe to one game's public queue, using its exact transport app tag.
pub fn filter(app_tag: &str) -> TagFilter {
    TagFilter::one(KIND_HOST_ANNOUNCEMENT, 't', app_tag)
}

/// Sign a listing with the advertised Fray host's runtime key.
pub fn announce(app_tag: &str, host: &Keys, waiting: u8) -> Result<Event, String> {
    if app_tag.is_empty() || waiting > MAX_WAITING {
        return Err("public host announcement needs an app tag and an open queue".into());
    }
    EventBuilder::new(Kind::Custom(KIND_HOST_ANNOUNCEMENT), waiting.to_string())
        .tag(Tag::parse(["t", app_tag]).map_err(|error| error.to_string())?)
        .finalize(host)
        .map_err(|error| format!("sign public host announcement: {error}"))
}

/// One game's compatible public rooms. The discovery topic is derived from
/// the exact game ID, game protocol number, Fray app tag and Fray wire version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope {
    app_tag: String,
    topic: String,
}

impl Scope {
    /// `game_id` is a stable identifier chosen by the game, such as a
    /// reverse-DNS name. Bump `game_version` for incompatible gameplay.
    pub fn new(game_id: &str, game_version: u32, cfg: &NetConfig) -> Result<Self, String> {
        if !(1..=96).contains(&game_id.len()) || !(1..=128).contains(&cfg.app_tag.len()) {
            return Err("discovery needs a 1–96 byte game ID and a 1–128 byte Fray app tag".into());
        }
        Ok(Self {
            app_tag: cfg.app_tag.clone(),
            topic: format!(
                "fray-v1:{}:{game_version}:{NET_PROTOCOL_VERSION}:{}",
                hex::encode(game_id),
                hex::encode(&cfg.app_tag),
            ),
        })
    }

    pub(crate) fn matches_app(&self, app_tag: &str) -> bool {
        self.app_tag == app_tag
    }

    pub fn filter(&self) -> TagFilter {
        TagFilter::one(KIND_ROOM_ANNOUNCEMENT, 't', &self.topic)
    }

    /// Check the signed listing against this exact compatibility scope.
    pub fn verify(&self, event: &Event, now: Timestamp) -> Option<Listing> {
        let mut tags = event.tags.iter();
        let topic = tags.next()?.as_slice();
        let room = tags.next()?.as_slice();
        if event.kind.as_u16() != KIND_ROOM_ANNOUNCEMENT
            || !fresh(event.created_at, now)
            || topic != ["t", &self.topic]
            || tags.next().is_some()
        {
            return None;
        }
        let [letter, key] = room else { return None };
        if letter != "p" {
            return None;
        }
        let room_key = hex_key(key)?;
        let [digit @ b'1'..=b'8'] = event.content.as_bytes() else {
            return None;
        };
        event.verify().ok()?;
        Some(Listing {
            scope: self.clone(),
            room_key,
            host_key: event.pubkey,
            seats: digit - b'0',
            created_at: event.created_at,
        })
    }
}

fn fresh(created: Timestamp, now: Timestamp) -> bool {
    created.as_secs().saturating_add(MAX_AGE_SECONDS) >= now.as_secs()
        && created.as_secs() <= now.as_secs().saturating_add(MAX_CLOCK_LEAD_SECONDS)
}

fn hex_key(value: &str) -> Option<PublicKey> {
    let key = PublicKey::from_hex(value).ok()?;
    if key.to_hex() != value || key.xonly().is_err() {
        return None;
    }
    Some(key)
}

/// A fresh, verified candidate from [`Scope::verify`]. Neither advertised
/// capacity nor the host's admission or gameplay compatibility is guaranteed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listing {
    scope: Scope,
    room_key: PublicKey,
    host_key: PublicKey,
    seats: u8,
    created_at: Timestamp,
}

impl Listing {
    /// The identifier for this public opening and the key offers encrypt to.
    pub fn room_key(&self) -> PublicKey {
        self.room_key
    }

    pub fn host_key(&self) -> PublicKey {
        self.host_key
    }

    pub fn seats(&self) -> u8 {
        self.seats
    }

    pub fn created_at(&self) -> Timestamp {
        self.created_at
    }

    /// Join over the explicitly configured relays, with fallback disabled.
    /// The same relays must be used for discovery and the join exchange.
    pub fn join(&self, cfg: &NetConfig, id: &Identity) -> Result<ClientHandle, String> {
        if cfg.relays.is_empty() {
            return Err("public rooms need an explicitly configured relay".into());
        }
        self.join_with_relay(
            cfg,
            id,
            Box::new(MultiRelay::start_in(
                decented_relays::RelayPool::global(),
                cfg.relays.clone(),
                false,
            )),
        )
    }

    /// Join over a caller-supplied relay that reaches the same endpoint as
    /// discovery. The join takes ownership of its answer subscription.
    pub fn join_with_relay(
        &self,
        cfg: &NetConfig,
        id: &Identity,
        relay: Box<dyn RendezvousRelay>,
    ) -> Result<ClientHandle, String> {
        if !self.scope.matches_app(&cfg.app_tag) || !fresh(self.created_at, Timestamp::now()) {
            return Err("public room listing is stale or belongs to another app tag".into());
        }
        Ok(crate::client::spawn(
            cfg,
            id,
            crate::client::Target::Public {
                room_key: self.room_key,
                host_key: self.host_key,
                relay,
            },
        ))
    }
}

/// A poll-driven view of compatible rooms on the selected discovery relays.
/// At most 64 rooms and 64 received events per poll are processed.
pub struct Browser {
    scope: Scope,
    relay: Box<dyn RendezvousRelay>,
    rooms: BTreeMap<(PublicKey, PublicKey), (Listing, EventId)>,
}

impl Browser {
    pub fn new(scope: Scope, cfg: &NetConfig) -> Result<Self, String> {
        if cfg.relays.is_empty() || !scope.matches_app(&cfg.app_tag) {
            return Err("public discovery needs its matching app tag and configured relays".into());
        }
        Self::with_relay(
            scope,
            Box::new(MultiRelay::start_in(
                decented_relays::RelayPool::global(),
                cfg.relays.clone(),
                false,
            )),
        )
    }

    pub fn with_relay(scope: Scope, relay: Box<dyn RendezvousRelay>) -> Result<Self, String> {
        let accept = scope.clone();
        relay.set_accept(Some(Arc::new(move |event| {
            accept.verify(event, Timestamp::now()).is_some()
        })));
        relay.subscribe(scope.filter())?;
        Ok(Self {
            scope,
            relay,
            rooms: BTreeMap::new(),
        })
    }

    /// Refresh the current view and expire old listings. Choose a bounded
    /// shortlist for joining based on the game's own preferences and trust.
    pub fn poll(&mut self) -> impl Iterator<Item = &Listing> {
        let now = Timestamp::now();
        self.rooms
            .retain(|_, (room, _)| fresh(room.created_at, now));
        for _ in 0..MAX_LISTINGS {
            let Some(event) = self.relay.try_recv() else {
                break;
            };
            let Some(listing) = self.scope.verify(&event, now) else {
                continue;
            };
            let key = (listing.host_key, listing.room_key);
            if let Some((current, id)) = self.rooms.get_mut(&key) {
                if listing.created_at > current.created_at
                    || (listing.created_at == current.created_at && event.id < *id)
                {
                    *current = listing;
                    *id = event.id;
                }
                continue;
            }
            if self.rooms.len() < MAX_LISTINGS {
                self.rooms.insert(key, (listing, event.id));
            }
        }
        self.rooms.values().map(|(room, _)| room)
    }
}

impl Drop for Browser {
    fn drop(&mut self) {
        let _ = self.relay.unsubscribe();
    }
}

pub(crate) fn offer_tag(room_key: PublicKey) -> String {
    format!("fray-public-v1:{}", room_key.to_hex())
}

/// Public room and the admission ID a host can recognise in `PeerJoined`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicOpening {
    pub room_key: PublicKey,
    pub admission_id: InviteId,
}

pub(crate) struct PublicRoom {
    pub(crate) scope: Scope,
    pub(crate) keys: Keys,
    pub(crate) tag: String,
    pub(crate) token: [u8; 32],
}

impl PublicRoom {
    pub(crate) fn new(scope: Scope) -> Self {
        let keys = Keys::generate();
        Self {
            scope,
            tag: offer_tag(keys.public_key()),
            keys,
            token: crate::generate_invite_secret(),
        }
    }

    pub(crate) fn admission_id(&self) -> InviteId {
        InviteId::of(&self.token)
    }

    pub(crate) fn opening(&self) -> PublicOpening {
        PublicOpening {
            room_key: self.keys.public_key(),
            admission_id: self.admission_id(),
        }
    }

    pub(crate) fn announce(&self, host: &Keys, seats: usize) -> Result<Event, String> {
        let topic = Tag::parse(["t", &self.scope.topic]).map_err(|e| e.to_string())?;
        let seats = seats.min(MAX_ADVERTISED_SEATS);
        EventBuilder::new(Kind::Custom(KIND_ROOM_ANNOUNCEMENT), seats.to_string())
            .tags([topic, Tag::public_key(self.keys.public_key())])
            .finalize(host)
            .map_err(|e| e.to_string())
    }
}

/// Check the exact topic, freshness, queue count and Nostr signature.
pub fn verify(app_tag: &str, event: &Event, now: Timestamp) -> Option<HostAnnouncement> {
    let created_at = event.created_at.as_secs();
    let now = now.as_secs();
    if app_tag.is_empty()
        || event.kind.as_u16() != KIND_HOST_ANNOUNCEMENT
        || created_at.saturating_add(MAX_AGE_SECONDS) < now
        || created_at > now.saturating_add(MAX_CLOCK_LEAD_SECONDS)
        || event.tags.len() != 1
        || !event
            .tags
            .iter()
            .any(|tag| tag.as_slice() == ["t", app_tag])
    {
        return None;
    }
    let [digit @ b'0'..=b'7'] = event.content.as_bytes() else {
        return None;
    };
    event.verify().ok()?;
    Some(HostAnnouncement {
        host_key: event.pubkey,
        created_at,
        waiting: digit - b'0',
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::{FakeRelayHub, RendezvousRelay};
    use crate::rendezvous::{open_offer, open_public_answer};
    use crate::{ClientEvent, HostEvent, Listener, RoomInfo};
    use std::time::{Duration, Instant};

    #[test]
    fn javascript_vectors_interoperate_on_the_complete_relay_exchange() {
        let data: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/public-discovery-vectors.json"
        ))
        .unwrap();
        let text = |field: &str| data[field].as_str().unwrap();
        let event = |field: &str| serde_json::from_value::<Event>(data[field].clone()).unwrap();
        let now = data["created_at"].as_u64().unwrap();
        let version = data["game_version"].as_u64().unwrap() as u32;
        let mut cfg = NetConfig::new(std::env::temp_dir(), text("app_tag"));
        let scope = Scope::new(text("game"), version, &cfg).unwrap();
        let listing = event("listing");
        let room = scope.verify(&listing, Timestamp::from(now)).unwrap();
        assert_eq!(room.seats(), 2);
        assert!(scope.verify(&listing, Timestamp::from(now + 8)).is_some());
        assert!(scope.verify(&listing, Timestamp::from(now + 9)).is_none());
        assert!(scope.verify(&listing, Timestamp::from(now - 5)).is_some());
        assert!(scope.verify(&listing, Timestamp::from(now - 6)).is_none());
        assert!(Scope::new(text("game"), version + 1, &cfg)
            .unwrap()
            .verify(&listing, Timestamp::from(now))
            .is_none());
        cfg.app_tag.make_ascii_lowercase();
        assert!(Scope::new(text("game"), version, &cfg)
            .unwrap()
            .verify(&listing, Timestamp::from(now))
            .is_none());

        let room_keys = Keys::parse(text("room_secret")).unwrap();
        let joiner = Keys::parse(text("joiner_secret")).unwrap();
        assert_eq!(room.room_key(), room_keys.public_key());
        let offer = event("offer");
        assert_eq!(
            offer.tags.iter().next().unwrap().as_slice(),
            ["t", &offer_tag(room.room_key())]
        );
        let offer = open_offer(&room_keys, &offer, now).unwrap();
        assert_eq!(offer.session, text("session"));

        let accepted = event("answer");
        let (answer, admit) =
            open_public_answer(&joiner, room.room_key(), &accepted, text("session"), now).unwrap();
        assert_eq!(answer.host_pubkey, room.host_key().to_hex());
        assert_eq!(hex::encode(admit.unwrap()), text("token"));
        assert!(
            open_public_answer(&joiner, room.host_key(), &accepted, text("session"), now).is_err()
        );

        let (refusal, admit) = open_public_answer(
            &joiner,
            room.room_key(),
            &event("refusal"),
            text("session"),
            now,
        )
        .unwrap();
        assert_eq!(refusal.reason.as_deref(), Some("full"));
        assert!(admit.is_none());
    }

    #[test]
    fn public_rooms_route_separately_under_one_identity_on_one_listener() {
        let hub = FakeRelayHub::new();
        let mut cfg = NetConfig::new(std::env::temp_dir(), "Mixed/Case").lan_only();
        cfg.lan_beacon = false;
        cfg.host_has_player = false;
        cfg.max_room_players = 16;
        let listener = Listener::bind((&cfg).into()).unwrap();
        let scope = Scope::new("example.game", 1, &cfg).unwrap();
        let mut browser = Browser::with_relay(scope.clone(), Box::new(hub.client())).unwrap();
        let mut other = Browser::with_relay(
            Scope::new("second.game", 1, &cfg).unwrap(),
            Box::new(hub.client()),
        )
        .unwrap();
        let identity = Identity::ephemeral();
        let open = |name: &str, max_players| {
            let handle = listener.host_with_relay(
                &cfg,
                &identity,
                RoomInfo {
                    name: name.into(),
                    max_players,
                },
                Some(Box::new(hub.client())),
            );
            wait_until(|| match handle.poll() {
                Some(HostEvent::Ready { .. }) => Some(()),
                Some(HostEvent::Failed { reason }) => panic!("host failed: {reason}"),
                _ => None,
            });
            handle
        };
        let first = open("First room", 16);
        let second = open("Second room", 2);
        let first_opening = first.enable_public_discovery(scope.clone()).unwrap();
        let second_opening = second.enable_public_discovery(scope.clone()).unwrap();
        assert_ne!(first_opening.room_key, second_opening.room_key);
        assert_eq!(
            second.enable_public_discovery(scope.clone()).unwrap(),
            second_opening
        );
        let listings = wait_until(|| {
            let rooms: Vec<_> = browser.poll().cloned().collect();
            (rooms.len() == 2).then_some(rooms)
        });
        assert!(other.poll().next().is_none());
        let large = listings
            .iter()
            .find(|room| room.room_key() == first_opening.room_key)
            .unwrap();
        assert_eq!(large.seats(), 8);
        let listing = listings
            .iter()
            .find(|room| room.room_key() == second_opening.room_key)
            .unwrap();
        assert_eq!(listing.host_key(), identity.pubkey());
        let client = listing
            .join_with_relay(&cfg, &Identity::ephemeral(), Box::new(hub.client()))
            .unwrap();
        wait_until(|| match client.poll() {
            Some(ClientEvent::Connected { host_name, .. }) => {
                assert_eq!(host_name, "Second room");
                Some(())
            }
            Some(ClientEvent::Failed { reason, .. }) => panic!("join failed: {reason}"),
            _ => None,
        });
        wait_until(|| (second.peer_count() == 1).then_some(()));
        wait_until(|| match second.poll() {
            Some(HostEvent::PeerJoined { admitted_by, .. }) => {
                assert_eq!(
                    admitted_by,
                    crate::Admission::Invite(second_opening.admission_id)
                );
                Some(())
            }
            _ => None,
        });
        assert_eq!(first.peer_count(), 0);

        second.disable_public_discovery();
        let new_key = second.enable_public_discovery(scope).unwrap().room_key;
        assert_ne!(second_opening.room_key, new_key);
        assert_eq!(second.peer_count(), 1);
        wait_until(|| {
            browser
                .poll()
                .find(|room| room.room_key() == new_key)
                .map(|room| {
                    assert_eq!(room.seats(), 1);
                })
        });
    }

    fn wait_until<T>(mut probe: impl FnMut() -> Option<T>) -> T {
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            if let Some(result) = probe() {
                return result;
            }
            assert!(Instant::now() < deadline, "public discovery step timed out");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn two_games_share_one_relay_with_independent_discovery() {
        let relay = FakeRelayHub::new();
        let publisher = relay.client();
        let winter = relay.client();
        let other = relay.client();
        let first = "winter-grid/quick-play-v8";
        let second = "example-game/quick-play-v1";
        winter.subscribe(filter(first)).unwrap();
        other.subscribe(filter(second)).unwrap();

        let host_a = Keys::generate();
        let host_b = Keys::generate();
        let event_a = announce(first, &host_a, 2).unwrap();
        let event_b = announce(second, &host_b, 0).unwrap();
        publisher.publish(&event_a).unwrap();
        publisher.publish(&event_b).unwrap();

        let received_a = winter.try_recv().unwrap();
        let received_b = other.try_recv().unwrap();
        let now = Timestamp::now();
        assert_eq!(
            verify(first, &received_a, now).unwrap().host_key,
            host_a.public_key()
        );
        assert_eq!(
            verify(second, &received_b, now).unwrap().host_key,
            host_b.public_key()
        );
        assert!(verify(second, &received_a, now).is_none());
        assert!(verify(first, &received_b, now).is_none());
        assert!(winter.try_recv().is_none());
        assert!(other.try_recv().is_none());
    }

    #[test]
    fn recognises_the_existing_wire_format_and_rejects_bad_announcements() {
        let keys = Keys::generate();
        let app = "winter-grid/quick-play-v8";
        let signed = |kind, tags: Vec<Tag>, content| {
            EventBuilder::new(Kind::Custom(kind), content)
                .tags(tags)
                .custom_created_at(Timestamp::from(200))
                .finalize(&keys)
                .unwrap()
        };
        let mut event = signed(24786, vec![Tag::hashtag(app)], "7");
        for now in [195, 200, 208] {
            assert_eq!(
                verify(app, &event, Timestamp::from(now)).unwrap().waiting,
                7
            );
        }
        for now in [194, 209] {
            assert!(verify(app, &event, Timestamp::from(now)).is_none());
        }
        for content in ["8", "02", "+2", "-1", ""] {
            let invalid = signed(24786, vec![Tag::hashtag(app)], content);
            assert!(verify(app, &invalid, Timestamp::from(200)).is_none());
        }
        for invalid in [
            signed(20910, vec![Tag::hashtag(app)], "7"),
            signed(24786, vec![Tag::hashtag(app), Tag::hashtag(app)], "7"),
            signed(24786, vec![Tag::hashtag("other-game")], "7"),
        ] {
            assert!(verify(app, &invalid, Timestamp::from(200)).is_none());
        }
        event.content = "3".into();
        assert!(verify(app, &event, Timestamp::from(200)).is_none());
        assert!(announce("", &keys, 0).is_err());
        assert!(announce(app, &keys, 8).is_err());
    }
}
