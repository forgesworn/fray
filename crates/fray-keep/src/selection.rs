//! Select one authority before joining. The caller supplies a trusted local
//! assessment for this match, including verified consent, trust decisions and
//! measurements over the intended routes. Never accept assertions from an
//! untrusted offer as evidence that the players trust the host.
//!
//! No probes, address publication or guest pass redemption happen here.
use crate::{hex_encode, parse_hex32, MAX_KEEPS};
use serde::Deserialize;
use std::cmp::Reverse;
use std::collections::BTreeSet;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    expires_at: u64,
    players: Vec<String>,
    keeps: Vec<Offer>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Offer {
    host_key: String,
    owner_consents: bool,
    free_seats: u16,
    paths: Vec<Path>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Path {
    player: String,
    trusted: bool,
    rtt_us: u32,
    jitter_us: u32,
    loss_ppm: u32,
}

fn key(text: &str) -> Option<[u8; 32]> {
    let bytes = parse_hex32(text)?;
    (hex_encode(&bytes) == text).then_some(bytes)
}

impl Offer {
    fn score(&self, players: &BTreeSet<[u8; 32]>) -> Option<(u32, u32, u32, Reverse<u16>)> {
        if !self.owner_consents
            || usize::from(self.free_seats) < players.len()
            || self.paths.len() != players.len()
        {
            return None;
        }
        let mut missing = players.clone();
        let (mut rtt, mut jitter, mut loss) = (0, 0, 0);
        for path in &self.paths {
            if !path.trusted
                || path.rtt_us == 0
                || path.loss_ppm >= 1_000_000
                || !missing.remove(&key(&path.player)?)
            {
                return None;
            }
            rtt = rtt.max(path.rtt_us);
            jitter = jitter.max(path.jitter_us);
            loss = loss.max(path.loss_ppm);
        }
        Some((rtt, jitter, loss, Reverse(self.free_seats)))
    }
}

/// Select the same Keep for all members of a trusted local match plan.
/// `now` is Unix time in seconds. Reject malformed or expired plans, duplicate
/// players or hosts, rosters larger than the game's `max_players`, and
/// rosters that omit this player's runtime public key.
/// Rank eligible hosts by worst RTT, worst jitter, worst loss, then most
/// available seats. Exact ties use the smallest public key, independent of
/// input order. A missing local pass for the winner must fail the join, never
/// silently send one player to a different authority.
///
/// This computes a ranking only. It does not authenticate the input document
/// or grant any permission to join. See the Starter guide for the JSON shape.
pub fn select_host(json: &[u8], local: [u8; 32], now: u64, max_players: u8) -> Option<[u8; 32]> {
    if json.len() > 256 * 1024 {
        return None;
    }
    let plan: Plan = serde_json::from_slice(json).ok()?;
    if plan.expires_at <= now
        || plan.players.is_empty()
        || plan.players.len() > usize::from(max_players)
        || plan.keeps.len() > MAX_KEEPS
    {
        return None;
    }
    // Serde also accepts positional arrays for named structs. Require the
    // documented field names at each level. Decode the typed plan first
    // so duplicate fields cannot be hidden by Value's last-key-wins maps.
    let shape: serde_json::Value = serde_json::from_slice(json).ok()?;
    for offer in shape.get("keeps")?.as_array()? {
        if !offer
            .get("paths")?
            .as_array()?
            .iter()
            .all(serde_json::Value::is_object)
        {
            return None;
        }
    }
    let players = plan
        .players
        .iter()
        .map(|id| key(id))
        .collect::<Option<BTreeSet<_>>>()?;
    if players.len() != plan.players.len() || !players.contains(&local) {
        return None;
    }
    let mut seen = BTreeSet::new();
    let mut best = None;
    for offer in plan.keeps {
        let host = key(&offer.host_key)?;
        if !seen.insert(host) {
            return None;
        }
        if let Some(score) = offer.score(&players) {
            let candidate = (score, host);
            if best.is_none_or(|old| candidate < old) {
                best = Some(candidate);
            }
        }
    }
    best.map(|(_, host)| host)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    fn plan() -> Value {
        let a = hex_encode(&[1; 32]);
        let b = hex_encode(&[2; 32]);
        let offer = |id: u8, t1: u32, t2: u32| {
            json!({
                "host_key":hex_encode(&[id;32]),"owner_consents":true,"free_seats":4,
                "paths":[
                    {"player":a,"trusted":true,"rtt_us":t1,"jitter_us":7,"loss_ppm":500},
                    {"player":b,"trusted":true,"rtt_us":t2,"jitter_us":5,"loss_ppm":200}
                ]
            })
        };
        json!({"expires_at":10,"players":[a,b],"keeps":[offer(3,1,80),offer(4,60,60)]})
    }
    fn winner(p: &Value) -> Option<u8> {
        select_host(&serde_json::to_vec(p).unwrap(), [1; 32], 9, 8).map(|key| key[0])
    }
    #[test]
    fn worst_player_first_then_variation_loss_capacity_and_stable_key() {
        let mut p = plan();
        assert_eq!(winner(&p), Some(4));
        p["keeps"][0]["paths"][1]["rtt_us"] = json!(60);
        assert_eq!(winner(&p), Some(3));
        p["keeps"][0]["paths"][1]["jitter_us"] = json!(8);
        p["keeps"][1]["paths"][0]["loss_ppm"] = json!(600);
        assert_eq!(winner(&p), Some(4));
        p["keeps"][0]["paths"][1]["jitter_us"] = json!(6);
        p["keeps"][1]["free_seats"] = json!(8);
        assert_eq!(winner(&p), Some(3));
        p["keeps"][1]["paths"][0]["loss_ppm"] = json!(500);
        assert_eq!(winner(&p), Some(4));
        p["keeps"][1]["free_seats"] = json!(4);
        p["keeps"].as_array_mut().unwrap().reverse();
        assert_eq!(winner(&p), Some(3));
        assert_eq!(
            select_host(&serde_json::to_vec(&p).unwrap(), [2; 32], 9, 8),
            Some([3; 32])
        );
    }
    #[test]
    fn every_player_must_trust_the_host_and_have_a_usable_measurement() {
        for (pointer, value) in [
            ("/owner_consents", json!(false)),
            ("/free_seats", json!(1)),
            ("/paths/0/trusted", json!(false)),
            ("/paths/1/trusted", json!(false)),
            ("/paths/1/player", json!(hex_encode(&[1; 32]))),
            ("/paths/1/player", json!(hex_encode(&[7; 32]))),
            ("/paths/1/rtt_us", json!(0)),
            ("/paths/1/loss_ppm", json!(1_000_000)),
            ("/paths", json!([])),
        ] {
            let mut p = plan();
            *p["keeps"][1].pointer_mut(pointer).unwrap() = value;
            assert_eq!(winner(&p), Some(3), "{pointer}");
            p["keeps"][0]["owner_consents"] = json!(false);
            assert_eq!(winner(&p), None);
        }
    }
    #[test]
    fn stale_ambiguous_or_unrelated_plans_fail_closed() {
        let mut p = plan();
        let data = serde_json::to_vec(&p).unwrap();
        assert_eq!(select_host(&data, [1; 32], 10, 8), None);
        assert_eq!(select_host(&data, [5; 32], 1, 8), None);
        assert_eq!(select_host(&data, [1; 32], 1, 1), None);
        let mut positional = p.clone();
        positional["keeps"][0]["paths"][0] = json!([p["players"][0], true, 1, 7, 500]);
        assert_eq!(winner(&positional), None);
        assert_eq!(winner(&json!([10, p["players"], p["keeps"]])), None);
        p["players"][1] = p["players"][0].clone();
        assert_eq!(winner(&p), None);
        let mut p = plan();
        p["keeps"][1]["host_key"] = p["keeps"][0]["host_key"].clone();
        assert_eq!(winner(&p), None);
        assert_eq!(select_host(b"{}", [1; 32], 0, 8), None);
    }
}
