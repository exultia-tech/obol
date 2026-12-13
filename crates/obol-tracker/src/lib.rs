use chrono::{DateTime, Duration, Utc};
use dashmap::DashMap;
use obol_bencode::BValue;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TrackerError {
    #[error("{0}")]
    Failure(String),
}

impl TrackerError {
    pub fn to_bencode(&self) -> Vec<u8> {
        let mut d = BTreeMap::new();
        d.insert(b"failure reason".to_vec(), BValue::Bytes(self.to_string().into_bytes()));
        BValue::Dict(d).encode()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FreeleechMode {
    None,
    Freeleech,
    Neutral,
}

#[derive(Debug, Clone)]
pub struct TorrentSwarmMeta {
    pub torrent_id: i64,
    pub freeleech: FreeleechMode,
}

#[derive(Debug, Clone)]
pub struct PasskeyAccount {
    pub user_id: i64,
    pub enabled: bool,
    pub can_leech: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AnnounceEvent {
    Started,
    Completed,
    Stopped,
    Regular,
}

impl AnnounceEvent {
    pub fn parse(s: Option<&str>) -> Self {
        match s.unwrap_or("") {
            "started" => Self::Started,
            "completed" => Self::Completed,
            "stopped" => Self::Stopped,
            _ => Self::Regular,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AnnounceRequest {
    pub passkey_hmac: Vec<u8>,
    pub infohash: [u8; 20],
    pub peer_id: [u8; 20],
    pub ip: IpAddr,
    pub port: u16,
    pub uploaded: u64,
    pub downloaded: u64,
    pub left: u64,
    pub event: AnnounceEvent,
    pub numwant: usize,
    pub compact: bool,
}

#[derive(Debug, Clone)]
struct PeerState {
    user_id: i64,
    ip: IpAddr,
    port: u16,
    is_seeder: bool,
    last_uploaded: u64,
    last_downloaded: u64,
    last_seen: DateTime<Utc>,
}

#[derive(Debug, Default)]
struct Swarm {
    meta: Option<TorrentSwarmMeta>,
    peers: HashMap<[u8; 20], PeerState>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrackerDelta {
    pub user_id: i64,
    pub torrent_id: i64,
    pub uploaded_delta: u64,
    pub downloaded_delta: u64,
    pub snatched: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwarmCounts {
    pub torrent_id: i64,
    pub complete: u32,
    pub incomplete: u32,
}

/// High-concurrency in-memory BitTorrent announce and scrape coordinator.
pub struct TrackerEngine {
    passkeys: DashMap<Vec<u8>, PasskeyAccount>,
    swarms: DashMap<[u8; 20], Swarm>,
    tokens: DashMap<(i64, i64), DateTime<Utc>>,
    deltas: Mutex<Vec<TrackerDelta>>,
    pub announce_interval_secs: i64,
    pub min_interval_secs: i64,
}

impl Default for TrackerEngine {
    fn default() -> Self {
        Self::new(1800, 900)
    }
}

impl TrackerEngine {
    pub fn new(announce_interval_secs: i64, min_interval_secs: i64) -> Self {
        Self {
            passkeys: DashMap::new(),
            swarms: DashMap::new(),
            tokens: DashMap::new(),
            deltas: Mutex::new(Vec::new()),
            announce_interval_secs,
            min_interval_secs,
        }
    }

    pub fn upsert_passkey(&self, passkey_hmac: Vec<u8>, account: PasskeyAccount) {
        self.passkeys.insert(passkey_hmac, account);
    }

    pub fn revoke_passkey(&self, passkey_hmac: &[u8]) {
        self.passkeys.remove(passkey_hmac);
    }

    pub fn upsert_torrent(&self, infohash: [u8; 20], meta: TorrentSwarmMeta) {
        let mut entry = self.swarms.entry(infohash).or_default();
        entry.meta = Some(meta);
    }

    pub fn remove_torrent(&self, infohash: &[u8; 20]) {
        self.swarms.remove(infohash);
    }

    pub fn activate_token(&self, user_id: i64, torrent_id: i64, expires_at: DateTime<Utc>) {
        self.tokens.insert((user_id, torrent_id), expires_at);
    }

    pub fn handle_announce(&self, req: AnnounceRequest, now: DateTime<Utc>) -> Result<Vec<u8>, TrackerError> {
        let acct = self
            .passkeys
            .get(&req.passkey_hmac)
            .map(|r| r.value().clone())
            .ok_or_else(|| TrackerError::Failure("Unregistered or invalid passkey".into()))?;

        if !acct.enabled {
            return Err(TrackerError::Failure("Account disabled".into()));
        }
        if req.port == 0 && req.event != AnnounceEvent::Stopped {
            return Err(TrackerError::Failure("Invalid client port".into()));
        }

        let is_seeder = req.left == 0;
        if !is_seeder && !acct.can_leech && req.event != AnnounceEvent::Stopped {
            return Err(TrackerError::Failure(
                "Leeching suspended (ratio watch active)".into(),
            ));
        }

        let mut swarm_ref = self
            .swarms
            .get_mut(&req.infohash)
            .ok_or_else(|| TrackerError::Failure("Unregistered torrent".into()))?;
        let meta = swarm_ref
            .meta
            .clone()
            .ok_or_else(|| TrackerError::Failure("Unregistered torrent".into()))?;

        let token_active = self
            .tokens
            .get(&(acct.user_id, meta.torrent_id))
            .map(|exp| *exp > now)
            .unwrap_or(false);

        let prev = swarm_ref.peers.get(&req.peer_id).cloned();
        let (raw_up, raw_down) = match prev {
            Some(p) if p.user_id == acct.user_id => (
                req.uploaded.saturating_sub(p.last_uploaded),
                req.downloaded.saturating_sub(p.last_downloaded),
            ),
            _ => (0, 0),
        };

        // Sponsored / Neutral / Active bandwidth grant accounting rules
        let (counted_up, counted_down) = match meta.freeleech {
            FreeleechMode::Neutral => (0, 0),
            FreeleechMode::Freeleech => (raw_up, 0),
            FreeleechMode::None if token_active => (raw_up, 0),
            FreeleechMode::None => (raw_up, raw_down),
        };

        let snatched = req.event == AnnounceEvent::Completed;
        if counted_up > 0 || counted_down > 0 || snatched {
            if let Ok(mut q) = self.deltas.lock() {
                q.push(TrackerDelta {
                    user_id: acct.user_id,
                    torrent_id: meta.torrent_id,
                    uploaded_delta: counted_up,
                    downloaded_delta: counted_down,
                    snatched,
                });
            }
        }

        if req.event == AnnounceEvent::Stopped {
            swarm_ref.peers.remove(&req.peer_id);
        } else {
            swarm_ref.peers.insert(
                req.peer_id,
                PeerState {
                    user_id: acct.user_id,
                    ip: req.ip,
                    port: req.port,
                    is_seeder,
                    last_uploaded: req.uploaded,
                    last_downloaded: req.downloaded,
                    last_seen: now,
                },
            );
        }

        let mut complete: u32 = 0;
        let mut incomplete: u32 = 0;
        let mut v4_peers = Vec::new();
        let mut v6_peers = Vec::new();
        let limit = req.numwant.min(50);
        let mut returned = 0usize;

        for (pid, p) in &swarm_ref.peers {
            if p.is_seeder {
                complete += 1;
            } else {
                incomplete += 1;
            }
            if req.event == AnnounceEvent::Stopped || pid == &req.peer_id {
                continue;
            }
            // Seeders don't need other seeders
            if is_seeder && p.is_seeder {
                continue;
            }
            if returned < limit {
                match p.ip {
                    IpAddr::V4(v4) => {
                        v4_peers.extend_from_slice(&v4.octets());
                        v4_peers.extend_from_slice(&p.port.to_be_bytes());
                        returned += 1;
                    }
                    IpAddr::V6(v6) => {
                        v6_peers.extend_from_slice(&v6.octets());
                        v6_peers.extend_from_slice(&p.port.to_be_bytes());
                        returned += 1;
                    }
                }
            }
        }

        let mut resp = BTreeMap::new();
        resp.insert(b"complete".to_vec(), BValue::Int(i64::from(complete)));
        resp.insert(b"incomplete".to_vec(), BValue::Int(i64::from(incomplete)));
        resp.insert(b"interval".to_vec(), BValue::Int(self.announce_interval_secs));
        resp.insert(b"min interval".to_vec(), BValue::Int(self.min_interval_secs));
        resp.insert(b"peers".to_vec(), BValue::Bytes(v4_peers));
        if !v6_peers.is_empty() {
            resp.insert(b"peers6".to_vec(), BValue::Bytes(v6_peers));
        }
        Ok(BValue::Dict(resp).encode())
    }

    pub fn handle_scrape(&self, passkey_hmac: &[u8], infohashes: &[[u8; 20]]) -> Result<Vec<u8>, TrackerError> {
        let acct = self
            .passkeys
            .get(passkey_hmac)
            .map(|r| r.value().clone())
            .ok_or_else(|| TrackerError::Failure("Unregistered or invalid passkey".into()))?;
        if !acct.enabled {
            return Err(TrackerError::Failure("Account disabled".into()));
        }

        let mut files = BTreeMap::new();
        for ih in infohashes {
            if let Some(swarm) = self.swarms.get(ih) {
                let mut complete = 0i64;
                let mut incomplete = 0i64;
                for p in swarm.peers.values() {
                    if p.is_seeder {
                        complete += 1;
                    } else {
                        incomplete += 1;
                    }
                }
                let mut entry = BTreeMap::new();
                entry.insert(b"complete".to_vec(), BValue::Int(complete));
                entry.insert(b"downloaded".to_vec(), BValue::Int(0));
                entry.insert(b"incomplete".to_vec(), BValue::Int(incomplete));
                files.insert(ih.to_vec(), BValue::Dict(entry));
            }
        }
        let mut root = BTreeMap::new();
        root.insert(b"files".to_vec(), BValue::Dict(files));
        Ok(BValue::Dict(root).encode())
    }

    pub fn reap_stale_peers(&self, cutoff: DateTime<Utc>) -> usize {
        let mut removed = 0usize;
        for mut swarm in self.swarms.iter_mut() {
            let before = swarm.peers.len();
            swarm.peers.retain(|_, p| p.last_seen >= cutoff);
            removed += before - swarm.peers.len();
        }
        removed
    }

    pub fn snapshot_counts(&self) -> Vec<SwarmCounts> {
        self.swarms
            .iter()
            .filter_map(|entry| {
                let meta = entry.meta.as_ref()?;
                let mut complete = 0u32;
                let mut incomplete = 0u32;
                for p in entry.peers.values() {
                    if p.is_seeder {
                        complete += 1;
                    } else {
                        incomplete += 1;
                    }
                }
                Some(SwarmCounts {
                    torrent_id: meta.torrent_id,
                    complete,
                    incomplete,
                })
            })
            .collect()
    }

    pub fn drain_deltas(&self) -> Vec<TrackerDelta> {
        let mut guard = self.deltas.lock().expect("deltas lock poisoned");
        std::mem::take(&mut *guard)
    }

    pub fn parse_compact_peers_v4(raw: &[u8]) -> Vec<(Ipv4Addr, u16)> {
        raw.chunks_exact(6)
            .map(|c| {
                let ip = Ipv4Addr::new(c[0], c[1], c[2], c[3]);
                let port = u16::from_be_bytes([c[4], c[5]]);
                (ip, port)
            })
            .collect()
    }

    pub fn parse_compact_peers_v6(raw: &[u8]) -> Vec<(Ipv6Addr, u16)> {
        raw.chunks_exact(18)
            .map(|c| {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&c[..16]);
                let port = u16::from_be_bytes([c[16], c[17]]);
                (Ipv6Addr::from(octets), port)
            })
            .collect()
    }

    pub fn total_active_peers(&self) -> usize {
        self.swarms.iter().map(|s| s.peers.len()).sum()
    }

    pub fn unique_seeding_torrents_for_user(&self, user_id: i64) -> HashSet<i64> {
        let mut set = HashSet::new();
        for swarm in self.swarms.iter() {
            if let Some(meta) = &swarm.meta {
                if swarm.peers.values().any(|p| p.user_id == user_id && p.is_seeder) {
                    set.insert(meta.torrent_id);
                }
            }
        }
        set
    }
}

pub fn expire_cutoff(now: DateTime<Utc>, timeout_secs: i64) -> DateTime<Utc> {
    now - Duration::seconds(timeout_secs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use obol_bencode::decode;

    #[test]
    fn announce_freeleech_token_and_ratio_watch_enforcement() {
        let engine = TrackerEngine::default();
        let pk_seeder = b"seeder_hmac".to_vec();
        let pk_leecher = b"leecher_hmac".to_vec();
        let pk_suspended = b"suspended_hmac".to_vec();

        engine.upsert_passkey(
            pk_seeder.clone(),
            PasskeyAccount {
                user_id: 1,
                enabled: true,
                can_leech: true,
            },
        );
        engine.upsert_passkey(
            pk_leecher.clone(),
            PasskeyAccount {
                user_id: 2,
                enabled: true,
                can_leech: true,
            },
        );
        engine.upsert_passkey(
            pk_suspended.clone(),
            PasskeyAccount {
                user_id: 3,
                enabled: true,
                can_leech: false,
            },
        );

        let ih = [7u8; 20];
        engine.upsert_torrent(
            ih,
            TorrentSwarmMeta {
                torrent_id: 42,
                freeleech: FreeleechMode::None,
            },
        );

        let now = Utc::now();
        // 1. Seeder announces
        engine
            .handle_announce(
                AnnounceRequest {
                    passkey_hmac: pk_seeder.clone(),
                    infohash: ih,
                    peer_id: [1u8; 20],
                    ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
                    port: 51413,
                    uploaded: 0,
                    downloaded: 0,
                    left: 0,
                    event: AnnounceEvent::Started,
                    numwant: 50,
                    compact: true,
                },
                now,
            )
            .unwrap();

        // 2. Suspended ratio-watch user CANNOT leech, CAN still seed!
        assert!(engine
            .handle_announce(
                AnnounceRequest {
                    passkey_hmac: pk_suspended.clone(),
                    infohash: ih,
                    peer_id: [3u8; 20],
                    ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 30)),
                    port: 51414,
                    uploaded: 0,
                    downloaded: 0,
                    left: 1000,
                    event: AnnounceEvent::Started,
                    numwant: 50,
                    compact: true,
                },
                now,
            )
            .is_err());

        // 3. Leecher activates FL token -> gets seeder peer, and downloaded delta counts as 0!
        engine.activate_token(2, 42, now + Duration::days(30));
        let resp = engine
            .handle_announce(
                AnnounceRequest {
                    passkey_hmac: pk_leecher.clone(),
                    infohash: ih,
                    peer_id: [2u8; 20],
                    ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
                    port: 6881,
                    uploaded: 0,
                    downloaded: 0,
                    left: 5000,
                    event: AnnounceEvent::Started,
                    numwant: 50,
                    compact: true,
                },
                now,
            )
            .unwrap();

        let dict = decode(&resp).unwrap();
        let peers = TrackerEngine::parse_compact_peers_v4(
            dict.as_dict().unwrap().get(b"peers".as_slice()).unwrap().as_bytes().unwrap(),
        );
        assert_eq!(peers, vec![(Ipv4Addr::new(198, 51, 100, 10), 51413)]);

        engine
            .handle_announce(
                AnnounceRequest {
                    passkey_hmac: pk_leecher,
                    infohash: ih,
                    peer_id: [2u8; 20],
                    ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
                    port: 6881,
                    uploaded: 1024,
                    downloaded: 5000,
                    left: 0,
                    event: AnnounceEvent::Completed,
                    numwant: 50,
                    compact: true,
                },
                now + Duration::seconds(30),
            )
            .unwrap();

        let deltas = engine.drain_deltas();
        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas[0].uploaded_delta, 1024);
        assert_eq!(deltas[0].downloaded_delta, 0); // Bandwidth grant token active!
        assert!(deltas[0].snatched);
    }
}
