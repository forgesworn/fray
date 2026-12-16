//! QUIC plumbing shared by host and client: configs, stream framing, the
//! hello/welcome handshake, the connect race and the pump that moves bytes
//! between a live connection and the app's channels.
//!
//! Every reliable message rides ONE ordered bidirectional stream per
//! connection (`u32` LE length + payload); lossy messages are QUIC datagrams.
//!
//! Adapted from Axe'n'Stax `network.rs` (MIT); datagrams re-enabled.

mod reply;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use secp256k1::{schnorr::Signature, Secp256k1, VerifyOnly, XOnlyPublicKey};

static VERIFIER: std::sync::LazyLock<Secp256k1<VerifyOnly>> =
    std::sync::LazyLock::new(Secp256k1::verification_only);
use nostr::prelude::{Keys, PublicKey};
use sha2::{Digest, Sha256};

use crate::{
    LinkStats, PathKind, UdpAddressFamily, MAX_LOSSY_LEN, MAX_RELIABLE_LEN, NET_PROTOCOL_VERSION,
};

/// TLS server name. Certificates are self-signed and not verified: the trust
/// anchors are the identity signatures in the hello (joiner) and the welcome
/// (host), both bound to this TLS session.
pub(crate) const SERVER_NAME: &str = "decented-net";
/// RFC 5705 exporter label for the hello's channel binding.
const EXPORTER_LABEL: &[u8] = b"EXPORTER-decented-net-hello-v2";
/// Idle timeout: a peer that vanishes (kill -9, Wi-Fi off) is noticed this fast.
pub(crate) const IDLE_TIMEOUT: Duration = Duration::from_secs(6);
pub(crate) const KEEP_ALIVE: Duration = Duration::from_secs(1);
/// The lossy send queue's default size, and the range an app may pick from
/// ([`crate::NetConfig::lossy_send_queue_bytes`]). The floor leaves room for
/// one full-size lossy message and its accounting; the ceiling is quinn's own
/// default.
pub(crate) const DEFAULT_LOSSY_SEND_QUEUE_BYTES: usize = 256 * 1024;
pub(crate) const MIN_LOSSY_SEND_QUEUE_BYTES: usize = 2048;
pub(crate) const MAX_LOSSY_SEND_QUEUE_BYTES: usize = 1024 * 1024;
/// What quinn counts against the send queue for each waiting datagram, besides
/// its payload: the size of its `Datagram` (one `Bytes`).
const QUEUED_DATAGRAM_OVERHEAD: usize = std::mem::size_of::<Bytes>();

/// A checked idle-timeout / keep-alive pair (see [`crate::NetConfig::idle_timeout`]),
/// with the lossy send queue's size, the one other setting the shared
/// transport takes from a config.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Liveness {
    idle_timeout: Duration,
    keep_alive: Duration,
    lossy_send_queue_bytes: usize,
}

impl Liveness {
    /// Today's constants (tests that build endpoints without a config).
    #[cfg(test)]
    pub(crate) const DEFAULT: Liveness = Liveness {
        idle_timeout: IDLE_TIMEOUT,
        keep_alive: KEEP_ALIVE,
        lossy_send_queue_bytes: DEFAULT_LOSSY_SEND_QUEUE_BYTES,
    };

    /// Both non-zero, and the keep-alive shorter than the idle timeout (or it
    /// could never keep a quiet connection open). QUIC carries the idle timeout
    /// in whole milliseconds and reads 0 as "never", so it is at least 1 ms.
    pub(crate) fn new(idle_timeout: Duration, keep_alive: Duration) -> Result<Liveness, String> {
        if idle_timeout < Duration::from_millis(1) {
            return Err(format!(
                "idle_timeout ({idle_timeout:?}) must be at least 1 ms"
            ));
        }
        if keep_alive.is_zero() {
            return Err("keep_alive must not be zero".into());
        }
        if keep_alive >= idle_timeout {
            return Err(format!(
                "keep_alive ({keep_alive:?}) must be shorter than idle_timeout ({idle_timeout:?})"
            ));
        }
        if quinn::IdleTimeout::try_from(idle_timeout).is_err() {
            return Err(format!("idle_timeout ({idle_timeout:?}) is too long"));
        }
        Ok(Liveness {
            idle_timeout,
            keep_alive,
            lossy_send_queue_bytes: DEFAULT_LOSSY_SEND_QUEUE_BYTES,
        })
    }

    /// The same, with the lossy send queue at `bytes`, which must be in
    /// 2,048 ..= 1 MiB.
    pub(crate) fn with_lossy_send_queue(self, bytes: usize) -> Result<Liveness, String> {
        if !(MIN_LOSSY_SEND_QUEUE_BYTES..=MAX_LOSSY_SEND_QUEUE_BYTES).contains(&bytes) {
            return Err(format!(
                "lossy_send_queue_bytes {bytes} is outside \
                 {MIN_LOSSY_SEND_QUEUE_BYTES}..={MAX_LOSSY_SEND_QUEUE_BYTES}"
            ));
        }
        Ok(Liveness {
            lossy_send_queue_bytes: bytes,
            ..self
        })
    }
}
/// QUIC handshake + stream open + hello must finish within this.
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
/// A session-bound (pinned-listener) handshake attempt has this one overall
/// deadline instead of staged timeouts: the joiner from dial start to an
/// accepted, bound session; the pinned host from accept to an authenticated
/// binding, so a stalled peer frees its pending-handshake slot by then.
pub(crate) const SESSION_HANDSHAKE_DEADLINE: Duration = Duration::from_secs(5);
/// Bytes queued for one peer before it is declared too slow and dropped.
pub(crate) const MAX_OUTBOUND_QUEUE_BYTES: usize = 1024 * 1024;

/// Application close codes.
pub(crate) mod close {
    pub const LEAVE: u32 = 0;
    pub const HOST_SHUTDOWN: u32 = 1;
    pub const KICKED: u32 = 2;
    pub const FULL: u32 = 3;
    pub const CLOSED: u32 = 4;
    pub const VERSION: u32 = 5;
    pub const BAD_HELLO: u32 = 6;
    pub const TOO_SLOW: u32 = 7;
    /// The joiner refused the host: its welcome did not verify, or its key
    /// did not match the one that answered the room code.
    pub const HOST_UNVERIFIED: u32 = 8;
    /// The hello carried no valid admission proof (no code / LAN token).
    pub const NOT_ADMITTED: u32 = 9;
    /// The peer sent more than we could take: dropped.
    pub const FLOOD: u32 = 10;
    /// The joiner sat on the confirm screen too long: dropped, not banned.
    pub const CONFIRM_TIMEOUT: u32 = 11;
}

/// Hello and welcome frames may be larger than an app message.
pub(crate) const HANDSHAKE_FRAME_CAP: usize = 8192;
/// The first frame (hello) is read before the joiner is admitted, so it gets
/// a much smaller cap: 3 proofs of 64 hex characters plus a few fields.
pub(crate) const HELLO_FRAME_CAP: usize = 2048;
/// At most this many admission proofs in one hello (today + yesterday).
pub(crate) const MAX_ADMIT_PROOFS: usize = 3;

/// Longest host display name carried in a welcome (bytes).
pub(crate) const MAX_HOST_NAME: usize = 64;

pub(crate) fn alpn(app_tag: &str) -> Vec<u8> {
    format!("{app_tag}/dnet{NET_PROTOCOL_VERSION}").into_bytes()
}

/// The transport settings every endpoint shares (a virtual link adds its MTU
/// pins on top; see `virt`).
pub(crate) fn base_transport(live: Liveness) -> quinn::TransportConfig {
    let mut t = quinn::TransportConfig::default();
    t.max_idle_timeout(Some(
        live.idle_timeout.try_into().expect("checked by Liveness"),
    ));
    t.keep_alive_interval(Some(live.keep_alive));
    t.datagram_receive_buffer_size(Some(256 * 1024));
    // quinn drops the oldest queued datagram first when this is full.
    t.datagram_send_buffer_size(live.lossy_send_queue_bytes);
    // Fray uses one two-way stream per connection: the joiner opens it for
    // the hello, and the welcome and every reliable message after them ride
    // on it. quinn buffers what a peer sends on any stream it opens, read or
    // not, so the peer may open that one and nothing else (quinn's default is
    // 100 of each kind). A quinn peer at the limit waits for credit that never
    // comes; a peer that sends on a stream past it is closed with
    // STREAM_LIMIT_ERROR.
    t.max_concurrent_bidi_streams(PEER_BIDI_STREAMS.into());
    t.max_concurrent_uni_streams(PEER_UNI_STREAMS.into());
    t
}

/// Two-way streams the peer of any Fray endpoint may have open at once.
pub(crate) const PEER_BIDI_STREAMS: u32 = 1;
/// One-way streams the peer of any Fray endpoint may open.
pub(crate) const PEER_UNI_STREAMS: u32 = 0;

/// Tests: open two-way, then one-way, streams towards the peer until its
/// advertised limit stops them, at most `upto` of each, and return the
/// streams opened (held open, so nothing is finished or sent). quinn opens a
/// stream at once while the peer's credit allows and otherwise waits for more,
/// so an open that has not resolved within `wait` counts as refused.
#[cfg(test)]
pub(crate) async fn open_until_blocked(
    conn: &quinn::Connection,
    upto: usize,
    wait: std::time::Duration,
) -> (
    Vec<(quinn::SendStream, quinn::RecvStream)>,
    Vec<quinn::SendStream>,
) {
    let (mut bi, mut uni) = (Vec::new(), Vec::new());
    while bi.len() < upto {
        match tokio::time::timeout(wait, conn.open_bi()).await {
            Ok(Ok(s)) => bi.push(s),
            _ => break,
        }
    }
    while uni.len() < upto {
        match tokio::time::timeout(wait, conn.open_uni()).await {
            Ok(Ok(s)) => uni.push(s),
            _ => break,
        }
    }
    (bi, uni)
}

fn transport_config(live: Liveness) -> Arc<quinn::TransportConfig> {
    Arc::new(base_transport(live))
}

/// The self-signed certificate a server endpoint presents. It carries no
/// identity (joiners verify the host in the signed welcome), so one is made
/// per endpoint and kept when the endpoint's protocols change.
pub(crate) struct ServerCert {
    cert: rustls::pki_types::CertificateDer<'static>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
}

impl ServerCert {
    pub(crate) fn generate() -> Result<ServerCert, String> {
        let cert = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_string()])
            .map_err(|e| format!("certificate: {e}"))?;
        let cert_der = rustls::pki_types::CertificateDer::from(cert.cert.der().to_vec());
        let key = rustls::pki_types::PrivateKeyDer::try_from(cert.signing_key.serialize_der())
            .map_err(|e| format!("key: {e}"))?;
        Ok(ServerCert {
            cert: cert_der,
            key,
        })
    }
}

pub(crate) fn server_config(app_tag: &str, live: Liveness) -> Result<quinn::ServerConfig, String> {
    server_config_for(&ServerCert::generate()?, vec![alpn(app_tag)], live)
}

/// The rustls provider for QUIC and wss://. ring stays the provider for now:
/// aws-lc-rs, which rustls now recommends for post-quantum key exchange, adds a
/// C toolchain to every build, so moving to it is a separate decision.
#[allow(deprecated)]
pub(crate) fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// A server config offering `alpns` (a shared endpoint offers every app it
/// hosts; the client offers its one, and TLS refuses a client whose protocol
/// is not in the list).
pub(crate) fn server_config_for(
    cert: &ServerCert,
    alpns: Vec<Vec<u8>>,
    live: Liveness,
) -> Result<quinn::ServerConfig, String> {
    let mut crypto = rustls::ServerConfig::builder_with_provider(Arc::new(ring_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("tls: {e}"))?
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.clone()], cert.key.clone_key())
        .map_err(|e| format!("tls: {e}"))?;
    crypto.alpn_protocols = alpns;
    let qc = quinn::crypto::rustls::QuicServerConfig::try_from(crypto)
        .map_err(|e| format!("quic tls: {e}"))?;
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(qc));
    cfg.transport_config(transport_config(live));
    Ok(cfg)
}

/// The application protocol a finished handshake settled on, if any.
pub(crate) fn negotiated_alpn(conn: &quinn::Connection) -> Option<Vec<u8>> {
    conn.handshake_data()?
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .ok()?
        .protocol
}

pub(crate) fn client_config(app_tag: &str, live: Liveness) -> Result<quinn::ClientConfig, String> {
    let mut crypto = rustls::ClientConfig::builder_with_provider(Arc::new(ring_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("tls: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipServerVerification))
        .with_no_client_auth();
    crypto.alpn_protocols = vec![alpn(app_tag)];
    let qc = quinn::crypto::rustls::QuicClientConfig::try_from(crypto)
        .map_err(|e| format!("quic tls: {e}"))?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(qc));
    cfg.transport_config(transport_config(live));
    Ok(cfg)
}

/// A server endpoint on an already-bound socket (so candidates gathered on it
/// name the port QUIC answers on). Must run inside the runtime.
pub(crate) fn server_endpoint(
    socket: std::net::UdpSocket,
    app_tag: &str,
    live: Liveness,
) -> Result<quinn::Endpoint, String> {
    server_endpoint_with(socket, server_config(app_tag, live)?, false)
}

/// [`server_endpoint`] with a config already made. Set `hooked_lan` only for
/// the LAN half of a split endpoint, whose socket can bypass the VPN.
pub(crate) fn server_endpoint_with(
    socket: std::net::UdpSocket,
    config: quinn::ServerConfig,
    hooked_lan: bool,
) -> Result<quinn::Endpoint, String> {
    let runtime = quinn::default_runtime().ok_or("no async runtime")?;
    let socket = runtime
        .wrap_udp_socket(socket)
        .map_err(|e| format!("endpoint: {e}"))?;
    quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(config),
        Arc::new(reply::ReplySocket {
            inner: socket,
            hooked_lan,
        }),
        runtime,
    )
    .map_err(|e| format!("endpoint: {e}"))
}

pub(crate) fn client_endpoint(
    socket: std::net::UdpSocket,
    app_tag: &str,
    live: Liveness,
) -> Result<quinn::Endpoint, String> {
    let runtime = quinn::default_runtime().ok_or("no async runtime")?;
    let mut ep = quinn::Endpoint::new(quinn::EndpointConfig::default(), None, socket, runtime)
        .map_err(|e| format!("endpoint: {e}"))?;
    ep.set_default_client_config(client_config(app_tag, live)?);
    Ok(ep)
}

#[derive(Debug)]
struct SkipServerVerification;

impl rustls::client::danger::ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        ring_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

// ─── Framing ────────────────────────────────────────────────────────────────

pub(crate) fn encode_frame(payload: &[u8]) -> Option<Vec<u8>> {
    encode_frame_capped(payload, HANDSHAKE_FRAME_CAP.max(MAX_RELIABLE_LEN))
}

/// A frame of at most `cap` payload bytes (`cap` is the link's reliable cap
/// once the session is up; handshake frames use [`encode_frame`]).
pub(crate) fn encode_frame_capped(payload: &[u8], cap: usize) -> Option<Vec<u8>> {
    if payload.len() > cap {
        return None;
    }
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    Some(out)
}

/// One frame. `Ok(None)` is a clean end of stream between frames. The length
/// is checked before any body byte is buffered.
pub(crate) async fn read_frame(
    recv: &mut quinn::RecvStream,
    cap: usize,
) -> Result<Option<Bytes>, String> {
    let mut len_buf = [0u8; 4];
    match recv.read_exact(&mut len_buf).await {
        Ok(()) => {}
        Err(quinn::ReadExactError::FinishedEarly(0)) => return Ok(None),
        Err(e) => return Err(format!("frame header: {}", read_exact_error_text(&e))),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > cap {
        return Err(format!("frame of {len} bytes exceeds the cap of {cap}"));
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf)
        .await
        .map_err(|e| format!("frame body: {}", read_exact_error_text(&e)))?;
    Ok(Some(Bytes::from(buf)))
}

async fn write_frame(send: &mut quinn::SendStream, payload: &[u8]) -> Result<(), String> {
    let frame = encode_frame(payload).ok_or("frame too large")?;
    send.write_all(&frame)
        .await
        .map_err(|e| format!("write: {}", write_error_text(&e)))
}

async fn write_frame_capped(
    send: &mut quinn::SendStream,
    payload: &[u8],
    cap: usize,
) -> Result<(), String> {
    let frame = encode_frame_capped(payload, cap).ok_or("frame too large")?;
    // Hand Quinn the encoded buffer so its stream does not copy it again.
    send.write_chunk(frame.into())
        .await
        .map_err(|e| format!("write: {}", write_error_text(&e)))
}

// ─── Handshake ──────────────────────────────────────────────────────────────
//
// Protocol v4: four frames on the connection's one stream.
//
// 1. joiner → host [`Hello`]: version, join session, path and admission
//    proofs. Nothing in it identifies the joiner: the proofs are bound to this
//    TLS session, and the identity key is not sent yet (review-net-1 N5).
// 2. host → joiner [`Welcome`]: signed by the host identity over this TLS
//    session. Sent only to an admitted hello, so a dial without the code (or
//    the LAN token) learns nothing about the host.
// 3. joiner → host [`Identify`]: the joiner's identity key, its signature over
//    this TLS session and the host key it verified, and any attestation. Sent
//    only once the welcome verified and, for a code join, matched the answer.
// 4. host → joiner [`Accepted`]: the joiner has a seat (the kick deny-list and
//    the seat count are checked once the host knows who it is).

/// First frame from the joiner: proof of admission, and nothing identifying.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(crate) struct Hello {
    pub v: u32,
    #[serde(default)]
    pub migration: Option<crate::migration::ConnectionBinding>,
    pub session: Option<String>,
    pub path: PathKind,
    /// Proofs of an admission token (code-derived or the LAN beacon's), each
    /// `hex(sha256(label || token || tls_binding))`: the token itself never
    /// crosses the wire, so a fake host can't harvest it.
    pub admit: Vec<String>,
}

/// Third frame, from the joiner: who it is. Sent only to a verified host.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(crate) struct Identify {
    pub pubkey: String,
    /// Over this TLS session, the join session, the verified host key and the
    /// attestation (so it can't be replayed on another connection or to
    /// another host).
    pub sig: String,
    /// Optional persona attestation for `pubkey`, covered by `sig`. Handed
    /// to the app as is (this crate does not verify it).
    #[serde(default)]
    pub attestation: Option<String>,
    /// The joiner's inbox relays (at most 3 `wss://` URLs), covered by `sig`.
    #[serde(default)]
    pub inbox_relays: Vec<String>,
}

/// Last frame, from the host: the joiner is seated.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(crate) struct Accepted {
    pub v: u32,
}

/// The host's reply to an admitted hello. Signed by the host identity over
/// this TLS session, so the joiner learns who it is really talking to.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(crate) struct Welcome {
    pub v: u32,
    #[serde(default)]
    pub challenge: [u8; 32],
    #[serde(default)]
    pub migration: Option<crate::migration::ConnectionBinding>,
    pub peer: u32,
    pub host_pubkey: String,
    pub host_name: String,
    /// The throwaway key this host signs its relay answers with (hex). A code
    /// joiner checks it equals the key that answered its offer. On its own
    /// this proves nothing (the relay key is public); the binding is that the
    /// encrypted answer names `host_pubkey`, the key that signs this welcome.
    pub relay_key: String,
    /// Optional persona attestation for `host_pubkey`, covered by `sig`.
    /// Handed to the app as is (this crate does not verify it).
    #[serde(default)]
    pub attestation: Option<String>,
    /// The host's inbox relays (at most 3 `wss://` URLs), covered by `sig`.
    #[serde(default)]
    pub inbox_relays: Vec<String>,
    pub sig: String,
}

/// The host, as proven by a verified welcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HostProof {
    pub challenge: [u8; 32],
    pub migration: Option<crate::migration::ConnectionBinding>,
    pub peer: u32,
    pub pubkey: PublicKey,
    pub name: String,
    pub relay_key: PublicKey,
    pub attestation: Option<String>,
    pub inbox_relays: Vec<String>,
}

/// Every exporter label Fray uses itself; an app label may not be one.
const FRAY_EXPORTER_LABELS: &[&[u8]] = &[EXPORTER_LABEL];

/// An app exporter label: `EXPORTER-` prefix (RFC 8446 7.5), at most 249
/// bytes (TLS 1.3 prefixes "tls13 " and caps the whole label at 255), and none
/// of Fray's own.
pub(crate) fn check_app_label(label: &str) -> Result<(), String> {
    if !label.starts_with("EXPORTER-") {
        return Err(format!(
            "app_binding_label ({label:?}) must start with EXPORTER-"
        ));
    }
    if label.len() > 249 {
        return Err(format!(
            "app_binding_label is {} bytes; at most 249 are allowed",
            label.len()
        ));
    }
    if FRAY_EXPORTER_LABELS.contains(&label.as_bytes()) {
        return Err(format!(
            "app_binding_label ({label:?}) is reserved for Fray's own use"
        ));
    }
    Ok(())
}

/// The app's exporter value for this connection (32 bytes, empty context).
/// `None` without a label, or if the exporter fails (the app decides).
pub(crate) fn app_binding(conn: &quinn::Connection, label: Option<&str>) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    conn.export_keying_material(&mut out, label?.as_bytes(), b"")
        .ok()?;
    Some(out)
}

pub(crate) fn binding(conn: &quinn::Connection) -> Result<[u8; 32], String> {
    let mut out = [0u8; 32];
    conn.export_keying_material(&mut out, EXPORTER_LABEL, b"")
        .map_err(|e| format!("exporter: {e:?}"))?;
    Ok(out)
}

fn identify_digest(
    binding: &[u8; 32],
    session: Option<&str>,
    host: &PublicKey,
    attestation: Option<&str>,
    inbox_relays: &[String],
) -> [u8; 32] {
    let session = session.unwrap_or("");
    let mut h = Sha256::new();
    h.update(b"decented-net-identify-v5");
    h.update(binding);
    h.update((session.len() as u32).to_le_bytes());
    h.update(session.as_bytes());
    h.update(host.to_bytes());
    let a = attestation.unwrap_or("");
    h.update((a.len() as u32).to_le_bytes());
    h.update(a.as_bytes());
    update_inbox_relays(&mut h, inbox_relays);
    h.finalize().into()
}

fn transcript_digest(
    base: [u8; 32],
    challenge: &[u8; 32],
    migration: Option<&crate::migration::ConnectionBinding>,
) -> Result<[u8; 32], String> {
    let mut h = Sha256::new();
    h.update(b"fray/net/transcript/v7\0");
    h.update(base);
    h.update(challenge);
    match migration {
        None => h.update([0]),
        Some(binding) => {
            h.update([1]);
            h.update(binding.canonical().map_err(|e| e.to_string())?);
        }
    }
    Ok(h.finalize().into())
}

/// Length-prefixed list, so no entry can bleed into the next.
fn update_inbox_relays(h: &mut Sha256, relays: &[String]) {
    h.update((relays.len() as u32).to_le_bytes());
    for r in relays {
        h.update((r.len() as u32).to_le_bytes());
        h.update(r.as_bytes());
    }
}

/// Proof of knowing admission `token` on the connection with exporter `binding`.
pub(crate) fn admit_proof(token: &[u8; 32], binding: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"decented-net-admit-v2");
    h.update(token);
    h.update(binding);
    h.finalize().into()
}

/// Which of `tokens` (by index) `hello` proves on this connection, if any. A
/// hello may carry several proofs (a code joiner sends one per day); the
/// lowest index that matches wins. Every token is checked against every proof
/// (no early exit), so the time taken does not say which token was proved.
pub(crate) fn admitted_which(
    hello: &Hello,
    binding: &[u8; 32],
    tokens: &[[u8; 32]],
) -> Option<usize> {
    let proofs: Vec<&str> = hello
        .admit
        .iter()
        .take(MAX_ADMIT_PROOFS)
        .map(String::as_str)
        .collect();
    let mut found: Option<usize> = None;
    for (i, t) in tokens.iter().enumerate() {
        let want = hex::encode(admit_proof(t, binding));
        let mut hit = false;
        for p in &proofs {
            hit |= ct_str_eq(p, &want);
        }
        if hit && found.is_none() {
            found = Some(i);
        }
    }
    found
}

/// Equality of two strings without stopping at the first difference (the
/// lengths are not secret: a proof is always 64 hex characters).
fn ct_str_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes()
        .zip(b.bytes())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

fn welcome_digest(
    binding: &[u8; 32],
    session: Option<&str>,
    peer: u32,
    name: &str,
    relay_key: &str,
    attestation: Option<&str>,
    inbox_relays: &[String],
) -> [u8; 32] {
    let session = session.unwrap_or("");
    let mut h = Sha256::new();
    h.update(b"decented-net-welcome-v3");
    h.update(binding);
    h.update((session.len() as u32).to_le_bytes());
    h.update(session.as_bytes());
    h.update(peer.to_le_bytes());
    h.update((name.len() as u32).to_le_bytes());
    h.update(name.as_bytes());
    h.update((relay_key.len() as u32).to_le_bytes());
    h.update(relay_key.as_bytes());
    let a = attestation.unwrap_or("");
    h.update((a.len() as u32).to_le_bytes());
    h.update(a.as_bytes());
    update_inbox_relays(&mut h, inbox_relays);
    h.finalize().into()
}

/// Build the host's signed welcome for this connection.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_welcome(
    host: &Keys,
    binding: &[u8; 32],
    session: Option<&str>,
    peer: u32,
    name: &str,
    relay_key: &PublicKey,
    attestation: Option<&str>,
    inbox_relays: &[String],
) -> Welcome {
    sign_welcome_bound(
        host,
        binding,
        session,
        peer,
        name,
        relay_key,
        attestation,
        inbox_relays,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_welcome_bound(
    host: &Keys,
    binding: &[u8; 32],
    session: Option<&str>,
    peer: u32,
    name: &str,
    relay_key: &PublicKey,
    attestation: Option<&str>,
    inbox_relays: &[String],
    migration: Option<crate::migration::ConnectionBinding>,
) -> Welcome {
    let mut challenge = [0; 32];
    getrandom::fill(&mut challenge).expect("OS RNG unavailable");
    let mut end = name.len().min(MAX_HOST_NAME);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    let name = &name[..end];
    let relay_key = relay_key.to_hex();
    let attestation = attestation.filter(|a| a.len() <= crate::identity::MAX_ATTESTATION_LEN);
    let inbox_relays = crate::identity::sanitize_inbox_relays(inbox_relays);
    let base = welcome_digest(
        binding,
        session,
        peer,
        name,
        &relay_key,
        attestation,
        &inbox_relays,
    );
    let msg = transcript_digest(base, &challenge, migration.as_ref())
        .expect("validated migration binding");
    Welcome {
        v: NET_PROTOCOL_VERSION,
        challenge,
        migration,
        peer,
        host_pubkey: host.public_key().to_hex(),
        host_name: name.to_string(),
        relay_key,
        attestation: attestation.map(str::to_string),
        inbox_relays,
        sig: host.sign_schnorr(msg).to_string(),
    }
}

/// Check a welcome against this connection. Any failure means: not the host
/// it claims to be (or a replay from another connection).
pub(crate) fn verify_welcome(
    w: &Welcome,
    binding: &[u8; 32],
    session: Option<&str>,
) -> Result<HostProof, String> {
    if w.v != NET_PROTOCOL_VERSION {
        return Err(format!("welcome version {}", w.v));
    }
    if w.host_name.len() > MAX_HOST_NAME {
        return Err("host name too long".into());
    }
    // `check_inbox_relays` errors are our own fixed text (a count and a rule),
    // never the peer's strings, so they can pass through as they are.
    crate::identity::check_inbox_relays(&w.inbox_relays).map_err(|e| format!("welcome: {e}"))?;
    let pk = crate::strict_hex::public_key(&w.host_pubkey)
        .ok_or_else(|| malformed("host pubkey", &"not 64 hex digits"))?;
    let xonly = pk.xonly().map_err(|e| malformed("host pubkey", &e))?;
    let relay_key = crate::strict_hex::public_key(&w.relay_key)
        .ok_or_else(|| malformed("relay key", &"not 64 hex digits"))?;
    let sig: Signature = w
        .sig
        .parse()
        .map_err(|e| malformed("welcome signature", &e))?;
    let base = welcome_digest(
        binding,
        session,
        w.peer,
        &w.host_name,
        &w.relay_key,
        w.attestation.as_deref(),
        &w.inbox_relays,
    );
    let msg = transcript_digest(base, &w.challenge, w.migration.as_ref())?;
    VERIFIER
        .verify_schnorr(&sig, &msg, &xonly)
        .map_err(|_| "bad welcome signature".to_string())?;
    Ok(HostProof {
        challenge: w.challenge,
        migration: w.migration.clone(),
        peer: w.peer,
        pubkey: pk,
        name: crate::lan::sanitize_name(&w.host_name),
        relay_key,
        attestation: w
            .attestation
            .clone()
            .filter(|a| a.len() <= crate::identity::MAX_ATTESTATION_LEN),
        inbox_relays: w.inbox_relays.clone(),
    })
}

/// What a joiner requires of a verified welcome beyond its signature (for a
/// code join: the identity and relay key the answer named).
pub(crate) type HostCheck = Arc<dyn Fn(&HostProof) -> Result<(), String> + Send + Sync>;

/// A connection whose host proved who it is, before the joiner said who it is.
pub(crate) struct Opened {
    pub conn: quinn::Connection,
    pub send: quinn::SendStream,
    pub recv: quinn::RecvStream,
    pub binding: [u8; 32],
    pub proof: HostProof,
}

/// Joiner, phase 1: open the stream, prove admission, then read the welcome,
/// verify it and run `check`. Nothing identifying the joiner is sent.
pub(crate) async fn client_open(
    conn: &quinn::Connection,
    session: Option<&str>,
    path: PathKind,
    tokens: &[[u8; 32]],
    check: &HostCheck,
) -> Result<Opened, HandshakeError> {
    client_open_bound(conn, session, path, tokens, check, None).await
}
pub(crate) async fn client_open_bound(
    conn: &quinn::Connection,
    session: Option<&str>,
    path: PathKind,
    tokens: &[[u8; 32]],
    check: &HostCheck,
    expected: Option<&crate::migration::ConnectionBinding>,
) -> Result<Opened, HandshakeError> {
    if let Some(binding) = expected {
        binding.validate().map_err(|e| e.to_string())?;
    }
    let b = binding(conn)?;
    let hello = Hello {
        v: NET_PROTOCOL_VERSION,
        migration: expected.cloned(),
        session: session.map(str::to_string),
        path,
        admit: tokens
            .iter()
            .take(MAX_ADMIT_PROOFS)
            .map(|t| hex::encode(admit_proof(t, &b)))
            .collect(),
    };
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| format!("open stream: {}", connection_error_text(&e)))?;
    let json = serde_json::to_vec(&hello).map_err(|e| e.to_string())?;
    write_frame(&mut send, &json).await?;
    let frame = read_frame(&mut recv, HANDSHAKE_FRAME_CAP)
        .await?
        .ok_or("host closed the stream")?;
    let w = parse_welcome(&frame).map_err(HandshakeError::Unverified)?;
    let proof = verify_welcome(&w, &b, session).map_err(HandshakeError::Unverified)?;
    if proof.migration.as_ref() != expected {
        return Err(HandshakeError::Unverified(
            "session/role binding mismatch".into(),
        ));
    }
    check(&proof).map_err(HandshakeError::Unverified)?;
    Ok(Opened {
        conn: conn.clone(),
        send,
        recv,
        binding: b,
        proof,
    })
}

/// Joiner, phase 2: say who we are to the verified host, and wait to be seated.
pub(crate) async fn client_identify(
    opened: &mut Opened,
    keys: &Keys,
    attestation: Option<&str>,
    inbox_relays: &[String],
    session: Option<&str>,
) -> Result<(), HandshakeError> {
    let json = identify_json(opened, keys, attestation, inbox_relays, session)?;
    write_frame(&mut opened.send, &json).await?;
    read_accepted(opened).await
}

/// The signed identify frame for the verified host in `opened`.
pub(crate) fn identify_json(
    opened: &Opened,
    keys: &Keys,
    attestation: Option<&str>,
    inbox_relays: &[String],
    session: Option<&str>,
) -> Result<Vec<u8>, HandshakeError> {
    let attestation = attestation.filter(|a| a.len() <= crate::identity::MAX_ATTESTATION_LEN);
    let inbox_relays = crate::identity::sanitize_inbox_relays(inbox_relays);
    let base = identify_digest(
        &opened.binding,
        session,
        &opened.proof.pubkey,
        attestation,
        &inbox_relays,
    );
    let msg = transcript_digest(
        base,
        &opened.proof.challenge,
        opened.proof.migration.as_ref(),
    )?;
    let id = Identify {
        pubkey: keys.public_key().to_hex(),
        sig: keys.sign_schnorr(msg).to_string(),
        attestation: attestation.map(str::to_string),
        inbox_relays,
    };
    Ok(serde_json::to_vec(&id).map_err(|e| e.to_string())?)
}

async fn read_accepted(opened: &mut Opened) -> Result<(), HandshakeError> {
    let frame = read_frame(&mut opened.recv, HANDSHAKE_FRAME_CAP)
        .await?
        .ok_or("host closed the stream")?;
    let a = parse_accepted(&frame)?;
    if a.v != NET_PROTOCOL_VERSION {
        return Err(HandshakeError::Io(format!("accepted version {}", a.v)));
    }
    Ok(())
}

#[derive(Debug)]
pub(crate) enum HandshakeError {
    /// The connection or stream broke (or the host refused us).
    Io(String),
    /// The host's welcome did not prove who it is.
    Unverified(String),
}

impl From<String> for HandshakeError {
    fn from(e: String) -> Self {
        HandshakeError::Io(e)
    }
}

impl From<&str> for HandshakeError {
    fn from(e: &str) -> Self {
        HandshakeError::Io(e.to_string())
    }
}

impl std::fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HandshakeError::Io(e) => write!(f, "{e}"),
            HandshakeError::Unverified(e) => write!(f, "host not verified: {e}"),
        }
    }
}

/// The text for a parse failure on something the other side sent: a fixed
/// phrase naming what failed, `what: malformed`. A parser's own message can
/// quote the offending value (serde_json does), so it never goes into text a
/// game or the peer sees; it goes to the debug log, cleaned by [`log_detail`].
pub(crate) fn malformed(what: &str, detail: &dyn std::fmt::Display) -> String {
    log::debug!("[net] {what}: {}", log_detail(detail));
    format!("{what}: malformed")
}

/// A parser's message for the log: cleaned by the same cleaner as peer text in
/// a close frame (no control characters, bounded length).
pub(crate) fn log_detail(detail: &dyn std::fmt::Display) -> String {
    crate::clean_peer_text(&detail.to_string()).unwrap_or_else(|| "(no detail)".to_string())
}

fn parse_welcome(frame: &[u8]) -> Result<Welcome, String> {
    serde_json::from_slice(frame).map_err(|e| malformed("welcome", &e))
}

fn parse_accepted(frame: &[u8]) -> Result<Accepted, String> {
    serde_json::from_slice(frame).map_err(|e| malformed("accepted", &e))
}

fn parse_hello(frame: &[u8]) -> Result<Hello, String> {
    serde_json::from_slice(frame).map_err(|e| malformed("hello", &e))
}

fn parse_identify(frame: &[u8]) -> Result<Identify, String> {
    serde_json::from_slice(frame).map_err(|e| malformed("identity", &e))
}

/// The key and signature a joiner's identity frame names, or a fixed phrase.
fn identify_keys(id: &Identify) -> Result<(PublicKey, XOnlyPublicKey, Signature), String> {
    let pk = crate::strict_hex::public_key(&id.pubkey)
        .ok_or_else(|| malformed("identity pubkey", &"not 64 hex digits"))?;
    let xonly = pk.xonly().map_err(|e| malformed("identity pubkey", &e))?;
    let sig: Signature = id
        .sig
        .parse()
        .map_err(|e| malformed("identity signature", &e))?;
    Ok((pk, xonly, sig))
}

/// Host, phase 1: accept the stream and read the hello. The caller checks
/// admission before answering it.
pub(crate) async fn server_read_hello(
    conn: &quinn::Connection,
) -> Result<(quinn::SendStream, quinn::RecvStream, Hello), (u32, String)> {
    let (send, mut recv) = conn.accept_bi().await.map_err(|e| {
        (
            close::BAD_HELLO,
            format!("accept stream: {}", connection_error_text(&e)),
        )
    })?;
    let frame = read_frame(&mut recv, HELLO_FRAME_CAP)
        .await
        .map_err(|e| (close::BAD_HELLO, e))?
        .ok_or((close::BAD_HELLO, "no hello".to_string()))?;
    let hello = parse_hello(&frame).map_err(|e| (close::BAD_HELLO, e))?;
    if hello.v != NET_PROTOCOL_VERSION {
        return Err((close::VERSION, format!("version {}", hello.v)));
    }
    Ok((send, recv, hello))
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn server_send_welcome(
    conn: &quinn::Connection,
    send: &mut quinn::SendStream,
    host: &Keys,
    attestation: Option<&str>,
    inbox_relays: &[String],
    name: &str,
    relay_key: &PublicKey,
    session: Option<&str>,
    peer: u32,
) -> Result<HostProof, String> {
    server_send_welcome_bound(
        conn,
        send,
        host,
        attestation,
        inbox_relays,
        name,
        relay_key,
        session,
        peer,
        None,
    )
    .await
}
#[allow(clippy::too_many_arguments)]
pub(crate) async fn server_send_welcome_bound(
    conn: &quinn::Connection,
    send: &mut quinn::SendStream,
    host: &Keys,
    attestation: Option<&str>,
    inbox_relays: &[String],
    name: &str,
    relay_key: &PublicKey,
    session: Option<&str>,
    peer: u32,
    migration: Option<crate::migration::ConnectionBinding>,
) -> Result<HostProof, String> {
    if let Some(binding) = &migration {
        binding.validate().map_err(|e| e.to_string())?;
    }
    let b = binding(conn)?;
    let w = sign_welcome_bound(
        host,
        &b,
        session,
        peer,
        name,
        relay_key,
        attestation,
        inbox_relays,
        migration,
    );
    let json = serde_json::to_vec(&w).map_err(|e| e.to_string())?;
    write_frame(send, &json).await?;
    verify_welcome(&w, &b, session)
}

/// Host, phase 2: read and verify the joiner's identity (signed over this
/// TLS session, the join session and `host`, our own identity key).
pub(crate) async fn server_read_identify(
    conn: &quinn::Connection,
    recv: &mut quinn::RecvStream,
    session: Option<&str>,
    host: &PublicKey,
    transcript: &HostProof,
) -> Result<(PublicKey, Option<String>, Vec<String>), (u32, String)> {
    let frame = read_frame(recv, HANDSHAKE_FRAME_CAP)
        .await
        .map_err(|e| (close::BAD_HELLO, e))?
        .ok_or((close::BAD_HELLO, "no identity".to_string()))?;
    let id = parse_identify(&frame).map_err(|e| (close::BAD_HELLO, e))?;
    let (pk, xonly, sig) = identify_keys(&id).map_err(|e| (close::BAD_HELLO, e))?;
    if id
        .attestation
        .as_ref()
        .is_some_and(|a| a.len() > crate::identity::MAX_ATTESTATION_LEN)
    {
        return Err((close::BAD_HELLO, "attestation too long".to_string()));
    }
    crate::identity::check_inbox_relays(&id.inbox_relays).map_err(|e| (close::BAD_HELLO, e))?;
    let b = binding(conn).map_err(|e| (close::BAD_HELLO, e))?;
    let base = identify_digest(
        &b,
        session,
        host,
        id.attestation.as_deref(),
        &id.inbox_relays,
    );
    let msg = transcript_digest(base, &transcript.challenge, transcript.migration.as_ref())
        .map_err(|e| (close::BAD_HELLO, e))?;
    VERIFIER
        .verify_schnorr(&sig, &msg, &xonly)
        .map_err(|_| (close::BAD_HELLO, "bad identity signature".to_string()))?;
    Ok((pk, id.attestation, id.inbox_relays))
}

/// Host, last frame: the joiner is seated.
pub(crate) async fn server_send_accepted(send: &mut quinn::SendStream) -> Result<(), String> {
    let json = serde_json::to_vec(&Accepted {
        v: NET_PROTOCOL_VERSION,
    })
    .map_err(|e| e.to_string())?;
    write_frame(send, &json).await
}

// ─── Sending ────────────────────────────────────────────────────────────────

/// The app-facing half of a live connection. The game handle and pump share
/// one `Arc` after admission. A send takes a shared reference under the game
/// handle's lock and calls Quinn after releasing it.
pub(crate) struct Link {
    pub session_key: Option<[u8; 32]>,
    pub session_player: Option<u64>,
    pub session_live: std::sync::Arc<std::sync::atomic::AtomicBool>,
    pub session_channel_claimed: std::sync::Arc<std::sync::atomic::AtomicBool>,
    pub conn: quinn::Connection,
    virtual_path: bool,
    pub migration: Option<crate::migration::ConnectionBinding>,
    /// The app's exporter value for this connection ([`app_binding`]).
    pub app_binding: Option<[u8; 32]>,
    pub generation: u64,
    pub tx: tokio::sync::mpsc::UnboundedSender<Bytes>,
    pub queued: Arc<AtomicUsize>,
    /// Largest reliable message this link sends or accepts.
    pub max_reliable_len: usize,
    /// Reliable bytes that may queue before the link is closed as too slow.
    pub outbound_queue_bytes: usize,
    /// The lossy send queue's size, as the transport was set up with.
    pub lossy_send_queue_bytes: usize,
    /// What Fray counts about this connection's lossy messages.
    pub counters: Arc<LinkCounters>,
}

/// The link statistics Fray counts itself, because quinn counts no drops.
/// Shared by the connection's [`Link`] and its pump.
#[derive(Default)]
pub(crate) struct LinkCounters {
    pub send_overflows: AtomicU64,
    pub send_refused: AtomicU64,
    pub inbound_dropped: AtomicU64,
}

/// Received messages waiting for the app to `poll`, counted in messages and
/// payload bytes. Shared between the pump (admits) and `poll` (releases).
#[derive(Default)]
pub(crate) struct Inbound {
    messages: AtomicUsize,
    bytes: AtomicUsize,
}

/// Which bound refused a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    Messages,
    Bytes,
}

impl Inbound {
    /// Count one `len`-byte message in, unless that would pass `max_messages`
    /// or `max_bytes` (then nothing is counted and the bound that refused it
    /// is named).
    pub(crate) fn admit(
        &self,
        len: usize,
        max_messages: usize,
        max_bytes: usize,
    ) -> Result<(), Refused> {
        if self.messages.fetch_add(1, Ordering::AcqRel) >= max_messages {
            self.messages.fetch_sub(1, Ordering::AcqRel);
            return Err(Refused::Messages);
        }
        if self.bytes.fetch_add(len, Ordering::AcqRel) + len > max_bytes {
            self.bytes.fetch_sub(len, Ordering::AcqRel);
            self.messages.fetch_sub(1, Ordering::AcqRel);
            return Err(Refused::Bytes);
        }
        Ok(())
    }

    /// The app took a `len`-byte message off the queue. The bytes go first:
    /// `admit` checks the count first, so one that sees the freed message slot
    /// also sees the freed bytes, and the byte bound can never refuse a
    /// message the count bound would have taken (the default byte bounds are
    /// count times the default cap).
    pub(crate) fn release(&self, len: usize) {
        self.bytes.fetch_sub(len, Ordering::AcqRel);
        self.messages.fetch_sub(1, Ordering::AcqRel);
    }

    #[cfg(test)]
    pub(crate) fn messages(&self) -> usize {
        self.messages.load(Ordering::Acquire)
    }
}

impl Link {
    pub fn new(
        conn: quinn::Connection,
        limits: crate::ReliableLimits,
        virtual_path: bool,
    ) -> (Link, tokio::sync::mpsc::UnboundedReceiver<Bytes>) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        (
            Link {
                session_key: None,
                session_player: None,
                conn,
                virtual_path,
                migration: None,
                app_binding: None,
                generation: 0,
                session_live: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
                session_channel_claimed: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(
                    false,
                )),
                tx,
                queued: Arc::new(AtomicUsize::new(0)),
                max_reliable_len: limits.max_len,
                outbound_queue_bytes: limits.outbound_bytes,
                lossy_send_queue_bytes: limits.lossy_send_queue_bytes,
                counters: Arc::new(LinkCounters::default()),
            },
            rx,
        )
    }

    pub fn send_reliable(&self, bytes: Bytes) {
        if bytes.len() > self.max_reliable_len {
            log::warn!(
                "[net] dropping a {}-byte reliable message (cap {})",
                bytes.len(),
                self.max_reliable_len
            );
            return;
        }
        let q = self.queued.fetch_add(bytes.len(), Ordering::Relaxed) + bytes.len();
        if q > self.outbound_queue_bytes {
            log::warn!("[net] {q} bytes queued for a peer that isn't reading; closing");
            self.conn.close(close::TOO_SLOW.into(), b"too slow");
            return;
        }
        let _ = self.tx.send(bytes);
    }

    /// Defer a bulk chunk while ordinary reliable messages are waiting for
    /// the stream writer. An enqueue that races with disconnect can fail.
    pub(crate) fn try_send_bulk(&self, bytes: Bytes) -> bool {
        let len = bytes.len();
        if self
            .queued
            .compare_exchange(0, len, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            return false;
        }
        if self.tx.send(bytes).is_err() {
            self.queued.fetch_sub(len, Ordering::Relaxed);
            return false;
        }
        true
    }

    pub fn send_lossy(&self, bytes: Bytes) {
        if bytes.len() > MAX_LOSSY_LEN {
            log::warn!(
                "[net] dropping a {}-byte lossy message (cap {MAX_LOSSY_LEN})",
                bytes.len()
            );
            self.counters.send_refused.fetch_add(1, Ordering::Relaxed);
            return;
        }
        // quinn drops its oldest queued datagrams when this one does not fit.
        // A send fits exactly when its length is within the free space, so a
        // longer one is an overflow (judged just before the send, so another
        // thread sending in between can shift the count by one). It is counted
        // only once quinn has taken the send: a refused send dropped nothing.
        let overflow = bytes.len() > self.conn.datagram_send_buffer_space();
        match self.conn.send_datagram(bytes) {
            Ok(()) => {
                if overflow {
                    self.counters.send_overflows.fetch_add(1, Ordering::Relaxed);
                }
            }
            Err(e) => {
                self.counters.send_refused.fetch_add(1, Ordering::Relaxed);
                log::debug!("[net] datagram dropped: {}", send_datagram_error_text(&e));
            }
        }
    }

    /// This link's statistics, read now.
    pub fn link_stats(&self) -> LinkStats {
        let s = self.conn.stats();
        // quinn's free space is the queue size less what is queued and less
        // one datagram's overhead, and reads zero when that is not positive.
        let space = self.conn.datagram_send_buffer_space();
        let queued = if space > 0 {
            self.lossy_send_queue_bytes
                .saturating_sub(space)
                .saturating_sub(QUEUED_DATAGRAM_OVERHEAD)
        } else {
            self.lossy_send_queue_bytes
        };
        LinkStats {
            udp_address_family: (!self.virtual_path).then(|| {
                match self.conn.remote_address().ip().to_canonical() {
                    std::net::IpAddr::V4(_) => UdpAddressFamily::Ipv4,
                    std::net::IpAddr::V6(_) => UdpAddressFamily::Ipv6,
                }
            }),
            rtt_us: s.path.rtt.as_micros().min(u32::MAX as u128) as u32,
            cwnd_bytes: s.path.cwnd,
            congestion_events: s.path.congestion_events,
            sent_packets: s.path.sent_packets,
            lost_packets: s.path.lost_packets,
            bytes_sent: s.udp_tx.bytes,
            bytes_received: s.udp_rx.bytes,
            mtu: s.path.current_mtu,
            max_lossy_len: self
                .conn
                .max_datagram_size()
                .map_or(0, |m| m.min(MAX_LOSSY_LEN)) as u16,
            lossy_sent: s.frame_tx.datagram,
            lossy_received: s.frame_rx.datagram,
            lossy_send_queue_bytes: queued.min(u32::MAX as usize) as u32,
            lossy_send_overflows: self.counters.send_overflows.load(Ordering::Relaxed),
            lossy_send_refused: self.counters.send_refused.load(Ordering::Relaxed),
            lossy_inbound_dropped: self.counters.inbound_dropped.load(Ordering::Relaxed),
        }
    }

    pub fn rtt_ms(&self) -> u32 {
        self.conn.rtt().as_millis().min(u32::MAX as u128) as u32
    }
}

// ─── The pump ───────────────────────────────────────────────────────────────

/// How a connection ended, as seen by the pump.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Ended {
    /// Closed by the other side with an application code and the reason
    /// bytes it sent with it (untrusted: any bytes, up to a packet's worth).
    Remote(u32, Bytes),
    TimedOut,
    /// Closed by us (kick, shutdown, too slow).
    Local,
    Error(String),
}

pub(crate) fn ended_of(err: &quinn::ConnectionError) -> Ended {
    match err {
        quinn::ConnectionError::ApplicationClosed(ac) => Ended::Remote(
            u32::try_from(ac.error_code.into_inner()).unwrap_or(u32::MAX),
            ac.reason.clone(),
        ),
        quinn::ConnectionError::TimedOut => Ended::TimedOut,
        quinn::ConnectionError::LocallyClosed => Ended::Local,
        other => Ended::Error(connection_error_text(other)),
    }
}

/// The text for a connection error. The peer chooses the reason bytes in a
/// close frame, and quinn's own `Display` prints them raw, so this builds the
/// text from the error kind and code and runs the reason through the same
/// cleaner as `DisconnectReason::KickedWith` (and nothing else may format a
/// quinn error that can hold a peer's close into a string a game sees). The
/// other kinds carry only our own or quinn's fixed text.
pub(crate) fn connection_error_text(err: &quinn::ConnectionError) -> String {
    match err {
        quinn::ConnectionError::ApplicationClosed(ac) => crate::with_peer_text(
            format!("closed by peer (code {})", ac.error_code),
            &ac.reason,
        ),
        quinn::ConnectionError::ConnectionClosed(cc) => crate::with_peer_text(
            format!(
                "aborted by peer (code {}: {})",
                u64::from(cc.error_code),
                cc.error_code
            ),
            &cc.reason,
        ),
        other => other.to_string(),
    }
}

/// A stream read error's text; a lost connection says how the peer closed it.
pub(crate) fn read_exact_error_text(err: &quinn::ReadExactError) -> String {
    match err {
        quinn::ReadExactError::ReadError(quinn::ReadError::ConnectionLost(e)) => {
            format!("connection lost: {}", connection_error_text(e))
        }
        other => other.to_string(),
    }
}

/// A stream write error's text; a lost connection says how the peer closed it.
pub(crate) fn write_error_text(err: &quinn::WriteError) -> String {
    match err {
        quinn::WriteError::ConnectionLost(e) => {
            format!("connection lost: {}", connection_error_text(e))
        }
        other => other.to_string(),
    }
}

/// A datagram send error's text; a lost connection says how the peer closed it.
pub(crate) fn send_datagram_error_text(err: &quinn::SendDatagramError) -> String {
    match err {
        quinn::SendDatagramError::ConnectionLost(e) => {
            format!("connection lost: {}", connection_error_text(e))
        }
        other => other.to_string(),
    }
}

/// How a connection ended, for a log line: the peer's close reason, when it
/// gave one, is cleaned (the derived `Debug` would print its raw bytes).
pub(crate) fn ended_text(ended: &Ended) -> String {
    match ended {
        Ended::Remote(code, reason) => {
            crate::with_peer_text(format!("closed by peer (code {code})"), reason)
        }
        Ended::TimedOut => "timed out".to_string(),
        Ended::Local => "closed locally".to_string(),
        Ended::Error(text) => text.clone(),
    }
}

/// One race attempt's failure, for a log line (never the derived `Debug`: it
/// carries the peer's close reason raw).
pub(crate) fn attempt_error_text(err: &AttemptError) -> String {
    match err {
        AttemptError::Connect => "no connection".to_string(),
        AttemptError::Open(e, None) => format!("no verified welcome: {e}"),
        AttemptError::Open(e, Some(ended)) => {
            format!("no verified welcome: {e}; {}", ended_text(ended))
        }
    }
}

/// A failed race, for a log line: each attempt's [`attempt_error_text`].
pub(crate) fn race_failure_text(f: &RaceFailure) -> String {
    let attempts: Vec<String> = f.errors.iter().map(attempt_error_text).collect();
    format!("connected: {}; [{}]", f.connected, attempts.join(", "))
}

/// Move bytes until the connection ends. Reliable frames go to `on_reliable`,
/// datagrams to `on_lossy`; `out` feeds the stream. Returns how it ended.
// Crate-private pump; bundling the arguments would be a refactor of the transport loop.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn pump(
    conn: quinn::Connection,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    mut out: tokio::sync::mpsc::UnboundedReceiver<Bytes>,
    queued: Arc<AtomicUsize>,
    counters: Arc<LinkCounters>,
    max_reliable_len: usize,
    on_reliable: impl Fn(Bytes) -> bool + Send,
    on_lossy: impl Fn(Bytes) + Send,
) -> Ended {
    let reader = async {
        loop {
            match read_frame(&mut recv, max_reliable_len).await {
                Ok(Some(p)) => {
                    if !on_reliable(p) {
                        // The app can't keep up with this peer: drop it rather
                        // than buffer without limit.
                        log::warn!("[net] peer flooded reliable messages; closing");
                        conn.close(close::FLOOD.into(), b"flood");
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) if e.starts_with("frame of ") => {
                    // The peer sent a frame above our cap. A hostile peer, or
                    // an app whose two ends were built with different
                    // `max_reliable_len`: the connection ends either way.
                    log::warn!(
                        "[net] {e}; closing (both ends of an app must use the same max_reliable_len)"
                    );
                    break;
                }
                Err(e) => {
                    log::debug!("[net] read ended: {e}");
                    break;
                }
            }
        }
    };
    let datagrams = async {
        while let Ok(d) = conn.read_datagram().await {
            if d.len() <= MAX_LOSSY_LEN {
                on_lossy(d);
            } else {
                counters.inbound_dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    };
    let writer = async {
        while let Some(data) = out.recv().await {
            queued.fetch_sub(data.len(), Ordering::Relaxed);
            if let Err(e) = write_frame_capped(&mut send, &data, max_reliable_len).await {
                log::debug!("[net] write ended: {e}");
                return;
            }
        }
        // Our side let go: wait forever; whoever dropped the sender closes.
        std::future::pending::<()>().await;
    };
    tokio::select! {
        _ = reader => {}
        _ = datagrams => {}
        _ = writer => {}
    }
    // Whatever stopped the loop, the connection is (or is about to be) done.
    let err = match conn.close_reason() {
        Some(e) => e,
        None => {
            // The stream ended but the connection did not: the peer finished
            // its stream, which only happens when it is leaving. Give its
            // CONNECTION_CLOSE a moment to arrive, then close ourselves.
            match tokio::time::timeout(Duration::from_millis(500), conn.closed()).await {
                Ok(e) => e,
                Err(_) => {
                    conn.close(close::LEAVE.into(), b"stream ended");
                    return Ended::Remote(close::LEAVE, Bytes::new());
                }
            }
        }
    };
    ended_of(&err)
}

// ─── Connect race ───────────────────────────────────────────────────────────

/// How long one candidate gets to complete its QUIC handshake.
const ATTEMPT_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// How long a connected candidate gets to send a verifiable welcome. A
/// candidate that connects and then stalls can't hold up the others, which
/// race in parallel; the whole race is bounded by
/// [`crate::nat::punch::CONNECT_DEADLINE`] (8 s).
const ATTEMPT_OPEN_TIMEOUT: Duration = Duration::from_secs(4);

/// Why one race attempt did not produce a verified host.
#[derive(Debug)]
pub(crate) enum AttemptError {
    /// No QUIC connection.
    Connect,
    /// Connected, but no verified welcome: how it failed, and the peer's close
    /// code if it closed the connection on us (a refusal).
    Open(HandshakeError, Option<Ended>),
}

/// Every attempt failed (or the deadline passed) without a verified host.
#[derive(Debug)]
pub(crate) struct RaceFailure {
    /// Each candidate's failure, as far as it got.
    pub errors: Vec<AttemptError>,
    /// Some candidate completed a QUIC handshake.
    pub connected: bool,
}

/// A short comparison of verified relay paths. Use the change between the
/// QUIC handshake and welcome RTT estimates as an early variation signal.
/// Ties at millisecond resolution prefer lower variation, loss and then
/// advertisement order. No probes or identity packets go to losing paths.
fn relay_score(
    initial: Duration,
    rtt: Duration,
    lost: u64,
    sent: u64,
    idx: usize,
) -> (u128, u128, u128, usize) {
    let loss_ppm = u128::from(lost) * 1_000_000 / u128::from(sent.max(1));
    (
        rtt.as_millis(),
        initial.abs_diff(rtt).as_millis(),
        loss_ppm,
        idx,
    )
}

/// Dial direct candidates first. A verified direct welcome wins immediately.
/// When multiple relay candidates race, compare verified welcomes for up to
/// 40 ms after the first one. A candidate that fails verification, or refuses
/// us, is only that candidate's failure: the rest keep racing (review-net-1
/// N4: a squatter on the first candidate must not end the join). The losers
/// are closed before the caller sends anything identifying.
pub(crate) async fn race_open(
    endpoint: &quinn::Endpoint,
    candidates: &[SocketAddr],
    paths: &[PathKind],
    session: Option<&str>,
    tokens: &[[u8; 32]],
    check: &HostCheck,
) -> Result<(Opened, usize), RaceFailure> {
    use crate::nat::punch::{ConnectRace, RaceOutcome};
    use std::sync::atomic::AtomicBool;

    let first_relay = paths
        .iter()
        .position(|path| *path == PathKind::Relayed)
        .unwrap_or(candidates.len());
    let mut race = ConnectRace::with_fallback(candidates.len(), first_relay);
    let started = tokio::time::Instant::now();
    let mut attempts = tokio::task::JoinSet::new();
    let mut task_idx = std::collections::HashMap::new();
    let mut winner: Option<(Opened, usize)> = None;
    let multiple_relays = candidates.len() > first_relay + 1;
    let mut verified = Vec::<(Opened, usize, Duration)>::new();
    let mut compare_until = Duration::ZERO;
    let mut errors = Vec::new();
    let connected = Arc::new(AtomicBool::new(false));
    // Every connection made, so the losers can be closed explicitly.
    let live: Arc<std::sync::Mutex<Vec<quinn::Connection>>> = Arc::default();

    while race.outcome().is_none() {
        let elapsed = started.elapsed();
        if !verified.is_empty() && (attempts.is_empty() || elapsed >= compare_until) {
            if let Some((opened, idx, _)) = verified
                .drain(..)
                .filter(|(o, idx, _)| {
                    if let Some(reason) = o.conn.close_reason() {
                        errors.push(AttemptError::Open(
                            HandshakeError::Io("closed during relay comparison".into()),
                            Some(ended_of(&reason)),
                        ));
                        race.on_failed(*idx);
                        false
                    } else {
                        true
                    }
                })
                .min_by_key(|(o, idx, initial)| {
                    let p = o.conn.stats().path;
                    relay_score(*initial, p.rtt, p.lost_packets, p.sent_packets, *idx)
                })
            {
                race.on_connected(idx);
                winner = Some((opened, idx));
                break;
            }
            if race.outcome().is_some() {
                break;
            }
        }
        for idx in race.advance(elapsed) {
            let addr = candidates[idx];
            log::debug!(target: "fray_join", "stage=quic_dial candidate={idx} ipv6={}", addr.is_ipv6());
            match endpoint.connect(addr, SERVER_NAME) {
                Ok(connecting) => {
                    let path = paths.get(idx).copied().unwrap_or(PathKind::Direct);
                    let (session, tokens, check) = (
                        session.map(str::to_string),
                        tokens.to_vec(),
                        Arc::clone(check),
                    );
                    let (connected, live) = (Arc::clone(&connected), Arc::clone(&live));
                    let h = attempts.spawn(async move {
                        let conn =
                            match tokio::time::timeout(ATTEMPT_CONNECT_TIMEOUT, connecting).await {
                                Ok(Ok(c)) => c,
                                Ok(Err(e)) => {
                                    log::debug!(
                                        "[net] candidate {addr}: {}",
                                        connection_error_text(&e)
                                    );
                                    return (idx, Err(AttemptError::Connect));
                                }
                                Err(_) => {
                                    log::debug!("[net] candidate {addr}: no answer");
                                    return (idx, Err(AttemptError::Connect));
                                }
                            };
                        connected.store(true, Ordering::Relaxed);
                        log::debug!(target: "fray_join", "stage=quic_connected candidate={idx}");
                        if let Ok(mut l) = live.lock() {
                            l.push(conn.clone());
                        }
                        let initial_rtt = conn.rtt();
                        let opened = tokio::time::timeout(
                            ATTEMPT_OPEN_TIMEOUT,
                            client_open(&conn, session.as_deref(), path, &tokens, &check),
                        )
                        .await
                        .unwrap_or_else(|_| Err(HandshakeError::Io("no welcome in time".into())));
                        match opened {
                            Ok(o) => (idx, Ok((o, initial_rtt))),
                            Err(e) => {
                                let ended = conn.close_reason().map(|r| ended_of(&r));
                                let code = match e {
                                    HandshakeError::Unverified(_) => close::HOST_UNVERIFIED,
                                    HandshakeError::Io(_) => close::LEAVE,
                                };
                                conn.close(code.into(), b"not this candidate");
                                (idx, Err(AttemptError::Open(e, ended)))
                            }
                        }
                    });
                    task_idx.insert(h.id(), idx);
                }
                Err(e) => {
                    log::debug!("[net] candidate {addr}: {e}");
                    errors.push(AttemptError::Connect);
                    race.on_failed(idx);
                }
            }
        }
        tokio::select! {
            Some(joined) = attempts.join_next_with_id(), if !attempts.is_empty() => {
                match joined {
                    Ok((id, (idx, result))) => {
                        task_idx.remove(&id);
                        match result {
                            Ok((opened, initial)) if multiple_relays && idx >= first_relay && race.outcome().is_none() => {
                                if verified.is_empty() {
                                    compare_until = (started.elapsed() + Duration::from_millis(40))
                                        .min(crate::nat::punch::CONNECT_DEADLINE);
                                }
                                verified.push((opened, idx, initial));
                            }
                            Ok((opened, _)) => {
                                if race.outcome().is_none() {
                                    race.on_connected(idx);
                                    winner = Some((opened, idx));
                                } else {
                                    opened.conn.close(close::LEAVE.into(), b"race already decided");
                                }
                            }
                            Err(e) => {
                                log::info!(
                                    "[net] candidate {}: {}",
                                    candidates[idx],
                                    attempt_error_text(&e)
                                );
                                errors.push(e);
                                race.on_failed(idx);
                            }
                        }
                    }
                    Err(e) => {
                        if let Some(idx) = task_idx.remove(&e.id()) {
                            race.on_failed(idx);
                        }
                    }
                }
            }
            _ = tokio::time::sleep(if verified.is_empty() {
                Duration::from_millis(20)
            } else {
                compare_until.saturating_sub(started.elapsed())
            }) => {}
        }
    }
    attempts.shutdown().await;
    // Close every connection but the winner's: a host reachable on two paths
    // must see one join, and no loser ever gets the joiner's identity.
    let keep = winner.as_ref().map(|(o, _)| o.conn.stable_id());
    if let Ok(l) = live.lock() {
        for c in l.iter().filter(|c| Some(c.stable_id()) != keep) {
            c.close(close::LEAVE.into(), b"race already decided");
        }
    }
    match (race.outcome(), winner) {
        (Some(RaceOutcome::Won(_)), Some(w)) => Ok(w),
        _ => Err(RaceFailure {
            errors,
            connected: connected.load(Ordering::Relaxed),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rank_verified_relays_by_latency_then_variation_loss_and_order() {
        let score = |initial, rtt, lost, sent, index| {
            relay_score(
                Duration::from_millis(initial),
                Duration::from_millis(rtt),
                lost,
                sent,
                index,
            )
        };
        let base = score(45, 40, 1, 10, 0);
        assert!(score(55, 39, 2, 10, 1) < base);
        assert!(score(38, 40, 2, 10, 1) < base);
        assert!(score(35, 40, 1, 20, 1) < base);
        assert!(score(35, 40, 1, 10, 1) > base);
    }

    fn relays(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn inbox_relays_are_signed_in_the_welcome_and_checked_on_receipt() {
        let host = Keys::generate();
        let relay = Keys::generate();
        let b = [7u8; 32];
        let list = relays(&["wss://a.example", "wss://b.example/x"]);
        let w = sign_welcome(&host, &b, None, 1, "Ava", &relay.public_key(), None, &list);
        assert_eq!(verify_welcome(&w, &b, None).unwrap().inbox_relays, list);
        // Swapped or added after signing: the signature no longer covers them.
        let mut swapped = w.clone();
        swapped.inbox_relays = relays(&["wss://evil.example"]);
        assert!(verify_welcome(&swapped, &b, None).is_err());
        let mut dropped = w.clone();
        dropped.inbox_relays.clear();
        assert!(verify_welcome(&dropped, &b, None).is_err());
        // A sender sanitises its own list: bad entries are dropped, 3 at most.
        let messy = relays(&[
            "ws://plain.example",
            "wss://1",
            "wss://2",
            "wss://3",
            "wss://4",
            "",
        ]);
        let w = sign_welcome(&host, &b, None, 1, "Ava", &relay.public_key(), None, &messy);
        assert_eq!(w.inbox_relays, relays(&["wss://1", "wss://2", "wss://3"]));
        // A receiver refuses a bad list whole, even if validly signed.
        for bad in [
            relays(&["wss://1", "wss://2", "wss://3", "wss://4"]),
            relays(&["https://not-wss.example"]),
            relays(&["wss://"]),
            relays(&["wss://has space.example"]),
            vec![format!("wss://{}", "a".repeat(251))],
        ] {
            let mut forged = w.clone();
            forged.inbox_relays = bad.clone();
            let msg = welcome_digest(
                &b,
                None,
                forged.peer,
                &forged.host_name,
                &forged.relay_key,
                None,
                &bad,
            );
            forged.sig = host.sign_schnorr(msg).to_string();
            assert!(verify_welcome(&forged, &b, None).is_err(), "{bad:?}");
        }
        let edge = vec![format!("wss://{}", "a".repeat(250))];
        assert_eq!(edge[0].len(), 256);
        assert!(crate::identity::check_inbox_relays(&edge).is_ok());
        assert!(crate::identity::check_inbox_relays(&[]).is_ok());
    }

    #[test]
    fn the_identify_signature_covers_the_inbox_relays() {
        let (b, host) = ([3u8; 32], Keys::generate().public_key());
        let digest = |list: &[&str]| identify_digest(&b, None, &host, Some("{}"), &relays(list));
        let base = digest(&["wss://a.example"]);
        assert_ne!(base, digest(&["wss://b.example"]));
        assert_ne!(base, digest(&[]));
        assert_ne!(base, digest(&["wss://a.example", "wss://a.example"]));
        // Entries are length-prefixed: moving a boundary changes the digest.
        assert_ne!(
            digest(&["wss://ab", "wss://c"]),
            digest(&["wss://a", "wss://bwss://c"])
        );
        assert_eq!(base, digest(&["wss://a.example"]));
    }

    /// A value a peer chose: a marker, then a control character.
    const MARKER: &str = "PEERMARK-zq7\u{7}";

    fn assert_fixed(text: &str, expected: &str) {
        assert_eq!(text, expected);
        assert!(!text.contains("PEERMARK"), "{text:?}");
        assert!(!text.chars().any(char::is_control), "{text:?}");
    }

    #[test]
    fn a_frame_that_does_not_parse_gives_a_fixed_phrase_without_the_peers_text() {
        let welcome = format!(r#"{{"v":"{MARKER}"}}"#).replace('\u{7}', "\\u0007");
        let accepted = welcome.clone();
        let hello = format!(r#"{{"v":6,"session":null,"path":"Direct","admit":"{MARKER}"}}"#)
            .replace('\u{7}', "\\u0007");
        let identity = format!(r#"{{"pubkey":"a","sig":"b","inbox_relays":"{MARKER}"}}"#)
            .replace('\u{7}', "\\u0007");
        // The test is only meaningful if the parser really does quote the value.
        for (raw, quoted) in [
            (
                serde_json::from_slice::<Welcome>(welcome.as_bytes()).err(),
                "welcome",
            ),
            (
                serde_json::from_slice::<Accepted>(accepted.as_bytes()).err(),
                "accepted",
            ),
            (
                serde_json::from_slice::<Hello>(hello.as_bytes()).err(),
                "hello",
            ),
            (
                serde_json::from_slice::<Identify>(identity.as_bytes()).err(),
                "identity",
            ),
        ] {
            let raw = raw.unwrap_or_else(|| panic!("{quoted} parsed")).to_string();
            assert!(
                raw.contains("PEERMARK"),
                "{quoted}: serde no longer quotes: {raw}"
            );
        }
        assert_fixed(
            &parse_welcome(welcome.as_bytes()).unwrap_err(),
            "welcome: malformed",
        );
        assert_fixed(
            &parse_accepted(accepted.as_bytes()).unwrap_err(),
            "accepted: malformed",
        );
        assert_fixed(
            &parse_hello(hello.as_bytes()).unwrap_err(),
            "hello: malformed",
        );
        assert_fixed(
            &parse_identify(identity.as_bytes()).unwrap_err(),
            "identity: malformed",
        );
        // An unknown variant is quoted by serde too.
        let path = format!(r#"{{"v":6,"session":null,"path":"{MARKER}","admit":[]}}"#)
            .replace('\u{7}', "\\u0007");
        assert_fixed(
            &parse_hello(path.as_bytes()).unwrap_err(),
            "hello: malformed",
        );
        // Good frames still parse.
        assert!(parse_accepted(br#"{"v":6}"#).is_ok());
    }

    #[test]
    fn a_welcome_with_a_bad_field_gives_a_fixed_phrase_without_the_peers_text() {
        let host = Keys::generate();
        let relay = Keys::generate();
        let b = [7u8; 32];
        let w = sign_welcome(&host, &b, None, 1, "Ava", &relay.public_key(), None, &[]);
        assert!(verify_welcome(&w, &b, None).is_ok());
        let mut bad = w.clone();
        bad.host_pubkey = MARKER.into();
        assert_fixed(
            &verify_welcome(&bad, &b, None).unwrap_err(),
            "host pubkey: malformed",
        );
        let mut bad = w.clone();
        bad.relay_key = MARKER.into();
        assert_fixed(
            &verify_welcome(&bad, &b, None).unwrap_err(),
            "relay key: malformed",
        );
        let mut bad = w.clone();
        bad.sig = MARKER.into();
        assert_fixed(
            &verify_welcome(&bad, &b, None).unwrap_err(),
            "welcome signature: malformed",
        );
    }

    #[test]
    fn an_inbox_relay_list_error_never_carries_the_peers_text() {
        // `check_inbox_relays` is left as it is: its errors are a count and a rule.
        let long = vec![format!("wss://{MARKER}"); 4];
        let err = crate::identity::check_inbox_relays(&long).unwrap_err();
        assert!(!err.contains("PEERMARK"), "{err:?}");
        let err = crate::identity::check_inbox_relays(&[format!("https://{MARKER}")]).unwrap_err();
        assert!(!err.contains("PEERMARK"), "{err:?}");
    }

    #[test]
    fn an_identity_with_a_bad_key_or_signature_gives_a_fixed_phrase() {
        let keys = Keys::generate();
        let good = Identify {
            pubkey: keys.public_key().to_hex(),
            sig: keys.sign_schnorr([1u8; 32]).to_string(),
            attestation: None,
            inbox_relays: Vec::new(),
        };
        assert!(identify_keys(&good).is_ok());
        let mut bad = good.clone();
        bad.pubkey = MARKER.into();
        assert_fixed(
            &identify_keys(&bad).unwrap_err(),
            "identity pubkey: malformed",
        );
        let mut bad = good.clone();
        bad.sig = MARKER.into();
        assert_fixed(
            &identify_keys(&bad).unwrap_err(),
            "identity signature: malformed",
        );
    }

    #[test]
    fn an_identity_key_of_the_wrong_length_is_malformed() {
        let keys = Keys::generate();
        let pk = keys.public_key().to_hex();
        for bad in [String::new(), pk[..62].to_string(), format!("{pk}ab")] {
            let id = Identify {
                pubkey: bad.clone(),
                sig: keys.sign_schnorr([1u8; 32]).to_string(),
                attestation: None,
                inbox_relays: Vec::new(),
            };
            assert_fixed(
                &identify_keys(&id).unwrap_err(),
                "identity pubkey: malformed",
            );
        }
    }

    #[test]
    fn a_parser_message_is_cleaned_before_it_reaches_the_log() {
        let noisy = format!(
            "invalid type: string \"a\u{7}b\u{202e}c\nd\", {}",
            "x".repeat(1000)
        );
        let line = log_detail(&noisy);
        assert!(
            !line.chars().any(|c| c.is_control() || c == '\u{202e}'),
            "{line:?}"
        );
        assert!(line.len() <= crate::MAX_DISCONNECT_REASON, "{}", line.len());
        assert!(
            line.starts_with("invalid type: string \"abc d\""),
            "{line:?}"
        );
        assert_eq!(log_detail(&"\u{7}\u{8}"), "(no detail)");
    }

    #[test]
    fn a_welcome_without_the_field_deserialises_with_no_inbox_relays() {
        let json =
            r#"{"v":6,"peer":1,"host_pubkey":"00","host_name":"x","relay_key":"00","sig":"00"}"#;
        let w: Welcome = serde_json::from_str(json).unwrap();
        assert!(w.inbox_relays.is_empty());
    }

    #[test]
    fn a_welcome_verifies_only_on_its_own_connection_and_session() {
        let host = Keys::generate();
        let relay = Keys::generate();
        let b = [7u8; 32];
        let w = sign_welcome(
            &host,
            &b,
            Some("s1"),
            3,
            "Ava",
            &relay.public_key(),
            None,
            &[],
        );
        let proof = verify_welcome(&w, &b, Some("s1")).unwrap();
        assert_eq!(
            proof,
            HostProof {
                challenge: w.challenge,
                migration: None,
                peer: 3,
                pubkey: host.public_key(),
                name: "Ava".into(),
                relay_key: relay.public_key(),
                attestation: None,
                inbox_relays: Vec::new(),
            }
        );
        assert!(
            verify_welcome(&w, &[8u8; 32], Some("s1")).is_err(),
            "other TLS session"
        );
        assert!(
            verify_welcome(&w, &b, Some("s2")).is_err(),
            "other join session"
        );
        assert!(verify_welcome(&w, &b, None).is_err());
    }

    #[test]
    fn a_tampered_welcome_fails() {
        let host = Keys::generate();
        let relay = Keys::generate();
        let b = [7u8; 32];
        let w = sign_welcome(&host, &b, None, 1, "Ava", &relay.public_key(), None, &[]);
        let mut renamed = w.clone();
        renamed.host_name = "Mum".into();
        assert!(verify_welcome(&renamed, &b, None).is_err());
        let mut repeer = w.clone();
        repeer.peer = 2;
        assert!(verify_welcome(&repeer, &b, None).is_err());
        let attested = sign_welcome(
            &host,
            &b,
            None,
            1,
            "Ava",
            &relay.public_key(),
            Some("{}"),
            &[],
        );
        assert_eq!(
            verify_welcome(&attested, &b, None)
                .unwrap()
                .attestation
                .as_deref(),
            Some("{}")
        );
        let mut swapped = attested.clone();
        swapped.attestation = Some("{\"other\":1}".into());
        assert!(
            verify_welcome(&swapped, &b, None).is_err(),
            "the attestation is signed too"
        );
        let mut relayed = w.clone();
        relayed.relay_key = Keys::generate().public_key().to_hex();
        assert!(
            verify_welcome(&relayed, &b, None).is_err(),
            "relay key is signed too"
        );
        let mut rekeyed = w.clone();
        rekeyed.host_pubkey = Keys::generate().public_key().to_hex();
        assert!(verify_welcome(&rekeyed, &b, None).is_err());
    }

    #[test]
    fn long_host_names_are_cut_on_a_char_boundary() {
        let host = Keys::generate();
        let relay = Keys::generate();
        let b = [1u8; 32];
        let name = "é".repeat(40); // 80 bytes
        let w = sign_welcome(&host, &b, None, 1, &name, &relay.public_key(), None, &[]);
        assert!(w.host_name.len() <= MAX_HOST_NAME);
        assert!(verify_welcome(&w, &b, None).is_ok());
    }

    #[test]
    fn an_admission_proof_is_bound_to_the_token_and_the_connection() {
        let token = [3u8; 32];
        let b = [9u8; 32];
        let hello = |admit: Vec<String>| Hello {
            v: NET_PROTOCOL_VERSION,
            migration: None,
            session: None,
            path: PathKind::Lan,
            admit,
        };
        let good = hex::encode(admit_proof(&token, &b));
        assert_eq!(
            admitted_which(&hello(vec![good.clone()]), &b, &[[1u8; 32], token]),
            Some(1),
            "the index of the token that was proved"
        );
        assert!(
            admitted_which(&hello(vec![good.clone()]), &[8u8; 32], &[token]).is_none(),
            "other connection"
        );
        assert!(
            admitted_which(&hello(vec![good.clone()]), &b, &[[4u8; 32]]).is_none(),
            "other token"
        );
        assert!(
            admitted_which(&hello(vec![]), &b, &[token]).is_none(),
            "no proof"
        );
        assert!(
            admitted_which(&hello(vec![hex::encode(token)]), &b, &[token]).is_none(),
            "the raw token is not a proof"
        );
        // Several tokens proved: the earliest in the list wins; proofs beyond
        // the cap are ignored.
        let other = hex::encode(admit_proof(&[5u8; 32], &b));
        assert_eq!(
            admitted_which(
                &hello(vec![other.clone(), good.clone()]),
                &b,
                &[token, [5u8; 32]]
            ),
            Some(0)
        );
        let junk = || "0".repeat(64);
        assert!(
            admitted_which(&hello(vec![junk(), junk(), junk(), good]), &b, &[token]).is_none(),
            "a fourth proof is past the cap"
        );
        assert!(!ct_str_eq("abc", "abd") && !ct_str_eq("abc", "ab") && ct_str_eq("abc", "abc"));
    }
}
