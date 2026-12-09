# Public room join over Fray QUIC v7

This profile starts with a verified [public listing and encrypted answer](public-discovery.md#join).
It covers a direct UDP join without migration. The game supplies the messages
after admission and its own admission policy.

## Connection and framing

Use QUIC with TLS 1.3, server name `decented-net`, and ALPN `<app-tag>/dnet7`.
Enable [QUIC DATAGRAM](https://www.rfc-editor.org/rfc/rfc9221) for gameplay
that uses unreliable updates. The host uses a self-signed TLS certificate.
Verify the signed Welcome below against both discovery keys to authenticate
the host before sending the joiner's game identity or payloads.

Open one bidirectional QUIC stream. Each message below is a UTF-8 JSON object
prefixed by its byte length as a little-endian unsigned 32-bit integer. Reject
handshake frames longer than 8,192 bytes before allocation. Let `binding`
be 32 bytes from the TLS exporter with label `EXPORTER-decented-net-hello-v2`
and an empty context. Recompute proofs and signatures for each connection.

## Hello and Welcome

The joiner sends Hello with `v: 7`, the answer's `session` string, `path`
equal to `"Lan"` for a LAN candidate or `"Direct"` for another direct
candidate, and `admit` as a one-element array containing the lowercase hex
of `SHA256("decented-net-admit-v2" || token || binding)`. The `token` here is
the decoded 32 bytes from the answer. Omit `migration` or set it to null.

The host replies with Welcome. Check `v` is 7, `host_pubkey` is the listing
signer, `relay_key` is the offer public key, `migration` is absent or null,
and `challenge` is an array of exactly 32 byte values. The other fields are
`peer` (unsigned 32-bit integer), `host_name` (UTF-8 string, at most 64 bytes),
optional `attestation` (UTF-8 string or null), optional `inbox_relays`
(array of up to three HTTPS-secured WebSocket URLs), and `sig` (lowercase
hex BIP-340 signature). Inbox relays are optional metadata for the game.

In the formulas below, `u32(n)` is little-endian, `str(s)` is
`u32(byte-length) || UTF8(s)`, and `list(s)` is `u32(count)` followed by
each `str` in array order. Absent or null attestation is the empty string
for hashing, and absent inbox relays are an empty list. The domain strings
are literal ASCII. Use the signed names and strings before any display
normalisation.

```text
welcome_base = SHA256("decented-net-welcome-v3" || binding || str(session)
                      || u32(peer) || str(host_name) || str(relay_key)
                      || str(attestation) || list(inbox_relays))

transcript(base) = SHA256("fray/net/transcript/v7" || 0x00 || base
                          || challenge || 0x00)
```

Verify `sig` over `transcript(welcome_base)` with the host's x-only public
key. In `welcome_base`, the relay key is the hex **string**. The final zero
in `transcript` selects the profile without migration.

## Identify and Accepted

After verifying Welcome, the joiner sends its own x-only runtime `pubkey`
and `sig`, both lowercase hex, and optionally `attestation` and
`inbox_relays`. It signs `transcript(identify_base)` with the runtime key.
Here `host_key_bytes` is the decoded 32-byte host public key.

```text
identify_base = SHA256("decented-net-identify-v5" || binding || str(session)
                       || host_key_bytes || str(attestation) || list(inbox_relays))
```

Wait for an Accepted frame with `v: 7` before sending gameplay. Continue
using the same stream for reliable game messages with the same length prefix
and the game's configured frame cap (1,024 bytes by default). Unreliable
messages are one raw game payload per QUIC datagram, up to 1,024 bytes.
Fray Starter's [game messages](../examples/starter/src/wire.rs) are a separate
example protocol.
