# Independent Fray discovery check in Go

This client uses Go's TLS exporter, quic-go, a NIP-44 library and its own
discovery and join code. It speaks [public discovery v1](../../docs/public-discovery.md)
and the [direct QUIC v7 join](../../docs/public-join-quic-v7.md). It checks one
explicitly selected Starter room using direct UDP candidates. It has no
runtime dependency on the Rust crates, and implements no NAT punching, host
migration or general-purpose room browser.

From the repository root, start a room on a Node relay that supports Fray.

```sh
cargo run --locked -p fray-starter -- host --dedicated \
  --public-relay wss://node.example.org/fray/relay
```

With Go 1.26 or later, from `examples/discovery-go`, supply the key printed
on the host's `Discoverable room` line.

```sh
go test -mod=readonly ./...
go run -mod=readonly . -relay wss://node.example.org/fray/relay -room-key ROOM_KEY
```

Success is reported only after a signed listing, an encrypted and
authenticated answer, the signed QUIC handshake and a position echoed in a
Starter game state. The relay carries discovery and rendezvous. The game
exchange uses UDP directly to the host, which can be on the client's LAN.
