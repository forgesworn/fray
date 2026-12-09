package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/netip"
	"slices"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/quic-go/quic-go"
)

const handshakeLimit = 8192

type welcome struct {
	Version     uint32          `json:"v"`
	Challenge   []int           `json:"challenge"`
	Migration   json.RawMessage `json:"migration"`
	Peer        uint32          `json:"peer"`
	HostKey     string          `json:"host_pubkey"`
	HostName    string          `json:"host_name"`
	RelayKey    string          `json:"relay_key"`
	Attestation string          `json:"attestation"`
	InboxRelays []string        `json:"inbox_relays"`
	Sig         string          `json:"sig"`
}

func readFrame(stream io.Reader, limit uint32) ([]byte, error) {
	var length uint32
	if err := binary.Read(stream, binary.LittleEndian, &length); err != nil {
		return nil, err
	}
	if length > limit {
		return nil, errors.New("frame exceeds the protocol limit")
	}
	frame := make([]byte, length)
	_, err := io.ReadFull(stream, frame)
	return frame, err
}

func writeFrame(stream io.Writer, payload []byte) error {
	frame := binary.LittleEndian.AppendUint32(nil, uint32(len(payload)))
	frame = append(frame, payload...)
	n, err := stream.Write(frame)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	return err
}

func writeJSON(stream io.Writer, payload any) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return writeFrame(stream, data)
}

func readJSON(stream io.Reader, target any) error {
	data, err := readFrame(stream, handshakeLimit)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, target)
}

func writeU32(h hash.Hash, v uint32) {
	h.Write(binary.LittleEndian.AppendUint32(nil, v))
}

func writeString(h hash.Hash, text string) {
	writeU32(h, uint32(len(text)))
	h.Write([]byte(text))
}

func writeStrings(h hash.Hash, list []string) {
	writeU32(h, uint32(len(list)))
	for _, text := range list {
		writeString(h, text)
	}
}

func transcriptDigest(h hash.Hash, challenge []byte) [32]byte {
	transcript := append([]byte("fray/net/transcript/v7\x00"), h.Sum(nil)...)
	transcript = append(transcript, challenge...)
	return sha256.Sum256(append(transcript, 0)) // no migration binding
}

func verifyWelcome(w welcome, binding []byte, reply answer, roomKey string) ([]byte, error) {
	if w.Version != wireVersion || w.HostKey != reply.HostKey || w.RelayKey != roomKey {
		return nil, errors.New("welcome does not identify the listed host and room")
	}
	if len(w.Challenge) != 32 || len(w.HostName) > 64 || len(w.InboxRelays) > 3 ||
		(len(w.Migration) != 0 && string(w.Migration) != "null") {
		return nil, errors.New("invalid direct-join welcome fields")
	}
	challenge := make([]byte, 32)
	for i, value := range w.Challenge {
		if value < 0 || value > 255 {
			return nil, errors.New("invalid welcome challenge")
		}
		challenge[i] = byte(value)
	}
	h := sha256.New()
	h.Write([]byte("decented-net-welcome-v3"))
	h.Write(binding)
	writeString(h, reply.Session)
	writeU32(h, w.Peer)
	writeString(h, w.HostName)
	writeString(h, w.RelayKey)
	writeString(h, w.Attestation)
	writeStrings(h, w.InboxRelays)
	if !checkSignature(w.HostKey, w.Sig, transcriptDigest(h, challenge)) {
		return nil, errors.New("welcome signature does not authenticate this connection")
	}
	return challenge, nil
}

func identify(stream io.Writer, binding, challenge []byte, reply answer) error {
	host, _ := decodeHex(reply.HostKey, 32) // verified by verifyWelcome
	key, err := btcec.NewPrivateKey()
	if err != nil {
		return err
	}
	h := sha256.New()
	h.Write([]byte("decented-net-identify-v5"))
	h.Write(binding)
	writeString(h, reply.Session)
	h.Write(host)
	writeString(h, "") // no attestation
	writeStrings(h, nil)
	digest := transcriptDigest(h, challenge)
	sig, err := schnorr.Sign(key, digest[:])
	if err != nil {
		return err
	}
	return writeJSON(stream, map[string]any{
		"pubkey": publicKey(key), "sig": hex.EncodeToString(sig.Serialize()),
	})
}

func join(ctx context.Context, reply answer, roomKey string) error {
	// The relay profile reads only the first eight advertised candidates.
	var failures []error
	for _, candidate := range reply.Candidates[:min(8, len(reply.Candidates))] {
		if !slices.Contains([]string{"lan", "v6", "upnp", "stun"}, candidate.Kind) {
			continue
		}
		addr, err := netip.ParseAddrPort(candidate.Addr)
		if err != nil || addr.Port() == 0 || addr.Addr().IsUnspecified() || addr.Addr().IsMulticast() {
			continue
		}
		attempt, cancel := context.WithTimeout(ctx, 4*time.Second)
		err = joinCandidate(attempt, candidate, reply, roomKey)
		cancel()
		if err == nil {
			return nil
		}
		failures = append(failures, err)
	}
	if len(failures) == 0 {
		return errors.New("the selected room offered no direct UDP candidates")
	}
	return fmt.Errorf("no candidate completed a match exchange: %w", errors.Join(failures...))
}

func joinCandidate(ctx context.Context, candidate candidate, reply answer, roomKey string) error {
	conn, err := quic.DialAddr(ctx, candidate.Addr, &tls.Config{
		ServerName: "decented-net",
		NextProtos: []string{fmt.Sprintf("%s/dnet%d", appTag, wireVersion)},
		MinVersion: tls.VersionTLS13,
		// Fray uses a self-signed TLS certificate. The signed Welcome
		// authenticates the listed host over the TLS exporter before Identify.
		InsecureSkipVerify: true,
	}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		return fmt.Errorf("QUIC dial: %w", err)
	}
	defer conn.CloseWithError(0, "done")
	tlsState := conn.ConnectionState().TLS
	binding, err := tlsState.ExportKeyingMaterial("EXPORTER-decented-net-hello-v2", nil, 32)
	if err != nil {
		return err
	}
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok {
		if err := stream.SetDeadline(deadline); err != nil {
			return err
		}
	}
	token, _ := decodeHex(reply.Admit, 32) // verified during discovery
	input := append([]byte("decented-net-admit-v2"), token...)
	proof := sha256.Sum256(append(input, binding...))
	path := "Direct"
	if candidate.Kind == "lan" {
		path = "Lan"
	}
	if err := writeJSON(stream, map[string]any{
		"v": wireVersion, "session": reply.Session, "path": path,
		"admit": []string{hex.EncodeToString(proof[:])},
	}); err != nil {
		return err
	}
	var w welcome
	if err := readJSON(stream, &w); err != nil {
		return fmt.Errorf("read welcome: %w", err)
	}
	challenge, err := verifyWelcome(w, binding, reply, roomKey)
	if err != nil {
		return err
	}
	if err := identify(stream, binding, challenge, reply); err != nil {
		return err
	}
	var accepted struct {
		Version uint32 `json:"v"`
	}
	if err := readJSON(stream, &accepted); err != nil {
		return fmt.Errorf("read admission: %w", err)
	}
	if accepted.Version != wireVersion {
		return errors.New("unexpected Accepted version")
	}
	fmt.Println("authenticated Rust host and received a QUIC seat")
	return play(ctx, conn, stream)
}

func play(ctx context.Context, conn *quic.Conn, stream *quic.Stream) error {
	const name = "Go conformance"
	hello := []byte{0x01, gameVersion, byte(len(name))}
	if err := writeFrame(stream, append(hello, name...)); err != nil {
		return err
	}
	welcome, err := readFrame(stream, 1024)
	if err != nil {
		return err
	}
	if len(welcome) != 2 || welcome[0] != 0x02 || welcome[1] == 0 || welcome[1] > 8 {
		return errors.New("unexpected Starter game welcome")
	}
	player := welcome[1]
	// Verify the host incorporated our input by reading the position back
	// in a fresh state datagram. All bytes belong to Starter, not discovery.
	position := []byte{0x10, 0x01, 0x00, 0xd2, 0x04, 0xd7, 0xf6}
	for {
		if err := conn.SendDatagram(position); err != nil {
			return err
		}
		state, err := conn.ReceiveDatagram(ctx)
		if err != nil {
			return fmt.Errorf("receive game state: %w", err)
		}
		if len(state) < 4 || state[0] != 0x11 || len(state) != 4+5*int(state[3]) {
			continue
		}
		for i := 4; i < len(state); i += 5 {
			if state[i] == player && slices.Equal(state[i+1:i+5], position[3:]) {
				fmt.Println("Starter accepted a position and returned it in a state datagram")
				return nil
			}
		}
	}
}
