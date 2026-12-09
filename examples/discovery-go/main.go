// A direct-join conformance client for Fray Starter. It uses the public
// discovery and QUIC contracts with no Rust library or executable.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"slices"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/coder/websocket"
	"github.com/ekzyis/nip44"
)

const (
	appTag      = "fray-starter"
	gameID      = "dev.forgesworn.fray.starter"
	wireVersion = 7
	gameVersion = 1
	listingKind = 24787
	offerKind   = 20910
	answerKind  = 20911
)

type event struct {
	ID        string     `json:"id"`
	Pubkey    string     `json:"pubkey"`
	CreatedAt int64      `json:"created_at"`
	Kind      int        `json:"kind"`
	Tags      [][]string `json:"tags"`
	Content   string     `json:"content"`
	Sig       string     `json:"sig"`
}

func (e event) digest() ([32]byte, error) {
	var canonical bytes.Buffer
	encoder := json.NewEncoder(&canonical)
	encoder.SetEscapeHTML(false)
	err := encoder.Encode([]any{0, e.Pubkey, e.CreatedAt, e.Kind, e.Tags, e.Content})
	return sha256.Sum256(bytes.TrimSuffix(canonical.Bytes(), []byte{'\n'})), err
}

func publicKey(key *btcec.PrivateKey) string {
	return hex.EncodeToString(schnorr.SerializePubKey(key.PubKey()))
}

func decodeHex(text string, length int) ([]byte, bool) {
	decoded, err := hex.DecodeString(text)
	return decoded, err == nil && len(decoded) == length && hex.EncodeToString(decoded) == text
}

func checkSignature(pubkey, signature string, digest [32]byte) bool {
	pub, ok := decodeHex(pubkey, 32)
	if !ok {
		return false
	}
	pubKey, err := schnorr.ParsePubKey(pub)
	if err != nil {
		return false
	}
	sig, ok := decodeHex(signature, 64)
	if !ok {
		return false
	}
	parsed, err := schnorr.ParseSignature(sig)
	return err == nil && parsed.Verify(digest[:], pubKey)
}

func (e event) verified() bool {
	digest, err := e.digest()
	return err == nil && e.ID == hex.EncodeToString(digest[:]) && checkSignature(e.Pubkey, e.Sig, digest)
}

func (e *event) sign(key *btcec.PrivateKey) error {
	e.Pubkey = publicKey(key)
	digest, err := e.digest()
	if err != nil {
		return err
	}
	signature, err := schnorr.Sign(key, digest[:])
	if err != nil {
		return err
	}
	e.ID = hex.EncodeToString(digest[:])
	e.Sig = hex.EncodeToString(signature.Serialize())
	return nil
}

func decrypt(conversation []byte, content string) (string, error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(content)
	if err != nil || len(raw) < 99 || raw[0] != 2 {
		return "", errors.New("invalid NIP-44 v2 content")
	}
	return nip44.Decrypt(conversation, content)
}

func conversationKey(secret []byte, recipient string) ([]byte, error) {
	xonly, ok := decodeHex(recipient, 32)
	if !ok {
		return nil, errors.New("invalid Nostr recipient key")
	}
	public, err := schnorr.ParsePubKey(xonly)
	if err != nil {
		return nil, err
	}
	return nip44.GenerateConversationKey(secret, public.SerializeCompressed())
}

func writeMessage(ctx context.Context, conn *websocket.Conn, msg ...any) error {
	data, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	return conn.Write(ctx, websocket.MessageText, data)
}

func readEvent(ctx context.Context, conn *websocket.Conn, subscription string, matches func(event) bool) (event, error) {
	for {
		messageType, data, err := conn.Read(ctx)
		if err != nil {
			return event{}, err
		}
		var message []json.RawMessage
		if messageType != websocket.MessageText || json.Unmarshal(data, &message) != nil || len(message) < 2 {
			continue
		}
		var command, id string
		if json.Unmarshal(message[0], &command) != nil || json.Unmarshal(message[1], &id) != nil {
			continue
		}
		if command == "CLOSED" && id == subscription {
			return event{}, errors.New("relay closed the subscription")
		}
		var e event
		if command == "EVENT" && id == subscription && len(message) == 3 &&
			json.Unmarshal(message[2], &e) == nil && e.verified() && matches(e) {
			return e, nil
		}
	}
}

type candidate struct {
	Kind string `json:"kind"`
	Addr string `json:"addr"`
}

type answer struct {
	Version    uint32      `json:"v"`
	Session    string      `json:"session"`
	Candidates []candidate `json:"candidates"`
	SentAt     int64       `json:"sent_at"`
	HostKey    string      `json:"host_pubkey"`
	Accepted   bool        `json:"accepted"`
	Admit      string      `json:"admit"`
}

func discover(ctx context.Context, relay, roomKey string) (answer, error) {
	conn, _, err := websocket.Dial(ctx, relay, nil)
	if err != nil {
		return answer{}, fmt.Errorf("relay handshake: %w", err)
	}
	defer conn.CloseNow()
	conn.SetReadLimit(8192)

	topic := fmt.Sprintf("fray-v1:%x:%d:%d:%x", gameID, gameVersion, wireVersion, appTag)
	if err := writeMessage(ctx, conn, "REQ", "listing", map[string]any{
		"kinds": []int{listingKind},
		"#t":    []string{topic},
		"#p":    []string{roomKey},
	}); err != nil {
		return answer{}, err
	}
	listing, err := readEvent(ctx, conn, "listing", func(e event) bool {
		now := time.Now().Unix()
		return e.Kind == listingKind && e.CreatedAt >= now-8 && e.CreatedAt <= now+5 &&
			len(e.Content) == 1 && e.Content[0] >= '1' && e.Content[0] <= '8' &&
			len(e.Tags) == 2 && slices.Equal(e.Tags[0], []string{"t", topic}) &&
			slices.Equal(e.Tags[1], []string{"p", roomKey})
	})
	if err != nil {
		return answer{}, fmt.Errorf("wait for a compatible signed listing: %w", err)
	}
	if err := writeMessage(ctx, conn, "CLOSE", "listing"); err != nil {
		return answer{}, err
	}
	fmt.Println("verified signed room listing")

	joinKey, err := btcec.NewPrivateKey()
	if err != nil {
		return answer{}, err
	}
	joinPub := publicKey(joinKey)
	if err := writeMessage(ctx, conn, "REQ", "answer", map[string]any{
		"kinds": []int{answerKind},
		"#p":    []string{joinPub},
	}); err != nil {
		return answer{}, err
	}
	sessionBytes := make([]byte, 16)
	if _, err := rand.Read(sessionBytes); err != nil {
		return answer{}, err
	}
	session := hex.EncodeToString(sessionBytes)
	now := time.Now().Unix()
	body, err := json.Marshal(map[string]any{
		"v": wireVersion, "session": session, "pubkey": joinPub, "sent_at": now,
		"candidates": []candidate{},
	})
	if err != nil {
		return answer{}, err
	}
	conversation, err := conversationKey(joinKey.Serialize(), roomKey)
	if err != nil {
		return answer{}, err
	}
	content, err := nip44.Encrypt(conversation, string(body), &nip44.EncryptOptions{})
	if err != nil {
		return answer{}, err
	}
	offer := event{
		Kind: offerKind, CreatedAt: now, Tags: [][]string{{"t", "fray-public-v1:" + roomKey}}, Content: content,
	}
	if err := offer.sign(joinKey); err != nil {
		return answer{}, err
	}
	if err := writeMessage(ctx, conn, "EVENT", offer); err != nil {
		return answer{}, err
	}
	var reply answer
	_, err = readEvent(ctx, conn, "answer", func(e event) bool {
		if e.Kind != answerKind || e.Pubkey != roomKey ||
			len(e.Tags) != 1 || !slices.Equal(e.Tags[0], []string{"p", joinPub}) {
			return false
		}
		plain, err := decrypt(conversation, e.Content)
		if err != nil {
			return false
		}
		var decoded answer
		if json.Unmarshal([]byte(plain), &decoded) != nil {
			return false
		}
		clock := time.Now().Unix()
		if decoded.Session != session || decoded.HostKey != listing.Pubkey ||
			decoded.SentAt < clock-120 || decoded.SentAt > clock+120 {
			return false
		}
		reply = decoded
		return true
	})
	if err != nil {
		return answer{}, fmt.Errorf("wait for the encrypted join answer: %w", err)
	}
	if !reply.Accepted || reply.Version != wireVersion {
		return answer{}, errors.New("the host refused the join or uses a different wire version")
	}
	if _, ok := decodeHex(reply.Admit, 32); !ok {
		return answer{}, errors.New("the host returned an invalid admission token")
	}
	fmt.Println("verified the room-bound encrypted join answer")
	return reply, nil
}

func run() error {
	relay := flag.String("relay", "", "Node relay WebSocket URL")
	room := flag.String("room-key", "", "public room offer key printed by Starter")
	timeout := flag.Duration("timeout", 30*time.Second, "deadline for discovery, join and gameplay")
	flag.Parse()
	u, err := url.Parse(*relay)
	if err != nil || u.Scheme != "wss" || u.Host == "" || u.User != nil || *timeout <= 0 {
		return errors.New("give a wss relay URL and a positive timeout")
	}
	if _, ok := decodeHex(*room, 32); !ok {
		return errors.New("give the 64-character lowercase room offer key")
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	reply, err := discover(ctx, u.String(), *room)
	if err != nil {
		return err
	}
	return join(ctx, reply, *room)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "discovery conformance:", err)
		os.Exit(1)
	}
}
