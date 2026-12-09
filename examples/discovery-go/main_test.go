package main

import (
	"encoding/json"
	"os"
	"testing"
)

func TestPublicDiscoveryVectors(t *testing.T) {
	raw, err := os.ReadFile("../../crates/decented-net/tests/fixtures/public-discovery-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		JoinerSecret                    string `json:"joiner_secret"`
		RoomSecret                      string `json:"room_secret"`
		Session                         string
		Token                           string
		Listing, Offer, Answer, Refusal event
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	for _, e := range []event{vector.Listing, vector.Offer, vector.Answer, vector.Refusal} {
		if !e.verified() {
			t.Fatalf("failed to verify event kind %d", e.Kind)
		}
		e.Content += "x"
		if e.verified() {
			t.Fatalf("accepted altered event kind %d", e.Kind)
		}
	}
	room, _ := decodeHex(vector.RoomSecret, 32)
	conversation, err := conversationKey(room, vector.Offer.Pubkey)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := decrypt(conversation, vector.Offer.Content)
	if err != nil {
		t.Fatal(err)
	}
	var offer struct {
		Session string
		Pubkey  string
	}
	if err := json.Unmarshal([]byte(plain), &offer); err != nil ||
		offer.Session != vector.Session || offer.Pubkey != vector.Offer.Pubkey {
		t.Fatal("offer did not bind the expected session and joiner")
	}
	joiner, _ := decodeHex(vector.JoinerSecret, 32)
	conversation, err = conversationKey(joiner, vector.Answer.Pubkey)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		event    event
		accepted bool
		token    string
	}{{vector.Answer, true, vector.Token}, {vector.Refusal, false, ""}} {
		plain, err := decrypt(conversation, tc.event.Content)
		if err != nil {
			t.Fatal(err)
		}
		var a answer
		if err := json.Unmarshal([]byte(plain), &a); err != nil || a.Session != vector.Session ||
			a.HostKey != vector.Listing.Pubkey || a.Accepted != tc.accepted || a.Admit != tc.token {
			t.Fatal("answer did not bind the expected room, session and admission")
		}
	}
}
