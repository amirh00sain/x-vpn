package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestTunSafeFramingRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	fw := NewFrameWriter(&buf)
	fr := NewFrameReader(&buf)

	pkt := make([]byte, 32)
	pkt[0] = 4 // WG data type
	pkt[16] = 0xAB
	pkt[31] = 0xCD

	if err := fw.WritePacket(pkt); err != nil {
		t.Fatalf("WritePacket: %v", err)
	}
	out := make([]byte, 64)
	n, err := fr.ReadPacket(out)
	if err != nil {
		t.Fatalf("ReadPacket: %v", err)
	}
	if !bytes.Equal(out[:n], pkt) {
		t.Fatalf("roundtrip mismatch")
	}
}

func TestBuildSingBoxWireGuardConfig(t *testing.T) {
	srv := cachedServer{Name: "NL-FREE#1", Country: "NL", EntryIP: "198.51.100.5", PublicKey: "pubKey=="}
	raw, err := buildSingBoxWireGuardConfig(srv, "privKey==", "127.0.0.1", 41234, 10820, 1320)
	if err != nil {
		t.Fatalf("build config: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if !strings.Contains(string(raw), `"type": "wireguard"`) || !strings.Contains(string(raw), "41234") {
		t.Fatalf("unexpected sing-box config: %s", string(raw))
	}
}
func TestBuildSingBoxWarpWGConfig(t *testing.T) {
	srv := cachedServer{Name: "NL#958", Country: "NL", EntryIP: "23.109.47.201", PublicKey: "pubKey=="}
	raw14, err := buildSingBoxWarpWGConfig(srv, "privKey==", 10850, 10820, 1180, "v14")
	if err != nil {
		t.Fatalf("v14 config: %v", err)
	}
	if !strings.Contains(string(raw14), `"detour": "warp-socks"`) || !strings.Contains(string(raw14), `"type": "tcp"`) {
		t.Fatalf("unexpected v14 warp-wg config: %s", string(raw14))
	}
	raw11, err := buildSingBoxWarpWGConfig(srv, "privKey==", 10862, 10820, 1180, "v11")
	if err != nil {
		t.Fatalf("v11 config: %v", err)
	}
	if !strings.Contains(string(raw11), `"address": "tcp://1.1.1.1"`) || !strings.Contains(string(raw11), `10862`) {
		t.Fatalf("unexpected v11 warp-wg config: %s", string(raw11))
	}
}