package native

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"testing"
)

func xdriveTestKeys(t *testing.T, mode string) (decryption, encryption string) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	base := "mlkem768x25519plus." + mode
	return base + ".0s." + base64.RawURLEncoding.EncodeToString(key.Bytes()),
		base + ".1rtt." + base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
}

func TestXDriveLocal(t *testing.T) {
	for _, mode := range []string{"native", "xorpub", "random"} {
		t.Run(mode, func(t *testing.T) {
			decryption, encryption := xdriveTestKeys(t, mode)
			in := testInbound(t, "vless")
			in.Decryption = decryption
			in.Transport = Transport{Type: "xdrive", XDrive: &XDriveOptions{RemoteFolder: t.TempDir(), SegmentBytes: 4096, PollIntervalMS: 5}}
			server := newTestRuntime(t, Config{Inbounds: []Inbound{in}})
			if server.Address(in.Tag) != "xdrive" {
				t.Fatal("XDRIVE must listen on shared storage")
			}
			out := Outbound{Type: "vless", Tag: "proxy", UUID: testUUID, Encryption: encryption, Transport: in.Transport}
			client := newTestRuntime(t, Config{Outbounds: []Outbound{out}})
			assertTCP(t, client)
			assertUDPSizes(t, client, []int{1, 511, 4096})
		})
	}
}

// A mixed relay chain exercises encrypted key links as well as the final KEM.
func xdriveTestResumeKeys(t *testing.T) (string, string) {
	t.Helper()
	dh, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	kem, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	pad := "100-80-80.100-2-2.100-20-20"
	encode := base64.RawURLEncoding.EncodeToString
	return fmt.Sprintf("%s.random.300-300s.%s.%s.%s", vlessPlusName, pad, encode(dh.Bytes()), encode(kem.Bytes())),
		fmt.Sprintf("%s.random.0rtt.%s.%s.%s", vlessPlusName, pad, encode(dh.PublicKey().Bytes()), encode(kem.EncapsulationKey().Bytes()))
}

func TestXDriveVLESSResumption(t *testing.T) {
	decryption, encryption := xdriveTestResumeKeys(t)
	in := testInbound(t, "vless")
	in.Decryption = decryption
	in.Transport = Transport{Type: "xdrive", XDrive: &XDriveOptions{RemoteFolder: t.TempDir(), PollIntervalMS: 5}}
	server := newTestRuntime(t, Config{Inbounds: []Inbound{in}})
	out := Outbound{Type: "vless", Tag: "proxy", UUID: testUUID, Encryption: encryption, Transport: in.Transport}
	client := newTestRuntime(t, Config{Outbounds: []Outbound{out}})
	assertTCP(t, client)
	assertUDPSizes(t, client, []int{1, 511})
	opts := server.config.Inbounds[0].vlessEncryption
	opts.mu.Lock()
	defer opts.mu.Unlock()
	for id, ticket := range opts.tickets {
		if len(ticket.used) > 0 {
			for proof := range ticket.used {
				opts.mu.Unlock()
				_, err := opts.consumeTicket(id, proof)
				opts.mu.Lock()
				if err == nil {
					t.Fatal("a replay of the 0-RTT secret was accepted")
				}
			}
			return
		}
	}
	t.Fatal("no VLESS XDRIVE transport used 0-RTT")
}

func TestXDriveXrayLocalReference(t *testing.T) {
	for _, mode := range []string{"native", "xorpub", "random", "mlkem", "0rtt-chain-padding"} {
		t.Run(mode, func(t *testing.T) {
			var decryption, encryption string
			if mode == "0rtt-chain-padding" {
				decryption, encryption = xdriveTestResumeKeys(t)
			} else if mode == "mlkem" {
				k, err := mlkem.GenerateKey768()
				if err != nil {
					t.Fatal(err)
				}
				decryption = "mlkem768x25519plus.native.0s." + base64.RawURLEncoding.EncodeToString(k.Bytes())
				encryption = "mlkem768x25519plus.native.1rtt." + base64.RawURLEncoding.EncodeToString(k.EncapsulationKey().Bytes())
			} else {
				decryption, encryption = xdriveTestKeys(t, mode)
			}
			for _, direction := range []string{"client", "server"} {
				t.Run(direction, func(t *testing.T) {
					testXDriveXrayLocal(t, direction, decryption, encryption)
				})
			}
		})
	}
}

func testXDriveXrayLocal(t *testing.T, direction, decryption, encryption string) {
	t.Helper()
	in := testInbound(t, "vless")
	in.Decryption = decryption
	options := &XDriveOptions{Service: "local", RemoteFolder: t.TempDir(), SegmentBytes: 16384, PollIntervalMS: 5}
	in.Transport = Transport{Type: "xdrive", XDrive: options}
	stream := map[string]any{"network": "xdrive", "xdriveSettings": map[string]any{
		"service": options.Service, "remoteFolder": options.RemoteFolder,
		"segmentBytes": options.SegmentBytes, "pollIntervalMs": options.PollIntervalMS, "maxPollIntervalMs": 100,
	}}
	port := unusedPort(t)
	socks := map[string]any{"protocol": "socks", "listen": "127.0.0.1", "port": port, "settings": map[string]any{"udp": true}}
	var out Outbound
	if direction == "client" {
		v := map[string]any{"protocol": "vless", "listen": "127.0.0.1", "port": unusedPort(t), "settings": map[string]any{"clients": []any{map[string]any{"id": testUUID}}, "decryption": decryption}, "streamSettings": stream}
		freedom := map[string]any{"protocol": "freedom", "settings": map[string]any{"finalRules": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.1/32"}}}}}
		xrayMuxReference(t, map[string]any{"inbounds": []any{v, socks}, "outbounds": []any{freedom}}, port)
		out = Outbound{Type: "vless", Tag: "proxy", UUID: testUUID, Encryption: encryption, Transport: in.Transport}
	} else {
		newTestRuntime(t, Config{Inbounds: []Inbound{in}})
		v := map[string]any{"protocol": "vless", "settings": map[string]any{"vnext": []any{map[string]any{"address": "127.0.0.1", "port": 1, "users": []any{map[string]any{"id": testUUID, "encryption": encryption}}}}}, "streamSettings": stream, "mux": map[string]any{"enabled": true, "concurrency": 4, "xudpConcurrency": 4}}
		xrayMuxReference(t, map[string]any{"inbounds": []any{socks}, "outbounds": []any{v}}, port)
		out = Outbound{Type: "socks", Tag: "proxy", Server: "127.0.0.1", ServerPort: port}
	}
	client := newTestRuntime(t, Config{Outbounds: []Outbound{out}})
	assertTCP(t, client)
	assertUDPSizes(t, client, []int{1, 511})
}
