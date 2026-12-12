package native

import (
	"bytes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	randv2 "math/rand/v2"
	"strconv"
	"strings"
	"sync"
	"time"
)

const vlessPlusName = "mlkem768x25519plus"

type vlessRelayKey struct {
	public     []byte
	private    any
	relayBytes int
}

type vlessPlusOptions struct {
	mode        string
	keys        []vlessRelayKey
	relayBytes  int
	padding     []vlessPaddingStep
	resume      bool
	minLifetime int
	maxLifetime int

	mu           sync.Mutex
	clientTicket vlessClientTicket
	tickets      map[[16]byte]*vlessServerTicket
	lastSweep    time.Time
}

func compileVLESSPlus(value, protocol string, carrier Transport, server bool) (*vlessPlusOptions, error) {
	if value == "" || value == "none" {
		if carrier.Type == "xdrive" {
			return nil, errors.New("XDRIVE requires VLESS Encryption")
		}
		return nil, nil
	}
	if protocol != "vless" {
		return nil, errors.New("encryption and decryption options require VLESS")
	}
	return parseVLESSPlus(value, server)
}

func parseVLESSPlus(value string, server bool) (*vlessPlusOptions, error) {
	fields := strings.Split(value, ".")
	if len(fields) < 4 || fields[0] != vlessPlusName {
		return nil, errors.New("invalid VLESS Encryption configuration")
	}
	o := &vlessPlusOptions{mode: fields[1]}
	switch o.mode {
	case "native", "xorpub", "random":
	default:
		return nil, errors.New("invalid VLESS Encryption mode")
	}
	if server {
		low, high, ranged := strings.Cut(strings.TrimSuffix(fields[2], "s"), "-")
		minimum, err := strconv.ParseUint(low, 10, 16)
		if err != nil {
			return nil, errors.New("invalid VLESS decryption ticket lifetime")
		}
		maximum := minimum
		if ranged {
			maximum, err = strconv.ParseUint(high, 10, 16)
			if err != nil || maximum < minimum {
				return nil, errors.New("invalid VLESS decryption ticket lifetime range")
			}
		} else {
			minimum /= 2
		}
		o.minLifetime, o.maxLifetime = int(minimum), int(maximum)
	} else {
		if fields[2] != "1rtt" && fields[2] != "0rtt" {
			return nil, errors.New("VLESS encryption requires 1rtt or 0rtt")
		}
		o.resume = fields[2] == "0rtt"
	}
	fields = fields[3:]
	var padding []string
	for len(fields) != 0 && len(fields[0]) < 20 {
		padding, fields = append(padding, fields[0]), fields[1:]
	}
	if len(fields) == 0 || len(fields) > 32 {
		return nil, errors.New("VLESS Encryption requires 1–32 relay keys")
	}
	var err error
	if o.padding, err = parseVLESSPadding(padding); err != nil {
		return nil, err
	}
	for _, encoded := range fields {
		raw, err := base64.RawURLEncoding.DecodeString(encoded)
		if err != nil {
			return nil, errors.New("invalid VLESS Encryption key encoding")
		}
		key, err := parseVLESSRelayKey(raw, server)
		if err != nil {
			return nil, err
		}
		o.keys = append(o.keys, key)
		o.relayBytes += key.relayBytes + 32
	}
	o.relayBytes -= 32
	return o, nil
}

func parseVLESSRelayKey(raw []byte, server bool) (key vlessRelayKey, err error) {
	key = vlessRelayKey{public: raw, relayBytes: mlkem.CiphertextSize768}
	switch {
	case len(raw) == 32:
		key.relayBytes = 32
		if server {
			private, err := ecdh.X25519().NewPrivateKey(raw)
			if err != nil {
				return key, err
			}
			key.public, key.private = private.PublicKey().Bytes(), private
		}
	case server && len(raw) == mlkem.SeedSize:
		private, err := mlkem.NewDecapsulationKey768(raw)
		if err != nil {
			return key, err
		}
		key.public, key.private = private.EncapsulationKey().Bytes(), private
	case !server && len(raw) == mlkem.EncapsulationKeySize768:
		_, err = mlkem.NewEncapsulationKey768(raw)
	default:
		err = errors.New("invalid VLESS Encryption key length")
	}
	return key, err
}

func (o *vlessPlusOptions) startClient() (wire, secret []byte, err error) {
	wire = make([]byte, 16+o.relayBytes)
	iv, left := wire[:16], wire[16:]
	rand.Read(iv)
	var chain cipher.Stream
	for i, key := range o.keys {
		part := left[:key.relayBytes]
		clear(secret)
		if key.relayBytes == 32 {
			ephemeral, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				return nil, nil, err
			}
			copy(part, ephemeral.PublicKey().Bytes())
			secret, err = wgDH(ephemeral, key.public)
			if err != nil {
				return nil, nil, err
			}
		} else {
			public, err := mlkem.NewEncapsulationKey768(key.public)
			if err != nil {
				return nil, nil, err
			}
			var ciphertext []byte
			secret, ciphertext = public.Encapsulate()
			copy(part, ciphertext)
		}
		if o.mode != "native" {
			vlessPlusCTR(key.public, iv).XORKeyStream(part, part)
		}
		if chain != nil {
			chain.XORKeyStream(part[:32], part[:32])
		}
		if i < len(o.keys)-1 {
			next := blake3Sum(o.keys[i+1].public)
			chain = vlessPlusCTR(secret, iv)
			left = left[key.relayBytes:]
			chain.XORKeyStream(left[:32], next[:])
			left = left[32:]
		}
	}
	return wire, secret, nil
}

func (o *vlessPlusOptions) acceptClient(r io.Reader) (iv, secret []byte, err error) {
	wire := make([]byte, 16+o.relayBytes)
	if _, err = io.ReadFull(r, wire); err != nil {
		return nil, nil, err
	}
	iv, left := wire[:16], wire[16:]
	var chain cipher.Stream
	for i, key := range o.keys {
		part := left[:key.relayBytes]
		if chain != nil {
			chain.XORKeyStream(part[:32], part[:32])
		}
		if o.mode != "native" {
			vlessPlusCTR(key.public, iv).XORKeyStream(part, part)
		}
		clear(secret)
		switch private := key.private.(type) {
		case *ecdh.PrivateKey:
			if part[31] > 127 {
				return nil, nil, errors.New("invalid VLESS X25519 public key")
			}
			secret, err = wgDH(private, part)
		case *mlkem.DecapsulationKey768:
			secret, err = private.Decapsulate(part)
		}
		if err != nil {
			return nil, nil, err
		}
		if i < len(o.keys)-1 {
			next := blake3Sum(o.keys[i+1].public)
			chain = vlessPlusCTR(secret, iv)
			left = left[key.relayBytes:]
			chain.XORKeyStream(left[:32], left[:32])
			if !bytes.Equal(left[:32], next[:]) {
				clear(secret)
				return nil, nil, errors.New("invalid VLESS relay key chain")
			}
			left = left[32:]
		}
	}
	return iv, secret, nil
}

type vlessPaddingStep struct{ probability, min, max int }

func parseVLESSPadding(fields []string) ([]vlessPaddingStep, error) {
	if len(fields) == 0 {
		return []vlessPaddingStep{{100, 64, 319}}, nil
	}
	steps := make([]vlessPaddingStep, 0, len(fields))
	var totalBytes, totalGap int
	for i, field := range fields {
		values := strings.Split(field, "-")
		if len(values) != 3 {
			return nil, errors.New("VLESS padding must use probability-min-max")
		}
		var parts [3]int
		for j, value := range values {
			n, err := strconv.ParseUint(value, 10, 17)
			if err != nil {
				return nil, errors.New("invalid VLESS padding probability or range")
			}
			parts[j] = int(n)
		}
		step := vlessPaddingStep{parts[0], parts[1], parts[2]}
		if step.probability > 100 || step.min > step.max || i == 0 && (step.probability != 100 || step.min < 35) {
			return nil, errors.New("invalid VLESS padding probability or range")
		}
		if i%2 == 0 {
			totalBytes += step.max
		} else {
			totalGap += step.max
		}
		if totalBytes > 65553 || totalGap > int(handshakeTimeout/time.Millisecond) {
			return nil, errors.New("VLESS padding exceeds the handshake size or time limit")
		}
		steps = append(steps, step)
	}
	return steps, nil
}

func (o *vlessPlusOptions) writeHandshake(raw io.Writer, prefix []byte, c *vlessPlusCipher) error {
	sum := 0
	sequence := make([]int, len(o.padding))
	for i, step := range o.padding {
		if step.probability > randv2.IntN(100) {
			sequence[i] = step.min + randv2.IntN(step.max-step.min+1)
		}
		if i%2 == 0 {
			sum += sequence[i]
		}
	}
	first := len(prefix) + sequence[0]
	wire := c.Seal(prefix, c.nextNonce(), []byte{byte((sum - 18) >> 8), byte(sum - 18)}, nil)
	wire = c.Seal(wire, c.nextNonce(), make([]byte, sum-34), nil)
	if err := writeAll(raw, wire[:first]); err != nil {
		return err
	}
	wire = wire[first:]
	for i, n := range sequence[1:] {
		if i%2 == 0 {
			time.Sleep(time.Duration(n) * time.Millisecond)
		} else if err := writeAll(raw, wire[:n]); err != nil {
			return err
		} else {
			wire = wire[n:]
		}
	}
	return nil
}
