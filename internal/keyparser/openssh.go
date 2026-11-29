package keyparser

import (
	"bytes"
	"encoding/binary"

	"golang.org/x/crypto/ssh"
)

type openSSHEnvelope struct {
	Cipher     string
	KDF        string
	KDFOptions []byte
	KeyCount   uint32
	PublicKey  []byte
	PrivateKey []byte
	Rest       []byte `ssh:"rest"`
}

func readOpenSSHEnvelope(data []byte) (openSSHEnvelope, error) {
	var envelope openSSHEnvelope
	payload, ok := bytes.CutPrefix(data, []byte("openssh-key-v1\x00"))
	if !ok || ssh.Unmarshal(payload, &envelope) != nil {
		return envelope, errKeyEncoding
	}
	return envelope, nil
}

func openSSHPrivateFields(data []byte) (string, []byte, bool) {
	if len(data) < 8 {
		return "", nil, false
	}
	algorithm, fields, ok := takeSSHString(data[8:])
	return string(algorithm), fields, ok
}

func takeSSHString(data []byte) ([]byte, []byte, bool) {
	if len(data) < 4 {
		return nil, nil, false
	}
	length := binary.BigEndian.Uint32(data)
	data = data[4:]
	if uint64(length) > uint64(len(data)) {
		return nil, nil, false
	}
	return data[:length], data[length:], true
}

func (e openSSHEnvelope) checkRSA() error {
	if e.Cipher != "none" || e.KDF != "none" || e.KeyCount != 1 {
		// Locked keys never enter the private RSA decoder.
		return nil
	}
	algorithm, fields, ok := openSSHPrivateFields(e.PrivateKey)
	if !ok {
		return errKeyEncoding
	}
	if algorithm != ssh.KeyAlgoRSA {
		return nil
	}
	for range 6 { // n, e, d, iqmp, p, q
		value, rest, ok := takeSSHString(fields)
		if !ok {
			return errKeyEncoding
		}
		if err := checkRSAInteger(value); err != nil {
			return err
		}
		fields = rest
	}
	return nil
}

// consistentWith verifies the mandatory match against the outer public record.
func (e openSSHEnvelope) consistentWith(public ssh.PublicKey) bool {
	return len(e.Rest) == 0 && bytes.Equal(e.PublicKey, public.Marshal())
}

// comment reads optional metadata after the library has parsed the private key.
func (e openSSHEnvelope) comment() string {
	algorithm, fields, ok := openSSHPrivateFields(e.PrivateKey)
	if !ok {
		return ""
	}
	var count int
	switch algorithm {
	case ssh.KeyAlgoRSA:
		count = 6
	case ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
		count = 3
	case ssh.KeyAlgoED25519:
		count = 2
	default:
		return ""
	}
	for range count {
		_, remaining, ok := takeSSHString(fields)
		if !ok {
			return ""
		}
		fields = remaining
	}
	value, _, ok := takeSSHString(fields)
	if !ok {
		return ""
	}
	return string(value)
}
