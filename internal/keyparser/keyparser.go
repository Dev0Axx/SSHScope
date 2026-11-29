// Package keyparser extracts public metadata from a single SSH key or certificate.
package keyparser

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"strings"

	"golang.org/x/crypto/ssh"

	"sshscope/internal/classifier"
)

type Status string

const (
	Valid       Status = "valid"
	Locked      Status = "locked"
	Invalid     Status = "invalid"
	Unsupported Status = "unsupported"
)

// Metadata contains key metadata and a canonical OpenSSH public key record.
// Fingerprint always describes PublicKey, including for certificate inputs.
// Encrypted is nil when password protection is unknown or does not apply.
type Metadata struct {
	Type                   classifier.FileType  `json:"type"`
	KeyFormat              classifier.KeyFormat `json:"keyFormat,omitempty"`
	Status                 Status               `json:"status"`
	Algorithm              string               `json:"algorithm,omitempty"`
	Bits                   int                  `json:"bits,omitempty"`
	Fingerprint            string               `json:"fingerprint,omitempty"`
	CertificateFingerprint string               `json:"certificateFingerprint,omitempty"`
	Comment                string               `json:"comment,omitempty"`
	PublicKey              string               `json:"publicKey,omitempty"`
	Encrypted              *bool                `json:"encrypted,omitempty"`
}

// Parse accepts a single key or certificate. Valid describes successful parsing;
// certificate signatures, validity periods, and trust are outside its scope.
func Parse(content []byte) Metadata {
	kind := classifier.Classify("", content)
	result := Metadata{Type: kind.Type, KeyFormat: kind.KeyFormat, Status: Invalid}
	switch kind.Type {
	case classifier.PrivateKey:
		parsePrivate(content, &result)
	case classifier.PublicKey, classifier.Certificate:
		for line := range bytes.SplitSeq(content, []byte("\n")) {
			line = bytes.TrimSpace(line)
			if len(line) == 0 || line[0] == '#' {
				continue
			}
			key, comment, _, _, err := ssh.ParseAuthorizedKey(line)
			if err == nil {
				result.Status = Valid
				result.Comment = comment
				setPublicMetadata(&result, key)
			}
			break
		}
	case classifier.AuthorizedKeys:
		result.Status = Unsupported
	}
	return result
}

func parsePrivate(content []byte, result *Metadata) {
	switch result.KeyFormat {
	case classifier.EncryptedPKCS8:
		result.Encrypted = new(true)
		result.Status = Unsupported
		return
	case classifier.DSAPEM:
		result.Algorithm = "ssh-dss"
		result.Status = Unsupported
		return
	}

	content = bytes.TrimSpace(content)
	block, rest := pem.Decode(content)
	// pem.Decode can skip a malformed block and find a later one.
	if block == nil || len(bytes.TrimSpace(rest)) != 0 || bytes.Contains(content, []byte("\n-----BEGIN ")) {
		return
	}

	var envelope openSSHEnvelope
	var err error
	// The SSH library stops before decoding private parameters for these
	// legacy encrypted blocks. Keep that behavior and never decrypt them.
	if !strings.Contains(block.Headers["Proc-Type"], "ENCRYPTED") {
		switch result.KeyFormat {
		case classifier.PKCS1, classifier.PKCS8:
			err = checkDERPrivateKey(result.KeyFormat, block.Bytes)
		case classifier.OpenSSH:
			envelope, err = readOpenSSHEnvelope(block.Bytes)
			if err == nil {
				err = envelope.checkRSA()
			}
		}
		if err != nil {
			if errors.Is(err, errRSAParameters) {
				result.Status = Unsupported
				result.Algorithm = ssh.KeyAlgoRSA
			}
			return
		}
	}
	raw, err := ssh.ParseRawPrivateKey(content)
	var missing *ssh.PassphraseMissingError
	switch {
	case errors.As(err, &missing):
		result.Status = Locked
		result.Encrypted = new(true)
		setPublicMetadata(result, missing.PublicKey)
		if missing.PublicKey == nil && result.KeyFormat == classifier.PKCS1 {
			result.Algorithm = ssh.KeyAlgoRSA
		}
		return
	case err != nil:
		if unsupportedPrivateError(err) {
			result.Status = Unsupported
		}
		return
	}

	private, ok := raw.(interface{ Public() crypto.PublicKey })
	if !ok {
		result.Status = Unsupported
		return
	}
	if ed, ok := raw.(*ed25519.PrivateKey); ok {
		// The OpenSSH decoder checks the length but accepts the stored public
		// half. Verify that it matches the key derived from the seed.
		if !ed.Equal(ed25519.NewKeyFromSeed(ed.Seed())) {
			return
		}
	}

	key, err := ssh.NewPublicKey(private.Public())
	if err != nil {
		result.Status = Unsupported
		return
	}

	if result.KeyFormat == classifier.OpenSSH {
		if !envelope.consistentWith(key) {
			return
		}
		result.Comment = envelope.comment()
	}
	result.Status = Valid
	result.Encrypted = new(false)
	setPublicMetadata(result, key)
}

func unsupportedPrivateError(err error) bool {
	// The pinned SSH and X.509 parsers expose these cases as untyped errors.
	message := err.Error()
	return message == "ssh: unhandled key type" ||
		message == "ssh: multi-key files are not supported" ||
		message == "x509: unknown elliptic curve" ||
		strings.HasPrefix(message, "ssh: unhandled elliptic curve: ") ||
		strings.HasPrefix(message, "x509: PKCS#8 wrapping contained private key with unknown algorithm: ")
}

func setPublicMetadata(result *Metadata, key ssh.PublicKey) {
	if key == nil {
		return
	}
	if cert, ok := key.(*ssh.Certificate); ok {
		result.CertificateFingerprint = ssh.FingerprintSHA256(cert)
		key = cert.Key
	}
	result.Algorithm = key.Type()
	result.Fingerprint = ssh.FingerprintSHA256(key)
	result.PublicKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))

	if key, ok := key.(ssh.CryptoPublicKey); ok {
		switch public := key.CryptoPublicKey().(type) {
		case *rsa.PublicKey:
			result.Bits = public.N.BitLen()
		case *ecdsa.PublicKey:
			result.Bits = public.Curve.Params().BitSize
		case ed25519.PublicKey:
			result.Bits = ed25519.PublicKeySize * 8
		}
	}
}
