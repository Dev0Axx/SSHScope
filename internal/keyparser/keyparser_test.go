package keyparser

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"sshscope/internal/classifier"
)

func TestParseKeyPairs(t *testing.T) {
	ed := newEd25519(t)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sec1, err := x509.MarshalECPrivateKey(ec)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name      string
		key       crypto.Signer
		block     *pem.Block
		format    classifier.KeyFormat
		algorithm string
		bits      int
		comment   string
	}{
		{"Ed25519 OpenSSH", ed, openSSHBlock(t, ed, "private comment"), classifier.OpenSSH, ssh.KeyAlgoED25519, 256, "private comment"},
		{"RSA OpenSSH", rsaKey, openSSHBlock(t, rsaKey, "RSA comment"), classifier.OpenSSH, ssh.KeyAlgoRSA, 2048, "RSA comment"},
		{"ECDSA OpenSSH", ec, openSSHBlock(t, ec, "EC comment"), classifier.OpenSSH, ssh.KeyAlgoECDSA384, 384, "EC comment"},
		{"Ed25519 PKCS8", ed, pkcs8Block(t, ed), classifier.PKCS8, ssh.KeyAlgoED25519, 256, ""},
		{"RSA PKCS1", rsaKey, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}, classifier.PKCS1, ssh.KeyAlgoRSA, 2048, ""},
		{"ECDSA SEC1", ec, &pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1}, classifier.SEC1, ssh.KeyAlgoECDSA384, 384, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key := newSSHPublicKey(t, tt.key.Public())
			publicRecord := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
			rawPrivate := pem.EncodeToMemory(tt.block)
			public := Parse([]byte("# test\r\n\u00a0" + publicRecord + " public comment\r\n"))
			private := Parse(rawPrivate)

			for _, result := range []Metadata{public, private} {
				if result.Status != Valid || result.Algorithm != tt.algorithm || result.Bits != tt.bits ||
					result.Fingerprint != ssh.FingerprintSHA256(key) || result.PublicKey != publicRecord {
					t.Errorf("unexpected public metadata: %+v", result)
				}
			}
			if public.Type != classifier.PublicKey || public.KeyFormat != classifier.OpenSSH ||
				public.Comment != "public comment" || public.Encrypted != nil {
				t.Errorf("unexpected public key metadata: %+v", public)
			}
			if private.Type != classifier.PrivateKey || private.KeyFormat != tt.format ||
				private.Comment != tt.comment || private.Encrypted == nil || *private.Encrypted {
				t.Errorf("unexpected private key metadata: %+v", private)
			}
			assertPublicJSON(t, private, tt.block.Bytes)
		})
	}
}

func TestParseLockedKeys(t *testing.T) {
	ed := newEd25519(t)
	key := newSSHPublicKey(t, ed.Public())
	block, err := ssh.MarshalPrivateKeyWithPassphrase(ed, "encrypted comment", []byte("test passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	legacy := &pem.Block{
		Type: "RSA PRIVATE KEY",
		Headers: map[string]string{
			"Proc-Type": "4,ENCRYPTED",
			"DEK-Info":  "AES-256-CBC,00000000000000000000000000000000",
		},
		Bytes: make([]byte, 16),
	}

	tests := []struct {
		name        string
		block       *pem.Block
		format      classifier.KeyFormat
		algorithm   string
		bits        int
		fingerprint string
		publicKey   string
	}{
		{"OpenSSH with embedded public key", block, classifier.OpenSSH, ssh.KeyAlgoED25519, 256, ssh.FingerprintSHA256(key), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))},
		{"legacy PEM without public key", legacy, classifier.PKCS1, ssh.KeyAlgoRSA, 0, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Parse(pem.EncodeToMemory(tt.block))
			if got.Status != Locked || got.Type != classifier.PrivateKey || got.KeyFormat != tt.format ||
				got.Encrypted == nil || !*got.Encrypted || got.Algorithm != tt.algorithm ||
				got.Bits != tt.bits || got.Fingerprint != tt.fingerprint || got.PublicKey != tt.publicKey || got.Comment != "" {
				t.Errorf("unexpected locked key metadata: %+v", got)
			}
			assertPublicJSON(t, got, tt.block.Bytes)
		})
	}
}

func TestParseCertificate(t *testing.T) {
	key := newSSHPublicKey(t, newEd25519(t).Public())
	signer, err := ssh.NewSignerFromKey(newEd25519(t))
	if err != nil {
		t.Fatal(err)
	}
	cert := &ssh.Certificate{
		Key:             key,
		CertType:        ssh.UserCert,
		ValidPrincipals: []string{"test-user"},
		ValidBefore:     1, // An expired certificate is still structurally parseable.
	}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert))) + " certificate comment"
	got := Parse([]byte(line))
	if got.Status != Valid || got.Type != classifier.Certificate || got.KeyFormat != classifier.OpenSSH ||
		got.Algorithm != ssh.KeyAlgoED25519 || got.Bits != 256 || got.Comment != "certificate comment" ||
		got.Fingerprint != ssh.FingerprintSHA256(key) || got.CertificateFingerprint != ssh.FingerprintSHA256(cert) ||
		got.CertificateFingerprint == got.Fingerprint || got.PublicKey != strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))) {
		t.Errorf("unexpected certificate metadata: %+v", got)
	}
}

func TestParseInvalidAndUnsupported(t *testing.T) {
	x25519, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ed := newEd25519(t)
	edBlock := openSSHBlock(t, ed, "")
	mismatched := *edBlock
	otherKey := newSSHPublicKey(t, newEd25519(t).Public())
	edPublic := newSSHPublicKey(t, ed.Public())
	mismatched.Bytes = bytes.Replace(edBlock.Bytes, edPublic.Marshal(), otherKey.Marshal(), 1)
	line := ssh.MarshalAuthorizedKey(edPublic)
	tests := []struct {
		name      string
		content   []byte
		status    Status
		kind      classifier.FileType
		format    classifier.KeyFormat
		encrypted *bool
	}{
		{"empty", nil, Invalid, classifier.Unknown, "", nil},
		{"invalid public", []byte("ssh-ed25519 AQID"), Invalid, classifier.Unknown, "", nil},
		{"invalid PEM", []byte("-----BEGIN RSA PRIVATE KEY-----\n???"), Invalid, classifier.PrivateKey, classifier.PKCS1, nil},
		{"invalid private payload", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}}), Invalid, classifier.PrivateKey, classifier.PKCS8, nil},
		{"mismatched OpenSSH public key", pem.EncodeToMemory(&mismatched), Invalid, classifier.PrivateKey, classifier.OpenSSH, nil},
		{"two private records", bytes.Repeat(pem.EncodeToMemory(edBlock), 2), Invalid, classifier.PrivateKey, classifier.OpenSSH, nil},
		{"encrypted PKCS8", []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----"), Unsupported, classifier.PrivateKey, classifier.EncryptedPKCS8, new(true)},
		{"legacy DSA PEM", []byte("-----BEGIN DSA PRIVATE KEY-----"), Unsupported, classifier.PrivateKey, classifier.DSAPEM, nil},
		{"X25519 PKCS8", pem.EncodeToMemory(pkcs8Block(t, x25519)), Unsupported, classifier.PrivateKey, classifier.PKCS8, nil},
		{"multiple public records", bytes.Repeat(line, 2), Unsupported, classifier.AuthorizedKeys, "", nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Parse(tt.content)
			if got.Status != tt.status || got.Type != tt.kind || got.KeyFormat != tt.format ||
				got.Fingerprint != "" || got.CertificateFingerprint != "" || got.PublicKey != "" ||
				got.Bits != 0 || got.Comment != "" {
				t.Errorf("unexpected metadata: %+v", got)
			}
			if (got.Encrypted == nil) != (tt.encrypted == nil) ||
				(got.Encrypted != nil && tt.encrypted != nil && *got.Encrypted != *tt.encrypted) {
				t.Errorf("unexpected password protection metadata: %+v", got)
			}
		})
	}
}

func newEd25519(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func newSSHPublicKey(t *testing.T, key crypto.PublicKey) ssh.PublicKey {
	t.Helper()
	public, err := ssh.NewPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return public
}

func openSSHBlock(t *testing.T, key crypto.Signer, comment string) *pem.Block {
	t.Helper()
	block, err := ssh.MarshalPrivateKey(key, comment)
	if err != nil {
		t.Fatal(err)
	}
	return block
}

func pkcs8Block(t *testing.T, key any) *pem.Block {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return &pem.Block{Type: "PRIVATE KEY", Bytes: der}
}

func assertPublicJSON(t *testing.T, result Metadata, privatePayload []byte) {
	t.Helper()
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "PRIVATE KEY") ||
		strings.Contains(string(data), base64.StdEncoding.EncodeToString(privatePayload)) {
		t.Fatal("serialized metadata contains private key material")
	}
}
