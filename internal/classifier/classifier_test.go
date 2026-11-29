package classifier

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestClassify(t *testing.T) {
	edPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaPrivate, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecPrivate, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	edKey := newPublicKey(t, edPublic)
	edLine := string(ssh.MarshalAuthorizedKey(edKey))
	rsaLine := string(ssh.MarshalAuthorizedKey(newPublicKey(t, &rsaPrivate.PublicKey)))
	ecLine := string(ssh.MarshalAuthorizedKey(newPublicKey(t, &ecPrivate.PublicKey)))

	authority := newCertificateAuthority(t)
	cert := &ssh.Certificate{
		Key:             edKey,
		CertType:        ssh.UserCert,
		ValidPrincipals: []string{"test-user"},
		ValidBefore:     ssh.CertTimeInfinity,
	}
	if err := cert.SignCert(rand.Reader, authority); err != nil {
		t.Fatal(err)
	}
	certLine := string(ssh.MarshalAuthorizedKey(cert))

	publicKey := Result{Type: PublicKey, KeyFormat: OpenSSH}
	authorizedKeys := Result{Type: AuthorizedKeys}
	unknown := Result{Type: Unknown}
	tests := []struct {
		desc    string
		name    string
		content string
		want    Result
	}{
		{"Ed25519 without extension", "id_ed25519", edLine, publicKey},
		{"RSA without extension", "id_rsa", rsaLine, publicKey},
		{"ECDSA without extension", "id_ecdsa", ecLine, publicKey},
		{"key with comments and CRLF", "identity", "# test\r\n\r\n" + strings.TrimSpace(edLine) + " synthetic key\r\n", publicKey},
		{"certificate without extension", "identity", certLine, Result{Type: Certificate, KeyFormat: OpenSSH}},
		{"invalid base64", "id_ed25519.pub", "ssh-ed25519 ***", unknown},
		{"invalid wire record", "id_ed25519.pub", "ssh-ed25519 AQID", unknown},
		{"mismatched algorithm", "id_ed25519.pub", strings.Replace(edLine, "ssh-ed25519", "ssh-rsa", 1), unknown},
		{"invalid line before a key", "identity", "invalid\n" + edLine, unknown},
		{"invalid line after a key", "identity", edLine + "invalid", unknown},
		{"empty file", "id_ed25519.pub", "", unknown},
		{"whitespace only", "identity", " \t\r\n", unknown},
		{"comments only", "identity", "# comment\n", unknown},
		{"binary", "identity", "\x00\xff\x00\x10", unknown},
		{"config", "config", "Host example\n  HostName example.test\n", Result{Type: SSHConfig}},
		{"nonstandard config name", "work.conf", "Host example\n  HostName example.test\n", unknown},
		{"known hosts", "known_hosts", "example.test " + edLine, Result{Type: KnownHosts}},
		{"known hosts legacy basename", "fixtures/known_hosts2", "", Result{Type: KnownHosts}},
		{"authorized keys single entry", "authorized_keys", edLine, authorizedKeys},
		{"authorized keys legacy basename", "fixtures/authorized_keys2", "", authorizedKeys},
		{"authorized keys certificate", "authorized_keys", certLine, authorizedKeys},
		{"authorized keys renamed with options", "access-list", `command="echo synthetic",no-pty ` + edLine, authorizedKeys},
		{"authorized keys renamed with multiple entries", "access-list", edLine + "# comment\n" + rsaLine, authorizedKeys},
		{"misleading extension", "notes.pub", "ordinary text\n", unknown},
		{"misleading certificate name", "id_ed25519-cert.pub", edLine, publicKey},
		{"private header overrides service name", "authorized_keys", "-----BEGIN OPENSSH PRIVATE KEY-----", Result{Type: PrivateKey, KeyFormat: OpenSSH}},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			if got := Classify(tt.name, []byte(tt.content)); got != tt.want {
				t.Errorf("Classify() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestClassifyPrivateHeaders(t *testing.T) {
	tests := []struct {
		header string
		format KeyFormat
	}{
		{"OPENSSH PRIVATE KEY", OpenSSH},
		{"RSA PRIVATE KEY", PKCS1},
		{"EC PRIVATE KEY", SEC1},
		{"PRIVATE KEY", PKCS8},
		{"ENCRYPTED PRIVATE KEY", EncryptedPKCS8},
		{"DSA PRIVATE KEY", DSAPEM},
	}

	for _, tt := range tests {
		t.Run(tt.header, func(t *testing.T) {
			content := []byte("\n-----BEGIN " + tt.header + "-----\r\ninvalid body")
			want := Result{Type: PrivateKey, KeyFormat: tt.format}
			if got := Classify("misleading.pub", content); got != want {
				t.Errorf("Classify() = %+v, want %+v", got, want)
			}
		})
	}
}

func newPublicKey(t *testing.T, key any) ssh.PublicKey {
	t.Helper()
	publicKey, err := ssh.NewPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return publicKey
}

func newCertificateAuthority(t *testing.T) ssh.Signer {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}
