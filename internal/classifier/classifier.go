// Package classifier identifies OpenSSH-related files from their names and contents.
package classifier

import (
	"bytes"
	"path/filepath"

	"golang.org/x/crypto/ssh"
)

type FileType string

const (
	PrivateKey     FileType = "private_key"
	PublicKey      FileType = "public_key"
	Certificate    FileType = "certificate"
	SSHConfig      FileType = "ssh_config"
	KnownHosts     FileType = "known_hosts"
	AuthorizedKeys FileType = "authorized_keys"
	Unknown        FileType = "unknown"
)

type KeyFormat string

const (
	OpenSSH        KeyFormat = "openssh"
	PKCS1          KeyFormat = "pkcs1"
	SEC1           KeyFormat = "sec1"
	PKCS8          KeyFormat = "pkcs8"
	EncryptedPKCS8 KeyFormat = "encrypted_pkcs8"
	DSAPEM         KeyFormat = "dsa_pem"
)

type Result struct {
	Type      FileType
	KeyFormat KeyFormat // Empty for service files and unknown content.
}

// Classify recognizes private key headers, standard OpenSSH filenames and
// OpenSSH public key records. It does not validate private keys or establish
// certificate trust.
func Classify(name string, content []byte) Result {
	firstLine, _, _ := bytes.Cut(bytes.TrimSpace(content), []byte("\n"))
	if format := privateKeyFormat(bytes.TrimSpace(firstLine)); format != "" {
		return Result{Type: PrivateKey, KeyFormat: format}
	}

	switch filepath.Base(name) {
	case "config":
		return Result{Type: SSHConfig}
	case "known_hosts", "known_hosts2":
		return Result{Type: KnownHosts}
	case "authorized_keys", "authorized_keys2":
		return Result{Type: AuthorizedKeys}
	}

	return classifyPublicRecords(content)
}

func privateKeyFormat(header []byte) KeyFormat {
	switch string(header) {
	case "-----BEGIN OPENSSH PRIVATE KEY-----":
		return OpenSSH
	case "-----BEGIN RSA PRIVATE KEY-----":
		return PKCS1
	case "-----BEGIN EC PRIVATE KEY-----":
		return SEC1
	case "-----BEGIN PRIVATE KEY-----":
		return PKCS8
	case "-----BEGIN ENCRYPTED PRIVATE KEY-----":
		return EncryptedPKCS8
	case "-----BEGIN DSA PRIVATE KEY-----":
		return DSAPEM
	default:
		return ""
	}
}

func classifyPublicRecords(content []byte) Result {
	result := Result{Type: Unknown}
	for len(content) > 0 {
		line, rest, _ := bytes.Cut(content, []byte("\n"))
		content = rest
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}

		// Parse one line at a time because ParseAuthorizedKey skips invalid lines.
		key, _, options, _, err := ssh.ParseAuthorizedKey(line)
		if err != nil {
			return Result{Type: Unknown}
		}
		if len(options) > 0 || result.Type != Unknown {
			result = Result{Type: AuthorizedKeys}
			continue
		}

		if _, ok := key.(*ssh.Certificate); ok {
			result = Result{Type: Certificate, KeyFormat: OpenSSH}
		} else {
			result = Result{Type: PublicKey, KeyFormat: OpenSSH}
		}
	}
	return result
}
