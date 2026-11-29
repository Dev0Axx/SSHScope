package keyparser

import (
	"bytes"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"testing"

	"golang.org/x/crypto/ssh"

	"sshscope/internal/classifier"
)

func TestRSAIntegerBound(t *testing.T) {
	full := append([]byte{0, 0x80}, make([]byte, maxRSABits/8-1)...)
	if err := checkRSAInteger(full); err != nil {
		t.Fatalf("exact bound rejected: %v", err)
	}
	if err := checkRSAInteger(append(full, 0)); !errors.Is(err, errRSAParameters) {
		t.Fatal("parameter above bound accepted")
	}
}

func TestRSAImportPreflight(t *testing.T) {
	for _, format := range []classifier.KeyFormat{classifier.PKCS1, classifier.PKCS8, classifier.OpenSSH} {
		t.Run(string(format), func(t *testing.T) {
			fields := 8
			if format == classifier.OpenSSH {
				fields = 6
			} else {
				fields += 3 // OtherPrimeInfo includes three more integers.
			}
			for field := range fields {
				result := Parse(oversizedRSAFixture(t, format, field))
				if result.Status != Unsupported || result.Algorithm != ssh.KeyAlgoRSA || result.PublicKey != "" {
					t.Fatalf("parameter %d did not stop at preflight", field)
				}
			}
		})
	}
}

func TestOptionalOpenSSHCommentFailure(t *testing.T) {
	key := newSSHPublicKey(t, newEd25519(t).Public())
	e := openSSHEnvelope{PublicKey: key.Marshal(), PrivateKey: []byte{0}}
	if !e.consistentWith(key) || e.comment() != "" {
		t.Fatal("optional metadata failure affected public-key consistency")
	}
}

func BenchmarkOversizedRSA(b *testing.B) {
	for _, format := range []classifier.KeyFormat{classifier.PKCS1, classifier.PKCS8, classifier.OpenSSH} {
		b.Run(string(format), func(b *testing.B) {
			input := oversizedRSAFixture(b, format, 2)
			b.ReportAllocs()
			for b.Loop() {
				if Parse(input).Status != Unsupported {
					b.Fatal("unexpected preflight result")
				}
			}
		})
	}
}

// This fixture contains only size markers and placeholder integers, never a key.
func oversizedRSAFixture(t testing.TB, format classifier.KeyFormat, field int) []byte {
	t.Helper()
	value := bytes.Repeat([]byte{1}, maxRSABits/8+1)
	marshalDER := func(v any) []byte {
		out, err := asn1.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	if format == classifier.OpenSSH {
		var record bytes.Buffer
		record.Write(ssh.Marshal(struct {
			Check1, Check2 uint32
			Type           string
		}{1, 1, ssh.KeyAlgoRSA}))
		for i := range 6 {
			number := []byte{1}
			if i == field {
				number = value
			}
			record.Write(ssh.Marshal(struct{ Value []byte }{number}))
		}
		block := openSSHEnvelope{Cipher: "none", KDF: "none", KeyCount: 1, PrivateKey: record.Bytes()}
		return pem.EncodeToMemory(&pem.Block{
			Type: "OPENSSH PRIVATE KEY", Bytes: append([]byte("openssh-key-v1\x00"), ssh.Marshal(block)...),
		})
	}
	fields := marshalDER(0)
	for i := range 8 {
		number := []byte{1}
		if i == field {
			number = value
		}
		fields = append(fields, marshalDER(asn1.RawValue{Tag: asn1.TagInteger, Bytes: number})...)
	}
	if field >= 8 {
		var other []byte
		for i := range 3 {
			number := []byte{1}
			if i+8 == field {
				number = value
			}
			other = append(other, marshalDER(asn1.RawValue{Tag: asn1.TagInteger, Bytes: number})...)
		}
		encodedOther := marshalDER(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: other})
		fields = append(fields, marshalDER(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: encodedOther})...)
	}
	pkcs1 := marshalDER(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: fields})
	if format == classifier.PKCS1 {
		return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: pkcs1})
	}
	pkcs8 := marshalDER(struct {
		Version   int
		Algorithm struct{ OID asn1.ObjectIdentifier }
		Private   []byte
	}{Algorithm: struct{ OID asn1.ObjectIdentifier }{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}}, Private: pkcs1})
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
}

func FuzzParseKey(f *testing.F) {
	f.Add([]byte("ssh-ed25519 AQID"))
	f.Add([]byte("-----BEGIN OPENSSH PRIVATE KEY-----\n"))
	f.Add(oversizedRSAFixture(f, classifier.PKCS1, 2))
	f.Fuzz(func(t *testing.T, content []byte) {
		if len(content) > 8<<10 {
			t.Skip()
		}
		metadata := Parse(content)
		switch metadata.Status {
		case Valid, Locked, Invalid, Unsupported:
		default:
			t.Fatal("unexpected key parser status")
		}
	})
}
