package keyparser

import (
	"bytes"
	"encoding/asn1"
	"errors"

	"sshscope/internal/classifier"
)

const maxRSABits = 16_384
const maxRSAAdditionalPrimes = 14

var (
	errRSAParameters = errors.New("RSA parameters exceed inspection limits")
	errKeyEncoding   = errors.New("invalid private key encoding")
	rsaEncryptionOID = []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01}
)

// checkDERPrivateKey uses RawValue slices so preflight never creates a big.Int
// or runs RSA arithmetic. The standard library still validates the actual key.
func checkDERPrivateKey(format classifier.KeyFormat, der []byte) error {
	sequence, rest, ok := derField(der, asn1.TagSequence, true)
	if !ok || len(rest) != 0 {
		return errKeyEncoding
	}
	if format == classifier.PKCS1 {
		return checkPKCS1(sequence)
	}

	version, rest, ok := derField(sequence, asn1.TagInteger, false)
	if !ok || len(version) != 1 {
		return errKeyEncoding
	}
	algorithm, rest, ok := derField(rest, asn1.TagSequence, true)
	if !ok {
		return errKeyEncoding
	}
	oid, _, ok := derField(algorithm, asn1.TagOID, false)
	if !ok {
		return errKeyEncoding
	}
	if !bytes.Equal(oid, rsaEncryptionOID) {
		return nil
	}

	inner, _, ok := derField(rest, asn1.TagOctetString, false)
	if !ok {
		return errKeyEncoding
	}
	return checkDERPrivateKey(classifier.PKCS1, inner)
}

func checkPKCS1(fields []byte) error {
	version, fields, ok := derField(fields, asn1.TagInteger, false)
	if !ok || len(version) != 1 {
		return errKeyEncoding
	}

	// n, e, d, p, q, dP, dQ, qInv.
	for range 8 {
		value, rest, ok := derField(fields, asn1.TagInteger, false)
		if !ok {
			return errKeyEncoding
		}
		if err := checkRSAInteger(value); err != nil {
			return err
		}
		fields = rest
	}
	if len(fields) == 0 {
		return nil
	}

	primes, tail, ok := derField(fields, asn1.TagSequence, true)
	if !ok || len(tail) != 0 {
		return errKeyEncoding
	}
	for i := 0; len(primes) > 0; i++ {
		if i >= maxRSAAdditionalPrimes {
			return errRSAParameters
		}
		prime, rest, ok := derField(primes, asn1.TagSequence, true)
		if !ok {
			return errKeyEncoding
		}
		for range 3 {
			value, fields, ok := derField(prime, asn1.TagInteger, false)
			if !ok {
				return errKeyEncoding
			}
			if err := checkRSAInteger(value); err != nil {
				return err
			}
			prime = fields
		}
		if len(prime) != 0 {
			return errKeyEncoding
		}
		primes = rest
	}
	return nil
}

func derField(data []byte, tag int, compound bool) ([]byte, []byte, bool) {
	var v asn1.RawValue
	rest, err := asn1.Unmarshal(data, &v)
	return v.Bytes, rest, err == nil && v.Class == asn1.ClassUniversal && v.Tag == tag && v.IsCompound == compound
}

func checkRSAInteger(value []byte) error {
	if len(value) == 0 || value[0]&0x80 != 0 {
		return errKeyEncoding
	}
	// One leading zero may be needed for a positive signed INTEGER/mpint.
	if len(value) > 1 && value[0] == 0 {
		value = value[1:]
	}
	if len(value) > maxRSABits/8 {
		return errRSAParameters
	}
	return nil
}
