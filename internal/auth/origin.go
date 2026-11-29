package auth

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
)

const originPrefix = "http://sshscope-"
const originSuffix = ".localhost:8484"

// NewOrigin issues an independent origin identity for one service instance.
func NewOrigin() string {
	var id [16]byte
	rand.Read(id[:])
	return originPrefix + hex.EncodeToString(id[:]) + originSuffix
}

func ValidOrigin(origin string) bool {
	id, ok := strings.CutPrefix(origin, originPrefix)
	if !ok {
		return false
	}
	id, ok = strings.CutSuffix(id, originSuffix)
	if !ok || len(id) != 32 {
		return false
	}
	for _, c := range id {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
