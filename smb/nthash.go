package smb

import (
	"encoding/hex"
	"strings"
	"unicode/utf16"

	"golang.org/x/crypto/md4" //nolint:staticcheck // NT hash is MD4(UTF-16LE) by definition
)

// NTHash: NT hash of a password (MD4 over UTF-16LE), upper case hex.
func NTHash(pass string) string {
	u := utf16.Encode([]rune(pass))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	h := md4.New()
	h.Write(b)
	return strings.ToUpper(hex.EncodeToString(h.Sum(nil)))
}
