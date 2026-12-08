package helper

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"strings"
)

// VisitorID returns a stable 16-hex-character identifier derived from the
// client IP, User-Agent, and primary Accept-Language tag.
func VisitorID(ip, userAgent, acceptLanguage string) string {
	lang := primaryAcceptLanguage(acceptLanguage)

	h := sha256.New()
	_, _ = io.WriteString(h, ip)
	_, _ = h.Write([]byte{0})
	_, _ = io.WriteString(h, userAgent)
	_, _ = h.Write([]byte{0})
	_, _ = io.WriteString(h, lang)

	return hex.EncodeToString(h.Sum(nil)[:8])
}

func primaryAcceptLanguage(header string) string {
	if idx := strings.IndexByte(header, ','); idx >= 0 {
		header = header[:idx]
	}
	if idx := strings.IndexByte(header, ';'); idx >= 0 {
		header = header[:idx]
	}
	header = strings.TrimSpace(header)
	if len(header) > 16 {
		header = header[:16]
	}
	return header
}
