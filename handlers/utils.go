package handlers

import (
	"net/http"
	"strings"
)

func joinUKeyErrors(errs []string) string {
	if len(errs) == 0 {
		return "UKey operation failed"
	}
	return strings.Join(errs, "; ")
}

func extractStringAt(arr []interface{}, idx int) string {
	if idx < 0 || idx >= len(arr) {
		return ""
	}
	if s, ok := arr[idx].(string); ok {
		return s
	}
	return ""
}

func httpStatusFromError(msg string) int {
	switch {
	case msg == "":
		return http.StatusOK
	case strings.Contains(msg, "communication error"):
		return http.StatusServiceUnavailable
	case strings.Contains(msg, "Customs submission failed"):
		return http.StatusBadGateway
	default:
		return http.StatusBadRequest
	}
}

// normalizeCertBody strips PEM header/footer and whitespace, returning the base64 DER payload expected by <X509Certificate>.
func normalizeCertBody(pemOrB64 string) string {
	s := strings.TrimSpace(pemOrB64)
	s = strings.ReplaceAll(s, "\r", "")
	if !strings.Contains(s, "BEGIN CERTIFICATE") {
		// Likely already base64; drop all whitespace/newlines.
		return strings.ReplaceAll(strings.ReplaceAll(s, "\n", ""), " ", "")
	}
	var b strings.Builder
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "-----BEGIN ") || strings.HasPrefix(line, "-----END ") {
			continue
		}
		b.WriteString(line)
	}
	return b.String()
}
