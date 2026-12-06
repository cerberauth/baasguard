package firebase

import (
	"regexp"
	"strings"
)

// secretPatterns match secret-shaped values. They are used only to decide
// whether a fetched value *looks* like a credential and to redact it before it
// reaches a report — BaaSGuard never emits the raw secret.
var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`AIza[0-9A-Za-z_\-]{35}`),                                           // Google API key
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`),                               // PEM private key
	regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9._\-]{20,}`),                                // bearer token
	regexp.MustCompile(`[a-z]+://[^:@/\s]+:[^@/\s]+@`),                                     // URL with inline credentials
	regexp.MustCompile(`sk_(live|test)_[0-9A-Za-z]{10,}`),                                  // Stripe secret key
	regexp.MustCompile(`eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}`), // JWT
}

// sensitiveKeyPattern matches field/parameter *names* that suggest sensitive
// content. Name-match only — values are never interpreted.
var sensitiveKeyPattern = regexp.MustCompile(`(?i)(email|phone|ssn|secret|token|password|passwd|api[_-]?key|private[_-]?key|isadmin|is_admin|role|stripe|credit[_-]?card|cardnumber|cvv|service[_-]?account)`)

// LooksSecret reports whether s contains a secret-shaped substring.
func LooksSecret(s string) bool {
	for _, re := range secretPatterns {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

// MaskSecret replaces every secret-shaped substring of s with "***REDACTED***".
func MaskSecret(s string) string {
	for _, re := range secretPatterns {
		s = re.ReplaceAllString(s, "***REDACTED***")
	}
	return s
}

// SensitiveKey reports whether a field/parameter name looks sensitive.
func SensitiveKey(name string) bool {
	return sensitiveKeyPattern.MatchString(name)
}

// SensitiveKeys returns, from keys, those whose name looks sensitive.
func SensitiveKeys(keys []string) []string {
	var out []string
	for _, k := range keys {
		if SensitiveKey(k) {
			out = append(out, k)
		}
	}
	return out
}

// RedactRef shortens and masks a resource reference (doc path, object name,
// token) for safe inclusion in evidence. A token is reduced to a short prefix.
func RedactRef(ref string) string {
	ref = MaskSecret(ref)
	if len(ref) > 64 {
		return ref[:61] + "..."
	}
	return ref
}

// JoinKeys renders a key list for evidence, comma-separated.
func JoinKeys(keys []string) string {
	return strings.Join(keys, ", ")
}
