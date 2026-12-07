package firebase

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/cerberauth/harnessx/probe"
)

// IdentityError extracts the Identity Toolkit error message/code from a
// response body (e.g. "EMAIL_NOT_FOUND", "INVALID_PASSWORD", "WEAK_PASSWORD").
// Empty when the body carries no error.
func IdentityError(body []byte) string {
	var parsed struct {
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil || parsed.Error == nil {
		return ""
	}
	return parsed.Error.Message
}

// CreateAuthURIResult is the subset of accounts:createAuthUri BaaSGuard reads.
type CreateAuthURIResult struct {
	Registered    bool     `json:"registered"`
	AllProviders  []string `json:"allProviders"`
	SigninMethods []string `json:"signinMethods"`
	SessionID     string   `json:"sessionId"`
	AuthURI       string   `json:"authUri"`
	ProviderID    string   `json:"providerId"`
}

// CreateAuthURI calls accounts:createAuthUri. It is the main recon surface for
// account enumeration (AUTH-005), provider discovery (AUTH-011) and redirect
// handling (AUTH-008). Returns the parsed result and the raw response.
func (sc *ScanContext) CreateAuthURI(ctx context.Context, identifier, continueURI string) (CreateAuthURIResult, probe.Response, error) {
	raw, _ := json.Marshal(map[string]any{
		"identifier":  identifier,
		"continueUri": continueURI,
	})
	resp, err := sc.Do(ctx, Request{
		Method: http.MethodPost,
		URL:    sc.identityHost() + "/v1/accounts:createAuthUri",
		Query:  sc.apiKeyQuery(),
		Body:   raw,
	})
	if err != nil {
		return CreateAuthURIResult{}, resp, err
	}
	var parsed CreateAuthURIResult
	_ = json.Unmarshal(resp.Body, &parsed)
	return parsed, resp, nil
}

// SignInWithPasswordRaw attempts a password sign-in and returns the raw
// response without converting a non-2xx into an error, so a check can inspect
// the distinct error code (AUTH-005/006).
func (sc *ScanContext) SignInWithPasswordRaw(ctx context.Context, email, password string) (probe.Response, error) {
	raw, _ := json.Marshal(map[string]any{
		fieldEmail: email, fieldPassword: password, fieldReturnSecureToken: true,
	})
	return sc.Do(ctx, Request{
		Method: http.MethodPost,
		URL:    sc.identityHost() + "/v1/accounts:signInWithPassword",
		Query:  sc.apiKeyQuery(),
		Body:   raw,
	})
}

// SignUpRaw attempts an email/password sign-up and returns the raw response
// (used by the weak-password check, which must read WEAK_PASSWORD).
func (sc *ScanContext) SignUpRaw(ctx context.Context, email, password string) (probe.Response, error) {
	raw, _ := json.Marshal(map[string]any{
		fieldEmail: email, fieldPassword: password, fieldReturnSecureToken: true,
	})
	return sc.Do(ctx, Request{
		Method: http.MethodPost,
		URL:    sc.identityHost() + "/v1/accounts:signUp",
		Query:  sc.apiKeyQuery(),
		Body:   raw,
	})
}

// SignInWithCustomToken exchanges a Firebase custom token for an ID token
// (AUTH-007). Returns the parsed identity and raw response.
func (sc *ScanContext) SignInWithCustomToken(ctx context.Context, customToken string) (Identity, probe.Response, error) {
	raw, _ := json.Marshal(map[string]any{"token": customToken, fieldReturnSecureToken: true})
	resp, err := sc.Do(ctx, Request{
		Method: http.MethodPost,
		URL:    sc.identityHost() + "/v1/accounts:signInWithCustomToken",
		Query:  sc.apiKeyQuery(),
		Body:   raw,
	})
	if err != nil {
		return Identity{}, resp, err
	}
	var parsed identityResponse
	_ = json.Unmarshal(resp.Body, &parsed)
	return Identity{IDToken: parsed.IDToken, RefreshToken: parsed.RefreshToken, LocalID: parsed.LocalID}, resp, nil
}

// UpdatePassword changes an account's password via accounts:update (AUTH-012/013).
func (sc *ScanContext) UpdatePassword(ctx context.Context, idToken, newPassword string) (probe.Response, error) {
	raw, _ := json.Marshal(map[string]any{
		"idToken": idToken, fieldPassword: newPassword, fieldReturnSecureToken: true,
	})
	return sc.Do(ctx, Request{
		Method: http.MethodPost,
		URL:    sc.identityHost() + "/v1/accounts:update",
		Query:  sc.apiKeyQuery(),
		Body:   raw,
	})
}

// RefreshIDToken exchanges a refresh token for a new ID token via the Secure
// Token service (AUTH-012/013). A 2xx means the refresh token is still valid.
func (sc *ScanContext) RefreshIDToken(ctx context.Context, refreshToken string) (probe.Response, error) {
	raw, _ := json.Marshal(map[string]any{
		"grant_type": "refresh_token", "refresh_token": refreshToken,
	})
	return sc.Do(ctx, Request{
		Method: http.MethodPost,
		URL:    sc.secureTokenHost() + "/v1/token",
		Query:  sc.apiKeyQuery(),
		Body:   raw,
	})
}

// DecodeIDTokenClaims base64url-decodes a JWT's payload WITHOUT verifying the
// signature — BaaSGuard only inspects claims, never trusts them. Returns an
// empty map on any parse failure.
func DecodeIDTokenClaims(idToken string) map[string]any {
	parts := strings.Split(idToken, ".")
	if len(parts) < 2 {
		return map[string]any{}
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return map[string]any{}
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return map[string]any{}
	}
	return claims
}

// BroadClaims returns claim names in claims that look over-privileged
// (admin/superuser/role/wildcard scopes). Name+value heuristic.
func BroadClaims(claims map[string]any) []string {
	var out []string
	for k, v := range claims {
		kl := strings.ToLower(k)
		switch {
		case kl == "admin" || kl == "isadmin" || kl == "superuser":
			if b, ok := v.(bool); ok && b {
				out = append(out, k+"=true")
			}
		case kl == "role" || kl == "roles":
			out = append(out, k+"="+valueString(v))
		case strings.Contains(kl, "scope"):
			if s, ok := v.(string); ok && strings.Contains(s, "*") {
				out = append(out, k+"=wildcard")
			}
		}
	}
	return out
}

func valueString(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
