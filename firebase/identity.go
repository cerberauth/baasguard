package firebase

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/cerberauth/harnessx"

	"github.com/google/uuid"
)

// TestCredentials returns a throwaway email/password pair for a test account.
// The local part is clearly marked so an operator can spot and purge any
// account BaaSGuard failed to clean up.
func TestCredentials() (email, password string) {
	id := uuid.NewString()
	return "baasguard-test+" + id + "@example.com", "BaaSGuard!" + id
}

// Identity is a resolved Firebase end-user credential set a 🔑 check probes
// with. Name labels it in reports ("anon", "userA"); IDToken is the Firebase
// ID token sent as a Bearer credential.
type Identity struct {
	Name         string
	IDToken      string
	RefreshToken string
	LocalID      string // the Firebase uid
	Email        string
	// Password is the account password, when the operator supplied one. Needed
	// by the session-lifecycle checks (AUTH-012/013) that must re-authenticate
	// and change the password; empty otherwise.
	Password string
	// Anonymous marks a token minted via anonymous sign-up.
	Anonymous bool

	// Exchange proves the sign-in which minted the token.
	Exchange *harnessx.Exchange
}

// identityResponse is the shared shape of accounts:signUp /
// signInWithPassword responses from the Identity Toolkit.
type identityResponse struct {
	IDToken      string `json:"idToken"`
	RefreshToken string `json:"refreshToken"`
	LocalID      string `json:"localId"`
	Email        string `json:"email"`
	Error        *struct {
		Message string `json:"message"`
	} `json:"error"`
}

func (sc *ScanContext) identityCall(ctx context.Context, method string, body any, name string, anon bool) (Identity, int, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return Identity{}, 0, err
	}
	resp, err := sc.Do(ctx, Request{
		Method: http.MethodPost,
		URL:    sc.identityHost() + "/v1/accounts:" + method,
		Query:  sc.apiKeyQuery(),
		Body:   raw,
	})
	if err != nil {
		return Identity{}, 0, err
	}
	var parsed identityResponse
	_ = json.Unmarshal(resp.Body, &parsed)
	if !StatusOK(resp.StatusCode) {
		msg := "unknown error"
		if parsed.Error != nil && parsed.Error.Message != "" {
			msg = parsed.Error.Message
		}
		return Identity{}, resp.StatusCode, fmt.Errorf("accounts:%s failed (%d): %s", method, resp.StatusCode, msg)
	}
	if parsed.IDToken == "" {
		return Identity{}, resp.StatusCode, errors.New("no idToken in response")
	}
	return Identity{
		Name:         name,
		IDToken:      parsed.IDToken,
		RefreshToken: parsed.RefreshToken,
		LocalID:      parsed.LocalID,
		Email:        parsed.Email,
		Anonymous:    anon,
		Exchange:     resp.Exchange,
	}, resp.StatusCode, nil
}

// Anon mints an anonymous Firebase ID token via accounts:signUp with no
// credentials. The returned status is the HTTP status of the attempt, so a
// caller probing whether anonymous auth is enabled (AUTH-001) can read it even
// on failure.
func (sc *ScanContext) Anon(ctx context.Context) (Identity, int, error) {
	return sc.identityCall(ctx, "signUp", map[string]any{fieldReturnSecureToken: true}, "anon", true)
}

// SignUp creates an email/password account via accounts:signUp. Callers must
// gate this behind Options.AllowAccountCreation and delete the account after.
func (sc *ScanContext) SignUp(ctx context.Context, email, password string) (Identity, int, error) {
	return sc.identityCall(ctx, "signUp", map[string]any{
		fieldEmail: email, fieldPassword: password, fieldReturnSecureToken: true,
	}, email, false)
}

// SignInPassword exchanges email/password for an ID token via
// accounts:signInWithPassword.
func (sc *ScanContext) SignInPassword(ctx context.Context, email, password string) (Identity, int, error) {
	return sc.identityCall(ctx, "signInWithPassword", map[string]any{
		fieldEmail: email, fieldPassword: password, fieldReturnSecureToken: true,
	}, email, false)
}

// DeleteAccount removes a test account via accounts:delete. Best-effort: the
// returned error is for logging, not failing a check.
func (sc *ScanContext) DeleteAccount(ctx context.Context, idToken string) error {
	raw, _ := json.Marshal(map[string]any{"idToken": idToken})
	resp, err := sc.Do(ctx, Request{
		Method: http.MethodPost,
		URL:    sc.identityHost() + "/v1/accounts:delete",
		Query:  sc.apiKeyQuery(),
		Body:   raw,
	})
	if err != nil {
		return err
	}
	if !StatusOK(resp.StatusCode) {
		return fmt.Errorf("accounts:delete failed (%d)", resp.StatusCode)
	}
	return nil
}
