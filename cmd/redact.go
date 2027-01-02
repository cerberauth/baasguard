package cmd

import (
	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/reportx/enrich"
)

// redactOptions masks the credentials the scan was given or obtained wherever
// the evidence holds them.
func redactOptions(identities []firebase.Identity, tokens ...string) []enrich.RedactOption {
	for _, identity := range identities {
		tokens = append(tokens, identity.IDToken, identity.RefreshToken, identity.Password)
	}
	return []enrich.RedactOption{enrich.WithSecrets(tokens...)}
}
