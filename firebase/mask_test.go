package firebase_test

import (
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/stretchr/testify/assert"
)

func TestLooksSecretAndMask(t *testing.T) {
	cases := []struct {
		name string
		in   string
	}{
		{"google api key", "AIzaSyA1234567890123456789012345678901234"},
		{"stripe", "sk_live_abcdef0123456789"},
		{"pem", "-----BEGIN RSA PRIVATE KEY-----"},
		{"url creds", "postgres://user:pass@db:5432/x"},
		{"jwt", "eyJhbGciOiJIUzI1NiIs.eyJzdWIiOiIxMjM0NTY.SflKxwRJSMeKKF2QT4"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.True(t, firebase.LooksSecret(tc.in), "should detect secret")
			assert.NotContains(t, firebase.MaskSecret(tc.in), tc.in, "raw secret must not survive masking")
			assert.Contains(t, firebase.MaskSecret(tc.in), "REDACTED")
		})
	}
}

func TestLooksSecret_Benign(t *testing.T) {
	assert.False(t, firebase.LooksSecret("hello world"))
	assert.Equal(t, "hello world", firebase.MaskSecret("hello world"))
}

func TestSensitiveKeys(t *testing.T) {
	keys := []string{"email", "displayName", "isAdmin", "stripeCustomerId", "color", "ssn"}
	got := firebase.SensitiveKeys(keys)
	assert.ElementsMatch(t, []string{"email", "isAdmin", "stripeCustomerId", "ssn"}, got)
}

func TestCollectionWordlist_MergesUnique(t *testing.T) {
	o := firebase.Options{Wordlist: []string{"custom", "users", ""}}
	got := o.CollectionWordlist()
	assert.Contains(t, got, "custom")
	assert.Contains(t, got, "users")
	// "users" from the default list appears once despite being supplied again.
	count := 0
	for _, s := range got {
		if s == "users" {
			count++
		}
	}
	assert.Equal(t, 1, count)
	assert.NotContains(t, got, "")
}
