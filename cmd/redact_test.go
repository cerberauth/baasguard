package cmd

import (
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/reportx/enrich"
	"github.com/cerberauth/reportx/evidence"
	"github.com/stretchr/testify/assert"
)

func TestRedactOptions(t *testing.T) {
	ev := &evidence.HTTPEvidence{RequestBody: []byte(`{"token":"custom-s3cret","t":"id-s3cret","p":"pa55-s3cret"}`)}

	enrich.RedactCredentials(ev, redactOptions([]firebase.Identity{{IDToken: "id-s3cret", Password: "pa55-s3cret"}}, "custom-s3cret")...)

	assert.NotContains(t, string(ev.RequestBody), "s3cret")
}
