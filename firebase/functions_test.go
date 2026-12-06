package firebase_test

import (
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/stretchr/testify/assert"
)

func TestFunctionCandidates_Gen1AndGen2(t *testing.T) {
	// With a project number, both the gen1 cloudfunctions.net host and the
	// gen2 Cloud Run host are candidates.
	sc := firebase.NewScanContext(firebase.Target{ProjectID: "my-app", MessagingSenderID: "123456789"}, firebase.Options{})
	cands := sc.FunctionCandidates("us-central1", "sendEmail")

	assert.Len(t, cands, 2)
	assert.Equal(t, firebase.FunctionGen1, cands[0].Gen)
	assert.Equal(t, "https://us-central1-my-app.cloudfunctions.net/sendEmail", cands[0].URL)
	assert.Equal(t, firebase.FunctionGen2, cands[1].Gen)
	// Gen2 service name is lowercased; project number and region are embedded.
	assert.Equal(t, "https://sendemail-123456789.us-central1.run.app", cands[1].URL)
}

func TestFunctionCandidates_Gen1OnlyWithoutProjectNumber(t *testing.T) {
	sc := firebase.NewScanContext(firebase.Target{ProjectID: "my-app"}, firebase.Options{})
	cands := sc.FunctionCandidates("us-central1", "api")
	assert.Len(t, cands, 1)
	assert.Equal(t, firebase.FunctionGen1, cands[0].Gen)
}

func TestFunctionCandidates_TestHostOverride(t *testing.T) {
	sc := firebase.NewScanContext(firebase.Target{ProjectID: "my-app", MessagingSenderID: "123"}, firebase.Options{})
	sc.FunctionsHost = "http://127.0.0.1:1234"
	cands := sc.FunctionCandidates("us-central1", "api")
	assert.Len(t, cands, 1, "test override collapses to a single host")
	assert.Equal(t, "http://127.0.0.1:1234/api", cands[0].URL)
}
