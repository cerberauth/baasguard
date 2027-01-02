package checkbase

import (
	"context"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/x/telemetryx/skipreason"
)

// ReasonOffline is the skip reason used when a live check has no backend.
const ReasonOffline = "requires live backend"

// SkipOffline skips a check when the scan is offline.
func SkipOffline() harnessx.SkipDecision {
	return harnessx.SkipWhen(func(_ context.Context, target harnessx.Target, _ harnessx.ResultStore) string {
		if sc := Ctx(target); sc == nil || sc.Offline {
			return ReasonOffline
		}
		return ""
	})
}

// SkipUnlessAggressive skips a check unless Options.Aggressive is set (and the
// scan is live).
func SkipUnlessAggressive() harnessx.SkipDecision {
	return harnessx.SkipWhen(func(_ context.Context, target harnessx.Target, _ harnessx.ResultStore) string {
		sc := Ctx(target)
		if sc == nil || sc.Offline {
			return ReasonOffline
		}
		if !sc.Opts.Aggressive {
			return skipreason.New(skipreason.NeedsOptIn, "aggressive checks disabled (pass --aggressive)")
		}
		return ""
	})
}

// SkipUnlessIdentities skips a check unless at least n identities are
// configured (and the scan is live).
func SkipUnlessIdentities(n int) harnessx.SkipDecision {
	return harnessx.SkipWhen(func(_ context.Context, target harnessx.Target, _ harnessx.ResultStore) string {
		sc := Ctx(target)
		if sc == nil || sc.Offline {
			return ReasonOffline
		}
		if len(sc.Identities) < n {
			if n == 1 {
				return skipreason.New(skipreason.MissingCredential, "no low-privilege identity available")
			}
			return skipreason.New(skipreason.MissingCredential, "requires at least two low-privilege identities")
		}
		return ""
	})
}

// SkipUnlessHosting skips a check that needs at least one Hosting URL.
func SkipUnlessHosting() harnessx.SkipDecision {
	return harnessx.SkipWhen(func(_ context.Context, target harnessx.Target, _ harnessx.ResultStore) string {
		sc := Ctx(target)
		if sc == nil || sc.Offline {
			return ReasonOffline
		}
		if len(sc.Target.HostingURLs) == 0 {
			return skipreason.New(skipreason.MissingInput, "no Hosting URL configured")
		}
		return ""
	})
}

// SkipUnlessStorageBucket skips a check that needs a Cloud Storage bucket.
func SkipUnlessStorageBucket() harnessx.SkipDecision {
	return harnessx.SkipWhen(func(_ context.Context, target harnessx.Target, _ harnessx.ResultStore) string {
		sc := Ctx(target)
		if sc == nil || sc.Offline {
			return ReasonOffline
		}
		if sc.Target.StorageBucket == "" {
			return skipreason.New(skipreason.MissingInput, "no Cloud Storage bucket configured")
		}
		return ""
	})
}

// SkipUnlessAPIKey skips a check that needs the Firebase Web API key to reach
// the Identity Toolkit / Secure Token endpoints.
func SkipUnlessAPIKey() harnessx.SkipDecision {
	return harnessx.SkipWhen(func(_ context.Context, target harnessx.Target, _ harnessx.ResultStore) string {
		sc := Ctx(target)
		if sc == nil || sc.Offline {
			return ReasonOffline
		}
		if sc.Target.APIKey == "" {
			return skipreason.New(skipreason.MissingInput, "no Firebase Web API key configured")
		}
		return ""
	})
}

// SkipUnlessDatabaseURL skips a check that needs a Realtime Database URL.
func SkipUnlessDatabaseURL() harnessx.SkipDecision {
	return harnessx.SkipWhen(func(_ context.Context, target harnessx.Target, _ harnessx.ResultStore) string {
		sc := Ctx(target)
		if sc == nil || sc.Offline {
			return ReasonOffline
		}
		if sc.Target.NormalizedDatabaseURL() == "" {
			return skipreason.New(skipreason.MissingInput, "no Realtime Database URL configured")
		}
		return ""
	})
}

// SkipUnlessAccountCreation skips a check unless the operator permitted test
// account creation (and the scan is live with an API key to mint accounts).
func SkipUnlessAccountCreation() harnessx.SkipDecision {
	return harnessx.SkipWhen(func(_ context.Context, target harnessx.Target, _ harnessx.ResultStore) string {
		sc := Ctx(target)
		if sc == nil || sc.Offline {
			return ReasonOffline
		}
		if !sc.Opts.AllowAccountCreation {
			return skipreason.New(skipreason.NeedsOptIn, "test-account creation not permitted (pass --allow-account-creation)")
		}
		if sc.Target.APIKey == "" {
			return skipreason.New(skipreason.MissingCredential, "no API key to mint a test account")
		}
		return ""
	})
}

// SkipUnlessProjectID skips a check that needs a Firestore/Functions project id.
func SkipUnlessProjectID() harnessx.SkipDecision {
	return harnessx.SkipWhen(func(_ context.Context, target harnessx.Target, _ harnessx.ResultStore) string {
		sc := Ctx(target)
		if sc == nil || sc.Offline {
			return ReasonOffline
		}
		if sc.Target.ProjectID == "" {
			return skipreason.New(skipreason.MissingInput, "no project id configured")
		}
		return ""
	})
}

// SkipAll combines decisions: the check is skipped with the reason of the
// first decision that skips it.
func SkipAll(decisions ...harnessx.SkipDecision) harnessx.SkipDecision {
	return harnessx.SkipWhen(func(ctx context.Context, target harnessx.Target, store harnessx.ResultStore) string {
		for _, d := range decisions {
			if reason := d.Eval(ctx, target, store); reason != "" {
				return reason
			}
		}
		return ""
	})
}
