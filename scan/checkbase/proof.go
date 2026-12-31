package checkbase

import "github.com/cerberauth/harnessx"

// Proven sets on a vulnerable result the request proving it, and the one it was
// compared to when the verdict comes from a comparison.
func Proven(r harnessx.Result, decisive *harnessx.Exchange, baseline ...*harnessx.Exchange) harnessx.Result {
	pr, ok := harnessx.DataAs[ProbeResult](r)
	if !ok || !pr.Vulnerable {
		return r
	}
	pr.Exchange = decisive
	if len(baseline) > 0 {
		pr.Baseline = baseline[0]
	}
	r.Data = pr
	return r
}
