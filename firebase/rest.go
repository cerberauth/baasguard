package firebase

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"

	"github.com/cerberauth/harnessx"

	"github.com/cerberauth/harnessx/probe"
)

// MaxBodyBytes caps how much of any probe response BaaSGuard reads. It must be
// generous enough to inspect a config blob but small enough that a wide-open
// read never pulls a whole dataset into memory.
const MaxBodyBytes = 256 << 10 // 256 KiB

// Request is a single REST call BaaSGuard makes against a Firebase backend.
type Request struct {
	Method string
	// URL is the fully-qualified endpoint. Query params are added via Query.
	URL string
	// IDToken, when non-empty, is sent as "Authorization: Bearer <token>".
	// Empty means an unauthenticated request (rules see request.auth == null).
	IDToken string
	// Query holds extra URL query parameters (e.g. the Firebase Web API key).
	Query map[string]string
	// Body, when non-nil, is JSON-encoded bytes sent with
	// Content-Type: application/json.
	Body []byte
	// Headers holds extra request headers (Origin for CORS probes, etc.).
	Headers map[string]string
}

// Response is the answer to a Request, with the exchange proving it.
type Response struct {
	probe.Response

	Exchange *harnessx.Exchange
	again    func(context.Context) (Response, error)
}

// Confirm sends the request again and keeps a finding of confidence only when
// holds says the verdict still does, see harnessx.Confirm. It is for requests
// which only read.
func (r Response) Confirm(ctx context.Context, confidence harnessx.Confidence, holds func(again Response) bool) (harnessx.Confidence, bool) {
	return harnessx.Confirm(confidence, func() (int, bool, error) {
		if r.again == nil {
			return 0, false, errors.New("firebase: the request cannot be repeated")
		}
		again, err := r.again(ctx)
		if err != nil {
			return 0, false, err
		}
		return again.StatusCode, holds(again), nil
	})
}

// Do sends r through the rate-limited probe client and returns the captured
// response (status, headers, body, capped at MaxBodyBytes).
func (sc *ScanContext) Do(ctx context.Context, r Request) (Response, error) {
	u, err := url.Parse(r.URL)
	if err != nil {
		return Response{}, err
	}
	if len(r.Query) > 0 {
		q := u.Query()
		for k, v := range r.Query {
			q.Set(k, v)
		}
		u.RawQuery = q.Encode()
	}

	var body io.Reader
	if r.Body != nil {
		body = bytes.NewReader(r.Body)
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, u.String(), body)
	if err != nil {
		return Response{}, err
	}
	if r.Body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if r.IDToken != "" {
		req.Header.Set("Authorization", "Bearer "+r.IDToken)
	}
	for k, v := range r.Headers {
		req.Header.Set(k, v)
	}
	response, err := probe.DoResponse(ctx, sc.Probe, req, probe.WithMaxBodySize(MaxBodyBytes))
	if err != nil {
		return Response{}, err
	}
	// what Firebase answers is the data or the secret the check is after, so
	// the proof is the request and the status and headers of the answer
	exchange := harnessx.NewExchange(req, response.StatusCode, response.Header, nil)
	if exchange != nil && len(response.Body) > 0 {
		exchange.ResponseBody = []byte("(response body withheld)")
	}
	return Response{Response: response, Exchange: exchange, again: func(ctx context.Context) (Response, error) { return sc.Do(ctx, r) }}, nil
}

// keyQuery returns the Firebase Web API key as a query map when the target has
// one, or nil. Firebase's Google-API REST surfaces accept the public web key
// as ?key=, which is how an unauthenticated client reaches them.
// Request field names shared by the Google REST APIs BaaSGuard calls.
const (
	paramKey               = "key"
	fieldEmail             = "email"
	fieldPassword          = "password"
	fieldReturnSecureToken = "returnSecureToken"
)

func (sc *ScanContext) keyQuery() map[string]string {
	if sc.Target.APIKey == "" {
		return nil
	}
	return sc.apiKeyQuery()
}

// apiKeyQuery returns the ?key= query carrying the target's API key, even
// when empty, for endpoints that always require one.
func (sc *ScanContext) apiKeyQuery() map[string]string {
	return map[string]string{paramKey: sc.Target.APIKey}
}

// StatusDenied reports whether status is an auth/permission denial (rules are
// doing their job), as opposed to a 404 (no such resource) or a 2xx (open).
func StatusDenied(status int) bool {
	return status == http.StatusUnauthorized || status == http.StatusForbidden
}

// StatusOK reports whether status is a 2xx success.
func StatusOK(status int) bool {
	return status >= 200 && status < 300
}
