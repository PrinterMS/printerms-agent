package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const (
	evidencePlanPath     = "/api/v1/dca/evidence-plan"
	MaxEvidencePlanBytes = 256 << 10
)

var (
	ErrEvidencePlanUnchanged = errors.New("evidence plan unchanged")
	ErrEvidenceOff           = errors.New("evidence is switched off for this agent")
)

// ADR-0649
func (c *Client) FetchEvidencePlan(ctx context.Context, etag string) ([]byte, string, error) {
	token, err := c.requireToken()
	if err != nil {
		return nil, "", err
	}
	recorded := func(int, error) {}
	if c.recorder != nil {
		done, err := c.recorder.Record(http.MethodGet, evidencePlanPath, nil)
		if err != nil {
			return nil, "", fmt.Errorf("GET %s: %w", evidencePlanPath, err)
		}
		recorded = done
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+evidencePlanPath, nil)
	if err != nil {
		return nil, "", fmt.Errorf("build evidence plan request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if etag != "" {
		req.Header.Set("If-None-Match", `"`+etag+`"`)
	}
	planClient := *c.http
	planClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := planClient.Do(req)
	if err != nil {
		err = withoutRedirectLocation(err)
		recorded(0, err)
		return nil, "", fmt.Errorf("GET %s: %w", evidencePlanPath, err)
	}
	defer func() { _ = resp.Body.Close() }()
	recorded(resp.StatusCode, nil)
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxEvidencePlanBytes+1))
	if err != nil {
		return nil, "", fmt.Errorf("read evidence plan: %w", err)
	}
	switch {
	case resp.StatusCode == http.StatusNotModified:
		return nil, etag, ErrEvidencePlanUnchanged
	case resp.StatusCode == http.StatusNotFound:
		return nil, "", ErrEvidenceOff
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return nil, "", ErrUnauthorized
	case resp.StatusCode == http.StatusTooManyRequests:
		return nil, "", &RateLimitedError{RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After"))}
	case resp.StatusCode != http.StatusOK:
		return nil, "", fmt.Errorf("GET %s: status %d %s", evidencePlanPath, resp.StatusCode, snippet(raw))
	case len(raw) == 0 || len(raw) > MaxEvidencePlanBytes:
		return nil, "", errors.New("evidence plan is empty or oversized")
	}
	return raw, strings.Trim(resp.Header.Get("ETag"), `"`), nil
}
