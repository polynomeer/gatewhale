package policy

import (
	"context"
	"fmt"
	"strconv"

	"github.com/polynomeer/gatewhale/internal/inspection"
)

// JudgeNormal runs each of the policy's approved normal requests through a
// transaction with the compiled engine and settings, the same judgement
// the data path uses, and returns an error naming the first request the
// policy does not allow (docs/05 section 7). Validation calls it before a
// version can be deployed and every node calls it before preparing or
// activating the version. A detect-only policy's would-block results are
// allowed, since observing them is its purpose; a rejection or an error is
// not.
func (c *Compiled) JudgeNormal(ctx context.Context, proxyGeneration uint64) error {
	for _, r := range c.Policy.NormalRequests {
		v := c.judge(ctx, r, proxyGeneration)
		if v.Decision != inspection.DecisionAllow {
			return fmt.Errorf("normal request %q: %s (%s)", r.Name, v.Decision, v.Reason)
		}
	}
	return nil
}

func (c *Compiled) judge(ctx context.Context, r NormalRequest, proxyGeneration uint64) inspection.Verdict {
	headers := []inspection.Header{
		{Name: ":method", Value: []byte(r.Method)}, {Name: ":path", Value: []byte(r.Path)},
		{Name: ":authority", Value: []byte("normal-request.gatewhale.invalid")}, {Name: ":scheme", Value: []byte("https")},
		{Name: "user-agent", Value: []byte("gatewhale-normal-request")}, {Name: "accept", Value: []byte("*/*")},
	}
	if r.ContentType != "" {
		headers = append(headers, inspection.Header{Name: "content-type", Value: []byte(r.ContentType)},
			inspection.Header{Name: "content-length", Value: []byte(strconv.Itoa(len(r.Body)))})
	}
	tx := inspection.NewTransaction(c.Engine, c.Settings, func(inspection.Verdict) {})
	step, err := tx.Headers(ctx, inspection.Request{
		Route:    inspection.RouteIdentity{SiteID: c.Policy.SiteID, RouteID: c.Policy.RouteID, ProxyGeneration: proxyGeneration},
		Protocol: "HTTP/1.1", Headers: headers,
	}, r.Body == "")
	if err == nil && !step.Final && r.Body != "" {
		step, err = tx.Body(ctx, []byte(r.Body), true)
	}
	v := tx.Close()
	if err != nil {
		v.Decision, v.Reason = inspection.DecisionError, inspection.ReasonEngineError
	}
	return v
}

// ByPolicyID returns the compiled policy of a control-plane policy ID.
func (s *Snapshot) ByPolicyID(policyID string) (*Compiled, bool) {
	for _, c := range s.byRoute {
		if c.PolicyID == policyID {
			return c, true
		}
	}
	return nil, false
}
