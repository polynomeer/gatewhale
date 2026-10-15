// Package routing selects the route for a request from a site's routes the
// way docs/05 section 1 defines: exact host match, then an exact path, then
// the longest segment_prefix. It also validates route tables and gives the
// first-match order a proxy route configuration must use, so the proxy's
// routing and this definition cannot drift apart.
package routing

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// PathType is how a route's path matches.
type PathType string

const (
	// Exact matches one path only.
	Exact PathType = "exact"
	// SegmentPrefix matches the path itself and every path below it at a
	// segment boundary: /api matches /api and /api/orders but not /apix.
	SegmentPrefix PathType = "segment_prefix"
)

// Route is one registered route of a site.
type Route struct {
	ID    string
	Type  PathType
	Value string
}

// Site is a hostname and its routes.
type Site struct {
	ID       string
	Hostname string
	Routes   []Route
}

// Table holds validated sites by hostname.
type Table struct {
	sites map[string]Site
}

// hostname is the lowercase DNS name form the management API accepts
// (specs/openapi.yaml SiteCreate.hostname).
var hostname = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*[a-z0-9]$`)

// routePath is the path form a route may use: the same characters an
// exception path may use (internal/policy), in non-empty segments, so the
// value is a path the proxy forwards in that spelling after normalization.
var routePath = regexp.MustCompile(`^/([A-Za-z0-9._~!$&()*+=:@-]+(/[A-Za-z0-9._~!$&()*+=:@-]+)*/?)?$`)

const maxPathBytes = 8192

// NewTable validates sites and their routes. Hostnames must be unique; a
// site's routes must be unique by type and value, since two routes with the
// same priority would make selection ambiguous (docs/05 section 1).
func NewTable(sites []Site) (*Table, error) {
	t := &Table{sites: map[string]Site{}}
	for _, s := range sites {
		if len(s.Hostname) > 253 || !hostname.MatchString(s.Hostname) || strings.Contains(s.Hostname, "..") {
			return nil, fmt.Errorf("routing: site %s: invalid hostname", s.ID)
		}
		if _, dup := t.sites[s.Hostname]; dup {
			return nil, fmt.Errorf("routing: hostname of site %s is already registered", s.ID)
		}
		if len(s.Routes) == 0 {
			return nil, fmt.Errorf("routing: site %s has no routes", s.ID)
		}
		seen := map[string]bool{}
		for _, r := range s.Routes {
			if err := checkRoute(r); err != nil {
				return nil, fmt.Errorf("routing: site %s route %s: %w", s.ID, r.ID, err)
			}
			key := string(r.Type) + " " + r.Value
			if seen[key] {
				return nil, fmt.Errorf("routing: site %s route %s duplicates another %s route on the same path", s.ID, r.ID, r.Type)
			}
			seen[key] = true
		}
		t.sites[s.Hostname] = s
	}
	return t, nil
}

func checkRoute(r Route) error {
	switch r.Type {
	case Exact, SegmentPrefix:
	default:
		return errors.New("path type must be exact or segment_prefix")
	}
	if len(r.Value) > maxPathBytes || !routePath.MatchString(r.Value) {
		return errors.New("path must be / followed by segments of letters, digits, and -._~!$&()*+=:@")
	}
	for _, seg := range strings.Split(r.Value[1:], "/") {
		if seg == "." || seg == ".." {
			return errors.New("path must not contain . or .. segments")
		}
	}
	if r.Type == SegmentPrefix && r.Value != "/" && strings.HasSuffix(r.Value, "/") {
		// /api/ as a prefix would not match /api, unlike every other prefix.
		return errors.New("segment_prefix must not end with /")
	}
	return nil
}

// Select returns the site and route for a request. host is the authority
// without a port, as the proxy matches it, compared case-insensitively;
// path is the normalized path without the query. ok is false when the host
// is unknown or no route matches; such requests are refused (421 or 503),
// never inspected with a guessed policy.
func (t *Table) Select(host, path string) (Site, Route, bool) {
	s, ok := t.sites[strings.ToLower(host)]
	if !ok {
		return Site{}, Route{}, false
	}
	var best Route
	found := false
	for _, r := range s.Routes {
		switch {
		case r.Type == Exact && r.Value == path:
			return s, r, true
		case r.Type == SegmentPrefix && segmentMatch(r.Value, path):
			if !found || len(r.Value) > len(best.Value) {
				best, found = r, true
			}
		}
	}
	return s, best, found
}

func segmentMatch(prefix, path string) bool {
	if prefix == "/" {
		return strings.HasPrefix(path, "/")
	}
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

// Ordered returns a site's routes in the order a first-match proxy route
// table must list them to select as Select does: exact routes first, then
// segment prefixes from longest to shortest. Ties keep a stable order by
// value; NewTable has already refused true duplicates.
func Ordered(routes []Route) []Route {
	out := append([]Route(nil), routes...)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Type != b.Type {
			return a.Type == Exact
		}
		if a.Type == SegmentPrefix && len(a.Value) != len(b.Value) {
			return len(a.Value) > len(b.Value)
		}
		return a.Value < b.Value
	})
	return out
}
