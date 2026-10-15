package policy

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/polynomeer/gatewhale/internal/inspection"
	"github.com/polynomeer/gatewhale/internal/inspection/formcheck"
	"github.com/polynomeer/gatewhale/internal/inspection/jsoncheck"
	"github.com/polynomeer/gatewhale/internal/inspection/multipartcheck"
)

// Compiled is one policy ready for the data path. It is immutable.
type Compiled struct {
	Policy Policy
	Hash   string
	// PolicyID and VersionID name the control-plane policy and version,
	// set when the policy came from a signed bundle; empty for local
	// development files.
	PolicyID  string
	VersionID string
	Engine    inspection.Engine
	Settings  inspection.Settings
}

// EngineConfig is what an inspection engine is compiled from.
type EngineConfig struct {
	ParanoiaLevel    int
	InboundThreshold int
	MaxBodyBytes     int
}

// EngineFactory compiles an inspection engine for a policy.
type EngineFactory func(EngineConfig) (inspection.Engine, error)

// Snapshot is an immutable set of compiled policies keyed by route ID.
// Requests pin it through a Lease for their whole lifetime (INV03, ADR005).
type Snapshot struct {
	byRoute map[string]*Compiled
	// Guarded by the owning Store's mutex.
	refs      int
	activated bool
	retired   bool
	drained   chan struct{}
	drainOnce sync.Once
}

func (s *Snapshot) markDrained() { s.drainOnce.Do(func() { close(s.drained) }) }

// Entry is one policy document and, when it came from a signed bundle, the
// policy version the bundle names.
type Entry struct {
	Doc       []byte
	PolicyID  string
	VersionID string
}

// Build compiles local policy documents, which have no version ID, into a
// snapshot.
func Build(docs [][]byte, factory EngineFactory) (*Snapshot, error) {
	entries := make([]Entry, len(docs))
	for i, d := range docs {
		entries[i] = Entry{Doc: d}
	}
	return BuildEntries(entries, factory)
}

// BuildEntries compiles policies into a snapshot. Engines are shared
// between policies with the same engine configuration. Two policies for one
// route are an error.
func BuildEntries(entries []Entry, factory EngineFactory) (*Snapshot, error) {
	if len(entries) == 0 {
		return nil, errors.New("policy: no policies to load")
	}
	engines := map[EngineConfig]inspection.Engine{}
	snap := &Snapshot{byRoute: map[string]*Compiled{}, drained: make(chan struct{})}
	for i, entry := range entries {
		b := entry.Doc
		p, err := Parse(b)
		if err != nil {
			return nil, fmt.Errorf("policy document %d: %w", i+1, err)
		}
		// The hash identifies the policy content, not the file's formatting
		// (S3-02): the same canonical bytes the control plane stores.
		_, hash, err := Canonical(b)
		if err != nil {
			return nil, fmt.Errorf("policy %s: %w", p.RouteID, err)
		}
		if _, dup := snap.byRoute[p.RouteID]; dup {
			return nil, fmt.Errorf("policy: route %s has more than one policy", p.RouteID)
		}
		cfg := EngineConfig{ParanoiaLevel: p.CRS.ParanoiaLevel, InboundThreshold: p.CRS.InboundThreshold, MaxBodyBytes: p.Limits.BodyBytes}
		eng, ok := engines[cfg]
		if !ok {
			if eng, err = factory(cfg); err != nil {
				return nil, fmt.Errorf("policy %s: compile engine: %w", p.RouteID, err)
			}
			engines[cfg] = eng
		}
		snap.byRoute[p.RouteID] = &Compiled{
			Policy:    p,
			Hash:      hash,
			PolicyID:  entry.PolicyID,
			VersionID: entry.VersionID,
			Engine:    eng,
			Settings: inspection.Settings{
				Mode:            inspection.Mode(p.Mode),
				Exceptions:      exceptions(p),
				EventFieldNames: eventFieldNames(p),
				Limits: inspection.Limits{
					MaxBodyBytes: int64(p.Limits.BodyBytes),
					JSON: jsoncheck.Limits{
						MaxDepth:       p.Limits.JSONDepth,
						MaxKeys:        p.Limits.JSONKeys,
						MaxKeyBytes:    p.Limits.FieldNameBytes,
						MaxStringBytes: p.Limits.FieldValueBytes,
					},
					Form: formcheck.Limits{
						MaxFields:     p.Limits.FieldCount,
						MaxNameBytes:  p.Limits.FieldNameBytes,
						MaxValueBytes: p.Limits.FieldValueBytes,
					},
					Multipart: multipartcheck.Limits{
						MaxParts:       p.Limits.MultipartParts,
						MaxHeaderBytes: p.Limits.MultipartHeaderBytes,
						MaxNameBytes:   p.Limits.FieldNameBytes,
						MaxValueBytes:  p.Limits.FieldValueBytes,
					},
				},
				AllowedMethods: append([]string(nil), p.AllowedMethods...),
				ContentTypes:   append([]string(nil), p.ContentTypes...),
			},
		}
	}
	return snap, nil
}

// Policies returns the snapshot's compiled policies in route ID order.
func (s *Snapshot) Policies() []*Compiled {
	out := make([]*Compiled, 0, len(s.byRoute))
	for _, c := range s.byRoute {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Policy.RouteID < out[j].Policy.RouteID })
	return out
}

// Drained is closed once the snapshot is retired and its last lease is
// released, so its resources can be freed.
func (s *Snapshot) Drained() <-chan struct{} { return s.drained }

// ErrNoSnapshot means no policy snapshot is active yet.
var ErrNoSnapshot = errors.New("policy: no active snapshot")

// ErrReused means the snapshot was activated before. Every activation needs
// a freshly built snapshot, so retirement and drain happen once per snapshot.
var ErrReused = errors.New("policy: snapshot was already activated")

// ErrDraining means the previous snapshot still has requests in flight. At
// most two snapshots are live at once (docs/03 section 5), so the caller
// must wait for Drained before activating another.
var ErrDraining = errors.New("policy: previous snapshot is still draining")

// Store holds the active snapshot. Activation swaps the reference
// atomically; requests already holding a lease keep their snapshot.
type Store struct {
	mu       sync.Mutex
	current  *Snapshot
	draining *Snapshot
}

// Activate makes snap the active snapshot. The previous one is retired and
// drains as its leases are released.
func (st *Store) Activate(snap *Snapshot) error {
	if snap == nil {
		return errors.New("policy: nil snapshot")
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if snap.activated {
		return ErrReused
	}
	if st.draining != nil {
		return ErrDraining
	}
	if old := st.current; old != nil {
		old.retired = true
		if old.refs == 0 {
			old.markDrained()
		} else {
			st.draining = old
		}
	}
	snap.activated = true
	st.current = snap
	return nil
}

// Acquire pins the active snapshot for one request. The lease must be
// released exactly once when the request ends.
func (st *Store) Acquire() (*Lease, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.current == nil {
		return nil, ErrNoSnapshot
	}
	st.current.refs++
	return &Lease{store: st, snap: st.current}, nil
}

// Active returns the compiled policies of the active snapshot, for
// reporting; requests use leases instead.
func (st *Store) Active() []*Compiled {
	st.mu.Lock()
	cur := st.current
	st.mu.Unlock()
	if cur == nil {
		return nil
	}
	return cur.Policies()
}

// Refs reports the leases held on the active and draining snapshots.
func (st *Store) Refs() (active, draining int) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.current != nil {
		active = st.current.refs
	}
	if st.draining != nil {
		draining = st.draining.refs
	}
	return active, draining
}

func (st *Store) release(s *Snapshot) {
	st.mu.Lock()
	defer st.mu.Unlock()
	s.refs--
	if s.refs < 0 {
		panic("policy: snapshot released more times than acquired")
	}
	if s.refs == 0 && s.retired {
		s.markDrained()
		if st.draining == s {
			st.draining = nil
		}
	}
}

// Lease is one request's pin on a snapshot.
type Lease struct {
	store    *Store
	snap     *Snapshot
	released bool
}

// Policy returns the compiled policy for the route, if the snapshot has one.
func (l *Lease) Policy(routeID string) (*Compiled, bool) {
	c, ok := l.snap.byRoute[routeID]
	return c, ok
}

// Release unpins the snapshot. It must be called exactly once; later calls
// do nothing and report false. A Lease belongs to one request goroutine.
func (l *Lease) Release() bool {
	if l.released {
		return false
	}
	l.released = true
	l.store.release(l.snap)
	return true
}

// exceptions converts a validated policy's exceptions; Parse has checked
// every field, including that expires_at is RFC 3339 UTC.
func exceptions(p Policy) []inspection.RuleException {
	out := make([]inspection.RuleException, 0, len(p.Exceptions))
	for _, e := range p.Exceptions {
		exp, _ := time.Parse(time.RFC3339, e.ExpiresAt)
		out = append(out, inspection.RuleException{Path: e.ExactPath, Method: e.Method, RuleID: e.RuleID,
			Collection: e.Target.Collection, Name: e.Target.Name, ExpiresAt: exp})
	}
	return out
}

// eventFieldNames is the policy's allowlist plus every exception target
// name, lowercased, since exceptions already declare those fields.
func eventFieldNames(p Policy) map[string]bool {
	out := map[string]bool{}
	for _, n := range p.EventFieldNames {
		out[strings.ToLower(n)] = true
	}
	for _, e := range p.Exceptions {
		out[strings.ToLower(e.Target.Name)] = true
	}
	return out
}

// Len reports how many routes the snapshot has policies for.
func (s *Snapshot) Len() int { return len(s.byRoute) }

// DrainDone returns a channel that is closed once no retired snapshot is
// still held by requests; it is already closed when none is draining.
// A new snapshot can be activated after it closes (docs/03: consecutive
// deployments wait for the previous drain).
func (st *Store) DrainDone() <-chan struct{} {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.draining == nil {
		done := make(chan struct{})
		close(done)
		return done
	}
	return st.draining.Drained()
}
