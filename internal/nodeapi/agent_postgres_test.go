//go:build postgres

package nodeapi

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/polynomeer/gatewhale/internal/agent"
	"github.com/polynomeer/gatewhale/internal/buildinfo"
	"github.com/polynomeer/gatewhale/internal/bundle"
	"github.com/polynomeer/gatewhale/internal/inspection"
	"github.com/polynomeer/gatewhale/internal/inspection/corazaadapter"
	"github.com/polynomeer/gatewhale/internal/policy"
)

// The node agent prepares, activates, and reports a signed policy through
// the real node API over mTLS, and the control plane's records follow the
// node's acknowledgements (specs/node-protocol.md).
func TestAgentAgainstNodeAPI(t *testing.T) {
	pool := newDB(t)
	e := startServer(t, pool)
	const (
		devSite  = "00000000-0000-4000-8000-000000000001"
		devRoute = "00000000-0000-4000-8000-000000000101"
	)
	raw, err := os.ReadFile("../../deploy/dev/policies/dev-app-root.json")
	if err != nil {
		t.Fatal(err)
	}
	doc, hash, err := policy.Canonical(raw)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	b, digest, err := bundle.Build(bundle.Signer{KeyID: "release-1", Key: priv}, bundle.Manifest{SiteID: devSite, PolicyID: pol, PolicyVersionID: ver,
		EngineVersion: buildinfo.EngineVersion, CRSCommit: buildinfo.CRSCommit, ProxyGeneration: 1}, doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, st := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO sites (id,name,hostname,proxy_generation,topology) VALUES ($1,'dev','app.example',1,'{}')`, []any{devSite}},
		{`INSERT INTO routes (id,site_id,path_type,path_value,origin_ref) VALUES ($1,$2,'segment_prefix','/','o')`, []any{devRoute, devSite}},
		{`INSERT INTO policies (id,site_id,route_id,name) VALUES ($1,$2,$3,'p')`, []any{pol, devSite, devRoute}},
		{`INSERT INTO policy_versions (id,policy_id,site_id,version_no,content,canonical_content,content_hash,created_by,reason) VALUES ($1,$2,$3,1,$4,$5,$6,'t','first version')`, []any{ver, pol, devSite, string(doc), doc, hash}},
		{`INSERT INTO validations (id,version_id,content_hash,status) VALUES ($1,$2,$3,'passed')`, []any{val, ver, hash}},
		{`INSERT INTO nodes (id,name,certificate_subject,proxy_generation) VALUES ($1,'a','node-a',1)`, []any{nodeA}},
		{`INSERT INTO node_sites (node_id,site_id) VALUES ($1,$2)`, []any{nodeA, devSite}},
		{`INSERT INTO deployments (id,site_id,policy_id,version_id,content_hash,validation_id,kind,state,created_by,reason) VALUES ($1,$2,$3,$4,$5,$6,'rollout','PREPARING','t','deploy')`, []any{dep, devSite, pol, ver, hash, val}},
		{`INSERT INTO deployment_nodes (deployment_id,node_id,policy_id,site_id,desired_version_id,phase) VALUES ($1,$2,$3,$4,$5,'pending')`, []any{dep, nodeA, pol, devSite, ver}},
		{`INSERT INTO bundles (digest,site_id,policy_id,version_id,content) VALUES ($1,$2,$3,$4,$5)`, []any{digest, devSite, pol, ver, b}},
		{`INSERT INTO node_deliveries (delivery_id,node_id,deployment_id,site_id,policy_id,version_id,phase,bundle_digest,proxy_generation,generation,deadline_at)
			VALUES ($1,$2,$3,$4,$5,$6,'prepare',$7,1,1,now()+interval '1 hour')`, []any{delP, nodeA, dep, devSite, pol, ver, digest}},
	} {
		if _, err := pool.Exec(ctx, st.sql, st.args...); err != nil {
			t.Fatalf("%s: %v", st.sql[:40], err)
		}
	}

	cert := e.ca.issue(t, "node-a", false)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: e.ca.pool, Certificates: []tls.Certificate{cert}}}}
	cache, err := agent.OpenCache(filepath.Join(t.TempDir(), "cache"))
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(e.url)
	store := &policy.Store{}
	ready := false
	a := agent.New(agent.Config{NodeID: nodeA, ControlURL: u, Client: client, Cache: cache,
		Trusted: map[string]ed25519.PublicKey{"release-1": pub}, ProxyGeneration: 1, Store: store,
		Factory: func(c policy.EngineConfig) (inspection.Engine, error) {
			return corazaadapter.NewEngine(corazaadapter.Config{MaxBodyBytes: c.MaxBodyBytes, ParanoiaLevel: c.ParanoiaLevel, InboundThreshold: c.InboundThreshold})
		},
		SetReady: func(r bool) { ready = r }, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err := a.Restore(); err != nil || ready {
		t.Fatalf("restore: %v ready %v", err, ready)
	}

	phase := func() string {
		var p string
		pool.QueryRow(ctx, "SELECT phase FROM deployment_nodes WHERE deployment_id=$1 AND node_id=$2", dep, nodeA).Scan(&p)
		return p
	}
	if err := a.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if phase() != "prepared" || ready {
		t.Fatalf("after prepare: phase %s ready %v", phase(), ready)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO node_deliveries (delivery_id,node_id,deployment_id,site_id,policy_id,version_id,phase,bundle_digest,proxy_generation,generation,deadline_at)
		VALUES ($1,$2,$3,$4,$5,$6,'activate',$7,1,2,now()+interval '1 hour')`, delA, nodeA, dep, devSite, pol, ver, digest); err != nil {
		t.Fatal(err)
	}
	if err := a.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	var activeVersion, stateDigest string
	pool.QueryRow(ctx, "SELECT active_version_id, bundle_digest FROM node_policy_state WHERE node_id=$1 AND policy_id=$2", nodeA, pol).Scan(&activeVersion, &stateDigest)
	if phase() != "active" || activeVersion != ver || stateDigest != digest || !ready {
		t.Fatalf("after activate: phase %s state %s %s ready %v", phase(), activeVersion, stateDigest, ready)
	}
	lease, err := store.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	c, ok := lease.Policy(devRoute)
	lease.Release()
	if !ok || c.VersionID != ver {
		t.Fatal("the activated policy is not the one new requests use")
	}
	if err := a.Heartbeat(ctx); err != nil {
		t.Fatal(err)
	}
	var nodeReady bool
	pool.QueryRow(ctx, "SELECT ready FROM nodes WHERE id=$1", nodeA).Scan(&nodeReady)
	if !nodeReady {
		t.Fatal("heartbeat readiness not recorded")
	}
}
