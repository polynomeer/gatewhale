//go:build postgres

package nodeapi

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/polynomeer/gatewhale/internal/nodeproto"
	"github.com/polynomeer/gatewhale/internal/storage"
)

var ctx = context.Background()

type ca struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newCA(t *testing.T, name string) ca {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return ca{cert: cert, key: key, pool: pool}
}

func (c ca) issue(t *testing.T, cn string, server bool) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if server {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

type env struct {
	url  string
	pool *pgxpool.Pool
	ca   ca
	srv  *httptest.Server
}

const (
	nodeA = "00000000-0000-4000-8000-0000000000e1"
	nodeB = "00000000-0000-4000-8000-0000000000e2"
	site  = "00000000-0000-4000-8000-00000000000a"
	route = "00000000-0000-4000-8000-0000000000a1"
	pol   = "00000000-0000-4000-8000-0000000000a2"
	ver   = "00000000-0000-4000-8000-0000000000a3"
	val   = "00000000-0000-4000-8000-0000000000a4"
	dep   = "00000000-0000-4000-8000-0000000000d1"
	delP  = "00000000-0000-4000-8000-0000000000f1"
	delA  = "00000000-0000-4000-8000-0000000000f2"
	delB  = "00000000-0000-4000-8000-0000000000f3"
)

var bundleBytes = []byte("signed bundle bytes for the test")

func digestOf(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// newDB creates a migrated, throwaway database.
func newDB(t *testing.T) *pgxpool.Pool {
	t.Helper()
	admin := os.Getenv("GW_POSTGRES_URL")
	if admin == "" {
		t.Fatal("GW_POSTGRES_URL is not set; run make test-postgres")
	}
	ap, _ := pgxpool.New(ctx, admin)
	var b [6]byte
	rand.Read(b[:])
	name := "gw_node_" + hex.EncodeToString(b[:])
	ap.Exec(ctx, "CREATE DATABASE "+name)
	cfg, _ := pgxpool.ParseConfig(admin)
	cfg.ConnConfig.Database = name
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Close(); ap.Exec(ctx, "DROP DATABASE "+name+" WITH (FORCE)"); ap.Close() })
	if _, err := storage.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	return pool
}

// startServer serves the node API over mTLS with a fresh CA.
func startServer(t *testing.T, pool *pgxpool.Pool) *env {
	t.Helper()
	authority := newCA(t, "gatewhale-node-ca")
	srv := httptest.NewUnstartedServer(NewServer(storage.NewStore(pool), slog.New(slog.NewTextHandler(io.Discard, nil))).Handler())
	srv.TLS = TLSConfig(authority.issue(t, "control", true), authority.pool)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return &env{url: srv.URL, pool: pool, ca: authority, srv: srv}
}

func setup(t *testing.T) *env {
	t.Helper()
	pool := newDB(t)
	canonical := []byte(`{"a":1}`)
	stmts := []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO sites (id,name,hostname,proxy_generation,topology) VALUES ($1,'s','a.example',1,'{}')`, []any{site}},
		{`INSERT INTO routes (id,site_id,path_type,path_value,origin_ref) VALUES ($1,$2,'segment_prefix','/','o')`, []any{route, site}},
		{`INSERT INTO policies (id,site_id,route_id,name) VALUES ($1,$2,$3,'p')`, []any{pol, site, route}},
		{`INSERT INTO policy_versions (id,policy_id,site_id,version_no,content,canonical_content,content_hash,created_by,reason) VALUES ($1,$2,$3,1,'{"a":1}',$4,$5,'t','first version')`, []any{ver, pol, site, canonical, digestOf(canonical)}},
		{`INSERT INTO validations (id,version_id,content_hash,status) VALUES ($1,$2,$3,'passed')`, []any{val, ver, digestOf(canonical)}},
		{`INSERT INTO nodes (id,name,certificate_subject,proxy_generation) VALUES ($1,'a','node-a',1),($2,'b','node-b',1)`, []any{nodeA, nodeB}},
		{`INSERT INTO node_sites (node_id,site_id) VALUES ($1,$3),($2,$3)`, []any{nodeA, nodeB, site}},
		{`INSERT INTO deployments (id,site_id,policy_id,version_id,content_hash,validation_id,kind,state,created_by,reason) VALUES ($1,$2,$3,$4,$5,$6,'rollout','PREPARING','t','deploy')`, []any{dep, site, pol, ver, digestOf(canonical), val}},
		{`INSERT INTO deployment_nodes (deployment_id,node_id,policy_id,site_id,desired_version_id,phase) VALUES ($1,$2,$4,$5,$6,'pending'),($1,$3,$4,$5,$6,'pending')`, []any{dep, nodeA, nodeB, pol, site, ver}},
		{`INSERT INTO bundles (digest,site_id,policy_id,version_id,content) VALUES ($1,$2,$3,$4,$5)`, []any{digestOf(bundleBytes), site, pol, ver, bundleBytes}},
		{`INSERT INTO node_deliveries (delivery_id,node_id,deployment_id,site_id,policy_id,version_id,phase,bundle_digest,proxy_generation,generation,deadline_at)
			VALUES ($1,$2,$3,$4,$5,$6,'prepare',$7,1,1,now()+interval '1 hour'),($8,$9,$3,$4,$5,$6,'prepare',$7,1,1,now()+interval '1 hour')`,
			[]any{delP, nodeA, dep, site, pol, ver, digestOf(bundleBytes), delB, nodeB}},
	}
	for _, st := range stmts {
		if _, err := pool.Exec(ctx, st.sql, st.args...); err != nil {
			t.Fatalf("%s: %v", st.sql[:40], err)
		}
	}
	return startServer(t, pool)
}

func (e *env) client(cert *tls.Certificate) *http.Client {
	cfg := &tls.Config{RootCAs: e.ca.pool, MinVersion: tls.VersionTLS13}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 10 * time.Second}
}

func do(t *testing.T, c *http.Client, method, url string, body any) (int, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, url, rd)
	resp, err := c.Do(req)
	if err != nil {
		return -1, nil
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func TestMutualTLSIdentifiesTheNode(t *testing.T) {
	e := setup(t)
	if code, _ := do(t, e.client(nil), "GET", e.url+"/internal/v1/nodes/"+nodeA+"/desired", nil); code != -1 {
		t.Fatalf("no client certificate: %d, want a failed handshake", code)
	}
	other := newCA(t, "rogue-ca")
	rogue := other.issue(t, "node-a", false)
	if code, _ := do(t, e.client(&rogue), "GET", e.url+"/internal/v1/nodes/"+nodeA+"/desired", nil); code != -1 {
		t.Fatalf("certificate from another CA: %d, want a failed handshake", code)
	}
	a := e.ca.issue(t, "node-a", false)
	if code, _ := do(t, e.client(&a), "GET", e.url+"/internal/v1/nodes/"+nodeB+"/desired", nil); code != 403 {
		t.Fatalf("node A reading node B: %d", code)
	}
	unknown := e.ca.issue(t, "node-z", false)
	if code, _ := do(t, e.client(&unknown), "GET", e.url+"/internal/v1/nodes/"+nodeA+"/desired", nil); code != 403 {
		t.Fatalf("unregistered subject: %d", code)
	}
}

func TestDesiredBundleAckHeartbeat(t *testing.T) {
	e := setup(t)
	a := e.ca.issue(t, "node-a", false)
	c := e.client(&a)
	code, body := do(t, c, "GET", e.url+"/internal/v1/nodes/"+nodeA+"/desired", nil)
	var d Desired
	json.Unmarshal(body, &d)
	if code != 200 || d.Generation != 1 || len(d.Commands) != 1 || d.Commands[0].DeliveryID != delP || d.Commands[0].Generation != 1 || d.Commands[0].BundlePath != "/internal/v1/bundles/"+digestOf(bundleBytes) {
		t.Fatalf("desired: %d %s", code, body)
	}

	code, got := do(t, c, "GET", e.url+d.Commands[0].BundlePath, nil)
	if code != 200 || !bytes.Equal(got, bundleBytes) {
		t.Fatalf("bundle: %d", code)
	}
	if code, _ := do(t, c, "GET", e.url+"/internal/v1/bundles/"+digestOf([]byte("other")), nil); code != 404 {
		t.Fatalf("a bundle not delivered to the node: %d", code)
	}

	ack := AckRequest{DeliveryID: delP, DeploymentID: dep, Phase: "prepared", VersionID: ver, BundleDigest: digestOf(bundleBytes), ProxyGeneration: 1}
	if code, _ := do(t, c, "POST", e.url+"/internal/v1/nodes/"+nodeA+"/acks", ack); code != 204 {
		t.Fatalf("ack: %d", code)
	}
	if code, _ := do(t, c, "POST", e.url+"/internal/v1/nodes/"+nodeA+"/acks", ack); code != 204 {
		t.Fatalf("same ack again: %d", code)
	}
	changed := ack
	changed.Phase = "rejected"
	reason := "compile_failed"
	changed.ReasonCode = &reason
	if code, _ := do(t, c, "POST", e.url+"/internal/v1/nodes/"+nodeA+"/acks", changed); code != 409 {
		t.Fatalf("different ack for the same delivery: %d", code)
	}
	var phase string
	e.pool.QueryRow(ctx, "SELECT phase FROM deployment_nodes WHERE deployment_id=$1 AND node_id=$2", dep, nodeA).Scan(&phase)
	if phase != "prepared" {
		t.Fatalf("deployment node phase %s", phase)
	}
	// Node A cannot acknowledge node B's delivery, even on its own path.
	stolen := AckRequest{DeliveryID: delB, DeploymentID: dep, Phase: "prepared", VersionID: ver, BundleDigest: digestOf(bundleBytes), ProxyGeneration: 1}
	if code, _ := do(t, c, "POST", e.url+"/internal/v1/nodes/"+nodeA+"/acks", stolen); code != 404 {
		t.Fatalf("ack of another node's delivery: %d", code)
	}
	// An acknowledgement that does not match its command conflicts.
	e.pool.Exec(ctx, `INSERT INTO node_deliveries (delivery_id,node_id,deployment_id,site_id,policy_id,version_id,phase,bundle_digest,proxy_generation,generation,deadline_at)
		VALUES ($1,$2,$3,$4,$5,$6,'activate',$7,1,2,now()+interval '1 hour')`, delA, nodeA, dep, site, pol, ver, digestOf(bundleBytes))
	wrongPhase := AckRequest{DeliveryID: delA, DeploymentID: dep, Phase: "prepared", VersionID: ver, BundleDigest: digestOf(bundleBytes), ProxyGeneration: 1}
	if code, _ := do(t, c, "POST", e.url+"/internal/v1/nodes/"+nodeA+"/acks", wrongPhase); code != 409 {
		t.Fatalf("prepared ack for an activate command: %d", code)
	}
	active := wrongPhase
	active.Phase = "active"
	if code, _ := do(t, c, "POST", e.url+"/internal/v1/nodes/"+nodeA+"/acks", active); code != 204 {
		t.Fatalf("active ack: %d", code)
	}
	var activeVersion string
	var gen int64
	e.pool.QueryRow(ctx, "SELECT active_version_id, generation FROM node_policy_state WHERE node_id=$1 AND policy_id=$2", nodeA, pol).Scan(&activeVersion, &gen)
	if activeVersion != ver || gen != 2 {
		t.Fatalf("node policy state %s %d", activeVersion, gen)
	}
	// Acknowledged commands leave the desired state.
	_, body = do(t, c, "GET", e.url+"/internal/v1/nodes/"+nodeA+"/desired", nil)
	json.Unmarshal(body, &d)
	if d.Generation != 2 || len(d.Commands) != 0 {
		t.Fatalf("desired after acks: %s", body)
	}

	// Late or superseded acknowledgements are recorded but cannot move the
	// node backwards.
	const delOld, delLate = "00000000-0000-4000-8000-0000000000f4", "00000000-0000-4000-8000-0000000000f5"
	insert := func(id, phase string, gen int, deadline string) {
		t.Helper()
		if _, err := e.pool.Exec(ctx, `INSERT INTO node_deliveries (delivery_id,node_id,deployment_id,site_id,policy_id,version_id,phase,bundle_digest,proxy_generation,generation,deadline_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,1,$9,now()+$10::interval)`, id, nodeA, dep, site, pol, ver, phase, digestOf(bundleBytes), gen, deadline); err != nil {
			t.Fatal(err)
		}
	}
	insert(delOld, "prepare", 1, "1 hour")
	insert(delLate, "activate", 3, "-1 second")
	deadline := "deadline_exceeded"
	for _, id := range []string{delOld, delLate} {
		late := AckRequest{DeliveryID: id, DeploymentID: dep, Phase: "rejected", ReasonCode: &deadline, VersionID: ver, BundleDigest: digestOf(bundleBytes), ProxyGeneration: 1}
		if code, _ := do(t, c, "POST", e.url+"/internal/v1/nodes/"+nodeA+"/acks", late); code != 204 {
			t.Fatalf("late ack %s: %d", id, code)
		}
	}
	e.pool.QueryRow(ctx, "SELECT phase FROM deployment_nodes WHERE deployment_id=$1 AND node_id=$2", dep, nodeA).Scan(&phase)
	if phase != "active" {
		t.Fatalf("a stale acknowledgement moved the node to %s", phase)
	}

	hb := Heartbeat{Ready: true, ProxyGeneration: 1, ActiveVersions: []ActiveVersion{{PolicyID: pol, VersionID: ver, BundleDigest: digestOf(bundleBytes), ContentHash: digestOf([]byte(`{"a":1}`))}}}
	if code, _ := do(t, c, "POST", e.url+"/internal/v1/nodes/"+nodeA+"/heartbeat", hb); code != 204 {
		t.Fatalf("heartbeat: %d", code)
	}
	var ready bool
	var seen *time.Time
	e.pool.QueryRow(ctx, "SELECT ready, last_seen_at FROM nodes WHERE id=$1", nodeA).Scan(&ready, &seen)
	if !ready || seen == nil {
		t.Fatal("heartbeat not recorded")
	}
	if code, _ := do(t, c, "POST", e.url+"/internal/v1/nodes/"+nodeA+"/heartbeat", map[string]any{"ready": true, "proxy_generation": 1, "extra": 1}); code != 400 {
		t.Fatalf("heartbeat with an unknown field: %d", code)
	}
}

// Deliveries cannot mix one site's bundle or deployment with another
// site's, so a writer bug cannot hand node A another site's policy.
func TestDeliveriesStayInTheirSite(t *testing.T) {
	e := setup(t)
	const (
		siteB  = "00000000-0000-4000-8000-00000000000b"
		routeB = "00000000-0000-4000-8000-0000000000b1"
		polB   = "00000000-0000-4000-8000-0000000000b2"
		verB   = "00000000-0000-4000-8000-0000000000b3"
	)
	other := []byte("site B bundle")
	canonical := []byte(`{"b":1}`)
	for _, st := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO sites (id,name,hostname,proxy_generation,topology) VALUES ($1,'b','b.example',1,'{}')`, []any{siteB}},
		{`INSERT INTO routes (id,site_id,path_type,path_value,origin_ref) VALUES ($1,$2,'segment_prefix','/','o')`, []any{routeB, siteB}},
		{`INSERT INTO policies (id,site_id,route_id,name) VALUES ($1,$2,$3,'p')`, []any{polB, siteB, routeB}},
		{`INSERT INTO policy_versions (id,policy_id,site_id,version_no,content,canonical_content,content_hash,created_by,reason) VALUES ($1,$2,$3,1,'{"b":1}',$4,$5,'t','first version')`, []any{verB, polB, siteB, canonical, digestOf(canonical)}},
		{`INSERT INTO bundles (digest,site_id,policy_id,version_id,content) VALUES ($1,$2,$3,$4,$5)`, []any{digestOf(other), siteB, polB, verB, other}},
	} {
		if _, err := e.pool.Exec(ctx, st.sql, st.args...); err != nil {
			t.Fatal(err)
		}
	}
	insert := `INSERT INTO node_deliveries (delivery_id,node_id,deployment_id,site_id,policy_id,version_id,phase,bundle_digest,proxy_generation,generation,deadline_at)
		VALUES (gen_random_uuid(),$1,$2,$3,$4,$5,'prepare',$6,1,5,now()+interval '1 hour')`
	if _, err := e.pool.Exec(ctx, insert, nodeA, dep, site, pol, ver, digestOf(other)); err == nil {
		t.Fatal("a site A delivery referenced a site B bundle")
	}
	if _, err := e.pool.Exec(ctx, insert, nodeA, dep, siteB, polB, verB, digestOf(other)); err == nil {
		t.Fatal("a site B delivery referenced a site A deployment")
	}
}

// Heartbeat traffic counters must add up; a node cannot report more
// errors or slow requests than requests (docs/05 section 7).
func TestHeartbeatTraffic(t *testing.T) {
	e := setup(t)
	a := e.ca.issue(t, "node-a", false)
	c := e.client(&a)
	buckets := make([]int64, len(nodeproto.LatencyBounds)+1)
	buckets[2] = 10
	good := Heartbeat{Ready: true, ProxyGeneration: 1, ActiveVersions: []ActiveVersion{}, BootID: "00000000-0000-4000-8000-0000000b0071",
		Traffic: []nodeproto.RouteTraffic{{RouteID: route, VersionID: ver, Requests: 10, EngineErrors: 1, LatencyBuckets: buckets,
			Blocked: 3, WouldBlock: 2, Refused: 1, Incomplete: 4}}}
	if code, _ := do(t, c, "POST", e.url+"/internal/v1/nodes/"+nodeA+"/heartbeat", good); code != 204 {
		t.Fatalf("heartbeat with traffic: %d", code)
	}
	var requests, errs, blocked, wouldBlock, refused, incomplete int64
	e.pool.QueryRow(ctx, "SELECT requests, engine_errors, blocked, would_block, refused, incomplete FROM node_traffic WHERE node_id=$1 AND route_id=$2",
		nodeA, route).Scan(&requests, &errs, &blocked, &wouldBlock, &refused, &incomplete)
	if requests != 10 || errs != 1 || blocked != 3 || wouldBlock != 2 || refused != 1 || incomplete != 4 {
		t.Fatalf("stored %d %d %d %d %d %d", requests, errs, blocked, wouldBlock, refused, incomplete)
	}
	bad := map[string]func(h *Heartbeat){
		"buckets do not add up": func(h *Heartbeat) { h.Traffic[0].Requests = 11 },
		"more errors":           func(h *Heartbeat) { h.Traffic[0].EngineErrors = 11 },
		"missing bucket":        func(h *Heartbeat) { h.Traffic[0].LatencyBuckets = h.Traffic[0].LatencyBuckets[1:] },
		"no boot id":            func(h *Heartbeat) { h.BootID = "" },
		"bad route":             func(h *Heartbeat) { h.Traffic[0].RouteID = "x" },
		"no version":            func(h *Heartbeat) { h.Traffic[0].VersionID = "" },
		"repeated route":        func(h *Heartbeat) { h.Traffic = append(h.Traffic, h.Traffic[0]) },
		"outcomes exceed":       func(h *Heartbeat) { h.Traffic[0].Blocked = 8 },
		"negative outcome":      func(h *Heartbeat) { h.Traffic[0].Refused = -1 },
		"more incomplete":       func(h *Heartbeat) { h.Traffic[0].Incomplete = 11 },
		"outcome overflow": func(h *Heartbeat) {
			h.Traffic[0].Blocked, h.Traffic[0].WouldBlock, h.Traffic[0].Refused = 0, math.MaxInt64, math.MaxInt64
		},
	}
	// Too many entries keep the heartbeat and drop the counters.
	many := good
	many.Traffic = make([]nodeproto.RouteTraffic, 1001)
	if code, _ := do(t, c, "POST", e.url+"/internal/v1/nodes/"+nodeA+"/heartbeat", many); code != 204 {
		t.Fatalf("oversized traffic: %d", code)
	}
	var rows int
	e.pool.QueryRow(ctx, "SELECT count(*) FROM node_traffic WHERE node_id=$1", nodeA).Scan(&rows)
	if rows != 0 {
		t.Fatalf("%d traffic rows kept after oversized counters", rows)
	}
	for name, mutate := range bad {
		h := good
		h.Traffic = []nodeproto.RouteTraffic{good.Traffic[0]}
		h.Traffic[0].LatencyBuckets = append([]int64(nil), buckets...)
		mutate(&h)
		if code, _ := do(t, c, "POST", e.url+"/internal/v1/nodes/"+nodeA+"/heartbeat", h); code != 400 {
			t.Errorf("%s: %d", name, code)
		}
	}
}

// A heartbeat's resources and running versions replace the node's last
// report; zero memory is no measurement, and a failed write keeps the
// heartbeat's readiness.
func TestHeartbeatNodeReport(t *testing.T) {
	e := setup(t)
	a := e.ca.issue(t, "node-a", false)
	c := e.client(&a)
	url := e.url + "/internal/v1/nodes/" + nodeA + "/heartbeat"
	digest := strings.Repeat("ab", 32)
	h := Heartbeat{Ready: true, ProxyGeneration: 1, ActiveJobs: 3, QueueDepth: 1, RSSBytes: 64 << 20,
		ActiveVersions: []ActiveVersion{{PolicyID: pol, VersionID: ver, BundleDigest: digest, ContentHash: strings.Repeat("cd", 32)}}}
	if code, _ := do(t, c, "POST", url, h); code != 204 {
		t.Fatalf("heartbeat: %d", code)
	}
	read := func() (*int64, *int64, *int64, string) {
		t.Helper()
		var jobs, queue, memory *int64
		var versions string
		if err := e.pool.QueryRow(ctx, "SELECT active_jobs, queue_depth, rss_bytes, versions::text FROM node_reports WHERE node_id=$1", nodeA).
			Scan(&jobs, &queue, &memory, &versions); err != nil {
			t.Fatal(err)
		}
		return jobs, queue, memory, versions
	}
	want := `[{"policy_id": "` + pol + `", "version_id": "` + ver + `", "bundle_digest": "` + digest + `"}]`
	if jobs, queue, memory, versions := read(); jobs == nil || *jobs != 3 || *queue != 1 || *memory != 64<<20 || versions != want {
		t.Fatalf("stored %v %v %v %s", jobs, queue, memory, versions)
	}
	// A rejected heartbeat leaves the last report as it was.
	bad := h
	bad.RSSBytes = -1
	if code, _ := do(t, c, "POST", url, bad); code != 400 {
		t.Fatalf("negative memory: %d", code)
	}
	if _, _, memory, _ := read(); memory == nil || *memory != 64<<20 {
		t.Fatal("a rejected heartbeat changed the report")
	}
	// An engine that does not measure sends zeros: no resources, not idle.
	old := h
	old.ActiveJobs, old.QueueDepth, old.RSSBytes, old.ActiveVersions = 0, 0, 0, []ActiveVersion{}
	if code, _ := do(t, c, "POST", url, old); code != 204 {
		t.Fatalf("unmeasured heartbeat: %d", code)
	}
	if jobs, queue, memory, versions := read(); jobs != nil || queue != nil || memory != nil || versions != "[]" {
		t.Fatalf("unmeasured stored as %v %v %v %s", jobs, queue, memory, versions)
	}
	// A failing report write keeps readiness, the event report, and the
	// traffic counters.
	if _, err := e.pool.Exec(ctx, `CREATE FUNCTION fail_node_report() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'report refused'; END $$;
		CREATE TRIGGER fail_node_report BEFORE INSERT OR UPDATE ON node_reports FOR EACH ROW EXECUTE FUNCTION fail_node_report()`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.pool.Exec(ctx, `UPDATE nodes SET ready=false, last_seen_at=NULL WHERE id=$1`, nodeA); err != nil {
		t.Fatal(err)
	}
	buckets := make([]int64, len(nodeproto.LatencyBounds)+1)
	buckets[0] = 2
	h.BootID = "00000000-0000-4000-8000-0000000b0074"
	h.Events = &nodeproto.EventOutput{Queued: 1}
	h.Traffic = []nodeproto.RouteTraffic{{RouteID: route, VersionID: ver, Requests: 2, LatencyBuckets: buckets}}
	if code, _ := do(t, c, "POST", url, h); code != 204 {
		t.Fatalf("heartbeat with a failing report: %d", code)
	}
	var ready, seen bool
	var events, traffic int
	if err := e.pool.QueryRow(ctx, `SELECT ready, last_seen_at IS NOT NULL, (SELECT count(*) FROM node_event_output WHERE node_id=$1), (SELECT count(*) FROM node_traffic WHERE node_id=$1)
		FROM nodes WHERE id=$1`, nodeA).Scan(&ready, &seen, &events, &traffic); err != nil {
		t.Fatal(err)
	}
	if !ready || !seen || events != 1 || traffic != 1 {
		t.Fatalf("after a failed report: ready %v seen %v events %d traffic %d", ready, seen, events, traffic)
	}
	if jobs, _, _, _ := read(); jobs != nil {
		t.Fatal("the failed write changed the report")
	}
}

// A heartbeat's event queue report replaces the node's previous one, a
// heartbeat without it clears it, and only known loss reasons with a boot
// ID are accepted (ADR028).
func TestHeartbeatEvents(t *testing.T) {
	e := setup(t)
	a := e.ca.issue(t, "node-a", false)
	c := e.client(&a)
	url := e.url + "/internal/v1/nodes/" + nodeA + "/heartbeat"
	good := Heartbeat{Ready: true, ProxyGeneration: 1, ActiveVersions: []ActiveVersion{}, BootID: "00000000-0000-4000-8000-0000000b0072",
		Events: &nodeproto.EventOutput{Queued: 4, Dropped: map[string]int64{"queue_full_pass": 7, "write_error": 2}}}
	if code, _ := do(t, c, "POST", url, good); code != 204 {
		t.Fatalf("heartbeat with events: %d", code)
	}
	read := func() (string, int64, string, bool) {
		var boot, dropped string
		var queued int64
		err := e.pool.QueryRow(ctx, "SELECT boot_id::text, queued, dropped::text FROM node_event_output WHERE node_id=$1", nodeA).Scan(&boot, &queued, &dropped)
		return boot, queued, dropped, err == nil
	}
	if boot, queued, dropped, ok := read(); !ok || boot != good.BootID || queued != 4 || dropped != `{"write_error": 2, "queue_full_pass": 7}` {
		t.Fatalf("stored %v %s %d %s", ok, boot, queued, dropped)
	}
	empty := good
	empty.Events = &nodeproto.EventOutput{Queued: 0}
	if code, _ := do(t, c, "POST", url, empty); code != 204 {
		t.Fatalf("heartbeat with no losses: %d", code)
	}
	if _, queued, dropped, ok := read(); !ok || queued != 0 || dropped != "{}" {
		t.Fatalf("replaced with %v %d %s", ok, queued, dropped)
	}
	none := good
	none.Events = nil
	if code, _ := do(t, c, "POST", url, none); code != 204 {
		t.Fatalf("heartbeat without events: %d", code)
	}
	if _, _, _, ok := read(); ok {
		t.Fatal("a heartbeat without events kept the previous report")
	}
	// A reason this server does not know keeps the heartbeat and drops the
	// report, so it reads as not reported.
	for _, reason := range []string{"sampled", ""} {
		if code, _ := do(t, c, "POST", url, good); code != 204 {
			t.Fatalf("heartbeat with events: %d", code)
		}
		unknown := good
		unknown.Events = &nodeproto.EventOutput{Queued: 1, Dropped: map[string]int64{"write_error": 1, reason: 1}}
		if code, _ := do(t, c, "POST", url, unknown); code != 204 {
			t.Fatalf("heartbeat with reason %q: %d", reason, code)
		}
		if _, _, _, ok := read(); ok {
			t.Fatalf("a report with reason %q was kept", reason)
		}
	}
	bad := map[string]func(h *Heartbeat){
		"no boot id":      func(h *Heartbeat) { h.BootID = "" },
		"negative loss":   func(h *Heartbeat) { h.Events.Dropped = map[string]int64{"write_error": -1} },
		"negative queued": func(h *Heartbeat) { h.Events.Queued = -1 },
	}
	for name, mutate := range bad {
		h := good
		h.Events = &nodeproto.EventOutput{Queued: 4, Dropped: map[string]int64{"write_error": 2}}
		mutate(&h)
		if code, _ := do(t, c, "POST", url, h); code != 400 {
			t.Errorf("%s: %d", name, code)
		}
	}
}

// Each heartbeat adds the difference from the node's previous counters to
// the current minute of its site's history; a restart adds the new boot's
// counters, and a route of a site the node is not assigned to stays out
// (ADR027).
func TestHeartbeatTrafficHistory(t *testing.T) {
	e := setup(t)
	a := e.ca.issue(t, "node-a", false)
	c := e.client(&a)
	const otherSite = "00000000-0000-4000-8000-00000000000b"
	const otherRoute = "00000000-0000-4000-8000-0000000000b1"
	if _, err := e.pool.Exec(ctx, `INSERT INTO sites (id,name,hostname,proxy_generation,topology) VALUES ($1,'o','b.example',1,'{}')`, otherSite); err != nil {
		t.Fatal(err)
	}
	if _, err := e.pool.Exec(ctx, `INSERT INTO routes (id,site_id,path_type,path_value,origin_ref) VALUES ($1,$2,'segment_prefix','/','o')`, otherRoute, otherSite); err != nil {
		t.Fatal(err)
	}
	beat := func(boot string, requests, blocked int64) {
		t.Helper()
		buckets := make([]int64, len(nodeproto.LatencyBounds)+1)
		buckets[0] = requests
		h := Heartbeat{Ready: true, ProxyGeneration: 1, ActiveVersions: []ActiveVersion{}, BootID: boot, Traffic: []nodeproto.RouteTraffic{
			{RouteID: route, VersionID: ver, Requests: requests, LatencyBuckets: buckets, Blocked: blocked, Incomplete: blocked},
			{RouteID: otherRoute, VersionID: ver, Requests: requests, LatencyBuckets: buckets},
		}}
		if code, body := do(t, c, "POST", e.url+"/internal/v1/nodes/"+nodeA+"/heartbeat", h); code != 204 {
			t.Fatalf("heartbeat: %d %s", code, body)
		}
	}
	sum := func(siteID string) (requests, blocked, incomplete int64) {
		t.Helper()
		e.pool.QueryRow(ctx, `SELECT coalesce(sum(requests),0), coalesce(sum(blocked),0), coalesce(sum(incomplete),0) FROM traffic_minutes WHERE site_id=$1`,
			siteID).Scan(&requests, &blocked, &incomplete)
		return
	}
	const bootA, bootB = "00000000-0000-4000-8000-0000000b00a1", "00000000-0000-4000-8000-0000000b00b1"
	beat(bootA, 10, 3) // the first report counts in full
	if r, b, i := sum(site); r != 10 || b != 3 || i != 3 {
		t.Fatalf("first report: %d %d %d", r, b, i)
	}
	beat(bootA, 15, 4) // the same boot adds the difference
	if r, b, _ := sum(site); r != 15 || b != 4 {
		t.Fatalf("difference: %d %d", r, b)
	}
	beat(bootA, 15, 4) // nothing new adds nothing
	beat(bootB, 2, 0)  // a restart adds the new boot's counters
	if r, b, _ := sum(site); r != 17 || b != 4 {
		t.Fatalf("after restart: %d %d", r, b)
	}
	if r, _, _ := sum(otherSite); r != 0 {
		t.Fatalf("a node changed the history of a site it is not assigned to: %d", r)
	}
	var minutes int
	e.pool.QueryRow(ctx, `SELECT count(*) FROM traffic_minutes WHERE minute <> date_trunc('minute', minute)`).Scan(&minutes)
	if minutes != 0 {
		t.Fatalf("%d history rows are not minute aligned", minutes)
	}

	// An outcome that grew faster than the requests within one boot adds
	// the reported counters, which are valid, instead of failing.
	beat(bootB, 2, 2)
	if r, b, _ := sum(site); r != 19 || b != 6 {
		t.Fatalf("skewed difference: %d %d", r, b)
	}
	// Counters near the bigint limit from a restarting node never fail a
	// heartbeat: the minute keeps its earlier value and readiness is kept.
	const huge = math.MaxInt64 - 1
	beat("00000000-0000-4000-8000-0000000b00c1", huge, 0)
	e.pool.Exec(ctx, `UPDATE nodes SET ready=false, last_seen_at=NULL WHERE id=$1`, nodeA)
	beat("00000000-0000-4000-8000-0000000b00d1", huge, 0)
	var ready bool
	var seen *time.Time
	e.pool.QueryRow(ctx, `SELECT ready, last_seen_at FROM nodes WHERE id=$1`, nodeA).Scan(&ready, &seen)
	if !ready || seen == nil {
		t.Fatal("a history overflow cost the heartbeat its readiness")
	}
}
