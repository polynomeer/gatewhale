package storage

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// ErrNotFound means the referenced row does not exist.
var ErrNotFound = errors.New("storage: not found")

// ErrDuplicate means a unique constraint refused the row; Constraint names
// which one, so callers can map it to a conflict.
type ErrDuplicate struct{ Constraint string }

func (e *ErrDuplicate) Error() string { return "storage: duplicate value for " + e.Constraint }

// ErrReference means a foreign key refused the row: it names something that
// does not exist or belongs to another site.
type ErrReference struct{ Constraint string }

func (e *ErrReference) Error() string { return "storage: reference refused by " + e.Constraint }

// Store runs management use cases against PostgreSQL. It is used only by
// the control plane; the engine never imports this package (check-imports).
type Store struct {
	db beginner
}

// NewStore wraps a pool or connection.
func NewStore(db beginner) *Store { return &Store{db: db} }

// Tx is one use case's transaction: every write it makes, including the
// audit record and the idempotency record, commits or rolls back together.
type Tx struct {
	tx pgx.Tx
}

// InTx runs fn in one transaction and commits only when fn succeeds.
func (s *Store) InTx(ctx context.Context, fn func(*Tx) error) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return mapErr(err)
	}
	defer tx.Rollback(ctx)
	if err := fn(&Tx{tx: tx}); err != nil {
		return err
	}
	return mapErr(tx.Commit(ctx))
}

// ErrDatabase is any other database error. It carries only the SQLSTATE
// code, never the server's message, which can quote input values.
type ErrDatabase struct{ Code string }

func (e *ErrDatabase) Error() string { return "storage: database error " + e.Code }

func mapErr(err error) error {
	var pe *pgconn.PgError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &pe) && pe.Code == "23505":
		return &ErrDuplicate{Constraint: pe.ConstraintName}
	case errors.As(err, &pe) && pe.Code == "23503":
		return &ErrReference{Constraint: pe.ConstraintName}
	case errors.As(err, &pe):
		return &ErrDatabase{Code: pe.Code}
	case errors.Is(err, pgx.ErrNoRows):
		return ErrNotFound
	}
	return err
}

// IdemKey scopes an Idempotency-Key to a subject, method, and path
// (docs/07 section 1).
type IdemKey struct {
	Subject, Method, Path, Key string
}

// IdemResult is the stored outcome of an earlier request with the key.
type IdemResult struct {
	RequestHash string
	Completed   bool
	Status      int
	Response    []byte
}

// ClaimIdempotency reserves key for this transaction. If an unexpired
// earlier request holds it, that request's record is returned instead and
// nothing is reserved. A concurrent request with the same key waits on the
// key's row until the first transaction ends, so the work is never done
// twice.
func (t *Tx) ClaimIdempotency(ctx context.Context, k IdemKey, requestHash string, ttl time.Duration) (*IdemResult, error) {
	if _, err := t.tx.Exec(ctx, `DELETE FROM idempotency_keys
		WHERE subject=$1 AND method=$2 AND path=$3 AND key=$4 AND expires_at <= now()`, k.Subject, k.Method, k.Path, k.Key); err != nil {
		return nil, mapErr(err)
	}
	tag, err := t.tx.Exec(ctx, `INSERT INTO idempotency_keys (subject,method,path,key,request_hash,state,expires_at)
		VALUES ($1,$2,$3,$4,$5,'running',now()+$6::interval) ON CONFLICT DO NOTHING`,
		k.Subject, k.Method, k.Path, k.Key, requestHash, fmt.Sprintf("%d seconds", int(ttl.Seconds())))
	if err != nil {
		return nil, mapErr(err)
	}
	if tag.RowsAffected() == 1 {
		return nil, nil
	}
	var r IdemResult
	var state string
	var status *int
	err = t.tx.QueryRow(ctx, `SELECT request_hash, state, status_code, response::text FROM idempotency_keys
		WHERE subject=$1 AND method=$2 AND path=$3 AND key=$4`, k.Subject, k.Method, k.Path, k.Key).
		Scan(&r.RequestHash, &state, &status, &r.Response)
	if err != nil {
		return nil, mapErr(err)
	}
	r.Completed = state == "completed"
	if status != nil {
		r.Status = *status
	}
	return &r, nil
}

// CompleteIdempotency stores the response of the request that holds key.
func (t *Tx) CompleteIdempotency(ctx context.Context, k IdemKey, status int, response []byte) error {
	_, err := t.tx.Exec(ctx, `UPDATE idempotency_keys SET state='completed', status_code=$5, response=$6::jsonb
		WHERE subject=$1 AND method=$2 AND path=$3 AND key=$4`, k.Subject, k.Method, k.Path, k.Key, status, string(response))
	return mapErr(err)
}

// Audit records a management action in the same transaction as the change.
func (t *Tx) Audit(ctx context.Context, siteID *string, actor, action, resourceID, requestID string, detail []byte) error {
	_, err := t.tx.Exec(ctx, `INSERT INTO audit_events (id,site_id,actor,action,resource_id,request_id,detail)
		VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb)`, NewID(), siteID, actor, action, resourceID, requestID, string(detail))
	return mapErr(err)
}

// InsertSite stores a site.
func (t *Tx) InsertSite(ctx context.Context, id, name, hostname string, proxyGeneration int64) error {
	_, err := t.tx.Exec(ctx, `INSERT INTO sites (id,name,hostname,proxy_generation,topology) VALUES ($1,$2,$3,$4,'{}')`,
		id, name, hostname, proxyGeneration)
	return mapErr(err)
}

// InsertRoute stores a route of a site.
func (t *Tx) InsertRoute(ctx context.Context, id, siteID, pathType, pathValue, originRef string) error {
	_, err := t.tx.Exec(ctx, `INSERT INTO routes (id,site_id,path_type,path_value,origin_ref) VALUES ($1,$2,$3,$4,$5)`,
		id, siteID, pathType, pathValue, originRef)
	return mapErr(err)
}

// RouteSite returns the site of a route, or ErrNotFound.
func (t *Tx) RouteSite(ctx context.Context, routeID string) (string, error) {
	var site string
	err := t.tx.QueryRow(ctx, `SELECT site_id FROM routes WHERE id=$1`, routeID).Scan(&site)
	return site, mapErr(err)
}

// InsertPolicy stores a policy for a route.
func (t *Tx) InsertPolicy(ctx context.Context, id, siteID, routeID, name string) error {
	_, err := t.tx.Exec(ctx, `INSERT INTO policies (id,site_id,route_id,name) VALUES ($1,$2,$3,$4)`, id, siteID, routeID, name)
	return mapErr(err)
}

// PolicyScope returns the site and route of a policy and locks the policy
// row, so concurrent version creation numbers versions one after another.
func (t *Tx) PolicyScope(ctx context.Context, policyID string) (siteID, routeID string, err error) {
	err = t.tx.QueryRow(ctx, `SELECT site_id, route_id FROM policies WHERE id=$1 FOR UPDATE`, policyID).Scan(&siteID, &routeID)
	return siteID, routeID, mapErr(err)
}

// InsertVersion stores an immutable policy version with the next number
// and returns that number. content is the submitted document; canonical and
// hash come from policy.Canonical (the schema checks the hash).
func (t *Tx) InsertVersion(ctx context.Context, id, policyID, siteID string, content, canonical []byte, hash, createdBy, reason string) (int64, error) {
	var no int64
	err := t.tx.QueryRow(ctx, `INSERT INTO policy_versions (id,policy_id,site_id,version_no,content,canonical_content,content_hash,created_by,reason)
		VALUES ($1,$2,$3,(SELECT coalesce(max(version_no),0)+1 FROM policy_versions WHERE policy_id=$2),$4::jsonb,$5,$6,$7,$8)
		RETURNING version_no`, id, policyID, siteID, string(content), canonical, hash, createdBy, reason).Scan(&no)
	return no, mapErr(err)
}

// NewID returns a random (version 4) UUID; the application generates IDs
// (specs/schema.sql).
func NewID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("storage: crypto/rand failed: " + err.Error())
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// SiteRole returns the subject's role on a site, or "" when it has none.
func (t *Tx) SiteRole(ctx context.Context, subject, siteID string) (string, error) {
	var role string
	err := t.tx.QueryRow(ctx, `SELECT role FROM site_memberships WHERE site_id=$1 AND subject=$2`, siteID, subject).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return role, mapErr(err)
}

// PolicySite returns the site of a policy, or ErrNotFound.
func (t *Tx) PolicySite(ctx context.Context, policyID string) (string, error) {
	var site string
	err := t.tx.QueryRow(ctx, `SELECT site_id FROM policies WHERE id=$1`, policyID).Scan(&site)
	return site, mapErr(err)
}

// SiteRow is a stored site with its routes.
type SiteRow struct {
	ID, Name, Hostname string
	ProxyGeneration    int64
	CreatedAt          time.Time
	Routes             []RouteRow
}

// RouteRow is a stored route.
type RouteRow struct {
	ID, PathType, PathValue, OriginRef string
}

// GetSite returns a site and its routes, or ErrNotFound.
func (t *Tx) GetSite(ctx context.Context, siteID string) (SiteRow, error) {
	var s SiteRow
	err := t.tx.QueryRow(ctx, `SELECT id, name, hostname, proxy_generation, created_at FROM sites WHERE id=$1`, siteID).
		Scan(&s.ID, &s.Name, &s.Hostname, &s.ProxyGeneration, &s.CreatedAt)
	if err != nil {
		return s, mapErr(err)
	}
	rows, err := t.tx.Query(ctx, `SELECT id, path_type, path_value, origin_ref FROM routes WHERE site_id=$1 ORDER BY path_type, path_value`, siteID)
	if err != nil {
		return s, mapErr(err)
	}
	defer rows.Close()
	for rows.Next() {
		var r RouteRow
		if err := rows.Scan(&r.ID, &r.PathType, &r.PathValue, &r.OriginRef); err != nil {
			return s, mapErr(err)
		}
		s.Routes = append(s.Routes, r)
	}
	return s, mapErr(rows.Err())
}

// InsertMembership gives a subject a role on a site.
func (t *Tx) InsertMembership(ctx context.Context, siteID, subject, role string) error {
	_, err := t.tx.Exec(ctx, `INSERT INTO site_memberships (site_id,subject,role) VALUES ($1,$2,$3)`, siteID, subject, role)
	return mapErr(err)
}

// PolicyRole returns the subject's role on the site of a policy in one
// query, so a missing policy and a policy on a site the subject cannot see
// cost the same: both return "".
func (t *Tx) PolicyRole(ctx context.Context, subject, policyID string) (string, error) {
	var role *string
	err := t.tx.QueryRow(ctx, `SELECT m.role FROM policies p
		LEFT JOIN site_memberships m ON m.site_id = p.site_id AND m.subject = $2
		WHERE p.id = $1`, policyID, subject).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && role == nil) {
		return "", nil
	}
	if err != nil {
		return "", mapErr(err)
	}
	return *role, nil
}

// roleBy runs a one-row role query: missing rows and a NULL role (no
// membership) both give "", so absence and invisibility cost the same.
func (t *Tx) roleBy(ctx context.Context, sql, subject, id string) (string, error) {
	var role *string
	err := t.tx.QueryRow(ctx, sql, id, subject).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && role == nil) {
		return "", nil
	}
	if err != nil {
		return "", mapErr(err)
	}
	return *role, nil
}

// VersionRole returns the subject's role on the site of a policy version.
func (t *Tx) VersionRole(ctx context.Context, subject, versionID string) (string, error) {
	return t.roleBy(ctx, `SELECT m.role FROM policy_versions v
		LEFT JOIN site_memberships m ON m.site_id = v.site_id AND m.subject = $2 WHERE v.id = $1`, subject, versionID)
}

// ValidationRole returns the subject's role on the site of a validation.
func (t *Tx) ValidationRole(ctx context.Context, subject, validationID string) (string, error) {
	return t.roleBy(ctx, `SELECT m.role FROM validations x JOIN policy_versions v ON v.id = x.version_id
		LEFT JOIN site_memberships m ON m.site_id = v.site_id AND m.subject = $2 WHERE x.id = $1`, subject, validationID)
}

// DeploymentRole returns the subject's role on the site of a deployment.
func (t *Tx) DeploymentRole(ctx context.Context, subject, deploymentID string) (string, error) {
	return t.roleBy(ctx, `SELECT m.role FROM deployments d
		LEFT JOIN site_memberships m ON m.site_id = d.site_id AND m.subject = $2 WHERE d.id = $1`, subject, deploymentID)
}

// VersionRow is a stored policy version's identity and canonical bytes.
type VersionRow struct {
	ID, PolicyID, SiteID, ContentHash string
	Canonical                         []byte
}

// GetVersion returns a version, or ErrNotFound.
func (t *Tx) GetVersion(ctx context.Context, versionID string) (VersionRow, error) {
	var v VersionRow
	err := t.tx.QueryRow(ctx, `SELECT id, policy_id, site_id, content_hash, canonical_content FROM policy_versions WHERE id=$1`, versionID).
		Scan(&v.ID, &v.PolicyID, &v.SiteID, &v.ContentHash, &v.Canonical)
	return v, mapErr(err)
}

// InsertValidation queues a validation of a version's content.
func (t *Tx) InsertValidation(ctx context.Context, id, versionID, contentHash string) error {
	_, err := t.tx.Exec(ctx, `INSERT INTO validations (id,version_id,content_hash,status) VALUES ($1,$2,$3,'queued')`, id, versionID, contentHash)
	return mapErr(err)
}

// ValidationRow is a stored validation.
type ValidationRow struct {
	ID, VersionID, ContentHash, Status string
	ReportHash                         *string
	Report                             []byte
	CreatedAt                          time.Time
}

// GetValidation returns a validation, or ErrNotFound. forUpdate locks it.
func (t *Tx) GetValidation(ctx context.Context, id string, forUpdate bool) (ValidationRow, error) {
	var v ValidationRow
	q := `SELECT id, version_id, content_hash, status, report_hash, report::text, created_at FROM validations WHERE id=$1`
	if forUpdate {
		q += " FOR UPDATE"
	}
	err := t.tx.QueryRow(ctx, q, id).Scan(&v.ID, &v.VersionID, &v.ContentHash, &v.Status, &v.ReportHash, &v.Report, &v.CreatedAt)
	return v, mapErr(err)
}

// FinishValidation records a validation's outcome; finished validations are
// immutable afterwards (schema trigger).
func (t *Tx) FinishValidation(ctx context.Context, id, status string, report []byte, reportHash string) error {
	_, err := t.tx.Exec(ctx, `UPDATE validations SET status=$2, report=$3::jsonb, report_hash=$4, finished_at=now() WHERE id=$1`,
		id, status, string(report), reportHash)
	return mapErr(err)
}

// Enqueue adds an outbox message in the caller's transaction, so it exists
// exactly when the change that caused it commits.
func (t *Tx) Enqueue(ctx context.Context, aggregateID, kind string, payload []byte) error {
	_, err := t.tx.Exec(ctx, `INSERT INTO outbox (id,aggregate_id,kind,payload) VALUES ($1,$2,$3,$4::jsonb)`, NewID(), aggregateID, kind, string(payload))
	return mapErr(err)
}

// OutboxMessage is a claimed outbox row.
type OutboxMessage struct {
	ID, AggregateID, Kind string
	Payload               []byte
	Attempts              int
}

// ClaimOutbox locks the oldest due, undelivered message of the given kinds
// for this transaction, skipping rows other workers hold. It returns nil
// when there is none.
func (t *Tx) ClaimOutbox(ctx context.Context, kinds []string) (*OutboxMessage, error) {
	var m OutboxMessage
	err := t.tx.QueryRow(ctx, `SELECT id, aggregate_id, kind, payload::text, attempts FROM outbox
		WHERE delivered_at IS NULL AND available_at <= now() AND kind = ANY($1)
		ORDER BY available_at, created_at LIMIT 1 FOR UPDATE SKIP LOCKED`, kinds).
		Scan(&m.ID, &m.AggregateID, &m.Kind, &m.Payload, &m.Attempts)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, mapErr(err)
	}
	return &m, nil
}

// MarkDelivered completes an outbox message.
func (t *Tx) MarkDelivered(ctx context.Context, id string) error {
	_, err := t.tx.Exec(ctx, `UPDATE outbox SET delivered_at=now() WHERE id=$1`, id)
	return mapErr(err)
}

// RetryLater counts a failed attempt and delays the message.
func (t *Tx) RetryLater(ctx context.Context, id string, delay time.Duration) error {
	_, err := t.tx.Exec(ctx, `UPDATE outbox SET attempts=attempts+1, available_at=now()+$2::interval WHERE id=$1`,
		id, fmt.Sprintf("%d milliseconds", delay.Milliseconds()))
	return mapErr(err)
}

// InsertDeployment creates a rollout in state CREATED with one pending row
// per target node. Composite keys tie every row to one site and policy,
// and the partial unique index allows one running deployment per policy.
func (t *Tx) InsertDeployment(ctx context.Context, id, siteID, policyID, versionID, contentHash, validationID, createdBy, reason string, nodes []string) error {
	return t.insertDeployment(ctx, id, siteID, policyID, versionID, contentHash, validationID, createdBy, reason, nil, nodes)
}

// InsertRollback creates a rollback deployment of rollbackOf to an earlier
// version, with the same composite-key guarantees as InsertDeployment.
func (t *Tx) InsertRollback(ctx context.Context, id, siteID, policyID, versionID, contentHash, validationID, createdBy, reason, rollbackOf string, nodes []string) error {
	return t.insertDeployment(ctx, id, siteID, policyID, versionID, contentHash, validationID, createdBy, reason, &rollbackOf, nodes)
}

func (t *Tx) insertDeployment(ctx context.Context, id, siteID, policyID, versionID, contentHash, validationID, createdBy, reason string, rollbackOf *string, nodes []string) error {
	kind := "rollout"
	if rollbackOf != nil {
		kind = "rollback"
	}
	if _, err := t.tx.Exec(ctx, `INSERT INTO deployments (id,site_id,policy_id,version_id,content_hash,validation_id,kind,rollback_of,state,created_by,reason)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'CREATED',$9,$10)`, id, siteID, policyID, versionID, contentHash, validationID, kind, rollbackOf, createdBy, reason); err != nil {
		return mapErr(err)
	}
	for _, n := range nodes {
		if _, err := t.tx.Exec(ctx, `INSERT INTO deployment_nodes (deployment_id,node_id,policy_id,site_id,desired_version_id,phase)
			VALUES ($1,$2,$3,$4,$5,'pending')`, id, n, policyID, siteID, versionID); err != nil {
			return mapErr(err)
		}
	}
	return nil
}

// DeploymentRow is a stored deployment with its nodes.
type DeploymentRow struct {
	ID, SiteID, PolicyID, VersionID, ValidationID, Kind, State, Reason string
	RollbackOf, FailureReason                                          *string
	// ActivationIssued means some node was sent an activate command that
	// it has not rejected, so it may run the version.
	ActivationIssued bool
	CreatedAt        time.Time
	Nodes            []DeploymentNodeRow
}

// DeploymentNodeRow is one target node's progress.
type DeploymentNodeRow struct {
	NodeID, DesiredVersionID, Phase string
	ActiveVersionID, ReasonCode     *string
	UpdatedAt                       time.Time
}

// GetDeployment returns a deployment and its nodes, or ErrNotFound.
func (t *Tx) GetDeployment(ctx context.Context, id string) (DeploymentRow, error) {
	var d DeploymentRow
	err := t.tx.QueryRow(ctx, `SELECT id, site_id, policy_id, version_id, validation_id, kind, state, reason, rollback_of, failure_reason, created_at
		FROM deployments WHERE id=$1`, id).Scan(&d.ID, &d.SiteID, &d.PolicyID, &d.VersionID, &d.ValidationID, &d.Kind, &d.State, &d.Reason, &d.RollbackOf, &d.FailureReason, &d.CreatedAt)
	if err != nil {
		return d, mapErr(err)
	}
	if err := t.tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM node_deliveries n LEFT JOIN node_acks a ON a.delivery_id = n.delivery_id
		WHERE n.deployment_id=$1 AND n.phase='activate' AND (a.phase IS NULL OR a.phase <> 'rejected'))`, id).Scan(&d.ActivationIssued); err != nil {
		return d, mapErr(err)
	}
	rows, err := t.tx.Query(ctx, `SELECT node_id, desired_version_id, active_version_id, phase, reason_code, updated_at
		FROM deployment_nodes WHERE deployment_id=$1 ORDER BY node_id`, id)
	if err != nil {
		return d, mapErr(err)
	}
	defer rows.Close()
	for rows.Next() {
		var n DeploymentNodeRow
		if err := rows.Scan(&n.NodeID, &n.DesiredVersionID, &n.ActiveVersionID, &n.Phase, &n.ReasonCode, &n.UpdatedAt); err != nil {
			return d, mapErr(err)
		}
		d.Nodes = append(d.Nodes, n)
	}
	return d, mapErr(rows.Err())
}

// Page bounds a reverse-chronological keyset page: rows strictly before
// (BeforeTime, BeforeID) when set, newest first.
type Page struct {
	From, To   time.Time
	BeforeTime *time.Time
	BeforeID   string
	Limit      int
}

// EventRow is a stored security event.
type EventRow struct {
	ID         string
	OccurredAt time.Time
	Payload    []byte
}

// ListSecurityEvents returns a site's events in [From, To), optionally of
// one decision, newest first.
func (t *Tx) ListSecurityEvents(ctx context.Context, siteID, decision string, p Page) ([]EventRow, error) {
	rows, err := t.tx.Query(ctx, `SELECT event_id, occurred_at, payload::text FROM security_events
		WHERE site_id = $1 AND occurred_at >= $2 AND occurred_at < $3
		  AND ($4 = '' OR decision = $4)
		  AND ($5::timestamptz IS NULL OR (occurred_at, event_id) < ($5, $6::uuid))
		ORDER BY occurred_at DESC, event_id DESC LIMIT $7`,
		siteID, p.From, p.To, decision, p.BeforeTime, nullUUID(p.BeforeID), p.Limit)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	var out []EventRow
	for rows.Next() {
		var e EventRow
		if err := rows.Scan(&e.ID, &e.OccurredAt, &e.Payload); err != nil {
			return nil, mapErr(err)
		}
		out = append(out, e)
	}
	return out, mapErr(rows.Err())
}

// AuditRow is a stored audit record.
type AuditRow struct {
	ID, Actor, Action, ResourceID, RequestID string
	SiteID                                   *string
	OccurredAt                               time.Time
	Detail                                   []byte
}

// ListAuditEvents returns a site's audit records in [From, To), newest
// first.
func (t *Tx) ListAuditEvents(ctx context.Context, siteID string, p Page) ([]AuditRow, error) {
	rows, err := t.tx.Query(ctx, `SELECT id, site_id, occurred_at, actor, action, resource_id, request_id, detail::text FROM audit_events
		WHERE site_id = $1 AND occurred_at >= $2 AND occurred_at < $3
		  AND ($4::timestamptz IS NULL OR (occurred_at, id) < ($4, $5::uuid))
		ORDER BY occurred_at DESC, id DESC LIMIT $6`,
		siteID, p.From, p.To, p.BeforeTime, nullUUID(p.BeforeID), p.Limit)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	var out []AuditRow
	for rows.Next() {
		var a AuditRow
		if err := rows.Scan(&a.ID, &a.SiteID, &a.OccurredAt, &a.Actor, &a.Action, &a.ResourceID, &a.RequestID, &a.Detail); err != nil {
			return nil, mapErr(err)
		}
		out = append(out, a)
	}
	return out, mapErr(rows.Err())
}

func nullUUID(id string) *string {
	if id == "" {
		return nil
	}
	return &id
}

// VersionSucceededBefore reports whether a version of the policy reached
// SUCCEEDED in an earlier deployment, the only versions a rollback may
// target (docs/07 section 3).
func (t *Tx) VersionSucceededBefore(ctx context.Context, policyID, versionID string) (bool, error) {
	var ok bool
	err := t.tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM deployments WHERE policy_id=$1 AND version_id=$2 AND state='SUCCEEDED')`, policyID, versionID).Scan(&ok)
	return ok, mapErr(err)
}
