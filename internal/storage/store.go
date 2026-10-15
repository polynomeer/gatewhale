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
	Routes             []RouteRow
}

// RouteRow is a stored route.
type RouteRow struct {
	ID, PathType, PathValue, OriginRef string
}

// GetSite returns a site and its routes, or ErrNotFound.
func (t *Tx) GetSite(ctx context.Context, siteID string) (SiteRow, error) {
	var s SiteRow
	err := t.tx.QueryRow(ctx, `SELECT id, name, hostname, proxy_generation FROM sites WHERE id=$1`, siteID).
		Scan(&s.ID, &s.Name, &s.Hostname, &s.ProxyGeneration)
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
