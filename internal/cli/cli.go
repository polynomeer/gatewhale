// Package cli implements gatewhalectl (docs/07 section 5): a local policy
// check and thin commands over the management API. Results go to stdout as
// text or JSON; the exit code tells automation what happened:
//
//	0 success, 2 input error, 3 authentication or permission error,
//	4 remote operation failed, 5 connection error.
//
// The bearer token is read from GW_TOKEN or the file named by
// GW_TOKEN_FILE, never from arguments, so it stays out of shell history.
package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/polynomeer/gatewhale/internal/buildinfo"
	"github.com/polynomeer/gatewhale/internal/policy"
)

// Exit codes (docs/07 section 5).
const (
	ExitOK         = 0
	ExitInput      = 2
	ExitAuth       = 3
	ExitRemote     = 4
	ExitConnection = 5
)

// Env reads configuration; tests pass a map.
type Env func(string) string

type cli struct {
	ctx           context.Context
	env           Env
	out, errOut   io.Writer
	json          bool
	server, token string
	client        *http.Client
	pollInterval  time.Duration
}

// exitError carries an exit code and a message for stderr.
type exitError struct {
	code int
	msg  string
}

func (e *exitError) Error() string { return e.msg }

func fail(code int, format string, a ...any) error {
	return &exitError{code: code, msg: fmt.Sprintf(format, a...)}
}

// Run executes gatewhalectl with args (without the program name) and
// returns the exit code.
func Run(ctx context.Context, args []string, env Env, stdout, stderr io.Writer) int {
	c := &cli{ctx: ctx, env: env, out: stdout, errOut: stderr, client: newClient(), pollInterval: 2 * time.Second}
	err := c.run(args)
	if err == nil {
		return ExitOK
	}
	var ee *exitError
	if errors.As(err, &ee) {
		fmt.Fprintln(stderr, "gatewhalectl:", ee.msg)
		return ee.code
	}
	fmt.Fprintln(stderr, "gatewhalectl:", err)
	return ExitInput
}

const usage = `usage: gatewhalectl [--output text|json] [--version] <command>
  policy validate --file FILE
  version create --policy ID --file FILE --reason TEXT
  validation run --version ID --reason TEXT [--wait] [--timeout DURATION]
  validation get --id ID
  deploy --site ID --policy ID --version ID --validation ID --node ID... --reason TEXT [--wait] [--timeout DURATION]
  rollback --deployment ID --target-version ID --validation ID --reason TEXT
  events --site ID --from TIME --to TIME [--decision D] [--limit N] [--all]
Writes accept --idempotency-key KEY to retry a request safely; one is generated otherwise.
Environment: GW_SERVER (management API URL), GW_TOKEN or GW_TOKEN_FILE.`

func (c *cli) run(args []string) error {
	global := flag.NewFlagSet("gatewhalectl", flag.ContinueOnError)
	global.SetOutput(io.Discard)
	output := global.String("output", "text", "text or json")
	showVersion := global.Bool("version", false, "")
	if err := global.Parse(args); err != nil || (*output != "text" && *output != "json") {
		return fail(ExitInput, "%s", usage)
	}
	if *showVersion {
		fmt.Fprintln(c.out, buildinfo.String("gatewhalectl"))
		return nil
	}
	c.json = *output == "json"
	rest := global.Args()
	if len(rest) == 0 {
		return fail(ExitInput, "%s", usage)
	}
	cmd, rest := rest[0], rest[1:]
	if len(rest) > 0 && (cmd == "policy" || cmd == "version" || cmd == "validation") {
		cmd, rest = cmd+" "+rest[0], rest[1:]
	}
	switch cmd {
	case "policy validate":
		return c.policyValidate(rest)
	case "version create", "validation run", "validation get", "deploy", "rollback", "events":
		if err := c.connect(); err != nil {
			return err
		}
	default:
		return fail(ExitInput, "unknown command %q\n%s", cmd, usage)
	}
	switch cmd {
	case "version create":
		return c.versionCreate(rest)
	case "validation run":
		return c.validationRun(rest)
	case "validation get":
		return c.validationGet(rest)
	case "deploy":
		return c.deploy(rest)
	case "rollback":
		return c.rollback(rest)
	default:
		return c.events(rest)
	}
}

func (c *cli) connect() error {
	c.server = strings.TrimRight(c.env("GW_SERVER"), "/")
	u, err := url.Parse(c.server)
	if c.server == "" || err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fail(ExitInput, "GW_SERVER must be the management API URL")
	}
	if u.Scheme == "http" && !loopbackHost(u.Hostname()) {
		return fail(ExitInput, "GW_SERVER must use https unless it is a loopback address")
	}
	c.token = strings.TrimSpace(c.env("GW_TOKEN"))
	if c.token == "" {
		if f := c.env("GW_TOKEN_FILE"); f != "" {
			b, err := os.ReadFile(f)
			if err != nil {
				return fail(ExitAuth, "cannot read GW_TOKEN_FILE")
			}
			c.token = strings.TrimSpace(string(b))
		}
	}
	if c.token == "" {
		return fail(ExitAuth, "set GW_TOKEN or GW_TOKEN_FILE")
	}
	return nil
}

func (c *cli) flags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func parse(fs *flag.FlagSet, args []string, required ...string) error {
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return fail(ExitInput, "invalid arguments for %s\n%s", fs.Name(), usage)
	}
	for _, r := range required {
		if fs.Lookup(r).Value.String() == "" {
			return fail(ExitInput, "--%s is required", r)
		}
	}
	return nil
}

func (c *cli) policyValidate(args []string) error {
	fs := c.flags("policy validate")
	file := fs.String("file", "", "policy JSON file")
	if err := parse(fs, args, "file"); err != nil {
		return err
	}
	b, err := os.ReadFile(*file)
	if err != nil {
		return fail(ExitInput, "cannot read %s", *file)
	}
	// A local schema and semantic check only; the server's validation also
	// compiles the policy with the engine (docs/07 section 5).
	p, verr := policy.Validate(b, time.Now())
	if verr == nil {
		verr = p.CheckSupported()
	}
	_, hash, cerr := policy.Canonical(b)
	if verr != nil || cerr != nil {
		msg := "invalid"
		if verr != nil {
			msg = verr.Error()
		} else {
			msg = cerr.Error()
		}
		c.print(map[string]any{"valid": false, "error": msg}, "invalid: "+msg)
		return &exitError{code: ExitInput, msg: "policy is invalid"}
	}
	c.print(map[string]any{"valid": true, "content_hash": hash}, "valid; content_hash "+hash)
	return nil
}

func idempotencyFlag(fs *flag.FlagSet) *string {
	return fs.String("idempotency-key", "", "reuse to retry the same request safely")
}

func (c *cli) key(k string) string {
	if k != "" {
		return k
	}
	var b [16]byte
	rand.Read(b[:])
	k = "gwctl-" + hex.EncodeToString(b[:])
	fmt.Fprintln(c.errOut, "idempotency key:", k)
	return k
}

func (c *cli) versionCreate(args []string) error {
	fs := c.flags("version create")
	pol, file, reason := fs.String("policy", "", ""), fs.String("file", "", ""), fs.String("reason", "", "")
	key := idempotencyFlag(fs)
	if err := parse(fs, args, "policy", "file", "reason"); err != nil {
		return err
	}
	content, err := os.ReadFile(*file)
	if err != nil {
		return fail(ExitInput, "cannot read %s", *file)
	}
	if !json.Valid(content) {
		return fail(ExitInput, "%s is not JSON", *file)
	}
	var v map[string]any
	if err := c.call("POST", "/v1/policies/"+url.PathEscape(*pol)+"/versions", c.key(*key),
		map[string]any{"content": json.RawMessage(content), "reason": *reason}, &v); err != nil {
		return err
	}
	c.print(v, fmt.Sprintf("version %v created (number %v, content_hash %v)", v["id"], v["version_no"], v["content_hash"]))
	return nil
}

func (c *cli) validationRun(args []string) error {
	fs := c.flags("validation run")
	ver, reason := fs.String("version", "", ""), fs.String("reason", "", "")
	wait, timeout := fs.Bool("wait", false, ""), fs.Duration("timeout", 2*time.Minute, "")
	key := idempotencyFlag(fs)
	if err := parse(fs, args, "version", "reason"); err != nil {
		return err
	}
	var v map[string]any
	if err := c.call("POST", "/v1/policy-versions/"+url.PathEscape(*ver)+"/validations", c.key(*key), map[string]any{"reason": *reason}, &v); err != nil {
		return err
	}
	if *wait {
		deadline := time.Now().Add(*timeout)
		for v["status"] == "queued" || v["status"] == "running" {
			if time.Now().After(deadline) {
				c.print(v, fmt.Sprintf("validation %v still %v", v["id"], v["status"]))
				return fail(ExitRemote, "timed out waiting for validation %v", v["id"])
			}
			time.Sleep(c.pollInterval)
			if err := c.call("GET", "/v1/validations/"+url.PathEscape(fmt.Sprint(v["id"])), "", nil, &v); err != nil {
				return err
			}
		}
	}
	c.print(v, fmt.Sprintf("validation %v %v", v["id"], v["status"]))
	if v["status"] == "failed" {
		return fail(ExitRemote, "validation failed")
	}
	return nil
}

func (c *cli) validationGet(args []string) error {
	fs := c.flags("validation get")
	id := fs.String("id", "", "")
	if err := parse(fs, args, "id"); err != nil {
		return err
	}
	var v map[string]any
	if err := c.call("GET", "/v1/validations/"+url.PathEscape(*id), "", nil, &v); err != nil {
		return err
	}
	c.print(v, fmt.Sprintf("validation %v %v", v["id"], v["status"]))
	return nil
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

func (c *cli) deploy(args []string) error {
	fs := c.flags("deploy")
	site, pol, ver, val, reason := fs.String("site", "", ""), fs.String("policy", "", ""), fs.String("version", "", ""), fs.String("validation", "", ""), fs.String("reason", "", "")
	var nodes multi
	fs.Var(&nodes, "node", "target node ID (repeatable)")
	wait, timeout := fs.Bool("wait", false, ""), fs.Duration("timeout", 10*time.Minute, "")
	key := idempotencyFlag(fs)
	if err := parse(fs, args, "site", "policy", "version", "validation", "reason"); err != nil {
		return err
	}
	if len(nodes) == 0 {
		return fail(ExitInput, "--node is required")
	}
	var d map[string]any
	if err := c.call("POST", "/v1/deployments", c.key(*key), map[string]any{"site_id": *site, "policy_id": *pol, "version_id": *ver,
		"validation_id": *val, "target_node_ids": []string(nodes), "reason": *reason}, &d); err != nil {
		return err
	}
	return c.waitDeployment(d, *wait, *timeout)
}

func (c *cli) rollback(args []string) error {
	fs := c.flags("rollback")
	dep, target, val, reason := fs.String("deployment", "", ""), fs.String("target-version", "", ""), fs.String("validation", "", ""), fs.String("reason", "", "")
	wait, timeout := fs.Bool("wait", false, ""), fs.Duration("timeout", 10*time.Minute, "")
	key := idempotencyFlag(fs)
	if err := parse(fs, args, "deployment", "target-version", "validation", "reason"); err != nil {
		return err
	}
	var d map[string]any
	if err := c.call("POST", "/v1/deployments/"+url.PathEscape(*dep)+"/rollback", c.key(*key),
		map[string]any{"target_version_id": *target, "validation_id": *val, "reason": *reason}, &d); err != nil {
		return err
	}
	return c.waitDeployment(d, *wait, *timeout)
}

// waitDeployment reports a deployment and, with wait, polls until it ends.
// Only SUCCEEDED, confirmed by the nodes' active acknowledgements, is
// success (docs/07 section 2).
func (c *cli) waitDeployment(d map[string]any, wait bool, timeout time.Duration) error {
	if wait {
		deadline := time.Now().Add(timeout)
		for {
			switch d["state"] {
			case "SUCCEEDED":
				c.print(d, fmt.Sprintf("deployment %v succeeded", d["id"]))
				return nil
			case "FAILED", "CANCELLED":
				c.print(d, fmt.Sprintf("deployment %v %v", d["id"], d["state"]))
				return fail(ExitRemote, "deployment %v", d["state"])
			}
			if time.Now().After(deadline) {
				c.print(d, fmt.Sprintf("deployment %v still %v", d["id"], d["state"]))
				return fail(ExitRemote, "timed out waiting for deployment %v", d["id"])
			}
			time.Sleep(c.pollInterval)
			if err := c.call("GET", "/v1/deployments/"+url.PathEscape(fmt.Sprint(d["id"])), "", nil, &d); err != nil {
				return err
			}
		}
	}
	c.print(d, fmt.Sprintf("deployment %v accepted (%v)", d["id"], d["state"]))
	return nil
}

func (c *cli) events(args []string) error {
	fs := c.flags("events")
	site, from, to, decision := fs.String("site", "", ""), fs.String("from", "", ""), fs.String("to", "", ""), fs.String("decision", "", "")
	limit, all := fs.Int("limit", 0, ""), fs.Bool("all", false, "follow next_cursor to the end")
	if err := parse(fs, args, "site", "from", "to"); err != nil {
		return err
	}
	q := url.Values{"site_id": {*site}, "from": {*from}, "to": {*to}}
	if *decision != "" {
		q.Set("decision", *decision)
	}
	if *limit != 0 {
		q.Set("limit", strconv.Itoa(*limit))
	}
	var items []any
	for {
		var page struct {
			Items      []any   `json:"items"`
			NextCursor *string `json:"next_cursor"`
		}
		if err := c.call("GET", "/v1/security-events?"+q.Encode(), "", nil, &page); err != nil {
			return err
		}
		items = append(items, page.Items...)
		if !*all || page.NextCursor == nil {
			if c.json {
				return c.writeJSON(map[string]any{"items": items, "next_cursor": page.NextCursor})
			}
			for _, it := range items {
				b, _ := json.Marshal(it)
				fmt.Fprintln(c.out, string(b))
			}
			if page.NextCursor != nil {
				fmt.Fprintln(c.errOut, "more events: rerun with --all")
			}
			return nil
		}
		q.Set("cursor", *page.NextCursor)
	}
}

// call sends one API request and maps failures to exit codes.
func (c *cli) call(method, path, key string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return fail(ExitInput, "cannot encode the request")
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(c.ctx, method, c.server+path, rd)
	if err != nil {
		return fail(ExitInput, "invalid request")
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return fail(ExitConnection, "cannot reach the management API")
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fail(ExitRemote, "unexpected response from the server")
		}
		return nil
	}
	var prob map[string]any
	json.Unmarshal(raw, &prob)
	msg := fmt.Sprintf("%d %v: %v", resp.StatusCode, prob["code"], prob["title"])
	if d, ok := prob["detail"].(string); ok && d != "" {
		msg += " (" + d + ")"
	}
	if id, ok := prob["request_id"].(string); ok {
		msg += " [request " + id + "]"
	}
	switch {
	case resp.StatusCode == 401 || resp.StatusCode == 403:
		return fail(ExitAuth, "%s", msg)
	case resp.StatusCode == 400 || resp.StatusCode == 422:
		return fail(ExitInput, "%s", msg)
	default:
		return fail(ExitRemote, "%s", msg)
	}
}

func (c *cli) print(v any, text string) {
	if c.json {
		c.writeJSON(v)
		return
	}
	fmt.Fprintln(c.out, text)
}

func (c *cli) writeJSON(v any) error {
	enc := json.NewEncoder(c.out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// newClient never follows redirects: Go's client forwards Authorization to
// the same host on any scheme and to its subdomains, so a redirect could
// send the bearer token over plain HTTP or to another server. A 3xx is
// reported as a remote failure instead.
func newClient() *http.Client {
	return &http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// loopbackHost reports whether host is exactly localhost or a loopback IP;
// names that merely start with one (127.0.0.1.example.com) are not.
func loopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
