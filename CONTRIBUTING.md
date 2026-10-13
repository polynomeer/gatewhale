# Contributing to GateWhale

Implementation rules live in [AGENTS.md](AGENTS.md) and the stage plan in
[docs/work_plan.md](docs/work_plan.md). This file defines how changes are
recorded in git.

## Commit messages

Commit messages are written in **English** and follow
[Conventional Commits 1.0](https://www.conventionalcommits.org/en/v1.0.0/)
together with the widely used "seven rules" of a good commit message.

```
<type>(<scope>): <imperative summary>

<body: what changed and why, wrapped at 72 columns>

Refs: <task id>, <requirement / test / invariant ids>
<other trailers>
```

### Header

- `type` is one of:

  | type | use for |
  |---|---|
  | `feat` | new user-visible or data-plane behavior |
  | `fix` | bug fix |
  | `security` | change to a security invariant, threat mitigation, or hardening |
  | `test` | adding or fixing tests or test harnesses only |
  | `refactor` | code change without behavior change |
  | `perf` | performance improvement with measurement attached |
  | `docs` | documentation, ADRs, reports |
  | `build` | build system, dependencies, version lock, containers |
  | `ci` | CI configuration |
  | `chore` | tooling and repository maintenance |
  | `revert` | reverting a previous commit |

- `scope` is optional, lowercase, and names the affected area:
  `engine`, `inspection`, `policy`, `control`, `agent`, `cli`, `storage`,
  `telemetry`, `envoy`, `deploy`, `tests`, `specs`, `adr`, `docs`,
  `claude`.
- The summary uses the imperative mood ("add", not "added" or "adds"),
  starts in lowercase (ID tokens such as `T03` or `INV01` are fine), and has
  no trailing period.
- The whole header is at most 72 characters (aim for 50).
- Append `!` after the type/scope for breaking changes to a public
  contract (`specs/`, API, policy schema, event schema), and add a
  `BREAKING CHANGE:` trailer.

### Body

- Separate the body from the header with a blank line.
- Wrap at 72 columns.
- Explain *what* and *why*, not *how*. Mention the security invariant or
  requirement the change protects when relevant.
- State test evidence honestly: name the commands that were run, and mark
  anything not run as "not run". Never present a target as a measured
  result.

### Trailers

- `Refs:` lists the work-plan task ID and the related `FRxx`, `NFxx`,
  `INVxx`, `Txx`, `ADRxxx`, or `OQxx` identifiers.
- `BREAKING CHANGE:` describes the contract break and migration.
- `Co-Authored-By:` credits pair or AI authors.

### Example

```
feat(engine): hold request headers until the final body verdict

Return CONTINUE for the header phase only after the buffered body has
been inspected, so the origin receives neither headers nor body before
an allow decision. Engine errors map to an immediate 5xx response.

Tested: make test-integration (T01, T03, T04 pass; T13 not run).

Refs: S0-05, FR03, INV01, T03, T04
```

## Commit granularity

- One logical change per commit; one work-plan task normally maps to one
  commit. Split unrelated changes.
- Each commit should build and pass `make check`. Code, contract changes,
  and tests for the same behavior go in the same commit.
- Never commit secrets, tokens, raw request bodies, or local evidence that
  contains them.
- Do not rewrite history that has been pushed.

## Enforcement

A `commit-msg` hook checks the header format, length, case, blank line,
and English-only text. Enable it once per clone:

```bash
git config core.hooksPath .githooks
```

## Branches and pull requests

- `main` stays releasable. Work happens on `stage/<id>` or
  `<type>/<short-topic>` branches when collaborating; a solo stage may be
  committed directly on `main` before the first remote review exists.
- PR descriptions list the problem, resulting behavior, related IDs,
  commands actually run with results, and remaining risks (see
  `docs/13_implementation_guide.md` section 5).
