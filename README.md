# openapi-security-fuzzer

A stateful OpenAPI security fuzzing harness. It parses an OpenAPI 3.0/3.1 document,
resolves local references, builds a producer-consumer graph of operations, generates
schema-aware mutations, replays authenticated flows as additional identities to find
BOLA/IDOR bugs, probes for SQL/NoSQL/template injection and mass assignment, and stores
every campaign, endpoint, finding and raw exchange in SQLite. Results ship as valid
SARIF 2.1.0, a self-contained HTML report, and Markdown.

The repository also contains an intentionally vulnerable FastAPI target whose seeded
BOLA, SQL injection and template injection bugs are detected by the integration tests.

## Problem

Most API scanners treat a specification as a flat list of endpoints. Real APIs are
stateful: a client creates an object with one request, receives an identifier, and uses
that identifier in later requests. Object-level authorization bugs live in that gap.
A scanner that never creates a resource cannot prove that another user can read or
delete it.

This project models the flow explicitly:

1. which operation produces an identifier and where it appears in the response,
2. which operations consume that identifier in their path,
3. what the owning identity sees for a resource it created,
4. what a second identity and an anonymous client see when the same request is replayed.

Injection probes are then applied to the exact query and body fields declared by the
schema, using typed boundary values and curated payload families rather than random
strings.

## Features

- OpenAPI 3.0 and 3.1 documents in JSON or YAML.
- Local JSON Pointer reference resolution with chained reference support and circular
  reference protection.
- Producer-consumer graph with confidence-scored edges and a deterministic topological
  execution order.
- Typed mutation engine: int32/int64 overflow, zero and negative identifiers, empty and
  overlong strings, null bytes, invalid formats, enum escapes, deliberate type confusion,
  SQL injection, NoSQL operator injection, SSTI probes and mass-assignment fields.
- Multi-identity BOLA replay with owner baseline, second identity and anonymous probe.
- SQL injection detection through result-set expansion and error-based signals.
- NoSQL operator detection, template marker detection and mass-assignment reflection.
- SQLite campaign history with forward-only migrations and parameterized queries.
- SARIF 2.1.0, HTML and Markdown reports; every finding keeps redacted request/response
  evidence.
- FastAPI campaign API and a React + TypeScript dashboard with loading, error and empty
  states, coverage tables, severity filters and a response diff viewer.
- Docker Compose stack with health checks for the API, the bundled target and the web
  frontend.
- Deterministic scans: the same seed and the same specification produce the same mutation
  set and the same finding fingerprints.

## Architecture

```mermaid
flowchart LR
    SPEC[OpenAPI 3.0 or 3.1 JSON/YAML] --> REFS[Local reference resolver]
    REFS --> GRAPH[Producer-consumer graph]
    GRAPH --> ENGINE[Typed mutation engine]
    GRAPH --> REPLAY[BOLA identity replay]
    ENGINE --> PROBES[Injection and mass-assignment probes]
    REPLAY --> FINDINGS[Findings with evidence]
    PROBES --> FINDINGS
    FINDINGS --> DB[(SQLite campaign store)]
    FINDINGS --> SARIF[SARIF 2.1.0]
    FINDINGS --> HTML[HTML and Markdown]
    DB --> API[FastAPI campaign API]
    API --> WEB[React dashboard]
    TARGET[Bundled vulnerable target] -. integration fixture .-> PROBES
    TARGET -. integration fixture .-> REPLAY
    SARIF --> CI[CI gate]
```

The scan pipeline is sequential and budgeted. Each request is recorded as an
`HttpExchange` with the identity that sent it, the request method, URL, redacted headers
and body, plus the response status, redacted headers, body and latency. Findings are
deduplicated by a SHA-256 fingerprint over rule, method, path, parameter and identity.

## How the core algorithms work

### 1. Local reference resolution

References use RFC 6901 JSON Pointers (`#/components/schemas/Item`). The resolver walks
the whole document once:

- `~1` decodes to `/` and `~0` to `~`, after percent-decoding the fragment.
- A chained reference such as `A -> B -> C` is followed until a concrete schema is
  reached.
- The resolver keeps the active reference stack. If a reference is already on the stack,
  it is replaced with `{"$circular": "<ref>"}`, so recursive schemas terminate.
- External references are rejected instead of being fetched. This keeps a scan offline
  and prevents a malicious specification from turning the scanner into an SSRF proxy.
- With `strict=False` (the graph default) unresolved references are recorded on the
  graph instead of aborting the scan; the affected schema degrades to type `any`.

Resolution is linear in the number of document nodes (plus pointer lookup), and the
cycle guard bounds recursion depth at 64.

### 2. Producer-consumer graph

For every operation the builder extracts path/query parameters, request body schema,
response schemas and declared security requirements. A producer is an operation whose
2xx response contains an identifier-shaped property (`id`, `uuid`, `key`, `*_id`,
`*Id`). A consumer is an operation with a path parameter. The builder scores each
producer/consumer pair:

```text
score = 0.45 * [same collection]
      + 0.25 * [response schema title matches the collection]
      + 0.20 * [parameter name matches id/uuid/key/<resource>_id]
      + 0.10 * [the operations share a tag]

edge exists iff score >= 0.55
```

The highest-scoring producer for each consumer path parameter is selected, with ties
broken by node id so the graph is stable. Execution order is a Kahn topological sort
over the edge set, with a deterministic priority of
`(number of path parameters, method rank, path)`. Nodes that remain in a cycle are
appended in the same order and reported in the graph's `cycles` list.

For example, `POST /items` returning `{"id": 1, "name": "widget"}` produces the
extraction pointer `/id`, and `GET /items/{item_id}` consumes it. The edge carries the
pointer, the parameter name and the confidence score.

### 3. Typed mutation engine

For each mutable field with schema type `tau`, the engine composes:

```text
M(field) = B(tau) cup C(tau) cup I(tau)
```

- `B(tau)` boundary values: int32/int64 limits, zero, negative values, empty strings,
  long strings, null bytes, invalid dates/emails/UUIDs, invalid enum values.
- `C(tau)` deliberate type confusion: a string for an integer, an object for a string,
  an array for an object, and the reverse. Array and object properties are fuzzed as
  whole values in addition to their nested scalar fields, so a `tags: []` field also
  receives a string and an object probe, and a nested object receives a string and an
  array probe.
- `I(tau)` injection probes: SQL tautologies and parse errors, NoSQL operator objects,
  and template expressions with evaluation markers.

Payload selection is seeded per field:

```text
rng_seed = SHA-256(scan_seed + "|" + node_id + "|" + field + "|" + location)[:8]
```

Each SQL injection sample always contains one tautology and one parse-error payload; each
template sample contains a marker expression; the remaining slots are drawn by the seeded
generator. A field is capped at 16 mutations, and a scan is capped at the request budget
(default 500). Mass-assignment probes add undocumented fields such as `is_admin`,
`role`, `owner`, `balance` and `tenant_id` to object request bodies.

### 4. BOLA detection

For each graph edge the scanner:

1. creates a resource as identity A (the owner) and extracts the identifier,
2. sends the consumer request as A to record the owner baseline,
3. creates a fresh resource for each probe identity,
4. replays the same consumer request as identity B and as an anonymous client,
5. flags a finding when a probe receives a 2xx response.

| Probe result | Evidence comparison | Severity | Confidence |
| --- | --- | --- | --- |
| 2xx | same object fields ignoring identifier keys | critical | high |
| 2xx | empty body (for example DELETE) | high | medium |
| 2xx | body differs from the owner baseline | high | medium |
| 4xx/3xx | not flagged | n/a | n/a |

Identifier keys (`id`, `uuid`, `key`, `*_id`, `*Id`) are ignored during comparison
because each replay uses a freshly created resource.

### 5. Injection and mass-assignment detection

For each operation with injectable query/body fields, one benign baseline is recorded.
Each mutation is then classified against that baseline:

- **SQL injection, data expansion:** `json_record_count(probe) - json_record_count(baseline) > 0`
  for a tautology payload.
- **SQL injection, error based:** a SQL metacharacter payload changes a sub-400 baseline
  into a 5xx response or introduces a database error signature.
- **NoSQL injection:** an operator object expands the result set or triggers a database
  error signature.
- **Template injection:** the payload marker (`49` or `7777777`) appears in the probe
  response and not in the baseline.
- **Mass assignment:** an undocumented field is present in the probe response with a value
  different from the baseline.

This evidence-first approach avoids flagging a changed status code alone as an injection.

## Quickstart

The default demo uses Python 3.11+ (tested on 3.12) and Node 20+.

```bash
git clone https://github.com/Aria-Abbasi/openapi-security-fuzzer.git
cd openapi-security-fuzzer

python3 -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"

cd web && npm install --no-audit --no-fund && cd ..
```

Start the intentionally vulnerable target in one terminal:

```bash
python -m openapi_security_fuzzer.sample_target --port 8081
# or: osf target --port 8081
```

Obtain the two demo identities:

```bash
ALICE_TOKEN=$(curl -s http://127.0.0.1:8081/auth/token \
  -H 'content-type: application/json' \
  -d '{"username":"alice","password":"alice-password"}' | python -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')

BOB_TOKEN=$(curl -s http://127.0.0.1:8081/auth/token \
  -H 'content-type: application/json' \
  -d '{"username":"bob","password":"bob-password"}' | python -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')
```

Run the scan:

```bash
osf scan \
  --spec sample_target/openapi.json \
  --target http://127.0.0.1:8081 \
  --auth "alice=Authorization:Bearer $ALICE_TOKEN" \
  --auth "bob=Authorization:Bearer $BOB_TOKEN" \
  --seed 2024 \
  --output-dir artifacts \
  --fail-on high
```

The command prints a severity summary, writes `artifacts/sarif.json`,
`artifacts/report.html` and `artifacts/summary.md`, and stores the campaign in
`osf.db`. It exits with code 1 when a finding meets the `--fail-on` threshold, and code
2 for specification or configuration errors.

Start the campaign API and dashboard:

```bash
osf serve                       # http://127.0.0.1:8000
npm --prefix web run dev        # http://127.0.0.1:5173
```

The Vite dev server proxies `/api` to the FastAPI service. The dashboard can load the
bundled specification, accept an uploaded OpenAPI JSON document, and run a scan with
optional Alice/Bob bearer tokens.

### Make targets

```bash
make install                    # create .venv, install Python and web dependencies
make test                       # pytest plus Vitest
make lint                       # ruff
make typecheck                  # tsc --noEmit (strict)
make build                      # typecheck plus Vite production build
make run                        # FastAPI API on :8000 and sample target on :8081
```

When a shared environment is already provisioned, point `make` at its interpreter:

```bash
make test PYTHON=/path/to/venv/bin/python
```

## Configuration

All variables are read directly from the process environment. There is no hidden
`.env` parser; export the values or let your process manager inject them.

| Variable | Default | Used by | Purpose |
| --- | --- | --- | --- |
| `OSF_DB_PATH` | `osf.db` | API, CLI | SQLite file for campaigns, endpoints and findings. |
| `OSF_HOST` | `127.0.0.1` | API, CLI | Bind address for the campaign API. |
| `OSF_PORT` | `8000` | API, CLI | Bind port for the campaign API. |
| `OSF_LOG_LEVEL` | `info` | API, CLI | Structured JSON log level (debug/info/warning/error/critical). |
| `OSF_TARGET_URL` | `http://127.0.0.1:8081` | CLI | Default target base URL for `osf scan`. |
| `OSF_SPEC_PATH` | `sample_target/openapi.json` | CLI | Default OpenAPI document for `osf scan` and `osf graph`. |
| `OSF_SEED` | `1337` | CLI, API | Default deterministic mutation seed. |
| `OSF_MAX_REQUESTS` | `500` | CLI, API | Per-scan request budget. |
| `OSF_REQUEST_TIMEOUT` | `10.0` | CLI, API | Per-request timeout in seconds. |
| `OSF_AUTH_ALICE` | unset | CLI | Default identity A in `name=Header:Value` form. |
| `OSF_AUTH_BOB` | unset | CLI | Default identity B in `name=Header:Value` form. |
| `OSF_CORS_ORIGINS` | `http://127.0.0.1:5173,http://localhost:5173` | API | Comma-separated browser origins allowed to call the API. |
| `OSF_SAMPLE_TARGET_URL` | `http://127.0.0.1:8081` | CLI | Base URL used by `osf target` when deriving its host and port. |
| `OSF_FAIL_ON` | `none` | CLI | Default CI gate: none/low/medium/high/critical. |
| `OSF_SAMPLE_SECRET` | demo value | Sample target | HMAC secret used to sign demo bearer tokens. |
| `OSF_SAMPLE_DB` | `sample_target.db` | Sample target | SQLite file for the demo target. |
| `VITE_API_BASE` | `/api` | Dashboard build | API base path or absolute URL used by the browser client. |

Copy `.env.example` to your own environment configuration or export the values directly.
The sample target passwords (`alice-password`, `bob-password`) are intentionally public
and exist only for the local demonstration.

## Campaign API

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/` | Service metadata and endpoint index. |
| `GET` | `/healthz` | Database health and schema version. |
| `GET` | `/rules` | Detection rule catalog with CWE metadata. |
| `GET` | `/sample-spec` | The bundled vulnerable target's OpenAPI document. |
| `POST` | `/campaigns` | Validate a specification, plan a campaign, optionally execute it. |
| `GET` | `/campaigns` | Paginated campaign history. |
| `GET` | `/campaigns/{id}` | Campaign detail with endpoint coverage. |
| `GET` | `/campaigns/{id}/findings` | Paginated findings with severity filtering. |
| `GET` | `/campaigns/{id}/endpoints` | Persisted operation coverage. |
| `POST` | `/campaigns/{id}/run` | Re-run a stored specification with optional one-time identities. |
| `GET` | `/findings/{id}` | One finding with redacted evidence. |
| `GET` | `/stats` | Global campaign and finding aggregates. |

Errors use a stable envelope:

```json
{
  "error": {
    "code": "invalid_spec",
    "message": "OpenAPI document is missing the openapi version field"
  },
  "request_id": "f3c1a9d2e4b5"
}
```

Scan credentials are accepted in the request body, used for that execution only, and
never written to SQLite. The `/run` endpoint therefore performs an anonymous replay
unless credentials are supplied again.

## Testing

The suite is fully offline. Async integration tests use
`httpx.ASGITransport` against an in-process copy of the vulnerable target and a fresh
temporary SQLite database per test.

```bash
# Python: 99 tests, zero skips, zero failures
python -m pytest -q

# Dashboard unit tests, strict type check and production build
cd web
npm run test:run
npm run typecheck
npm run build
```

`make test` runs the same Vitest command through the `test:run` script. The root
`sample_target/openapi.json` is the CLI default; the package copy served by
`GET /sample-spec` is byte-identical, and a test enforces that invariant.

Covered scenarios include:

- nested, chained and circular reference resolution, pointer escaping and external-ref
  rejection;
- graph edges, extraction pointers, execution order and cycle handling;
- deterministic mutations, typed boundaries, type confusion, injection families, enum
  escapes and mass-assignment fields;
- SARIF 2.1.0 required fields and validator negative cases;
- BOLA detection against the bundled target and a hardened ownership-checking control;
- SQL injection, SSTI, NoSQL operator injection and mass assignment, each with a negative
  control;
- campaign CRUD, pagination, severity filters, migrations and structured API errors;
- CLI graph, plan-only scan, campaign inspection and report regeneration;
- end-to-end detection of the seeded BOLA and SQL injection bugs, deterministic finding
  fingerprints for a fixed seed, and budget truncation.

The end-to-end test asserts that the bundled target yields at least one `bola-idor`
finding on `GET /items/{item_id}` for Bob and at least one SQL injection finding on
`GET /search`. It also asserts the SARIF document validates before being written.

## Security and performance trade-offs

**The bundled target is deliberately vulnerable.** It exists to prove detection. Do not
deploy it, and do not point it at real data.

**Credential handling.** Identities are held in memory for one scan. Evidence redacts
`Authorization`, `Cookie`, `Set-Cookie`, `Proxy-Authorization`, `X-Api-Key` and
`X-Auth-Token` headers. Campaign rows store only the specification, target URL, seed,
statistics and findings. Logs are JSON lines and redact bearer tokens.

**Target scope.** The API accepts any http/https target URL and will send requests to it.
That is the purpose of a fuzzer, but it is also an SSRF surface. Bind the API to
`127.0.0.1`, run it on a trusted network, and never expose it publicly without an
authenticating reverse proxy. The API itself is intentionally unauthenticated for local
use.

**Reference policy.** External references are rejected rather than fetched, which avoids
specification-driven SSRF and keeps scans reproducible offline.

**Request volume.** Scans are sequential and bounded by `OSF_MAX_REQUESTS`. The default
scan of the ten-operation sample target uses roughly 100 requests with two identities.
Higher `--max-mutations` values increase coverage linearly but can mutate state; use a
staging environment or a disposable database.

**Persistence.** SQLite runs in WAL mode with a busy timeout and one writer. This is
sufficient for a developer tool and keeps installation dependency-free. A multi-user
deployment should move campaigns and findings to PostgreSQL; the repository layer is
isolated in `server/db.py` for that reason.

**Detection limits.** Only local references are supported. Request bodies must be JSON
for mutation and injection analysis. BOLA producers must be creatable without unresolved
path parameters. SQL injection detection relies on result-set expansion or error
signatures, so a blind, time-based injection that changes neither is not reported.
Template detection depends on the marker being rendered; a sandboxed template engine may
safely return the literal expression. These limits are intentional: the scanner reports
evidence, not guesses.

## Repository layout

```text
.
├── openapi_security_fuzzer/
│   ├── parser/              # loader, JSON Pointer resolver, schema helpers, graph
│   ├── mutators/            # payload catalog and deterministic mutation engine
│   ├── scanners/            # request planning, bola_idor replay, injection probes, runner
│   ├── reporters/           # SARIF 2.1.0, HTML, Markdown
│   ├── server/              # FastAPI app, Pydantic schemas, SQLite repository
│   ├── sample_target/       # intentionally vulnerable FastAPI target and spec
│   ├── cli.py               # Typer commands
│   ├── config.py            # environment-backed settings
│   ├── findings.py          # rule catalog and finding model
│   └── http.py              # async executor, evidence capture, redaction
├── tests/                   # 99 pytest tests covering unit, API, CLI and end-to-end
├── web/
│   ├── src/
│   │   ├── components/      # dashboard, campaign, finding and diff views
│   │   ├── hooks/           # resource and hash-route hooks
│   │   ├── lib/             # severity, diff, formatting, coverage, router
│   │   ├── api.ts           # typed fetch client
│   │   └── styles.css       # hand-written responsive CSS
│   ├── package.json
│   └── vite.config.ts
├── sample_target/openapi.json   # bundled target specification (mirror)
├── docker-compose.yml
├── Dockerfile
├── Dockerfile.web
├── Makefile
├── pyproject.toml
└── README.md
```

## Docker

```bash
docker compose up --build
# API:    http://127.0.0.1:8000
# Target: http://127.0.0.1:8081
# Web:    http://127.0.0.1:5173
```

The compose file pins image tags, uses named volumes for both SQLite files, and gives
every application service a health check. Docker is not required to run the test suite.

## License

MIT. Copyright (c) 2024 Aria Abbasi. See [LICENSE](LICENSE).
