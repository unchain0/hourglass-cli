# Hourglass parity — site → API → CLI (2026-12-10)

## Result

The Hourglass web client does not publish OpenAPI or documentation (`/openapi.json`,
`/swagger.json`, `/api/v0.2` return 404). The surface was recovered from what the
browser actually loads: **343 endpoints** under `/api/v0.2`, across 6
resources, each with **one CLI command**.

The pipeline is a Rust binary from this repository, with no Python:

```bash
cargo xtask parity scan    # download the client, extract the surface, rebuild everything
cargo xtask parity gen     # rewrite crates/hourglass/src/api/*.rs from the catalog
cargo xtask parity check   # offline drift + catalog shape gate
```

The parity gate separates four counters:

```
$ cargo run -q -p hourglass --bin hourglass -- parity
endpoints=343 mapped=343 conformant=343 verified=0 missing=0 unverified=343
mapped=100.0% conformant=100.0% verified=0.0%
exit=0
```

- **mapped** — a generated command exists for the endpoint.
- **conformant** — the command produces exactly the method, path, query, and body
  the site's TS module produces, proven offline against the registry and a local
  mock (nothing leaves the network).
- **verified** — a recorded site fixture exists and is replayed by a test. Only the
  owner authorizes recording; therefore it remains 0.
- **missing** — endpoint without a command. `parity` exits 1 if any exist.

## Write contract

- **`--param` exists only where there is a placeholder.** The generator requires
  exactly the path variables; no TS signature argument becomes a discarded value.
  `smpw delete-user` no longer asks for a `--param user` that did not go into the URL.
- **One value per segment.** The extractor names repeated placeholders from the
  source expression: `/reports/{userId}/{id}`, not `/{id}/{id}`. The generator and
  client reject templates with repeated placeholders.
- **Measured verb, not guessed.** The ternary's `url`/`method` pair is resolved
  for both branches; `save` writes get the creation path on POST and the update
  path on PUT. A verb that cannot be measured aborts the scan.
- **Body validated before the socket.** With declared fields, the body must contain
  exactly those fields; with `body_required` and no fields (writes sending an opaque
  object), the body is required but free-form; otherwise, a body is rejected.
  `assistant chat` no longer goes out empty.

## Security guardrails

- Base URL is only `https://app.hourglass-app.com` (or loopback HTTP for the
  harness); userinfo, path, query, and lookalike hosts are rejected.
- Cookies are stored with `origin` and rejected if the file belongs to another host
  or has no origin; `auth webauthn` rewrites it with the origin.
- `rpId` must be `hourglass-app.com` and match the credential; the assertion origin
  is the `WEB_ORIGIN` constant, never the `begin` response.
- Credential/token files are written and read as `0600`; an open mode fails before
  parsing.
- `--json`, dry-run, plan `Debug`, and error bodies pass through secret/token/XSRF/cookie/key
  redaction.
- Redirects are not followed and absolute URLs are rejected in the session.

## Reproducible method

`cargo xtask parity scan` does, in order:

1. downloads the shell (`https://app.hourglass-app.com/`) and the JS assets;
2. follows chunk imports recursively (`assets/x.js` and `./x.js`) — **34
   chunks, 13 MB**;
3. downloads the public source maps — **33 useful maps** (1 returns 403 and is
   disposable: `rolldown-runtime`); stores the `sourcesContent` modules;
4. resolves `api.get/post/put/delete/patch` and the builders
   `fsReportPath`/`schedulingPath`/`smpwPath`/`circuitPath`, including class
   bases, static fields, and the ternary's `url`/`method` pair, resolved
   **per branch**;
5. writes `crates/hourglass/parity/endpoints.json`,
   `crates/hourglass/parity/contracts.json`, and
   `crates/hourglass/parity/report.md`.

Each catalog row has:

| field | content |
| --- | --- |
| `id` | `hg-NNN`, deterministic by `(path, method)` order |
| `action` | first TS symbol that emits the call |
| `ui_route` | SPA route whose module imports the resource, when there is evidence |
| `method`, `path_template` | verb and template with `{name}` |
| `auth` | `session` or `webauthn` (the three steps the client calls without a session) |
| `request_fields` | `params` (path placeholders only), `query`, `body` |
| `response_type`, `response_fields` | TS return type and fields of the declared `interface` |
| `evidence` | `file`, byte `offset`, and the literal that produced the row |
| `go_symbol` | historical provenance from the Go method that covered the endpoint, when the `// Endpoint:` annotation matched |
| `cli_command` | exact command (`hourglass <resource> <slug>`) |
| `status` | `covered`, `missing`, or `unresolved` |
| `module`, `symbols`, `resource`, `scope` | provenance and classification |

`crates/hourglass/parity/endpoints.json` also contains `ui_actions`: routes whose page module
(router component → lazy import → relative imports) does not reach an `api/` module.
It is a candidate list, not proof that an endpoint is absent: a deeper child may
call the API. Today there are 3 (`/docs/scheduling`,
`/docs/territories`, `/whatsnew`); routes whose lazy target is not in a source map
are left out instead of becoming a false `no_api`.

The scan accepts `--sources-dir` (runs offline over already recovered modules),
`--cache` (stores chunks, maps, and modules), and `--check` (compares the rebuilt
catalog with the committed one). With the same modules it reproduces 343
identical endpoints, method and path, without network access.

Audit anchors (2026-12-10):

| item | value |
| --- | --- |
| shell | redirects to `/v2/page/app/` |
| entry chunk | `index-EnQ7sKzo.js`, sha256 `cbfa611aa179d62a0619465a5da4c173c4b9e4f0a93e06e2e951a8aecf16d7e8` |
| chunks / maps / api modules | 34 / 33 / 41 |
| surface source | 2,673 modules in `sourcesContent` |
| endpoints | 343 |

## Inventory

| method | endpoints |
| --- | ---: |
| GET | 116 |
| POST | 86 |
| PUT | 82 |
| DELETE | 57 |
| PATCH | 2 |
| **total** | **343** |

| resource | endpoints | coverage |
| --- | ---: | --- |
| `scheduling` | 174 | schedules, meetings, territories, public witnessing, maintenance, SMPW zones |
| `fsreport` | 85 | reports, users, congregation, attendance, transfers |
| `smpw` | 53 | zones, shifts, pairings, SMPW reports |
| `auth` | 20 | login, credential, 2FA, passkeys/WebAuthn |
| `circuit` | 10 | circuit, co-reg, codes |
| `assistant` | 1 | assistant chat (direct fetch, does not use the `ky` client) |

The former Go tree was replaced by the Rust implementation. The catalog preserves
historical provenance for 5 endpoints matched by the `// Endpoint:` annotation
(`GetUsers`, `GetAVAttendants`, `SaveAVAttendantAssignee`, `GetMeetings`,
`GetNotifications`); all 343 commands now live in the Rust CLI.

## Deterministic generation

`cargo xtask parity gen` reads `crates/hourglass/parity/endpoints.json` + `crates/hourglass/parity/contracts.json`
(route params, query keys, body fields, and response type extracted from the TS
modules) and emits:

- `crates/hourglass/src/api/<resource>.rs` — one `EndpointSpec` table per
  resource, with id, action, slug, method, path, params, query, body, and scope;
- `crates/hourglass/src/api/mod.rs` — `Method`, `Scope`, `EndpointSpec`,
  `RESOURCES`, `find(resource, slug)`, `by_id(id)`, and the input sha256.

Rules:

- no path is written by hand; all come from the catalog;
- slug is the `action` in kebab-case, with a method/index suffix only when there is
  a collision within the resource (deterministic by id order);
- generated files carry `#[rustfmt::skip]` and are byte-identical to what the
  generator emits;
- `cargo xtask parity check` regenerates in memory and fails if any file drifts,
  if an endpoint loses its command, or if the method/resource histogram changes;
- original TS modules are not versioned (third-party code); the derived contract
  is, and reproduces byte for byte from the same sources.

## Commands and safety

The client (`crates/hourglass/src/client.rs`) validates the plan before opening a socket:

- `--param` is required for every `{placeholder}`; an unknown key fails;
- `--query` is rejected when the TS module declares keys and the key is not
  among them;
- `--body` accepts literal JSON or `@file`; GET with a body fails;
- POST/PUT/DELETE/PATCH are **dry-run by default** and require `--yes`; `--dry-run`
  forces the plan for any method. All 227 writes start blocked.

Hand-written commands remain available: `auth webauthn` (P-256 assertion
with the existing credential, layout verified byte by byte), `auth status`,
`rejections`, and `notifications`.

## Offline contract harness and the `conformant` counter

`crates/hourglass/src/conform.rs` builds the expected request **without looking at the generated registry**:
method and path come from `crates/hourglass/parity/endpoints.json`; query and body keys come from
`crates/hourglass/parity/contracts.json`. The observed request comes from the client's own plan (the
`parity` counter) and, in tests, from bytes captured on the wire
(`tests/conformance.rs`). Because both ends do not share a source, a one-character typo in
`crates/hourglass/src/api/*.rs` shows up as a divergence.

- `tests/conformance.rs` starts a mock on `127.0.0.1` with `wiremock`, answers
  `200 {}` to everything, runs the **343 commands**, and compares method, path, query
  (order irrelevant, decoded values), and body (JSON equality). Zero external
  network access.
- The mock runs with `confirmed = true` **in-process**, over loopback: the
  harness does the confirmation, not a CLI `--yes`. No write reaches the site.
- Sensitivity proof: `one_character_path_mutation_is_caught_on_the_wire` replaces
  `passkeys` with `passkeyz` in a copy of `EndpointSpec`, sends it, and requires
  the comparison to fail reporting the expected and observed path.
- In the gate: the same mutation applied to the generated file drops
  `conformant=340`, and `parity` exits 1.

## Fixtures and the `verified` counter

`crates/hourglass/verified.json` lists verified ids. An id only counts if
`crates/hourglass/fixtures/<id>.json` exists with `request.method`,
`request.path`, `response.status`, and `recorded_at`, and the test
`verified_ids_have_replayable_fixtures` passes. No fixture, no count. Today the
list is empty: recording fixtures requires an authorized session against the site.

## Gates

```
cargo xtask parity check                       exit 0
bash crates/xtask/ci.sh                        exit 0 (mapped=343 conformant=343 verified=0 exit=0)
cargo fmt --all --check                        exit 0
cargo clippy --all-targets -- -D warnings      exit 0
cargo nextest run                              exit 0 · 50/50
cargo run -q -p hourglass --bin hourglass -- parity            exit 0 · conformant 343/343, verified 0/343
```

`ci.sh` fails on drift, if `mapped` drops below 343, if
`conformance.len() != total - conformant`, or if the `parity` exit code
disagrees with its own `conformant`.
