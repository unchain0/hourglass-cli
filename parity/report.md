# Hourglass API parity — 2026-12-10

Site: <https://app.hourglass-app.com>  
Bundle: `ecc0eacea621c69d`  
Index chunk: `cbfa611aa179d62a`  
Chunks: 34 · modules: 2673 · `src/api` modules: 41 · mode: network

## Surface

| method | endpoints |
|---|---|
| DELETE | 57 |
| GET | 116 |
| PATCH | 2 |
| POST | 86 |
| PUT | 82 |

| resource | endpoints |
|---|---|
| assistant | 1 |
| auth | 20 |
| circuit | 10 |
| fsreport | 85 |
| scheduling | 174 |
| smpw | 53 |

## Coverage

| status | endpoints | share |
|---|---|---|
| covered | 343 | 100.0% |

Covered by a generated CLI command: **343/343** (100.0%). Missing command: 0. Unresolved path: 0. Go symbols reused: 5 of 343. UI route with evidence: 254.

Every covered endpoint is reachable as `hourglass <resource> <slug>` (`hourglass api <resource> <slug>` for resources without a named subcommand). Writes are dry-run until `--yes`.

## Already covered by the Go tree

| endpoint | method | path | Go symbol |
|---|---|---|---|
| hg-104 | GET | `/api/v0.2/fsreport/users` | `hourglass.Client.GetUsers` |
| hg-126 | GET | `/api/v0.2/scheduling/av_attendant/{from}_{to}` | `hourglass.Client.GetAVAttendants` |
| hg-127 | PUT | `/api/v0.2/scheduling/av_attendant/{id}` | `hourglass.Client.SaveAVAttendantAssignee` |
| hg-174 | GET | `/api/v0.2/scheduling/mm/meeting/{from}_{to}` | `hourglass.Client.GetMeetings` |
| hg-186 | GET | `/api/v0.2/scheduling/notifications/{from}_{to}/{type}` | `hourglass.Client.GetNotifications` |

## Routes without a direct API call

The page module of these routes (router literal, lazy import and the module's relative imports) reaches no `api/` module. A call made only by a deeper child is not resolved, so this is a candidate list, not proof that no endpoint exists. Proven `no_api` actions: 0.

| id | route | evidence |
|---|---|---|
| ui-001 | `/docs/scheduling` | `src/components/authRouter.tsx:9971` |
| ui-002 | `/docs/territories` | `src/components/authRouter.tsx:10045` |
| ui-003 | `/whatsnew` | `src/components/authRouter.tsx:8271` |

## Where the surface was read

| module | endpoints |
|---|---|
| `src/api/absence.ts` | 5 |
| `src/api/address.ts` | 3 |
| `src/api/assistant.ts` | 1 |
| `src/api/attendance.ts` | 4 |
| `src/api/auth.ts` | 20 |
| `src/api/avAttendant.ts` | 7 |
| `src/api/circuit.ts` | 10 |
| `src/api/cong.ts` | 19 |
| `src/api/congRoles.ts` | 2 |
| `src/api/customAssignments.ts` | 2 |
| `src/api/e2e.ts` | 4 |
| `src/api/emergencycontact.ts` | 4 |
| `src/api/export.ts` | 1 |
| `src/api/fsgroup.ts` | 4 |
| `src/api/fsmeetings.ts` | 9 |
| `src/api/infoboard.ts` | 8 |
| `src/api/invite.ts` | 4 |
| `src/api/job.ts` | 2 |
| `src/api/maintenance.ts` | 8 |
| `src/api/meetings.ts` | 14 |
| `src/api/memorial.ts` | 2 |
| `src/api/midweek.ts` | 14 |
| `src/api/npuser.ts` | 3 |
| `src/api/otherSchedule.ts` | 5 |
| `src/api/permission.ts` | 3 |
| `src/api/publicWitnessing.ts` | 22 |
| `src/api/reportTotals.ts` | 1 |
| `src/api/reports.ts` | 9 |
| `src/api/smpw.ts` | 51 |
| `src/api/startup.ts` | 1 |
| `src/api/summary.ts` | 12 |
| `src/api/tags.ts` | 2 |
| `src/api/territory.ts` | 41 |
| `src/api/transfer.ts` | 6 |
| `src/api/user.ts` | 10 |
| `src/api/weekend.ts` | 30 |

## Reproduce

```
cargo xtask parity scan      # download, extract, rebuild catalog + contracts
cargo xtask parity gen       # rewrite src/api/*.rs
cargo xtask parity check     # drift gate (offline)
```

