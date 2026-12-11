# Recorded site fixtures

One file per endpoint id listed in `../verified.json`:

```json
{
  "recorded_at": "2026-12-10T12:00:00Z",
  "request": { "method": "GET", "path": "/api/v0.2/...", "params": {}, "query": {} },
  "response": { "status": 200, "body": {} }
}
```

`tests/generated.rs::verified_ids_have_replayable_fixtures` checks that every id
in the registry has a fixture whose method and path match the generated spec.
No fixture, no `verified` count.
