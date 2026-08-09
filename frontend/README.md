# Phase 6 frontend — single page, no framework

Vanilla HTML/CSS/JS. Five states: `idle | loading | clean | issues | error`.

## Serving

Served statically from FastAPI (same origin, no CORS needed):

```bash
uvicorn app.main:app --reload   # open http://localhost:8000
```

The static mount is registered after the API routes, so `/api/scan` and
`/health` always win path matching. `/docs` and `/openapi.json` are
unaffected.

## Cross-origin dev

To run the frontend standalone (`python -m http.server`), set the backend
origin before `app.js` loads. Put this in a `<script>` tag above the
`app.js` include:

```html
<script>window.API_BASE = "http://localhost:8000";</script>
```

The backend's CORS middleware (Phase 1) already allows the origin configured
via `CORS_ORIGIN` (default `*` for dev).

## Behavior notes

- The Scan button stays disabled until the input is non-empty.
- All expected scan failures arrive as HTTP 200 with `{"status": "error",
  "reason": ...}` and are mapped to inline messages; non-2xx and network
  failures get a generic message.
- Finding cards render server-ordered findings sorted by severity; all
  text is set via `textContent` (finding text originates from the LLM).
- Each card shows its advisory ID (e.g. `GHSA-xxxx` / `MAL-2026-xxxx`)
  linking to osv.dev; multiple advisories for one package render as
  separate cards. Curated-IOC findings carry their own advisory IDs, so
  they link out too.
- "Copy fixed line" uses `navigator.clipboard` with an `execCommand`
  fallback for insecure contexts.
