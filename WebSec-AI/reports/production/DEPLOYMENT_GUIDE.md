# Deployment guide

## Localhost research workstation (default)

```powershell
$env:WEBSEC_API_TOKEN = "<long-random-token>"
.\.venv\Scripts\python -m src.web --host 127.0.0.1 --port 8765
```

Open http://127.0.0.1:8765 and paste the token into the auth gate.

## Docker CPU

```powershell
$env:WEBSEC_API_TOKEN = "<long-random-token>"
docker compose --profile cpu up --build
```

Compose sets production fail-closed defaults: auth required, live scan off, live infer off, sessions persisted under `./logs`.

The published port remains bound to `127.0.0.1` on the host.

## Public bind (discouraged)

Requires both:

- `WEBSEC_ALLOW_PUBLIC_BIND=1`
- Configured `WEBSEC_API_TOKEN` or `WEBSEC_API_TOKENS`

Place TLS termination and IP allowlisting at a reverse proxy.

## Production flags

`WEBSEC_ENV=production` and `WEBSEC_PRODUCTION=1` are equivalent for fail-closed mode. Either flag requires configured API tokens, disables open access, and forces live scan/infer off.

## Lab containment

Live scanners may target only `http://127.0.0.1:3000`. See `LAB_CONTAINMENT.md`.

## Health

- `GET /health/live`
- `GET /health/ready` (HTTP 503 when not ready; production requires auth configured)
- `GET /health/model`
- `GET /health/storage`
