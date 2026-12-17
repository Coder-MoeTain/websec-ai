# Deployment guide

## Localhost research workstation (default)

```powershell
$env:WEBSEC_API_TOKEN = "<long-random-token>"
.\.venv\Scripts\python -m src.web --host 127.0.0.1 --port 8765
```

Open http://127.0.0.1:8765 and paste the token into the auth gate.

## Docker CPU

```bash
export WEBSEC_API_TOKEN=...
docker compose --profile cpu up --build
```

## Public bind (discouraged)

Requires both:

- `WEBSEC_ALLOW_PUBLIC_BIND=1`
- Configured `WEBSEC_API_TOKEN` or `WEBSEC_API_TOKENS`

Place TLS termination and IP allowlisting at a reverse proxy.

## Health

- `GET /health/live`
- `GET /health/ready` (requires auth configured)
- `GET /health/model`
- `GET /health/storage`
