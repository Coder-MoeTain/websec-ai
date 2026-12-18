# Command Center Live Scanner — Default Policy

Authorized local research lab only: `http://127.0.0.1:3000/`.

## Defaults (`config/default.yaml` → `command_center_live`)

| Setting | Default |
| --- | --- |
| Live scanner feature (`allow_live_scan` / `WEBSEC_CC_ALLOW_LIVE_SCAN`) | **enabled** |
| GPU live inference (`allow_live_infer` / `WEBSEC_CC_ALLOW_LIVE_INFER`) | **disabled** |
| Target | host `127.0.0.1`, port `3000`, protocol `http` |
| Max tool invocations per session | `3` |
| Nmap | limited port 3000 discovery |
| ZAP | passive assessment only |
| Nuclei | selected non-intrusive safe templates only |

Feature-enabled does **not** mean execution-authorized. Every live assessment still requires a valid, session-bound `authorization_v1` record. Historical Phase 8 pilot authorizations cannot be reused.

Denied by policy: external targets, other ports, arbitrary shell, exploitation, brute force, DoS, destructive requests, intrusive templates.

Independent `authorization_v1` execution-boundary enforcement is preserved.

## Immediate disable

Set the environment variable (overrides YAML):

```text
WEBSEC_CC_ALLOW_LIVE_SCAN=0
```

Accepted off values: `0`, `false`, `no`, `off`. Restart the API process after changing env if it was already loaded.

Alternatively set `command_center_live.allow_live_scan: false` in `config/default.yaml` and restart.

GPU inference stays off unless you explicitly set `WEBSEC_CC_ALLOW_LIVE_INFER=1` (not recommended for default lab use).

## Configuration mechanism

1. **YAML** — `config/default.yaml` section `command_center_live` (project default).
2. **Environment** — `WEBSEC_CC_ALLOW_LIVE_SCAN` / `WEBSEC_CC_ALLOW_LIVE_INFER` override YAML when set (see `.env.example`).
3. **Runtime policy module** — `src/web/command_center/live_policy.py`.

## Safety notes

- Do not launch scanners from configuration or unit tests that only assert policy.
- Do not modify the FROZEN model, production Model Chat, or sealed evaluation datasets when changing this policy.
