# Designated-lab containment

Live scanner and offensive-adjacent execution is restricted to the designated lab:

- URL: `http://127.0.0.1:3000`
- Host: `127.0.0.1`
- Port: `3000`

Authorization records cannot expand this allowlist. Public IPs, hostname aliases (`localhost`, `::1`), integer/hex IP forms, and other ports are denied at the authorization boundary and again at the adapter execution boundary.

## Always denied tools

These tools stay denied even when a lab session is authorized:

- `sqlmap_scan` / `sqlmap_run`
- `dalfox_scan`
- `ffuf_scan`
- `katana_crawl`

## Lab scanners that may run only against the designated lab

After operator authorization and the live-scan feature gate:

- `nmap_scan` (port 3000 only)
- `zap_passive_or_active` (passive)
- `nuclei_scan` (non-intrusive templates)

Production mode (`WEBSEC_ENV=production` or `WEBSEC_PRODUCTION=1`) forces live scan and live infer off, and the adapter boundary refuses active scans.

## Enforcement points

- `research/lab_scope.py`
- `research/authorization_v1/boundary.py`
- `research/tool_registry_v1/authorization.py`
- `research/phase8_command_center_v1/live_orchestrator.py` (`bind_authorization`)
- Command Center session create already accepts only the default lab URL

This document does not authorize internet scanning, exploit playbooks, or unbounded autonomy.
