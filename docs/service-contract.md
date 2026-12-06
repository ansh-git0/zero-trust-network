# Service Contract (v0.2)

Single source of truth for service names, ports and networks. Compose connects
services **by name**, so a name change breaks other people's modules.
Change this file only via agreement or a PR. Rows marked (?) must be confirmed by the owner.

## Services

| Service (DNS name) | Owner | Container port | Networks | Health check | Host-published? |
|---|---|---|---|---|---|
| nginx-gateway | P3 | 80 | gateway, employee, developer, admin, backend | GET /health | Yes (80) |
| employee-portal | P3 | 8001 | employee (own network, shared only with the gateway) | GET /health | No |
| developer-api | P3 | 8002 | developer (own network, shared only with the gateway) | GET /health | No |
| admin-panel | P3 | 8003 | admin (own network, shared only with the gateway) | GET /health | No |
| postgres | P3 | 5432 | database | pg_isready | No |
| wazuh (manager/indexer/dashboard) | P3 | 1514, 1515, 55000, 9200, 443 | monitoring | per Wazuh image | Dashboard only |
| keycloak | P1 | 8080 (mgmt 9000) | identity | /health/ready on 9000 | Yes (8080, for login) |
| authorization-api | P1/P2 | 8000 | backend, identity, database, monitoring | GET /health | No |
| opa | P1/P2 | 8181 | backend | GET /health | No |
| device-registry | P2 | 8004 | backend, database, monitoring | GET /health | No |
| risk-engine | P2 | 8005 | backend, database, monitoring | GET /health | No |

## Allowed flows

| From | To | Why |
|---|---|---|
| client (host) | nginx-gateway | only public entry point |
| nginx-gateway | authorization-api | auth_request decision |
| nginx-gateway | employee-portal / developer-api / admin-panel | proxy after allow |
| authorization-api | opa | policy decision |
| authorization-api | keycloak | token validation (JWKS) |
| authorization-api | risk-engine | posture / risk inputs |
| risk-engine | device-registry | device posture lookup |
| authorization-api, device-registry, risk-engine | postgres | persistence |
| all log-producing services | wazuh | log collection |

## Prohibited flows (tested in step 7)

| From | To | Expected result |
|---|---|---|
| nginx-gateway | postgres | no network path |
| employee-portal / developer-api / admin-panel | postgres | no network path |
| employee-portal | admin-panel | no network path |
| any service | host LAN / internet (internal networks) | blocked |

## Conventions

- Service-to-service URLs use the DNS names above, never localhost or LAN IPs.
- Every service exposes `GET /health` (HTTP 200 when ready).
- JSON everywhere; errors use `{"error":"...","code":"..."}`; timestamps ISO-8601 UTC.
- Every request carries `X-Request-ID`.
- Config comes from environment variables (see `.env.example`).

## Interfaces

- `GET authorization-api:8000/authorize` (called by NGINX `auth_request`).
  Reads `Authorization: Bearer <Keycloak JWT>`, `X-Device-ID`,
  `X-Original-URI`, `X-Original-Method`, `X-Request-ID`. Answers 200 (allow,
  with `X-User-ID`, `X-User-Name`, `X-User-Roles`, `X-Risk-Score`), 401 (token
  problem or step-up MFA) or 403 (policy denial). Every answer carries
  `X-Authz-Reason`. The gateway sends no body: authorization-api looks up
  roles (from the token) and device risk (from risk-engine) itself.
- `POST risk-engine:8005/risk/evaluate` `{device_id, user_id, username, request_id}`
  -> `{risk_score 0-100, risk_level, device_registered, posture_score, reasons[]}`.
- `GET device-registry:8004/devices/{id}`, `PUT /devices/{id}`,
  `POST /devices/{id}/compromise`, `POST /devices/{id}/reset`.
- `POST opa:8181/v1/data/ztna/authz/decision` `{"input": {user, request, device, risk, auth}}`
  -> `{"allow", "reason", "step_up"}`.

## Decisions (were open questions in v0.1)

1. Owners, names and ports: as in the table above.
2. Keycloak uses its own embedded dev database, not the shared `postgres`.
3. authorization-api reaches Keycloak only to fetch signing keys (JWKS), and
   calls OPA and risk-engine; the gateway never assembles a JSON payload
   (option 1 from `HANDOFF.md`).
