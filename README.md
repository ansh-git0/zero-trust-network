# Zero-Trust Network Security Platform

A 3-person team project: a lab zero-trust platform where every request to an
internal app is checked for **who** (Keycloak identity), **what** (OPA policy
on role and resource) and **from which device** (device posture and risk)
before it is let through, with Wazuh watching every decision.

| Area | Owner | Lives in |
|---|---|---|
| Infrastructure, NGINX gateway, Postgres, Wazuh, attack tests | Person 3 (Ansh) | `gateway/`, `infrastructure/`, `monitoring/`, `attack-scenarios/`, `services/{employee-portal,developer-api,admin-panel}` |
| Identity (Keycloak realm) | Person 1 (Khushi) | `identity/keycloak/` |
| Authorization (authorization-api, OPA policy) | Person 1/2 | `services/authorization-api/`, `authorization/opa/` |
| Device trust and risk | Person 2 (Saksham) | `services/device-registry/`, `services/risk-engine/` |

## Prerequisites

- Ubuntu 22.04+ (or similar Linux), Docker + Docker Compose v2
- `vm.max_map_count=262144` (required for the Wazuh indexer)
- At least 8 GB RAM (Wazuh plus Keycloak are the heavy parts;
  see `infrastructure/check-prereqs.sh`)

```bash
./infrastructure/check-prereqs.sh
```

## Quick start

```bash
cp .env.example .env          # first time only -- edit passwords if you like
docker compose up -d --build
docker compose ps             # everything should show "Up"
```

Keycloak takes about 30 seconds to start. Then get a token and call an app:

```bash
TOKEN=$(curl -s -X POST http://localhost:8080/realms/ztna/protocol/openid-connect/token \
  -d grant_type=password -d client_id=ztna-cli -d username=alice -d password=alice-pass |
  python3 -c 'import sys,json; print(json.load(sys.stdin)["access_token"])')

curl -i -H "Authorization: Bearer $TOKEN" -H "X-Device-ID: laptop-alice-01" http://localhost/employee/health   # 200
curl -i -H "Authorization: Bearer $TOKEN" -H "X-Device-ID: laptop-alice-01" http://localhost/admin/health      # 403
curl -i http://localhost/employee/health                                                                     # 401
```

### Lab users and devices

| User / password | Realm roles | Can use |
|---|---|---|
| `alice` / `alice-pass` | employee | `/employee/` |
| `dave` / `dave-pass` | employee, developer | `/employee/`, `/developer/` |
| `adam` / `adam-pass` | employee, admin | `/employee/`, `/admin/` |

| Device id (send as `X-Device-ID`) | Owner | Posture |
|---|---|---|
| `laptop-alice-01` | alice | healthy (risk 0) |
| `laptop-dave-01` | dave | healthy (risk 0) |
| `laptop-dave-02` | dave | OS not patched (risk 40 -> step-up MFA on sensitive apps) |
| `laptop-adam-01` | adam | healthy (risk 0) |

Change a device's posture to see access change:

```bash
docker compose exec device-registry python cli.py list
docker compose exec device-registry python cli.py compromise laptop-alice-01   # alice now gets 403
docker compose exec device-registry python cli.py reset laptop-alice-01        # back to normal
```

Lab simplification: the device identifies itself with an `X-Device-ID`
header. In production that would come from a device certificate (mTLS) or an
MDM agent, not from a header the client controls. The risk engine does at
least check that the device belongs to the user presenting the token.

## How a request is decided

```
client --(Bearer JWT, X-Device-ID)--> nginx-gateway
   nginx auth_request --> authorization-api /authorize
        1. validate JWT against Keycloak's JWKS (signature, RS256 only, issuer, expiry, client)
        2. roles from the token's realm_access.roles
        3. risk-engine /risk/evaluate --> device-registry (posture, owner, compromised?)
        4. OPA /v1/data/ztna/authz/decision
        5. decision logged to Postgres access_log and stdout
   200 -> proxied to the app with X-User-Name / X-User-Role set by the gateway
   401 -> no valid token, or step-up MFA required (WWW-Authenticate says which)
   403 -> policy denial
```

Every dependency failure (OPA, risk-engine, device-registry, Keycloak JWKS)
denies: the platform fails closed. Client-supplied identity headers are
overwritten by the gateway and never trusted.

The policy (`authorization/opa/authz.rego`), first match wins:

1. `/developer/db/`, `/developer/ssh/` (and the same under `/admin/`) are
   restricted: denied to everyone through the gateway.
2. Each app needs its own role: `/employee/` employee, `/developer/`
   developer, `/admin/` admin. Holding admin does not grant the developer API.
3. Device risk 70 or more (unregistered, compromised, someone else's device,
   no device id) is denied.
4. Device risk 30-69 on a sensitive app (`/developer/`, `/admin/`) without
   MFA gets a 401 step-up challenge.
5. Otherwise allowed.

Policy unit tests:

```bash
docker run --rm -v "$PWD/authorization/opa:/p:ro" openpolicyagent/opa:1.23.0 test /p -v
```

## Starting Wazuh (monitoring)

Wazuh runs as its own Docker Compose project (it manages its own certs and
volumes) and is memory-heavy -- start it after the main platform is up.

```bash
cd monitoring/wazuh-docker/single-node
docker compose up -d
docker compose ps
```

Dashboard: `https://<this-machine's-IP>:443` (login `admin` / `SecretPassword`
-- change this for anything beyond local testing).

A Wazuh agent on the host reads `gateway/logs/access.log` (see
`docs/evidence/wazuh-detection-test.txt`). Every log line carries the user,
roles, device, risk score and authorization reason, and
`monitoring/wazuh-rules/zt_gateway_rules.xml` turns them into alerts:

| Rule | Level | Fires on |
|---|---|---|
| 100101 | 8 | any other 403 denial |
| 100102 | 12 | 5+ denials in 60 s |
| 100103 | 6 | any other 401 |
| 100104 | 12 | 5+ authentication failures in 60 s |
| 100105 | 10 | forged / tampered token (bad signature, alg, key, issuer) |
| 100106 | 10 | denied for untrusted / high-risk device |
| 100107 | 12 | access attempt from a compromised device |
| 100108 | 10 | attempt to reach restricted DB / SSH resource |
| 100109 | 9 | request outside the user's role (privilege escalation) |
| 100110 | 7 | step-up MFA demanded |

## Architecture

Docker networks isolate every tier from the others (see
`docs/service-contract.md` for the full table):

- `gateway-network` -- the only network reachable from the host
- `employee-network` / `developer-network` / `admin-network` -- each protected
  app shares a network only with `nginx-gateway`, not with each other
  (this stops lateral movement -- see `docs/evidence/full-segmentation-evidence.txt`)
- `backend-network` -- gateway, authorization-api, OPA, device-registry, risk-engine
- `identity-network` -- Keycloak (published on 8080 for logins)
- `database-network` -- internal only, no host route, Postgres lives here

## Repository layout

```
docker-compose.yml            main platform
.env.example                  config template (copy to .env, never commit .env)
infrastructure/               prereq check, postgres init SQL
gateway/                      nginx.conf, gateway/logs/ (git-ignored)
identity/keycloak/            ztna realm (users, roles, client), imported at start
authorization/opa/            authz.rego policy + unit tests
services/
  employee-portal/ developer-api/ admin-panel/   protected test apps
  authorization-api/          policy decision point behind auth_request
  device-registry/            device inventory + posture (Postgres), cli.py
  risk-engine/                device + user -> risk score
monitoring/wazuh-rules/       local Wazuh rules for the gateway log
monitoring/wazuh-docker/      official Wazuh single-node deployment (cloned, git-ignored)
attack-scenarios/run-attacks.sh
docs/
  service-contract.md         service names/ports/networks -- shared with team
  HANDOFF.md                  team workflow and integration notes
  evidence/                   every test's actual output, timestamped
```

## Running the tests

```bash
# Micro-segmentation: the gateway must have no path to Postgres
docker compose exec -T nginx-gateway nc -zv -w2 postgres 5432   # must FAIL

# All 7 attack scenarios with real tokens and devices
./attack-scenarios/run-attacks.sh
SLOW=1 ./attack-scenarios/run-attacks.sh    # also waits 5 min to test an expired token
```

## Known limitations

- Device identity is a client-sent header (see above), not a certificate.
- Tokens are validated offline against Keycloak's keys, so a token stays
  valid until it expires (5 minutes) even after logout. Short lifespan is
  the mitigation; Keycloak token introspection would close it at the cost
  of a call per request.
- Step-up MFA is enforced as a challenge, but no MFA flow is configured in
  the lab realm, so a step-up request ends in denial.
- Keycloak runs in dev mode with its own embedded database. Fine for the
  lab, not for production.

## Team integration

- `docs/service-contract.md` is the single source of truth for service
  names, ports, and networks -- change it only by agreement.
- Work on a branch and open a PR; `master` requires one.
- Before merging: `docker compose config` must validate, and
  `./attack-scenarios/run-attacks.sh` must pass.
