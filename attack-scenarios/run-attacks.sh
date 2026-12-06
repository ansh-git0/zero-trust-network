#!/usr/bin/env bash
# Attack scenario tests for the Zero-Trust Network Security Platform.
# Run from the repo root, with the stack up:   ./attack-scenarios/run-attacks.sh
#
# Every scenario sends real requests through the gateway with real Keycloak
# tokens and checks the HTTP status. Each request carries its own
# X-Request-ID, so the denial reason is read back from the gateway log
# (gateway/logs/access.log, the same file Wazuh watches).
#
# Lab users (identity/keycloak/ztna-realm.json): alice/alice-pass (employee),
# dave/dave-pass (employee+developer), adam/adam-pass (employee+admin).
# Lab devices (services/device-registry/main.py): laptop-alice-01,
# laptop-dave-01, laptop-dave-02 (unpatched), laptop-adam-01.

set -u
cd "$(dirname "$0")/.."

GW="${GATEWAY_URL:-http://localhost}"
KC="${KEYCLOAK_URL_HOST:-http://localhost:8080}"
LOG=gateway/logs/access.log
PASS=0; FAIL=0

pass() { echo "  [PASS] $1"; PASS=$((PASS+1)); }
fail() { echo "  [FAIL] $1"; FAIL=$((FAIL+1)); }

token() {  # token <user> <password>
  curl -s -X POST "$KC/realms/ztna/protocol/openid-connect/token" \
    -d grant_type=password -d client_id=ztna-cli -d username="$1" -d password="$2" |
    python3 -c 'import sys,json; print(json.load(sys.stdin).get("access_token",""))' 2>/dev/null
}

reason_for() {  # authz reason the gateway logged for a request id
  grep "\"request_id\":\"$1\"" "$LOG" 2>/dev/null | tail -1 |
    python3 -c 'import sys,json; l=sys.stdin.readline(); print(json.loads(l)["authz_reason"] if l else "?")'
}

# check <description> <expected status> <path> [curl args...]
check() {
  local desc="$1" want="$2" path="$3"; shift 3
  local rid="attack-$(date +%s%N)"
  local got
  got=$(curl -s -o /dev/null -w "%{http_code}" -H "X-Request-ID: $rid" "$@" "$GW$path")
  sleep 0.2
  local why; why=$(reason_for "$rid")
  if [ "$got" = "$want" ]; then
    pass "$desc -> HTTP $got ($why)"
  else
    fail "$desc -> expected HTTP $want, got $got ($why)"
  fi
}

device() { docker compose exec -T device-registry python cli.py "$@" >/dev/null; }

echo "=== Setup ==="
ALICE=$(token alice alice-pass); DAVE=$(token dave dave-pass); ADAM=$(token adam adam-pass)
if [ -z "$ALICE" ] || [ -z "$DAVE" ] || [ -z "$ADAM" ]; then
  echo "  Could not get tokens from Keycloak at $KC. Is the stack up and Keycloak finished starting?"
  echo "  Try: docker compose logs keycloak | tail"
  exit 2
fi
for d in laptop-alice-01 laptop-dave-01 laptop-dave-02 laptop-adam-01; do device reset "$d"; done
echo "  got tokens for alice, dave, adam; lab devices reset to their seeded posture"
AA=(-H "Authorization: Bearer $ALICE" -H "X-Device-ID: laptop-alice-01")
DD=(-H "Authorization: Bearer $DAVE"  -H "X-Device-ID: laptop-dave-01")
MM=(-H "Authorization: Bearer $ADAM"  -H "X-Device-ID: laptop-adam-01")

echo ""
echo "=== Control: legitimate access still works ==="
check "alice (employee) -> employee portal"   200 /employee/health  "${AA[@]}"
check "dave (developer) -> developer API"     200 /developer/health "${DD[@]}"
check "adam (admin) -> admin panel"           200 /admin/health     "${MM[@]}"

echo ""
echo "=== Scenario 1: Employee -> Admin Panel access ==="
echo "Expected: policy denial based on role."
check "alice (employee) -> admin panel"       403 /admin/health     "${AA[@]}"

echo ""
echo "=== Scenario 2: Developer -> restricted DB/SSH access ==="
echo "Expected: denial."
check "dave (developer) -> /developer/db/query"   403 /developer/db/query   "${DD[@]}"
check "dave (developer) -> /developer/ssh/session" 403 /developer/ssh/session "${DD[@]}"
R=$(docker compose exec -T developer-api python3 -c "import socket; s=socket.socket(); s.settimeout(2); print(s.connect_ex(('postgres',5432)))" 2>&1)
if echo "$R" | grep -q "gaierror\|refused\|timed out"; then
  pass "developer-api container has no network path to postgres: $(echo "$R" | tail -1)"
else
  fail "developer-api reached postgres directly: $R"
fi

echo ""
echo "=== Scenario 3: Simulated compromised device (posture change) ==="
echo "Expected: increased risk, changed access."
check "alice on healthy laptop-alice-01 -> employee portal (before)" 200 /employee/health "${AA[@]}"
device compromise laptop-alice-01
echo "  (laptop-alice-01 flagged compromised in device-registry)"
check "alice on compromised laptop-alice-01 -> employee portal (after)" 403 /employee/health "${AA[@]}"
device reset laptop-alice-01
check "alice after laptop-alice-01 is cleaned -> employee portal" 200 /employee/health "${AA[@]}"

echo ""
echo "=== Scenario 4: Lateral movement between isolated services ==="
echo "Expected: network-level blocking."
R1=$(docker compose exec -T employee-portal python3 -c "import socket; s=socket.socket(); s.settimeout(2); print(s.connect_ex(('admin-panel',8003)))" 2>&1)
if echo "$R1" | grep -q "gaierror\|refused\|timed out"; then
  pass "employee-portal cannot reach admin-panel (network-level block, not app-level): $(echo "$R1" | tail -1)"
else
  fail "employee-portal reached admin-panel unexpectedly: $R1"
fi

echo ""
echo "=== Scenario 5: Valid credentials from untrusted/high-risk device ==="
echo "Expected: step-up MFA or denial."
check "alice, valid token, unregistered device"       403 /employee/health -H "Authorization: Bearer $ALICE" -H "X-Device-ID: unknown-laptop-99"
check "alice, valid token, no device id at all"       403 /employee/health -H "Authorization: Bearer $ALICE"
check "alice, valid token, on dave's laptop"          403 /employee/health -H "Authorization: Bearer $ALICE" -H "X-Device-ID: laptop-dave-01"
check "dave on unpatched laptop-dave-02 -> developer API (step-up MFA)" 401 /developer/health -H "Authorization: Bearer $DAVE" -H "X-Device-ID: laptop-dave-02"
WWW=$(curl -s -D - -o /dev/null -H "Authorization: Bearer $DAVE" -H "X-Device-ID: laptop-dave-02" "$GW/developer/health" | grep -i '^www-authenticate' | tr -d '\r')
if echo "$WWW" | grep -q insufficient_user_authentication; then
  pass "step-up challenge returned to client: $WWW"
else
  fail "no step-up challenge header on the 401 (got: ${WWW:-none})"
fi

echo ""
echo "=== Scenario 6: Privilege escalation via resource outside role ==="
echo "Expected: OPA denial."
check "dave (developer) -> admin panel"                 403 /admin/health     "${DD[@]}"
check "adam (admin) -> developer API (least privilege)" 403 /developer/health "${MM[@]}"
check "alice sends forged X-User-Role: admin header"    403 /admin/health     "${AA[@]}" -H "X-User-Role: admin" -H "X-User-Roles: admin"
check "alice path traversal /employee/../admin/"      403 /employee/../admin/health "${AA[@]}" --path-as-is

echo ""
echo "=== Scenario 7: Malformed / tampered / forged tokens ==="
echo "Expected: authentication failure (401)."
check "no token at all"              401 /employee/health -H "X-Device-ID: laptop-alice-01"
check "garbage token"                401 /employee/health -H "Authorization: Bearer not-a-real-jwt-garbage" -H "X-Device-ID: laptop-alice-01"
check "wrong scheme (Basic)"         401 /employee/health -H "Authorization: Basic YWxpY2U6YWxpY2UtcGFzcw==" -H "X-Device-ID: laptop-alice-01"
TAMPERED=$(python3 - "$ALICE" <<'PY'
import base64, json, sys
h, p, s = sys.argv[1].split(".")
pad = lambda x: x + "=" * (-len(x) % 4)
claims = json.loads(base64.urlsafe_b64decode(pad(p)))
claims["realm_access"] = {"roles": ["employee", "admin"]}
enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
print(".".join([h, enc(claims), s]))
PY
)
check "alice's token with roles edited to admin (signature kept)" 401 /admin/health -H "Authorization: Bearer $TAMPERED" -H "X-Device-ID: laptop-alice-01"
NONE=$(python3 - "$ALICE" <<'PY'
import base64, json, sys
_, p, _ = sys.argv[1].split(".")
enc = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")
print(enc(json.dumps({"alg": "none", "typ": "JWT"}).encode()) + "." + p + ".")
PY
)
check "alg=none token (signature stripped)" 401 /employee/health -H "Authorization: Bearer $NONE" -H "X-Device-ID: laptop-alice-01"
if [ "${SLOW:-0}" = "1" ]; then
  echo "  SLOW=1: waiting 310s for alice's token to expire (lifespan is 300s)..."
  sleep 310
  check "expired token" 401 /employee/health "${AA[@]}"
else
  echo "  (expired-token check skipped; run with SLOW=1 to wait out the 5-minute token lifespan)"
fi

echo ""
echo "=== Summary: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
